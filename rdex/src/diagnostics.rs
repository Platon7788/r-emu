//! One refusal model for every reader in this crate — wave 6, task 1
//! (VectRE items 4 and 28): what a load or a read found wrong with a file,
//! how bad it was, and a stable code the consumer can filter on.
//!
//! # The three severities
//!
//! - [`Severity::Refused`] — the reader did not produce a result. A
//!   `Refused` entry never sits on an `Ok`: it is what the reader's error
//!   enum ([`crate::pe_image::PeLoadError`], [`crate::pe_exports::PeExportsError`],
//!   [`crate::pe_exception::PeExceptionError`]) says, and
//!   [`Diagnostics`] carries it only when a caller folds an error in.
//! - [`Severity::Degraded`] — the result is missing something the file
//!   declared, **and says which**: a data directory dropped whole because it
//!   lies past `SizeOfImage` ([`PeLoadError::DirectoryPastImage`] under
//!   [`DirectoryPolicy::Lenient`]), a section whose raw range the file did
//!   not hold to the end ([`TruncatedFilePolicy::MapWhatIsThere`]). Item 24
//!   of the consumer's list is the rule: nothing is truncated silently, a
//!   partial thing is dropped whole and named.
//! - [`Severity::Note`] — the result is complete; the reader took a
//!   leniency the Windows loader takes, or found something worth naming
//!   (the load config's Dynamic Value Relocation Table). Every
//!   [`LoadNote`] of wave 5 task 8 is a `Note` here, code unchanged; the one
//!   `LoadNote` that is no leniency, `PE0134` (task R26.1), is `Degraded`.
//!
//! # The code table — three ranges, never renumbered
//!
//! | range | what | where the variants live |
//! |---|---|---|
//! | `PE0001`..`PE0999` | refusals and degradations of a load or a read (this task) — plus two `Note`s, `PE0014` and `PE0017`, findings rather than leniencies | [`PeLoadError`], [`REGISTRY`] below |
//! | `PE1001`..`PE1999` | leniencies taken by the Windows loader's rule (wave 5 task 8) | [`LoadNote`], `pe_load_note.rs` — the codes are what survived the fold into this type |
//! | `PE2001`..`PE2999` | **reserved** for wave 6 task 10 (unpack-by-emulation notes) | not yet |
//!
//! A code, once printed by a released `rdex`, means the same thing forever:
//! a variant may gain fields or a better sentence, never a different number,
//! and a retired one keeps its line marked reserved (as `PE1002` is). The
//! `PE0xxx` lines:
//!
//! | code | name | severity | raised by |
//! |---|---|---|---|
//! | `PE0001` | `relocations-malformed` | Refused | [`PeLoadError::MalformedRelocations`] — a block or entry `LdrRelocateImageWithBias` would refuse or fault on, found on a rebase |
//! | `PE0002` | `directory-past-image` | Refused / Degraded | [`PeLoadError::DirectoryPastImage`]; under `Lenient` the directory is dropped whole, `data_directory(i)` answers `None`, and this names it |
//! | `PE0003` | `section-past-image` | Refused | [`PeLoadError::SectionPastImage`] — never lenient: a section is address space, not a directory |
//! | `PE0004` | `sections-overlap` | Refused / Note | [`PeLoadError::SectionsOverlap`]; as a `Note`, `Anomaly::SectionsOverlap` from `PeInspect::anomalies` (wave 6 task 5) — the loader refuses on the first pair it meets in RVA order (each section against the previous), the scan names every section that overlaps any earlier one, so a table the loader refuses for one pair can carry several notes |
//! | `PE0005` | `image-too-large` | Refused | [`PeLoadError::ImageTooLarge`] against [`crate::limits::MAX_IMAGE_SIZE`] |
//! | `PE0006` | `managed-image` | Refused / Note | [`PeLoadError::ManagedImage`] — under both policies; item 8 gives .NET a reader, not a load; as a `Note`, `Anomaly::ManagedImage` from `PeInspect::anomalies` (wave 6 task 5) |
//! | `PE0007` | `not-pe` | Refused | [`PeLoadError::NotPe`] |
//! | `PE0008` | `file-truncated` | Refused / Degraded | [`PeLoadError::TruncatedFile`]; under `MapWhatIsThere` the bytes the file holds are mapped, the rest is zero, and this names the section and the missing count |
//! | `PE0009` | `not-relocatable` | Refused | [`PeLoadError::NotRelocatable`] — a base other than the preferred one was asked for and the image cannot move: no relocation directory, `RELOCS_STRIPPED`, or `LoadOptions::relocate` is `false` |
//! | `PE0010` | `unsupported-machine` | Refused | [`PeLoadError::UnsupportedMachine`] |
//! | `PE0011` | `machine-width-mismatch` | Refused | [`PeLoadError::MachineWidthMismatch`] |
//! | `PE0012` | `directory-zero-rva` | Refused / Degraded | [`PeLoadError::DirectoryZeroRva`] — a size with no RVA; under `Lenient` dropped and named |
//! | `PE0013` | `header-geometry` | Refused | [`PeLoadError::HeaderGeometry`] — `SizeOfHeaders` past the image or the file, `FileAlignment`, a section or raw pointer off its alignment, a raw offset that overflows, an `ImageBase` field outside the headers: corruption of the header, each with its old sentence |
//! | `PE0014` | `dynamic-value-relocation-table` | Note | the load config declares a Dynamic Value Relocation Table (retpoline / import-optimisation relocations, every Win10+ system DLL); detected and named under [`DynamicRelocsPolicy::Note`], applied by nobody here (D9) |
//! | `PE0015` | `section-alignment-below-page` | Refused | [`PeLoadError::SectionAlignmentBelowPage`] — a **limitation of this loader**, not corruption: Windows raw-maps an image whose `SectionAlignment` is below a page, and this loader maps each section with its own page rights (fix round 1, M3) |
//! | `PE0016` | `read-from-truncated-tail` | Degraded | a reader read bytes from the zeroed tail of a section mapped short under [`TruncatedFilePolicy::MapWhatIsThere`] (`PE0008`): the result is complete in shape and *not* what the file would have said — `read_pe_exports_with_diagnostics` records one per table or string, naming the section and the range; [`PeImage::truncated_ranges`] is the list a reader asks (fix round 1, L6) |
//! | `PE0017` | `import-size-ignored` | Note | the import or delay-import directory declares a `Size` that would run past the image; Windows and `read_pe_imports` walk those two by RVA alone and never read the size, so under [`DirectoryPolicy::Lenient`] the slot is kept and the size named (fix round 1, M2) |
//! | `PE0018` | `seed-outside-code` | Degraded | a function seed the image names — a `GuardCFFunctionTable`, EH-continuation, long-jump or SafeSEH entry, a TLS callback, the entry point, a scope-table funclet — lies outside every executable section (an address-taken IAT entry: outside the image); `crate::pe_seeds::entry_points_with_diagnostics` drops the seed and names it (wave 6 task 2, item 9) |
//! | `PE0019` | `guard-table-declaration-inconsistent` | Note | the load config declares a Guard table the loader would not gate on — a count with a zero table VA, a table whose `IMAGE_GUARD_*_PRESENT` flag is clear — or a `FID_XFG` entry whose eight hash bytes lie outside the function's section; the seed list is complete (the flagged entry is kept without a hash) and the inconsistency is named (wave 6 task 2 fix round 1, L1/L2) |
//! | `PE0020` | `virtual-size-far-above-raw` | Note | [`Anomaly::VirtualMuchLargerThanRaw`] — an executable section whose `VirtualSize` is more than `VIRTUAL_TO_RAW_RATIO` times its `SizeOfRawData`, or has no raw data: the target of an unpacker (wave 6 task 5, item 18) |
//! | `PE0021` | `writable-and-executable` | Note | [`Anomaly::WritableAndExecutable`] — `IMAGE_SCN_MEM_WRITE` and `IMAGE_SCN_MEM_EXECUTE` on one section |
//! | `PE0022` | `packer-section-name` | Note | [`Anomaly::PackerSectionName`] — a section name `PACKER_SECTION_NAMES` attributes to a packer; the family is evidence, not a verdict |
//! | `PE0023` | `high-entropy` | Note | [`Anomaly::HighEntropy`] — a section's raw bytes above `ENTROPY_THRESHOLD` (7.2 bits per byte): random or compressed |
//! | `PE0024` | `entry-point-outside-code` | Note | [`Anomaly::EntryPointOutsideCode`] — `AddressOfEntryPoint` in no executable section |
//! | `PE0025` | `entry-point-zero` | Note | [`Anomaly::EntryPointZero`] — `AddressOfEntryPoint` zero on an image that is not a DLL |
//! | `PE0026` | `headers-too-small-for-section-table` | Note | [`Anomaly::HeadersTooSmallForSectionTable`] — `SizeOfHeaders` ends before the section table does |
//! | `PE0027` | `rich-header-erased-or-forged` | Note | [`Anomaly::RichHeaderErasedOrForged`] — the Rich key does not verify, or the slot at `0x80` is a hole of zeros |
//! | `PE0028` | `imports-destroyed` | Note | [`Anomaly::ImportsDestroyed`] — **issued here, raised by nobody yet**: wave 6 task 7 (imports out of a dump) fills the numbers |
//! | `PE0029` | `string-block-named` | Note | an `RT_STRING` leaf named by a string rather than a block number: no `LoadStringW` id reaches it and Windows never reads it, so `string_tables_with_diagnostics` / `string_table_with_diagnostics` skip it and name it, and the numbered blocks are the result (wave 6 task 5 fix round 1, L8) |
//! | `PE0030` | `handler-identified-by-code-shape` | Note | a `.pdata` entry's handler has no name in the image (no import thunk, export or symbol names it — a statically linked CRT, `/MT` or `ucrtbase.dll`'s own) and `crate::pe_exception::resolve_handler_kind` identified it by the measured shape of its code; `crate::pe_seeds::cxx_seeds` writes one per handler, naming the kind, the toolset layout that matched and how many functions use it (wave 6 task 3, item 10b, STATUS row 31) |
//! | `PE0031` | `cxx-func-info-refused` | Degraded | a function's C++ `FuncInfo` was refused by `crate::pe_cxx_eh` (a magic outside the three, a count above its ceiling, an unwind offset landing on no entry, an unreadable map); `cxx_seeds` names the function and the refusal and leaves that function's funclets out of the list, so the list is complete for every function it does not name (wave 6 task 3) |
//! | `PE0032` | `cxx-handler-coverage-unknown` | Degraded | one or more handlers could not be classified by name or code shape; C++ funclet coverage is not established for the affected functions |
//! | `PE0040` | `rtti-candidate-rejected` | Note | type recovery (wave 6 task 6) examined a structure-shaped candidate and refused it by its own self-check: a `TypeDescriptor` whose `pVFTable` is not `type_info`'s vftable, a COL whose `pSelf` is not its own RVA or whose `pClassDescriptor` is not a CHD, a typeinfo-shaped word whose `vptr` names no `__cxxabiv1` vtable, a Rust-shaped header whose `align` is not a power of two or is above 4096 or whose `size` is 1 GiB or more, a name the demangler refused. Capped per code by `MAX_RTTI_DIAGNOSTICS_PER_CODE` with a final exact count |
//! | `PE0041` | `base-class-array-inconsistent` | Degraded | an MSVC base-class array whose `numContainedBases` values do not fit `numBaseClasses` (a subtree that overruns the array, a self entry claiming more than follows it), a CHD chain deeper than `MAX_RTTI_TREE_DEPTH`, a base entry naming a descriptor that is not a class, an Itanium `__base_type` that is not a class typeinfo: the class is emitted with the bases read so far and `HierarchyStatus::Degraded`, and the entry names the class and the count that did not fit |
//! | `PE0042` | `rtti-ceiling` | Degraded / Note | a type-recovery ceiling reached below the whole-image refusal: `MAX_RTTI_BASES_PER_CLASS`, `MAX_VTABLE_SLOTS`, `MAX_ITANIUM_PRELUDE_WORDS`, `MAX_VTT_ENTRIES`, `MAX_RTTI_CANDIDATES`, `MAX_RTTI_NAME_LENGTH`, a base chain reaching `MAX_HIERARCHY_PATH_DEPTH` — the object is emitted with what was read and the `Degraded` entry names the constant and the number; the one `Note` is the count of classes whose base chain reached `MAX_HIERARCHY_PATH_DEPTH`, a summary of the `Degraded` entries before it (task R38.1: it was written `Note` and registered `Degraded` only) |
//! | `PE0043` | `type-descriptor-duplicate-name` | Note | two type descriptors in one image carry one raw name (`/OPT:NOICF`, a hand-crafted image): both are in `type_descriptors`, one `Class` is built (the first by address) and the other descriptor's `class` points at it — never a silent first-wins |
//! | `PE0044` | `typeinfo-vptr-outside-module` | Degraded | an Itanium typeinfo-shaped word whose `vptr` points outside the module (a dump of a MinGW image whose `__cxxabiv1` vtables live in `libstdc++-6.dll` after `_pei386_runtime_relocator` ran, and the IAT slot could not be read to confirm it): counted and skipped; pass the vtables through `RecoverOptions::known_cxxabi_vtables` |
//! | `PE0045` | `vtable-kind-ambiguous` | Note | two Itanium vtables claim one `(class, subobject_offset)` and no VTT lists either as a construction vtable: both are `VTableKind::Ambiguous`, neither is silently the class's own |
//! | `PE0046` | `rtti-scan-summary` | Degraded / Note | `Degraded` when type recovery read less than the image declares, naming what: a page of a section the memory does not hold (a slot run that reaches it ends `VTableEnd::NotRead`), an image fact not read, the import directory refused by `read_pe_imports`, the code scan stopped at its ceiling (task R38.1: written so since wave 6 task 11, P2 and ARCH-AUDIT-3d, registered `Note` only until R38). `Note` for the rest — what type recovery read and counted: the sections scanned (and any page a dump did not hold), per ABI the candidates examined and accepted, vftable-shaped runs with no COL before them (an image built `/GR-`?), typeinfo-shaped words with an unknown `vptr`, scanners not run and why (the Rust shape scanner on a PE32 image) |
//! | `PE0047` | `virtual-base-offset-unresolved` | Note | a virtual base whose offset in the complete object the image alone does not settle: MSVC when no vftable of the class lies in that virtual base or the vfptr-to-COL pairing is ambiguous; Itanium when the class's primary vtable was not found. `resolved_in_complete_object` is `None` |
//! | `PE0048` | `abi-scanner-skipped` | Note | an ABI's scanner did not run on this image and why: the Rust shape scanner is x64-only (PE32 images are named, not scanned); no non-code initialised section to scan |
//! | `PE0049` | `vtable-name-not-derived` | Note | an MSVC vftable whose `??_7` path the RTTI does not settle (a vfptr inside a virtual base the pairing could not place, a class whose base-class array was degraded) and no PDB named it: `symbol` is `None`, `symbol_source` is `SymbolSource::None` |
//! | `PE0050` | `iat-slot-unresolved` | Degraded | an import-address-table slot whose value lands in no loaded module's export — a module the dump does not list, an address inside a module that exports nothing there, an unbound slot still holding a hint/name RVA; `pe_imports_rebuild::rebuild_imports_from_memory_with_diagnostics` reports the slot's RVA and value and never invents an import for it (wave 6 task 7, item 14) |
//! | `PE0051` | `forwarder-chain-too-deep` | Refused | a forwarder chain still forwarding after [`crate::limits::MAX_FORWARDER_DEPTH`] hops, or one that revisits a `(module, name)` it already passed — `pe_exports::resolve_forwarder` refuses naming the chain (wave 6 task 7, item 15) |
//! | `PE0052` | `forwarder-target-not-found` | Degraded | a forwarder names a module the process has not loaded, or an export that module does not have — `resolve_forwarder` answers `Ok(None)` and `resolve_forwarder_typed` says which, with the chain as far as it got; no name is invented for the missing end (wave 6 task 7, item 15) |
//! | `PE0053` | `apiset-contract-without-host` | Degraded | an API-set contract the schema knows but maps to no host DLL (138 of this host's 981 entries), or a contract the schema does not list — `ApiSetMap::resolve` answers `None` and the caller names it (wave 6 task 7, items 15 and 22) |
//! | `PE0060` | `jump-table-target-outside-function` | Note | pointer tables (wave 6 task 6b, item 13) decoded a `switch` dispatch — the indirect jump, the table's address and encoding, the bound — and the table is not a jump table of that function: a target the table names lies outside the function's extent (its primary `RUNTIME_FUNCTION` and every fragment chained to it with `UNW_FLAG_CHAININFO`; where `.pdata` vouches for nothing, the derived range), or is not an instruction boundary of the function's decoded code, or an exact bound reads into the next table another dispatch of the same function reads, or every entry is null: the table is not reported as a `JumpTable`, and the entry names the dispatch site and the reason |
//! | `PE0061` | `indirect-jump-not-decoded` | Note | an indirect jump whose table the decoder could not settle from the code before it (no table address, no bound, a bias after the bound check): a tail call through a register, a dispatch through a function pointer, or a switch shape the decoder does not read — counted per image in the summary, the first sites named |
//! | `PE0062` | `jump-table-ceiling` | Degraded | a decoded jump table whose bound, or byte index table, is larger than `MAX_JUMP_TABLE_ENTRIES`: not read, named with the number |
//! | `PE0063` | `pointer-table-ceiling` | Degraded | a pointer-table ceiling below the whole-image refusal: a data-scan run reaching `MAX_POINTER_TABLE_SLOTS` (`TableEnd::Ceiling`), a function range longer than `MAX_FUNCTION_DECODE_BYTES` (decoded up to the cap), the image's decode budget spent — `MAX_DECODE_BYTES_PER_IMAGE`, or `MAX_DECODE_BYTES_PER_IMAGE_BYTE` × `SizeOfImage` when that is smaller (task R13), with the functions after it not decoded, the image's `MAX_JUMP_TABLE_ENTRIES_READ_PER_IMAGE` reached (the dispatch sites after it not read), the TLS callback array longer than `MAX_TLS_CALLBACKS` (walked up to the cap) |
//! | `PE0064` | `pointer-tables-summary` | Note | what the pointer-table scan read and found: the sections scanned, the vtables taken from type recovery, the jump tables decoded per kind and per bound source, the bytes handed to the decoder and the decode budget they were charged to (task R13), the runs per shape, the lone code pointers not reported, the objects excluded by name (the IAT, RTTI objects, the exception, resource, relocation and debug directories) and the indirect jumps not decoded |
//! | `PE0065` | `no-exception-directory` | Degraded | an x64 image whose exception directory is absent, or present and refused by the reader (the refusal quoted — the two are different facts): no function is known, so no jump table is decoded unless the caller passes ranges, and a run's code slots cannot be told entries from labels |
//! | `PE0066` | `function-chain-unresolved` | Degraded | a `RUNTIME_FUNCTION` whose `UNW_FLAG_CHAININFO` chain `chain_parent` refused (a loop, a copy naming no entry, an unreadable `UNWIND_INFO`): the entry is decoded as a function of its own and the refusal is quoted |
//! | `PE0067` | `jump-table-past-section` | Degraded | a decoded jump table (or its byte index table) whose entries, by the dispatch's bound, run past the end of the section that holds them: a truncated image or a wrong bound, not a ceiling — not read, named with the addresses |
//! | `PE0068` | `pdata-entries-overlap` | Degraded | a `RUNTIME_FUNCTION` that begins inside an earlier entry (the PE format has the entries disjoint), found by the pointer-table scan, which says which case applies. A **nested** entry (it ends inside the earlier one too) is decoded once, in the unit its "nested in, fragment of" path resolves to — the function that contains it, whose code past the nested end stays the outer function's, or one member of a cycle the path closes — with the chains on the path folded into that unit, and a unit whose ranges overlap is decoded as their union. So a byte is decoded once per distinct unit whose ranges cover it: a nested entry that is a **fragment** whose chain resolves to a unit other than its container's is decoded again in its chain's unit, once per such distinct unit, and the image decode budget (`MAX_DECODE_BYTES_PER_IMAGE_BYTE` × `SizeOfImage`, `PE0063`) holds those repeats. On a **partial** overlap (it ends past the earlier one) the earlier entry is clipped to its begin, `RtlLookupFunctionEntry`'s rule and `FunctionMap::function_containing`'s: a jump table of that function carries the clipped extent, while `function_map` keeps the table's. The entry is named with both ranges and its bytes, and the table is read with every other entry as it is (task R13, VectRE R13) |
//! | `PE0070` | `disk-image-not-found` | Degraded | `MinidumpLoader::module_image_from_disk` found no file for a dump module — not at the recorded path, not in a caller's store or `_NT_SYMBOL_PATH`'s local stores under `<name>/<TimeDateStamp><SizeOfImage>/<name>` — whose identity is the dump's; the entry names every place looked and why each was passed over, and the answer is `Ok(None)` (wave 6 task 8, item 19) |
//! | `PE0071` | `disk-image-identity-mismatch` | Note | a file that exists where a dump module's image was looked for, but whose `TimeDateStamp`, `SizeOfImage` or `RSDS` GUID/age is not the one the dump recorded — a different build on disk than in the process; passed over by name, never mapped in the module's place (wave 6 task 8, item 19) |
//! | `PE0072` | `call-stack-stopped` | Degraded | a call-stack walk ended before the stack did: a frame `virtual_unwind` refused, a pc in no module and no dynamic function table, a `.pdata` that could not be read, a return-address slot the dump did not capture, a stack pointer that did not move up or left the thread's stack, a frame past the first whose unwind reads a volatile register, or `MAX_CALL_STACK_FRAMES`; the last `Frame` carries the same `WalkStop` (wave 6 task 8, item 21) |
//! | `PE0073` | `hidden-module` | Note | evidence that an image is in the process without being in the list a tool reads: in `PEB.Ldr` and not the dump's module list, the other way round, unlinked from one of the three `Ldr` lists, a page-aligned `MZ`/`PE` header in an executable allocation no module covers, or a `MEM_IMAGE` region no module covers — evidence, not a verdict (wave 6 task 8, item 20) |
//! | `PE0074` | `ldr-list-unreadable` | Degraded | the dump does not hold `PEB.Ldr` and its entries (a dump written without the process's private memory), or a list is a loop, a forgery past `MAX_LDR_ENTRIES`, or names a string it cannot read: the three `Ldr` evidences were not checked and the entry says why; `hidden_modules` refuses, `hidden_modules_with_diagnostics` continues with the other two (wave 6 task 8, item 20) |
//! | `PE0075` | `memory-info-absent` | Degraded | the dump has no `MemoryInfoListStream` (written without `MiniDumpWithFullMemoryInfo`), so no page's protection, state or allocation is known: the header sweep and the `MEM_IMAGE` evidence of a hidden-module check were not run and the entry says so, rather than treating every page as executable (fix round 1, I3) |
//! | `PE0076` | `memory-info-row-inconsistent` | Degraded | a `MEMORY_INFO` row whose `BaseAddress + RegionSize` overflows or ends below its own `AllocationBase`: the row is left out of the `MEM_IMAGE` aggregation and named, never folded into an extent by wrapping arithmetic (fix round 1, I4) |
//! | `PE0077` | `recorded-path-refused` | Note | `module_image_from_disk` did not open the path a dump recorded because it is a UNC, device, NT or relative path — a dump's path is input, and opening `\\host\share` from it leaks credentials; `DiskImageOptions::any_recorded_path` opts in (fix round 1, I6) |
//! | `PE0080` | `memory-info-too-many-rows` | Degraded | a dump's `MemoryInfoListStream` has more rows than `MAX_MEMORY_INFO_ROWS`: the hidden-module check does not walk it, so the header sweep and the `MEM_IMAGE` evidence were not run and the entry names the count; `hidden_modules` refuses, `hidden_modules_with_diagnostics` continues with the `Ldr` evidence (wave 6 task H1, G8-2) |
//! | `PE0090` | `mapped-page-absent` | Degraded | `PeImage::from_mapped_memory` read a module out of guest memory and a page inside its `SizeOfImage` was not there (a dump that did not capture it, an engine that never mapped it): the page is zero in the image and the entry names the range, so a reader that finds a table there knows it read zeros, not the module (wave 6 task 11). The pointer-table scan names, on both doors, every range of a section its module source does not hold, and a jump table over one, which it does not read; a run that reaches one ends with `TableEnd::NotRead` (task ARCH-AUDIT-3d) |
//! | `PE0091` | `function-map-source-refused` | Degraded | a table `FunctionMap::of` reads — the exception directory, the export or import directory, the TLS directory, a Guard or SafeSEH table, the scope tables or `FuncInfo`s, a type recovery of another image — was refused by its reader: the map is built from the rest, and the entry quotes the refusal (wave 6 task 11) |
//! | `PE0092` | `function-map-start-inside-function` | Note | a table names as a function start an address that `.pdata` places inside another function — at a chained fragment's first byte (joined to its primary, not listed) or inside a primary's extent (listed with no extent of its own); the entry names the tables and the enclosing function (wave 6 task 11) |
//! | `PE0093` | `function-map-summary` | Note | what the function map found: functions with and without a measured extent, and why the second kind has none on this image (x86: no `.pdata`), names per source, data symbols, fragments joined (wave 6 task 11) |
//! | `PE0094` | `function-map-fragment-unjoined` | Degraded | a `RUNTIME_FUNCTION` whose `UNW_FLAG_CHAININFO` chain or `RUNTIME_FUNCTION_INDIRECT` target could not be resolved (`chain_parent`'s refusal quoted): the function map lists it as a function of its own rather than guess its primary (wave 6 task 11) |
//! | `PE0095` | `function-map-vtable-name-ambiguous` | Note | functions that sit in the vtables of classes none of which is a base of the others (a shared `_purecall`, an identical-code-folded body): not named after any one vtable; counted once per map (wave 6 task 11) |
//! | `PE0100` | `clr-metadata-malformed` | Refused | [`ClrMetadataError`] — the metadata a managed image's CLR header points at is not what ECMA-335 II.24 lays out: no `BSJB` root, a stream outside the metadata, a row count whose tables overrun the table stream, a heap offset or coded-index tag no row can have, a member list that is not ascending, a `NestedClass` row naming a type that is not there, a coded index whose row does not fit a token's 24 bits — `clr_metadata::read_managed_image` names which, and nothing is returned; `clr_metadata::interop::read_interop` refuses its header and coded indexes by the same variants (wave 6 task 12; task R9 slice T2) |
//! | `PE0101` | `clr-metadata-ceiling` | Refused | [`ClrMetadataError`] — a count the metadata declares above its `MAX_CLR_*` ceiling in [`crate::limits`]: streams, the version string, rows per table or in all, a name's length, the heap bytes one read copies, a nesting chain (or a cycle); the refusal names the constant and the number (wave 6 task 12) — or, for `clr_metadata::interop::read_interop`, all tables' rows above the caller's own budget (`ClrMetadataError::RowsBudget`, `ClrReadLimits::with_total_rows`; task R9 slice T2) |
//! | `PE0102` | `clr-metadata-unsupported` | Refused | [`ClrMetadataError`] — a **limitation of this reader**, not corruption: a table number ECMA-335 does not define for a type-system image (the Portable PDB tables), the edit-and-continue indirection tables (`FieldPtr`, `MethodPtr`, `ParamPtr`, `EventPtr`, `PropertyPtr`) with rows, a `#JTD` stream (every index four bytes wide); named, never read as if it were not there (wave 6 task 12) |
//! | `PE0103` | `managed-function-map` | Note | `FunctionMap::of_file` read a managed image: its functions are the `MethodDef` rows — an IL method at its body's RVA with the header-and-code extent its method header states, a native (`MethodImplAttributes.Native`) method at its RVA with no extent — and a method with no RVA (abstract, P/Invoke, runtime-implemented) is in `FunctionMap::managed` only; the entry names the counts and that the native entry stub is not the program (wave 6 task 12) |
//! | `PE0104` | `clr-name-not-utf8` | Note | a `#Strings` name that is not UTF-8 was read with each invalid sequence replaced by U+FFFD — what `System.Reflection.Metadata`'s `GetString` answers — and the entry counts them, so a name that is not the file's bytes is never passed off as one (wave 6 task 12) |
//! | `PE0105` | `clr-il-body-unreadable` | Degraded | IL method headers that could not be read (`clr_metadata::IlBodyError`: outside the file, neither tiny nor fat, a local signature that is not a `StandAloneSig`, code past the section — a body encrypted in place reads so): the entry counts them and names the first; each such method keeps its name, token and RVA, and has no body and no function-map extent — the rest of the image is read (wave 6 task 12 fix round 1) |
//! | `PE0106` | `clr-signature-malformed` | Refused | [`crate::clr_metadata::sig::SigError`] — one signature blob (a `MethodDef`, `Field`, `MemberRef` or `TypeSpec` signature, ECMA-335 II.23.2) is not what the grammar allows: it ends early, a compressed integer is malformed, an element type or a header kind is not one the position allows, a type token is nil or of no `TypeDefOrRefOrSpec` table, a `TypeSpec` follows `CLASS`/`VALUETYPE`, a type list is empty; the decoder names the byte offset, and the refusal is that signature's only — the image and its other signatures are unaffected (task R9 slice T1) |
//! | `PE0107` | `clr-signature-ceiling` | Refused | [`crate::clr_metadata::sig::SigError`] — one signature blob is longer than `MAX_CLR_SIG_BYTES` (refused before it is read), nests its types past `MAX_CLR_SIG_DEPTH`, or declares a list (parameters, generic arguments, array sizes or lower bounds) longer than `MAX_CLR_SIG_PARAMS`; the refusal names the constant, the offset and the count, and is that signature's only (task R9 slice T1) |
//! | `PE0110` | `seh-unwind-info-unreadable` | Degraded | the SEH reader (`read_pe_seh_targets`) could not read a primary `RUNTIME_FUNCTION`'s `UNWIND_INFO`: that function's handler and scope table are absent from the answer and the entry quotes the reader's refusal; the rest of the image is read (wave 6 task 11b) |
//! | `PE0111` | `scope-table-by-structure` | Note | a language handler no name and no measured code shape identifies had handler data that is a `SCOPE_TABLE_AMD64` by structure in every function naming it (count within `MAX_SCOPE_RECORDS`, every `BeginAddress`/`EndAddress` inside the owning function, `HandlerAddress` 1 or code, `JumpTarget` 0 or inside the same function): read as one, counted once per handler (wave 6 task 11b) |
//! | `PE0112` | `scope-table-not-recognised` | Note | a language handler no name and no measured code shape identifies, whose handler data fails the structural test in some function naming it: no table of that handler is read, and the entry names the function and the check that failed — never a guess (wave 6 task 11b) |
//! | `PE0113` | `scope-table-refused` | Degraded | a scope table the handler's kind says is there could not be read (the reader's refusal quoted), or the image's `MAX_SCOPE_RECORDS_PER_IMAGE` was spent and the tables after it were not read (wave 6 task 11b) |
//! | `PE0370` | `x86-discovery-summary` | Note | rounds, DirectCall proposals and promotions, candidate reasons, decode and table counts, and cuts |
//! | `PE0371` | `x86-scope-table-read` | Note | anchored EH4 tables and records read |
//! | `PE0372` | `x86-scope-table-refused` | Degraded | an anchored table failed its header/record test or the image scope allowance was spent |
//! | `PE0373` | `x86-jump-table-ceiling` | Degraded | a resolved x86 jump table exceeded MAX_X86_JUMP_TABLE_ENTRIES |
//! | `PE0374` | `x86-promotion-demoted` | Note | support, containment and re-check demotions, mutual containment cycles and residue |
//! | `PE0375` | `x86-promotion-rounds-ceiling` | Degraded | MAX_X86_PROMOTION_ROUNDS reached without a convergence witness |
//! | `PE0377` | `x86-dispatch-label-starts` | Degraded | accepted sole relocated-pointer starts after a saturated or refused dispatch may be case labels |
//! | `PE0376` | `x86-discovery-no-relocations` | Degraded | no usable HIGHLOW directory; discovered x86 entries remain candidates |
//! | `PE0114` | `function-discovery-summary` | Note | what function discovery added to the map: `call rel32` targets found by the walk of `.pdata`'s extents, code pointers found through base relocations, the pointers each structural rule rejected (wave 6 task 11b) |
//! | `PE0115` | `function-discovery-ceiling` | Degraded | a function-discovery ceiling was reached: a walked range longer than `MAX_FUNCTION_DECODE_BYTES` (decoded up to the cap), the image's `MAX_DISCOVERY_DECODE_BYTES_PER_IMAGE` spent (the walks after it not made, or on x86 the work unfinished), or `MAX_FUNCTION_CANDIDATES` candidates held (wave 6 task 11b); on x86 also a local work cut, the SCC allowance, or an EH4 table at `MAX_X86_SCOPE_RECORDS` |
//! | `PE0116` | `pdata-begin-in-filler` | Note | a primary `RUNTIME_FUNCTION` whose `BeginAddress` is inside the `int3` filler between functions: the run of `int3` there ends on a 16-byte boundary more aligned than `BeginAddress`, so it is alignment filler: the start is the first byte after it, the extent stays the one the table holds, and the entry is named with both addresses — or, when the entry is filler (`int3`, and any `nop`s) end to end, with the fact that it holds no instruction, and so belongs to no function here although the host's `RtlLookupFunctionEntry` still answers it; or a table naming a moved entry's own `BeginAddress`, joined to that function with any name it gives, and the name the function then has (wave 6 task PAD) |
//! | `PE0120` | `import-descriptor-unnamed` | Degraded | an import descriptor with no lookup table (`OriginalFirstThunk == 0`) in an image read back out of memory: the loader overwrote its `FirstThunk`, the only table its names were in, so its slots are not listed; the entry names the library and the slot range `rebuild_imports_from_memory` resolves by address (`pe_imports::read_pe_imports_with_diagnostics`, and the function map and type recovery, which read imports through it; task R2 fix round 1) |
//! | `PE0121` | `import-chain-ended` | Degraded | an import descriptor that is not the all-zero terminator but has `Name == 0` or `FirstThunk == 0` (or both): the Windows loader ends the import chain there — it binds the descriptors before it and neither binds nor loads the library of any after it (measured on PE32+ and PE32 images, ntdll 10.0.26200, `rdex/tests/import_terminator_host_oracle.rs`) — so `pe_imports` ends the list there too, and the entry names the descriptor; it and any after it are declared and not listed ([`ImportNote::ChainEnded`](crate::pe_imports::ImportNote::ChainEnded); task R38.2 — until then the whole directory was refused) |
//! | `PE0122` | `delay-descriptor-skipped` | Degraded | a delay-load descriptor that is not the all-zero terminator but has `DllNameRVA == 0` or `ImportAddressTableRVA == 0` (or both): none of its slots resolves, and each other descriptor resolves through its own descriptor when called (`ResolveDelayLoadedAPI`, measured on PE32+ and PE32 images, ntdll 10.0.26200), so it is left out of the list and the chain read on, whatever its `Attributes` (one without `RVA_BASED` measured the same; task R38 fix round 1); a walk by library name (`ResolveDelayLoadsFromDll`, MSVC's `__HrLoadAllImportsForDll`) stops at one with no name ([`ImportNote::DelayDescriptorSkipped`](crate::pe_imports::ImportNote::DelayDescriptorSkipped); task R38.2) |
//! | `PE0130` | `clr-value-malformed` | Refused | [`crate::clr_metadata::attributes::AttrError`] — one custom-attribute value blob (ECMA-335 II.23.3, read against its constructor's signature) or one `Constant` blob (II.22.9) is not what the grammar allows: no `0x0001` prolog, a constructor that is not a non-generic method returning `void`, a parameter or serialization type code no argument has, a type token that is nil or of no `TypeDef`/`TypeRef` table, an array of arrays, a string that is neither a length nor `0xFF`, a generic parameter the attribute type does not supply, a null-reference constant that is not four zero bytes, or the blob ends early; the decoder names the blob and the byte offset, and the refusal is that value's only (task R9 slice T2; allocated at merge) |
//! | `PE0131` | `clr-value-ceiling` | Refused | [`crate::clr_metadata::attributes::AttrError`] — one value blob is longer than `MAX_CLR_ATTR_BLOB_BYTES` (refused before it is read), nests boxed values past `MAX_CLR_ATTR_DEPTH`, or its constructor declares more than `MAX_CLR_SIG_PARAMS` parameters or a signature longer than `MAX_CLR_SIG_BYTES`; that value's only (task R9 slice T2; allocated at merge) |
//! | `PE0132` | `clr-value-type-unresolved` | Refused | [`crate::clr_metadata::attributes::AttrError::Unresolved`] — an attribute argument's type is not `System.Type`, and the caller's [`crate::clr_metadata::attributes::AttributeTypes`] did not resolve it to an enum (a `TypeRef` into a file the caller did not supply, a serialized name no enum has): the value's width is unknown, so the value is not read; that value's only (task R9 slice T2; allocated at merge) |
//! | `PE0133` | `clr-interop-entry-withheld` | Degraded | [`crate::clr_metadata::interop::InteropTables::diagnostics`] — an interop entry withheld from its lookup, the rest of the file read: a key two or more rows of `ImplMap`, `ClassLayout`, `FieldLayout` or `Constant` name (ECMA-335 allows one, and nothing says which row the runtime reads), or a `ClassSize` or `Offset` above `i32::MAX` (which the runtime and SRM refuse); one entry per table, with the count and the first, each named in `InteropTables::departures` (task R9 slice T2 fix round 1; allocated at merge) |
//! | `PE0134` | `relocation-sites-capped` | Degraded | a lenient [`PeImage`](crate::pe_image::PeImage) load ([`DirectoryPolicy::Lenient`](crate::pe_image::DirectoryPolicy::Lenient)) stopped the base-relocation walk at half the file's bytes — half the bytes held, for an image read back out of memory: a `.reloc` mapped by more than one section would otherwise be listed once per section; the entries listed are applied, and the entry names the ceiling and how many of the cut block were left undecoded (task FUZZ-F1); since task R26.1 it is built from [`LoadNote::RelocationSitesCapped`], which the public walks (`relocation_blocks`, `relocation_blocks_typed`) return in their notes, and the load records it once; a `FunctionMap` built over such an image carries it in its own diagnostics (R26 fix round 1, M3) |
//! | `PE0135` | `export-size-past-image` | Note | the export directory declares a `Size` that would run past the image; the loader reads the export tables by their own RVAs and uses the size only to tell a forwarder string from an address (measured, both widths: `GetProcAddress` answers every name and ordinal of such a file), so under [`DirectoryPolicy::Lenient`](crate::pe_image::DirectoryPolicy::Lenient) the slot is kept as the file spells it and the size named — the file reader then reads what the memory reader and the host read (task R25.4) |
//! | `PE0140` | `heap-unknown-layout` | Degraded | [`HeapRefusalReason::UnknownLayout`](crate::dump_heap::HeapRefusalReason) — the world's `ntdll` is a build no heap layout table is accepted for (the version the dump recorded, the timestamp); not a byte of its heaps is read as structure (task K1 fix round 1) |
//! | `PE0141` | `heap-ambiguous-layout` | Degraded | [`HeapRefusalReason::AmbiguousLayout`](crate::dump_heap::HeapRefusalReason) — more than one layout family validates on one heap (task K1 fix round 1) |
//! | `PE0142` | `heap-head-invalid` | Degraded | [`HeapRefusalReason::HeadInvalid`](crate::dump_heap::HeapRefusalReason) — the build is accepted but the heap's head does not hold at its offsets (signature, self-pointers, segment signature, first checksum; a segment heap's contexts) (task K1 fix round 1) |
//! | `PE0143` | `heap-unencoded` | Degraded | [`HeapRefusalReason::UnencodedHeap`](crate::dump_heap::HeapRefusalReason) — an NT heap whose block headers are not encoded: no checksum proves them and no witness covers them, so it is not walked (task K1 fix round 1) |
//! | `PE0144` | `heap-not-captured` | Degraded | [`HeapRefusalReason::NotCaptured`](crate::dump_heap::HeapRefusalReason) — bytes the heap walk needs are not in the dump's memory list (task K1 fix round 1) |
//! | `PE0145` | `heap-zero-filled` | Degraded | [`HeapRefusalReason::ZeroFilled`](crate::dump_heap::HeapRefusalReason) — the dump carries heap structure as zeros where it cannot be zero (a writer that zero-filled what it could not read) (task K1 fix round 1) |
//! | `PE0146` | `heap-header-checksum` | Degraded | [`HeapRefusalReason::HeaderChecksum`](crate::dump_heap::HeapRefusalReason) — a back-end block header's checksum fails under the heap's key (task K1 fix round 1) |
//! | `PE0147` | `heap-block-size-zero` | Degraded | [`HeapRefusalReason::BlockSizeZero`](crate::dump_heap::HeapRefusalReason) — a back-end block header says size zero (task K1 fix round 1) |
//! | `PE0148` | `heap-unused-bytes-invalid` | Degraded | [`HeapRefusalReason::UnusedBytesInvalid`](crate::dump_heap::HeapRefusalReason) — a busy block's unused-byte count is impossible (below its header, above its size, or a marker's away from an uncommitted range or the segment end) (task K1 fix round 1) |
//! | `PE0149` | `heap-block-past-segment-end` | Degraded | [`HeapRefusalReason::BlockPastSegmentEnd`](crate::dump_heap::HeapRefusalReason) — a block runs past its segment's end or into an uncommitted range (task K1 fix round 1) |
//! | `PE0150` | `heap-previous-size-mismatch` | Degraded | [`HeapRefusalReason::PreviousSizeMismatch`](crate::dump_heap::HeapRefusalReason) — a block's `PreviousSize` is not the size of the block before it (task K1 fix round 1) |
//! | `PE0151` | `heap-list-broken` | Degraded | [`HeapRefusalReason::ListBroken`](crate::dump_heap::HeapRefusalReason) — a heap list or tree revisits a node, or a back-link does not match (task K1 fix round 1) |
//! | `PE0152` | `heap-limit-reached` | Degraded | [`HeapRefusalReason::LimitReached`](crate::dump_heap::HeapRefusalReason) — a ceiling of the walk (`HeapLimit`, `HeapWalkLimits`) was reached; the refusal names it and the count (task K1 fix round 1) |
//! | `PE0153` | `heap-segment-invalid` | Degraded | [`HeapRefusalReason::SegmentInvalid`](crate::dump_heap::HeapRefusalReason) — a segment's signature or pointer to its heap fails; an overlapping range is `PE0166` (task K1 fix round 1) |
//! | `PE0154` | `heap-virtual-block-invalid` | Degraded | [`HeapRefusalReason::VirtualBlockInvalid`](crate::dump_heap::HeapRefusalReason) — a virtual or large block's header or sizes do not hold (task K1 fix round 1) |
//! | `PE0155` | `heap-subsegment-invalid` | Degraded | [`HeapRefusalReason::SubsegmentInvalid`](crate::dump_heap::HeapRefusalReason) — an LFH subsegment fails validation (back-pointers, counts, offsets, a block's mark or `SubSegmentCode`); its container stays internal (task K1 fix round 1) |
//! | `PE0156` | `heap-lfh-key-not-proven` | Degraded | [`HeapRefusalReason::LfhKeyNotProven`](crate::dump_heap::HeapRefusalReason) — the LFH key is not proven (no plurality of two, or one vote without its second proof) (task K1 fix round 1) |
//! | `PE0157` | `heap-kind-unsupported` | Degraded | [`HeapRefusalReason::UnsupportedHeapKind`](crate::dump_heap::HeapRefusalReason) — a heap kind this build does not walk (a 32-bit segment heap) (task K1 fix round 1) |
//! | `PE0158` | `heap-no-process-environment` | Degraded | [`HeapRefusalReason::NoProcessEnvironment`](crate::dump_heap::HeapRefusalReason) — no thread's TEB, or the PEB, validates in the dump (task K1 fix round 1) |
//! | `PE0159` | `heap-list-ambiguous` | Degraded | [`HeapRefusalReason::HeapListAmbiguous`](crate::dump_heap::HeapRefusalReason) — more than one list in `ntdll`'s data validates as the heap list (task K1 fix round 1) |
//! | `PE0160` | `heap-list-not-found` | Degraded | [`HeapRefusalReason::HeapListNotFound`](crate::dump_heap::HeapRefusalReason) — no list in `ntdll`'s data validates as the heap list (task K1 fix round 1) |
//! | `PE0161` | `heap-front-end-unknown` | Degraded | [`HeapRefusalReason::UnknownFrontEnd`](crate::dump_heap::HeapRefusalReason) — an NT heap's front end is a type this reader does not know; it is not walked (task K1 fix round 1) |
//! | `PE0162` | `heap-key-not-proven` | Degraded | [`HeapRefusalReason::HeapKeyNotProven`](crate::dump_heap::HeapRefusalReason) — the segment heap key is not proven (no plurality of two page segments, or one without a VS subsegment that chains) (task K1 fix round 1) |
//! | `PE0163` | `heap-vs-chunk-invalid` | Degraded | [`HeapRefusalReason::VsChunkInvalid`](crate::dump_heap::HeapRefusalReason) — a VS chunk header does not decode to a chunk that fits and chains (task K1 fix round 1) |
//! | `PE0164` | `heap-range-invalid` | Degraded | [`HeapRefusalReason::RangeInvalid`](crate::dump_heap::HeapRefusalReason) — a page segment's range descriptors do not tile it, or one carries a `RangeFlags` value not measured (task K1 fix round 1) |
//! | `PE0165` | `heap-large-tree-encoded` | Degraded | [`HeapRefusalReason::LargeTreeEncoded`](crate::dump_heap::HeapRefusalReason) — a segment heap's large-block tree is encoded, which is not read (task K1 fix round 1) |
//! | `PE0166` | `heap-range-overlap` | Degraded | [`HeapRefusalReason::RangeOverlap`](crate::dump_heap::HeapRefusalReason) — an NT segment, a page segment, a virtual or a large block whose range overlaps one another part of the walk (any heap of the dump) already holds; refused whole (task K1 fix round 1; segments since its fix round 2, which were `PE0153`) |
//! | `PE0167` | `heap-ntdll-revision-unmeasured` | Note | in [`DumpHeaps::notes`](crate::dump_heap::DumpHeaps): a world's `ntdll` is a build a heap layout table is accepted for, at a revision the tables were not measured on; the heaps are walked (the head check and every block's own proof still apply) and the revision is named (task K1 fix round 2) |
//! | `PE0170` | `teb-no-threads` | Refused | [`TebRefusal::NoThreads`](crate::teb_worlds::TebRefusal) — the dump has no thread list or lists no thread, so it names no TEB (task PEB-TEB64) |
//! | `PE0171` | `teb-unsupported-architecture` | Refused | [`TebRefusal::UnsupportedArchitecture`](crate::teb_worlds::TebRefusal) — an ARM64 dump has no x86 TEB (task PEB-TEB64) |
//! | `PE0172` | `teb-not-captured` | Refused | [`TebRefusal::NotCaptured`](crate::teb_worlds::TebRefusal) — a listed TEB's self-pointer words are not in the dump, and no other thread proves the list's width (task PEB-TEB64) |
//! | `PE0173` | `teb-not-a-teb` | Refused | [`TebRefusal::NotATeb`](crate::teb_worlds::TebRefusal) — a captured listed TEB that neither width's `NtTib.Self` names (task PEB-TEB64) |
//! | `PE0174` | `teb-ambiguous` | Refused | [`TebRefusal::Ambiguous`](crate::teb_worlds::TebRefusal) — a listed TEB that both widths' `NtTib.Self` name (task PEB-TEB64) |
//! | `PE0175` | `teb-sibling-not-proven` | Refused | [`TebRefusal::SiblingNotProven`](crate::teb_worlds::TebRefusal) — the listed TEB is the other world's and this world's TEB of the thread does not prove (task PEB-TEB64) |
//! | `PE0176` | `teb-peb-not-captured` | Refused | [`TebRefusal::PebNotCaptured`](crate::teb_worlds::TebRefusal) — a proven TEB's `ProcessEnvironmentBlock` word is not in the dump (task PEB-TEB64) |
//! | `PE0177` | `teb-peb-zero` | Refused | [`TebRefusal::PebZero`](crate::teb_worlds::TebRefusal) — a proven TEB's `ProcessEnvironmentBlock` is zero (task PEB-TEB64) |
//! | `PE0178` | `teb-no-such-world` | Refused | [`TebRefusal::NoSuchWorld`](crate::teb_worlds::TebRefusal) — the dump's TEBs show the process has no world of that width (task PEB-TEB64 fix round 1) |
//! | `PE0179` | `teb-listed-widths-disagree` | Refused | [`TebRefusal::ListedWidthsDisagree`](crate::teb_worlds::TebRefusal) — the thread list holds proven TEBs of both widths, so an uncaptured one's width is not decided (task PEB-TEB64 fix round 1) |
//! | `PE0180` | `teb-unverified` | Note | a TEB used at [`TebProof::Unverified`](crate::teb_worlds::TebProof) — the thread list's address taken by the standard writers' convention because no listed TEB of any thread is captured — recorded at every use ([`ProvenTeb::unverified_note`](crate::teb_worlds::ProvenTeb::unverified_note)) (task PEB-TEB64 fix round 1) |
//! | `PE0190` | `census-types-not-recovered` | Refused | a module whose types the object census could not recover, from the dump or from its file: no object of its classes is reported ([`census_of_dump`](crate::objects::census_of_dump), task K2) |
//! | `PE0191` | `census-stack-unbounded` | Refused | a thread's stack the object census does not read as a bounded live range — since stage GREEN part 2 that includes a world it **drops** (a TEB of that world that does not prove, a `StackBase`/`StackLimit` the dump does not hold, a `StackLimit` at or above `StackBase`, an architecture whose stacks the census does not read: subject `thread <id> <N>-bit stack` or `every thread's stack`), and a world the dump holds no vftable of is passed over in silence instead; and otherwise a world whose stack pointer the dump does not hold — the 32-bit world of a 64-bit writer's WOW64 thread is read from its WOW64 CPU area when the dump proves it, so this is the rest: a context refused (the message leads with the `PE0200`..`PE0212` code and sentence), or a stack pointer outside the stack: read whole, it reaches nothing and no construction or destruction is judged from it ([`census`](crate::objects::census), task K2; the WOW64 context, task WOW64-CTX) |
//! | `PE0192` | `census-functions-not-recovered` | Refused | a module with types whose function map could not be built: the census has no list of its functions, so a frame in its code is named only by the flow of an entry it can reach another way — a destructor its walk found, or the target of a direct call before another return address on the stack — and a frame it cannot name judges nothing ([`census_of_dump`](crate::objects::census_of_dump), task K2; the wording corrected in stage GREEN part 2, which measured that the flow path still judges) |
//! | `PE0193` | `census-capped` | Refused | the object census stopped at [`MAX_CANDIDATE_WORDS`](crate::objects::MAX_CANDIDATE_WORDS) vptr-like words; the objects past them are not reported (task K2) |
//! | `PE0194` | `census-analysis-capped` | Refused | the object census reached one of its ceilings — [`MAX_CENSUS_MODULES`](crate::limits::MAX_CENSUS_MODULES) modules or [`MAX_CENSUS_IMAGE_BYTES`](crate::limits::MAX_CENSUS_IMAGE_BYTES) bytes of mapped image analysed (the records it holds the least evidence of types for are the ones cut, and their code counts as never read), a vftable head of a width that is neither 4 nor 8, a thread world of such a width, [`MAX_VPTR_STORES`](crate::objects::MAX_VPTR_STORES) store matches, [`MAX_FLOW_STEPS`](crate::objects::MAX_FLOW_STEPS) flow steps (in preparation or in the census), [`MAX_CODE_ADDRESSES`](crate::objects::MAX_CODE_ADDRESSES) return-address candidates, or the destructor walk's bound — named in the subject; and, subject `module set`, the dump's module set refused (a ceiling of [`module_set`](crate::MinidumpLoader::module_set)), so only the module list is analysed (the integration of task MODSRC); the work past it is not done, and every object whose construction or destruction would rest on it is `object.lifecycle.unknown` (task K2) |
//! | `PE0195` | `census-code-not-captured` | Refused | an executable section of a module the object census could not read whole — neither the dump nor the module's file supplies some of its bytes: the vptr stores in the unread bytes are not known, so a thread frame whose return address lies in that section decides nothing and every object it would have judged is `object.lifecycle.unknown` (task K2 stage GREEN part 2) |
//! | `PE0196` | `census-object-suppressed` | Refused | vptr words the object census found and did not report as objects, by the two rules that cannot tell a copy from an instance: a zero tail where a real instance of the class has a non-zero one (a decoy), and a lone object on a stack whose pointer the dump does not hold. Counted and listed by address, so a reader of the facts sees what was withheld (task K2 stage GREEN part 2) |
//! | `PE0197` | `census-lifecycle-undecided` | Refused | objects a thread holds whose construction or destruction the object census could not decide, each `object.lifecycle.unknown`: one per thread world (subject `thread <id> <N>-bit lifecycle`, or `every thread lifecycle` for a ceiling that is no thread's), naming why — a frame in code the census did not read, a call its flow does not reach or reaches with an unknown state, a store not on every path, a register it cannot prove is `this`, a class no destructor walk covers, a ceiling — and listing the objects by start. It excuses no empty census (task K2 fix round G3) |
//! | `PE0200` | `context-recorded-unreadable` | Refused | [`Wow64ContextRefusal::RecordedUnreadable`](crate::wow64_context::Wow64ContextRefusal) — the dump's own record of a thread's context at the presented width could not be read (task WOW64-CTX) |
//! | `PE0201` | `context-no-such-thread` | Refused | [`Wow64ContextRefusal::NoSuchThread`](crate::wow64_context::Wow64ContextRefusal) — the thread list has no thread of that id (task WOW64-CTX) |
//! | `PE0202` | `context-unsupported-architecture` | Refused | [`Wow64ContextRefusal::UnsupportedArchitecture`](crate::wow64_context::Wow64ContextRefusal) — an ARM64 dump has no x86 register file (task WOW64-CTX) |
//! | `PE0203` | `context-not-recorded` | Refused | [`Wow64ContextRefusal::NotRecorded`](crate::wow64_context::Wow64ContextRefusal) — the dump presents the 32-bit world and the 64-bit context was asked for: no writer of that width records one (task WOW64-CTX) |
//! | `PE0204` | `context-teb64-not-proven` | Refused | [`Wow64ContextRefusal::Teb64NotProven`](crate::wow64_context::Wow64ContextRefusal) — the thread's TEB64 is not proven by its self-pointer, so its WOW64 CPU area slot is not read (task WOW64-CTX) |
//! | `PE0205` | `context-not-shown-wow64` | Refused | [`Wow64ContextRefusal::NotShownWow64`](crate::wow64_context::Wow64ContextRefusal) — the thread's TEB32 sibling is not proven, so `TlsSlots[1]` is not shown to name a CPU area (task WOW64-CTX) |
//! | `PE0206` | `context-unknown-code-segment` | Refused | [`Wow64ContextRefusal::UnknownCodeSegment`](crate::wow64_context::Wow64ContextRefusal) — the recorded 64-bit context's CS is neither `0x33` (state in the CPU area) nor `0x23` (the frame is the 32-bit state) (task WOW64-CTX) |
//! | `PE0207` | `context-cpu-slot-not-captured` | Refused | [`Wow64ContextRefusal::SlotNotCaptured`](crate::wow64_context::Wow64ContextRefusal) — the TEB64's `TlsSlots[1]` (`WOW64_TLS_CPURESERVED`) is not in the dump (task WOW64-CTX) |
//! | `PE0208` | `context-cpu-slot-zero` | Refused | [`Wow64ContextRefusal::SlotZero`](crate::wow64_context::Wow64ContextRefusal) — the TEB64's `TlsSlots[1]` is zero: no CPU area (task WOW64-CTX) |
//! | `PE0209` | `context-cpu-area-not-captured` | Refused | [`Wow64ContextRefusal::AreaNotCaptured`](crate::wow64_context::Wow64ContextRefusal) — some byte of the CPU area's header or x86 `CONTEXT` is not in the dump (task WOW64-CTX) |
//! | `PE0210` | `context-cpu-area-not-i386` | Refused | [`Wow64ContextRefusal::AreaNotI386`](crate::wow64_context::Wow64ContextRefusal) — the CPU area's `Machine` is not `IMAGE_FILE_MACHINE_I386` (task WOW64-CTX) |
//! | `PE0211` | `context-cpu-area-flags-unknown` | Refused | [`Wow64ContextRefusal::AreaFlagsUnknown`](crate::wow64_context::Wow64ContextRefusal) — the CPU area's `Flags` carry a bit outside the measured `0x3` (task WOW64-CTX) |
//! | `PE0212` | `context-cpu-area-context-incomplete` | Refused | [`Wow64ContextRefusal::AreaContextFlagsIncomplete`](crate::wow64_context::Wow64ContextRefusal) — the CPU area's context lacks one of `CONTEXT_i386`, `CONTROL`, `INTEGER`, `EXTENDED_REGISTERS` (task WOW64-CTX) |
//! | `PE0220` | `module-set-unnamed` | Degraded | an image of [`ModuleSet`](crate::minidump_modules::ModuleSet) that no source names — the module list does not hold it, no `Ldr` entry was read for it, its export directory names no DLL and its debug directory carries no PDB path; reported by address, never as named (task MODSRC) |
//! | `PE0221` | `module-set-loader-lists-unreadable` | Degraded | `PEB.Ldr` could not be read, so no image is in the set by its loader entry and no name in it comes from `FullDllName` or `BaseDllName` (task MODSRC) |
//! | `PE0222` | `module-set-no-memory-info` | Degraded | the dump carries no usable `MemoryInfoListStream`, so no image is in the set by its `MEM_IMAGE` region and a swept header's region type is not known (task MODSRC) |
//! | `PE0223` | `module-set-without-bytes` | Degraded | images of the set the dump holds no byte of, counted in one entry: nothing is read out of them, so an analysis over them is empty rather than negative (task MODSRC) |
//! | `PE0224` | `module-set-duplicate-base` | Note | two images of the set at one base — the shape a WoW64 dump read as the x86-64 process it describes has, where the process image is listed twice (task MODSRC) |
//! | `PE0225` | `module-set-not-a-mapped-image` | Note | a page-aligned `MZ`/`PE` header no source covers that is **not** a module of the process: the memory manager maps no image there, or its bytes lie in file layout (task MODSRC) |
//! | `PE0226` | `module-set-layout-undecided` | Degraded | a page-aligned `MZ`/`PE` header no source covers that nothing decides: no executable evidence, and no memory-manager evidence that it is a data view (no memory-info row holds it, or its allocation's rows cannot be read because the writer does not record `AllocationBase`). Its [`HeaderLayout`](crate::minidump_modules::HeaderLayout) is only a hint — whether it is a module is not known (task MODSRC; k2int S1, S4) |
//! | `PE0227` | `module-set-extent-not-proven` | Degraded | an image whose extent rests on its claim alone — the header at its base does not declare it, or the `MEM_IMAGE` allocation does not reach that far ([`ModuleExtent`](crate::minidump_modules::ModuleExtent)); its claimed range suppresses no evidence of another image inside it (task MODSRC fix round 1) |
//! | `PE0228` | `module-set-images-overlap` | Degraded | two images of the set claim overlapping ranges, both reported with both extents and whether each is proven — the shape an over-claiming or tampered module entry has (task MODSRC fix round 1) |
//! | `PE0229` | `module-set-ceiling` | Refused | the set reached `MAX_HIDDEN_MODULES` images and stopped before adding one, naming its base: a dump built to exhaust the reader (task MODSRC fix round 1) |
//! | `PE0230` | `module-set-inside-a-claimed-range` | Degraded | a page-aligned `MZ`/`PE` header inside another image's **claimed** range on a dump whose memory-info list cannot say whether an image is mapped there: a module of the process and PE-like data inside that image are not told apart from these bytes, so it is a member of the set ([`ModuleProvenance::InsideClaimedRange`](crate::minidump_modules::ModuleProvenance)) and reported as undecided rather than treated as known (task MODSRC fix round 2); `hidden_modules` names the same fact, for a header or a `MEM_IMAGE` region inside a listed module's unproven claim, and reports neither as hidden nor as covered |
//! | `PE0231` | `module-set-allocation-bases-unrecorded` | Degraded | the memory-info list's `AllocationBase` is not what the memory manager said for some image — rows inside an image whose header the dump holds name another base (one writer records each region's own `BaseAddress`) — or nothing could check it: for those images it is not read as evidence (nowhere, when most images do not record it), images are grouped by headers and contiguous `MEM_IMAGE` rows, and an extent's second witness is its typed run; judged per image, named once per dump (task MODSRC fix round 3; per image since its security review). `hidden_modules` refuses on it, because its header sweep reads `AllocationBase` |
//! | `PE0232` | `module-set-allocation-bases-inconsistent` | Degraded | the memory-info list records allocation bases for most images whose headers the dump holds and not for some, listing them: a writer either records the field or does not, so this is a sign of edited rows rather than a writer's habit; those images are judged without it (task MODSRC, security review of `81442119`) |
//! | `PE0233` | `module-set-names-disagree` | Note | the sources that name an image of the set — the module list, either world's `Ldr` entries, the export directory — disagree about its file name: the first by authority is its name, the others are kept in `SetModule::other_names` (task MODSRC fix round M-FINAL) |
//! | `PE0234` | `memory-info-rows-disagree` | Degraded | the memory-info list gives more than one row at a base and they disagree about the region: both doors read them as one — `MEM_IMAGE` if either is, never `MEM_MAPPED` unless both are, committed, and executable in `Protect` or `AllocationProtect` where either says so, the larger size — and name it once per dump; `hidden_modules` refuses on it (task MODSRC fix round M-FINAL) |
//! | `PE0235` | `module-set-loader-world-unread` | Note | the other world's `PEB.Ldr` (a WOW64 process's other width) was not read because the dump does not prove its PEB: the images only that world's loader names are not in the set by it (task MODSRC fix round M-FINAL) |
//! | `PE0236` | `debug-directory-headers-unreadable` | Refused | [`PeDebugError::Headers`](crate::pe_debug::PeDebugError) — the headers of a module in memory are not a PE's, or its debug directory slot cannot be read (task FACTS20, VectRE R30) |
//! | `PE0237` | `debug-directory-not-whole-entries` | Refused | [`PeDebugError::NotWholeEntries`](crate::pe_debug::PeDebugError) — the debug directory's size is not a multiple of the 28-byte `IMAGE_DEBUG_DIRECTORY` (task FACTS20) |
//! | `PE0238` | `debug-directory-too-many-entries` | Refused | [`PeDebugError::TooManyEntries`](crate::pe_debug::PeDebugError) — the debug directory declares more than [`MAX_DEBUG_ENTRIES`](crate::limits::MAX_DEBUG_ENTRIES) entries (task FACTS20) |
//! | `PE0239` | `debug-range-overflows-rva` | Refused | [`PeDebugError::OverflowsRva`](crate::pe_debug::PeDebugError) — an `rva + size` overflows a 32-bit RVA. The directory's own range refuses the whole directory; one entry's payload range (`AddressOfRawData` + `SizeOfData`) is refused for that entry alone, which is still reported, its payload [`DebugPayload::NotRead`](crate::pe_debug::DebugPayload) carrying this code (task FACTS20; per entry since task R30.2) |
//! | `PE0240` | `debug-range-past-image` | Refused | [`PeDebugError::OutsideImage`](crate::pe_debug::PeDebugError) — a range ends past `SizeOfImage`. The directory's own range refuses the whole directory; one entry's payload range is refused for that entry alone, its payload [`DebugPayload::NotRead`](crate::pe_debug::DebugPayload) carrying this code (task FACTS20; per entry since task R30.2) |
//! | `PE0241` | `debug-payload-above-ceiling` | Refused | [`PeDebugError::PayloadAboveCeiling`](crate::pe_debug::PeDebugError) — a payload is larger than [`MAX_DEBUG_PAYLOAD_SIZE`](crate::limits::MAX_DEBUG_PAYLOAD_SIZE) and is refused before it is allocated. It is always one payload's refusal: that entry's payload is [`DebugPayload::NotRead`](crate::pe_debug::DebugPayload) carrying this code, and every other entry is still read (task FACTS20; per entry since task R30.2) |
//! | `PE0242` | `debug-rva-above-base` | Refused | [`PeDebugError::RvaAboveBase`](crate::pe_debug::PeDebugError) — a range of a module in memory lies above the top of the address space (`base + rva` overflows). An entry's own 28 bytes there refuse the whole directory; one entry's payload there is refused for that entry alone, its payload [`DebugPayload::NotRead`](crate::pe_debug::DebugPayload) carrying this code (task FACTS20; per entry since task R30.2) |
//! | `PE0243` | `debug-directory-unreadable` | Refused | [`PeDebugError::Unreadable`](crate::pe_debug::PeDebugError) — bytes the memory does not hold (pages a dump did not capture). An entry's own 28 bytes unread refuse the whole directory; one entry's payload unread is refused for that entry alone, its payload [`DebugPayload::NotRead`](crate::pe_debug::DebugPayload) carrying this code (task FACTS20; per entry since task R30.2) |
//! | `PE0244` | `data-map-source-refused` | Degraded | an input reader of the data map refused (type recovery, the pointer-table scan, the imports, the debug directory, the TLS directory, the load config): the map is built from the rest, the message quotes the refusal, and the map's status is partial (task K3b) |
//! | `PE0245` | `pogo-absent` | Note | the image carries no POGO debug record, so no group bounds come from the linker (task K3b) |
//! | `PE0246` | `pogo-range-invalid` | Degraded | a POGO group lies outside every section, crosses a section's end, or overlaps another group: the group is ignored (task K3b) |
//! | `PE0247` | `crt-table-not-found` | Note | a CRT table kind (`__xi`, `__xc`, `__xp`, `__xt`, `__xd`, `__xl`) was searched for and not found: the message names every method tried (the POGO groups, the `_initterm`/`_initterm_e` import calls, the bracket bytes, the TLS directory) and why each failed; "not found" is never "absent" (task K3c) |
//! | `PE0248` | `crt-table-bounds-disagree` | Degraded | the POGO groups, the consumer call's constant arguments and the bracket bytes (null sentinels at both ends) disagree on a CRT table's bounds: every source's bounds are listed, and a table whose bounds two sources give differently is refused, never picked (task K3c) |
//! | `PE0249` | `crt-entry-not-function` | Degraded | a non-null slot of a found CRT table is not a function entry by evidence (the function map, a run of function entries the pointer-table scan found, or, for a table two sources agree on, a target in an executable section, which the CRT calls): the entry is kept, unconstructed (task K3c) |
//! | `PE0250` | `crt-wrapper-uncertified` | Degraded / Note | a candidate CRT function — a local function called with a table's two constant bounds (`_initterm`, `_initterm_e`), a TLS callback (`__dyn_tls_init`), a function an initializer hands a function to (`atexit`) — was run in the emulation sandbox and is not certified: the message says what it did instead (the sentinels it called, the import it reached, the memory it touched outside the sandbox), or which budget it reached and the count, and a budget reached leaves the map partial; as a `Note`, an `atexit` candidate that is simply not one (task K3d) |
//! | `PE0251` | `initializer-class-open` | Degraded | a dynamic initializer constructs a global whose class the data map does not claim: no final vptr store was found, because a call with `this` in the global goes to a constructor that hands `this` on after its last store (a chain deeper than one hop), reaches no summary (an indirect call, a flow cut short or open), the vtable stored names no class or no subobject offset, the stores place objects at more than one start that are no array, the vector constructor iterator is not certified, or an address does not fit; the message names the initializer, the global and the reason (task K3e) |
//! | `PE0252` | `initializer-class-contested` | Degraded | the static sources of a global's class disagree: two final vptr stores at one start name different classes, the `atexit` destructor stores a vtable of a class that is neither the constructed class nor a base of it, the relocated vptr word names an unrelated class, or two initializers construct one global as different classes; no class is claimed and both are listed (task K3e; task K3g adds the dump's census class) |
//! | `PE0253` | `atexit-target-not-function` | Degraded | an initializer hands a CRT `atexit`-family function (an import, or the local wrapper an emulation certificate identified) an argument that is not a function entry by the function map's evidence: no registration is recorded (task K3e) |
//! | `PE0254` | `onexit-table-undecodable` | Degraded | a DLL's module-local onexit table, located as the constant first argument its code hands the CRT's `_register_onexit_function` import, is not decoded from a dump: a word of it or of its array is not captured, the CRT key (the `__security_cookie` of the module the import resolves into, read from the dump) cannot be read, its three bounds do not decode in order inside the address space, the array overlaps the table itself, or a decoded entry is not a function entry of the module (not a start the function map gives, no function a static `atexit` registration names, not in an executable section); no registration of that table is reported, never a guessed one (task K3g) |
//! | `PE0255` | `onexit-table-foreign` | Note | an EXE registers its `atexit` functions through the CRT DLL (`_crt_atexit`, or `_register_onexit_function` on a table its own CRT start-up leaves at the `-1` sentinel): the table lives in the CRT DLL's memory and is not read (task K3g; reading it is task K9) |
//! | `PE0256` | `tls-callbacks-disagree` | Degraded | the TLS directory's callback array and the `.CRT$XLA`/`.CRT$XLZ` groups or their null brackets disagree: the `__xl` table is not found, and the directory's own array stays the TLS callbacks (task K3c) |
//! | `PE0257` | `data-claims-contested` | Degraded | two incompatible claims at the same proof tier overlap: the data map keeps both as contested on one item of unknown kind covering them, and picks neither (task K3b) |
//! | `PE0258` | `string-unterminated` | Degraded | a run of valid characters at an address the code or a relocation references does not end within [`MAX_DATA_STRING_BYTES`](crate::limits::MAX_DATA_STRING_BYTES) or before its section's bytes end: it is not a string of the data map, and the message names where it was read and how far (task K3f) |
//! | `PE0259` | `data-map-ceiling` | Degraded | a data-map ceiling ([`MAX_DATA_CLAIMS_PER_IMAGE`](crate::limits::MAX_DATA_CLAIMS_PER_IMAGE), [`MAX_DATA_ITEMS_PER_IMAGE`](crate::limits::MAX_DATA_ITEMS_PER_IMAGE), the nesting depth, the contested claims per item and per image, the proofs per item, the findings, or the arbiter's step budget [`MAX_DATA_ARBITER_STEPS`](crate::limits::MAX_DATA_ARBITER_STEPS)) was reached: the message names the limit and the count reached, what lies past it is not in the map, and the map's status is partial (task K3b) |
//! | `PE0260` | `relocations-stripped` | Note | the image has no base relocations (stripped, or no relocation directory): no word is proven a pointer by one (task K3b) |
//! | `PE0261` | `data-not-captured` | Degraded | a dump does not capture bytes of a module's data section that no file can stand in for (a writable section, or a module whose file is not on this machine): the items over them carry `ValueOrigin::NotCaptured` and no current value; the message names the section and the bytes missing (task K3g) |
//! | `PE0262` | `dump-image-differs-from-file` | Degraded / Note | the dump door's module, as the process had it, disagrees with its file on disk, whose identity (`TimeDateStamp`, `SizeOfImage`, `RSDS`) the disk-image search accepted: as `Degraded`, the captured section table differs from the file's, or the captured headers are not a PE's and the file's headers lay the captured pages out, and the file is set aside and fills no page; as a `Note`, captured bytes of the headers or of a section the file stands in for differ from the file's, counted per section. The captured bytes win either way (task K3h-g) |
//! | `PE0270` | `pieces-overlap` | Refused | two pieces handed to `PieceMemory::map` share an address; the whole set is refused (task ARCH-AUDIT-2a1) |
//! | `PE0271` | `piece-beyond-address-width` | Refused | a piece ends past the snapshot's address width (2^32, or 2^57 for 64 bits), or its end overflows |
//! | `PE0272` | `piece-empty` | Refused | a piece of no bytes |
//! | `PE0273` | `piece-file-missing` | Refused | a piece's file is not there or cannot be opened, with the OS error |
//! | `PE0274` | `piece-file-short` | Refused | a piece's `offset + len` passes its file's length |
//! | `PE0275` | `piece-file-held-for-writing` | Refused | a piece's file is open for writing elsewhere, so it is not mapped: a mapped file that changes is undefined behaviour |
//! | `PE0276` | `too-many-pieces` | Refused | more pieces than `MAX_SNAPSHOT_PIECES`, refused before any is opened |
//! | `PE0277` | `snapshot-refused` | Refused | a process snapshot's parts refused as a whole: modules overlapping, a module or stack past the address width, a thread id twice, more modules or threads than their ceilings, or the pieces' own refusal |
//! | `PE0278` | `snapshot-fact-unsettled` | Degraded / Note | a fact of a snapshot's module or process its producer's data could not settle: the loader's ranges of a file not derivable (the file is not used), no identity to check a file against, the loader's entry point not captured, a declared PEB the TEBs contradict (the proof wins), a declared PEB used where no TEB proves or refuses it (its `teb` names none: a Note), a producer edit not wholly captured, overlapping modules or modules past the width, duplicate thread ids |
//! | `PE0279` | `structure-on-absent-page` | Degraded / Note | a structure a reader dropped because a page it lies on is not held by the memory it read (task ARCH-AUDIT-2a1, item (c)) |
//! | `PE0280` | `dump-folder-refused` | Refused | a dumper folder refused as a whole by `DumpFolder::load`: no manifest (naming a published sibling or a `.tmp` manifest), too large, syntax (line and column), shape, a duplicate key, the schema, the bitness, not released, a generation mismatch, mixed generations, too many entries, v2 memory-map rows overlapping, nothing captured (task ARCH-AUDIT-2a2) |
//! | `PE0281` | `dump-folder-kernel-capture` | Refused | a kernel-driver capture, named by its evidence; deferred (ARCH-KERNEL) |
//! | `PE0282` | `dump-folder-file-unusable` | Degraded | a listed file not used: its path unsafe (`..`, absolute, a drive, a stream, a device, a link out of the folder), missing, not a file, empty, its role not `captured`, `layout: file`, v1 non-resident bytes at unknown positions, the regions manifest missing |
//! | `PE0283` | `dump-folder-file-length` | Degraded / Note | a file's length differs from its declared size. A module file's PE header decides (task R42): when its mapped extent (`SizeOfImage` as written, the appendix included) is the file's length, the whole file is served and this is a Note naming the manifest's defect; when it is the declared size, the declared size governs (a Note when the file is longer, Degraded when shorter); otherwise, and for a region or capture segment, the shorter governs, and the rest is Absent, never padded (Degraded) |
//! | `PE0284` | `dump-folder-entry-unsettled` | Degraded / Note | an entry or one of its facts not settled: an address that is not one, past the snapshot's width, not a PE (v1), a bad hole, a bitness contradiction (the header wins), an unknown protection (read as R, a Note), an unknown state or type, an observation in conflict, a base without its `MEM_IMAGE` row, captured bytes under an uncommitted row, a cross-check of `preferred_base` / `checksum` / `original_header_size` failing |
//! | `PE0285` | `dump-folder-entries-overlap` | Degraded | two entries claim one thing: modules at one base or with overlapping original extents (the later by base, then name, file and size, dropped), region files or capture segments overlapping (the later by base, then file name, cut), region files or segments at one base from one file with different protections (none mapped: no rule picks one; ARCH-AUDIT-2a2 fix round 2), a region over a module (the module kept), a thread listed twice (the first kept), observations at one base disagreeing on the entry |
//! | `PE0286` | `dump-folder-producer-edits` | Note | per folder: the producer's edits by kind and count, how they were declared (the v2 list, the v1 profile), which were restored and which not, and the appendices kept apart |
//! | `PE0287` | `dump-folder-producer-finding` | Note / Degraded | the producer's own statements: `dump_status`, `capture.*` partial, not suspended (Degraded), skipped modules, uncaptured committed rows by `skip_reason`, `warnings[]` aggregated by the producer's code (a count and four examples), a context group claimed and not written |
//! | `PE0288` | `dump-folder-field-unknown` | Note | a manifest field neither read, refused nor ignored by name, per path with a count; the census cap over the corpus is 0 |
//! | `PE0289` | `dump-folder-file-hash-differs` | Degraded | in `SnapshotKey::mismatches` only, each `KeyMismatch::code()`: a file's computed SHA-256 differs from the one its manifest declares; the key is the computed one |
//! | `PE0290` | `resource-directory-past-image` | Refused | [`PeResourceError::DirectoryOutsideImage`](crate::pe_resources::PeResourceError) — the resource directory's RVA and size overflow 32 bits or run past the mapped image (task R40, VectRE R40) |
//! | `PE0291` | `resource-offset-past-directory` | Refused | [`PeResourceError::OffsetOutsideDirectory`](crate::pe_resources::PeResourceError) — a directory header, entry table, entry, name or data entry the tree names lies past the directory's declared size |
//! | `PE0292` | `resource-directory-loop` | Refused | [`PeResourceError::Loop`](crate::pe_resources::PeResourceError) — a subdirectory reached a second time: the tree has no bottom |
//! | `PE0293` | `resource-tree-too-deep` | Refused | [`PeResourceError::TooDeep`](crate::pe_resources::PeResourceError) — a subdirectory below the language level; the format's three levels are the depth cap |
//! | `PE0294` | `resource-data-entry-misplaced` | Refused | [`PeResourceError::DataEntryAboveLanguage`](crate::pe_resources::PeResourceError) — a data entry at the type or name level, where a subdirectory belongs |
//! | `PE0295` | `resource-id-too-wide` | Refused | [`PeResourceError::IdTooWide`](crate::pe_resources::PeResourceError) — an integer id that does not fit the format's 16 bits |
//! | `PE0296` | `resource-language-named` | Refused | [`PeResourceError::NamedLanguage`](crate::pe_resources::PeResourceError) — a string name at the language level, where a `LANGID` belongs |
//! | `PE0297` | `resource-data-past-image` | Refused | [`PeResourceError::DataPastImage`](crate::pe_resources::PeResourceError) — a leaf whose data runs past the mapped image |
//! | `PE0298` | `resource-unreadable` | Refused | [`PeResourceError::Unreadable`](crate::pe_resources::PeResourceError) — the byte source would not hand out bytes the tree or the version block names (guest memory, a source R31 feeds) |
//! | `PE0299` | `resource-walk-ceiling` | Refused | [`PeResourceError::Ceiling`](crate::pe_resources::PeResourceError) — the walk reached `MAX_RESOURCE_ENTRIES` entries or `MAX_RESOURCE_NAME_UNITS` name units; refused, never a prefix |
//! | `PE0300` | `version-info-truncated` | Refused | [`PeResourceError::VersionTruncated`](crate::pe_resources::PeResourceError) — the `VS_VERSIONINFO` leaf ends before the header or the length its root block declares |
//! | `PE0301` | `version-info-length-lies` | Refused | [`PeResourceError::VersionLengthLies`](crate::pe_resources::PeResourceError) — a block's `wLength` is shorter than its own header or runs past its parent, or its `wValueLength` runs past its block |
//! | `PE0302` | `version-info-key` | Refused | [`PeResourceError::VersionKey`](crate::pe_resources::PeResourceError) — the root key is not `VS_VERSION_INFO`, or a key is not NUL-terminated inside its block |
//! | `PE0303` | `version-translation-odd-length` | Refused | [`PeResourceError::TranslationOddLength`](crate::pe_resources::PeResourceError) — a `Translation` value whose length is not a whole number of four-byte (LANGID, codepage) pairs |
//! | `PE0304` | `resource-directories-overlap` | Refused | [`PeResourceError::DirectoriesOverlap`](crate::pe_resources::PeResourceError) — a directory's header and entry table overlap another's: the two would share entries and the leaves would outgrow the directory (found by the `pe_resources` fuzz target, task R40) |
//! | `PE0310` | `unwind-info-indirect` | Refused | [`UnwindInfoError::Indirect`](crate::pe_exception::UnwindInfoError) — an `UNWIND_INFO` RVA carrying `RUNTIME_FUNCTION_INDIRECT`, handed to the reader unresolved (task FACADE4, VectRE R19′; `PE0305`..`PE0309` are left to task R40's range) |
//! | `PE0311` | `unwind-info-address-overflow` | Refused | [`UnwindInfoError::AddressOverflow`](crate::pe_exception::UnwindInfoError) — the address of a part of an `UNWIND_INFO` does not fit in 64 bits, or an RVA it implies does not fit in 32 |
//! | `PE0312` | `unwind-info-unreadable` | Refused | [`UnwindInfoError::Unreadable`](crate::pe_exception::UnwindInfoError) — the memory does not hold a part of an `UNWIND_INFO`: its header, its codes, its handler or its chained `RUNTIME_FUNCTION` |
//! | `PE0313` | `unwind-info-version` | Refused | [`UnwindInfoError::Version`](crate::pe_exception::UnwindInfoError) — an `UNWIND_INFO` version other than 1 and 2 |
//! | `PE0314` | `unwind-codes-past-count` | Refused | [`UnwindInfoError::CodesPastCount`](crate::pe_exception::UnwindInfoError) — an unwind code whose operand slots run past `CountOfCodes` |
//! | `PE0315` | `unwind-spare-code` | Refused | [`UnwindInfoError::SpareCode`](crate::pe_exception::UnwindInfoError) — `UWOP_SPARE_CODE` (7), which no compiler emits |
//! | `PE0316` | `unwind-unknown-op` | Refused | [`UnwindInfoError::UnknownOp`](crate::pe_exception::UnwindInfoError) — an unwind op above `UWOP_PUSH_MACHFRAME` (10) |
//! | `PE0317` | `frame-facts-no-unwind-info` | Refused | [`FrameFactsError::NoUnwindInfo`](crate::frame_facts::FrameFactsError) — a `RUNTIME_FUNCTION` whose `UnwindInfoAddress` is zero: no `UNWIND_INFO` to read, which is neither an unreadable one nor a refused one |
//! | `PE0318` | `frame-facts-indirect-unresolved` | Refused | [`FrameFactsError::IndirectUnresolved`](crate::frame_facts::FrameFactsError) — a `RUNTIME_FUNCTION_INDIRECT` entry whose target cannot be read, or whose target is indirect again |
//! | `PE0319` | `frame-facts-chained-indirect` | Refused | [`FrameFactsError::ChainedIndirect`](crate::frame_facts::FrameFactsError) — a chain whose parent carries `RUNTIME_FUNCTION_INDIRECT`, which the unwinder refuses unmeasured |
//! | `PE0320` | `frame-facts-chain-cycle` | Refused | [`FrameFactsError::ChainCycle`](crate::frame_facts::FrameFactsError) — a `UNW_FLAG_CHAININFO` chain that names an `UNWIND_INFO` it already passed |
//! | `PE0321` | `frame-facts-chain-too-deep` | Refused | [`FrameFactsError::ChainTooDeep`](crate::frame_facts::FrameFactsError) — a chain longer than `MAX_CHAIN_DEPTH`, the unwinder's own bound |
//! | `PE0322` | `frame-facts-epilog-in-version-1` | Refused | [`FrameFactsError::EpilogInVersion1`](crate::frame_facts::FrameFactsError) — op 6 in a version-1 `UNWIND_INFO`, where it is the retired `UWOP_SAVE_XMM` of old documentation and a no-op to the host: what it saved is not stated |
//! | `PE0323` | `frame-facts-set-fpreg-without-frame-register` | Refused | [`FrameFactsError::SetFpregWithoutFrameRegister`](crate::frame_facts::FrameFactsError) — `UWOP_SET_FPREG` in an info whose `FrameRegister` is zero |
//! | `PE0324` | `frame-facts-frame-register-never-set` | Refused | [`FrameFactsError::FrameRegisterNeverSet`](crate::frame_facts::FrameFactsError) — an info that declares a frame register no `UWOP_SET_FPREG` of its chain establishes, so its frame base is the caller's register |
//! | `PE0325` | `frame-facts-epilog-outside-function` | Refused | [`FrameFactsError::EpilogOutsideFunction`](crate::frame_facts::FrameFactsError) — a version-2 `UWOP_EPILOG` that puts an epilogue past the function's beginning, or a function that ends before it begins |
//! | `PE0326` | `mapped-sections-headers` | Refused | [`MappedSectionsError::Headers`](crate::pe_image::MappedSectionsError) — `mapped_headers` refused the module's headers, or the optional-header fields the section table needs could not be read |
//! | `PE0327` | `mapped-sections-table-outside-headers` | Refused | [`MappedSectionsError::TableOutsideHeaders`](crate::pe_image::MappedSectionsError) — the section table runs past `SizeOfHeaders`: past the mapped headers, its bytes are section data |
//! | `PE0328` | `mapped-sections-unreadable` | Refused | [`MappedSectionsError::Unreadable`](crate::pe_image::MappedSectionsError) — the memory does not hold a section header inside `SizeOfHeaders` |
//! | `PE0329` | `frame-facts-inconsistent` | Refused | [`FrameFactsError::Inconsistent`](crate::frame_facts::FrameFactsError) — an `UNWIND_INFO` whose codes, read forward, state one frame and, undone in the unwinder's order, another (found by the `frame_facts` fuzz target) |
//! | `PE0330` | `frame-facts-machine-frame-misplaced` | Refused | [`FrameFactsError::MachineFrameMisplaced`](crate::frame_facts::FrameFactsError) — a `UWOP_PUSH_MACHFRAME` that is not the first code the prologue runs, or a second one (task FACADE4 fix round 1) |
//! | `PE0331` | `frame-facts-stack-pointer-operand` | Refused | [`FrameFactsError::StackPointerOperand`](crate::frame_facts::FrameFactsError) — `rsp` pushed, saved or named the frame register (task FACADE4 fix round 1) |
//! | `PE0332` | `crt-helper-candidate-refused` | Note | [`CertificateOutcome::finding`](crate::crt_helpers::CertificateOutcome::finding), [`CrtHelperCandidate`](crate::crt_helpers::CrtHelperCandidate) — a body's behavioural certificate refused the CRT helper role it was proposed for: which run, and what it showed instead (task R22) |
//! | `PE0333` | `crt-helper-name-disagrees` | Degraded | [`CertificateOutcome::finding`](crate::crt_helpers::CertificateOutcome::finding), [`crt_helpers`](crate::crt_helpers::crt_helpers) — a name gives a body a CRT helper role and a run of its certificate left the role's contract: the identity is kept, no effect is reported (task R22) |
//! | `PE0334` | `crt-helper-ceiling` | Degraded | [`crt_helpers`](crate::crt_helpers::crt_helpers) — a per-shape candidate cap, the per-image certificate step budget or the code scan's byte budget reached: the limit, the count, and the answer is partial (task R22 S2) |
//! | `PE0335` | `crt-helper-certificate-budget` | Degraded | [`crt_helpers`](crate::crt_helpers::crt_helpers) — a certificate run reached `MAX_CERTIFICATE_STEPS` or `MAX_CERTIFICATE_PAGES`, or the sandbox had no room or its arithmetic did not fit (a typed `RunLimit`): the body is not certified, and the answer is partial (`CrtHelpersPartialReason::CertificateBudget`); or an input the certificate needs is absent from the image (the load config states no `SecurityCookie`): a named body is answered by name, and the answer is complete (task R22 S2, fix round 1) |
//! | `PE0336` | `probe-stopped-at-unmodelled-import` | Note | `function_probe` (feature `oracle`) — a probe run ended at an import with no model (`StoppedAtUnmodelledImport`): the name, every candidate library, and whether the exception dispatcher made the call (task R21) |
//! | `PE0337` | `probe-step-limit` | Degraded | `function_probe` — a probe run reached its instruction budget (`StepLimit`): the run was not seen to its end, no verdict on the function (task R21) |
//! | `PE0338` | `probe-continued-unchecked` | Degraded | `function_probe` — the first call a `ContinueUnchecked` run continued past with a placeholder: the step from which the run's facts are `Candidate` (task R21) |
//! | `PE0339` | `probe-continue-refused` | Note | `function_probe` — `ContinueUnchecked` was asked and refused: the x86 callee pop unknown or ambiguous, or the unchecked-call cap reached (task R21) |
//! | `PE0340` | `probe-writes-truncated` | Degraded | `function_probe` — a report's write list reached `max_writes_recorded`: the count past it (task R21) |
//! | `PE0341` | `probe-calls-truncated` | Degraded | `function_probe` — a report's call list reached `max_calls_recorded`: the count past it (task R21) |
//! | `PE0342` | `probe-crt-contract-applied` | Note | `function_probe` — a call stepped over by an R22 CRT helper contract: its kind and tier (task R21) |
//! | `PE0343` | `probe-engine-stopped` | Degraded | `function_probe` — a probe run ended by an engine error that is none of the typed endings (`EngineStopped`) (task R21) |
//! | `PE0344` | `probe-work-limit` | Degraded | `function_probe` — a probe run reached `max_bytes_written` or `max_accesses` (`WorkLimit`, the bound named), typically inside a REP string instruction, read-only forms included: no verdict on the function (task R21) |
//! | `PE0345` | `probe-environment-refused` | Note | `function_probe` — a probe run asked the environment for what it does not model (`EnvironmentRefused`): an unmodelled PEB field read or an unbound syscall, with what was asked (task R21) |
//! | `PE0346` | `probe-contract-refused` | Note | `function_probe` — a CRT helper contract was not applied: its precondition failed, or two helpers put different contracts on one slot; the run ends as an unmodelled import naming the slot (task R21) |
//! | `PE0347` | `probe-stopped-at-unbound-slot` | Note | `function_probe` — a dump IAT slot whose original target is outside every module, at no export, or an export that jumps out of its module (`StoppedAtUnboundSlot`): the slot, the target and the reason, no name (task R21) |
//! | `PE0348` | `probe-module-unreadable` | Degraded | `function_probe` — module headers, exports or IAT could not be read; that module contributes no exports or own-IAT slots (task R21 S2 fix) |
//! | `PE0349` | `probe-shim-refused` | Note | `function_probe` — a shim refused input outside its model; structured API and reason (task R21 S7 fix) |
//! | `PE0378` | `pdb-not-found` | Degraded | [`DiskImageOptions::find_pdb`](crate::disk_image::DiskImageOptions::find_pdb) found no PDB of the image's `RSDS` identity in the local stores; the entry names every place looked and what each held (task PDB-STORE) |
//! | `PE0379` | `pdb-identity-mismatch` | Degraded | a PDB at the store path of the image's key is another build's: its own GUID or age (information stream, DBI header) is not the image's; it is passed over (task PDB-STORE) |
//! | `PE0380` | `pdb-unreadable` | Degraded | a file at the store path is not an MSF 7.00 PDB, or its superblock, stream directory or information stream is damaged; it is passed over (task PDB-STORE) |
//! | `PE0381` | `pdb-compressed` | Degraded | the store holds the PDB as a cabinet (`.pd_`); rdex does not expand it (task PDB-STORE) |
//!
//! The table is in code order and the registry is asserted to be in the
//! same order, so each task's range is appended rather than interleaved:
//! wave 6 task 3's `PE0030`..`PE0031` follow task 5's `PE0020`..`PE0029`
//! (task 3 fix round 1, M1).
//!
//! Two of the anomaly scan's findings have a code already: `PE0004`
//! (`sections-overlap`) and `PE0006` (`managed-image`) are what
//! `PeImage::load` *refuses* on, and `PeInspect::anomalies` reports the
//! same fact as a `Note` — one code per fact, so both lines now list `Note`
//! among their severities (wave 6 task 5).
//!
//! [`Anomaly::VirtualMuchLargerThanRaw`]: crate::pe_anomalies::Anomaly::VirtualMuchLargerThanRaw
//! [`Anomaly::WritableAndExecutable`]: crate::pe_anomalies::Anomaly::WritableAndExecutable
//! [`Anomaly::PackerSectionName`]: crate::pe_anomalies::Anomaly::PackerSectionName
//! [`Anomaly::HighEntropy`]: crate::pe_anomalies::Anomaly::HighEntropy
//! [`Anomaly::EntryPointOutsideCode`]: crate::pe_anomalies::Anomaly::EntryPointOutsideCode
//! [`Anomaly::EntryPointZero`]: crate::pe_anomalies::Anomaly::EntryPointZero
//! [`Anomaly::HeadersTooSmallForSectionTable`]: crate::pe_anomalies::Anomaly::HeadersTooSmallForSectionTable
//! [`Anomaly::RichHeaderErasedOrForged`]: crate::pe_anomalies::Anomaly::RichHeaderErasedOrForged
//! [`Anomaly::ImportsDestroyed`]: crate::pe_anomalies::Anomaly::ImportsDestroyed
//!
//! # The conversion route — decided here, followed by every later task
//!
//! Every reader's refusals are **one `#[non_exhaustive]` enum** that
//! implements `std::error::Error` and `Display`. The enum is the
//! implementation: the reader's body returns it. Two doors open onto it:
//!
//! 1. the typed door — `PeImage::load_with(..) -> Result<_, PeLoadError>`,
//!    `read_pe_exports_typed(..) -> Result<_, PeExportsError>`,
//!    `read_pe_exception_directory_typed(..) -> Result<_, PeExceptionError>`;
//! 2. the `anyhow` door the consumer already calls — `PeImage::load`,
//!    `load_at`, `read_pe_exports`, `read_pe_exception_directory` and the
//!    rest — kept with their exact signatures, each now
//!    `typed(..).map_err(anyhow::Error::from)`. Their callers see the same
//!    sentences they saw before (each `Display` reproduces the old text,
//!    substring for substring — `pe_load_lenient_test.rs` pins the ones the
//!    consumer and this crate's tests match on), and can
//!    `error.downcast_ref::<PeExportsError>()` to get the type back.
//!
//! So a later task that adds a reader ships the enum, the `_typed` function,
//! and — only if the consumer's grep shows an `anyhow` caller, or the
//! reader's siblings have one — the `anyhow` wrapper beside it. Never a
//! second implementation, never a string the enum cannot say.
//!
//! [`ClrMetadataError`]: crate::clr_metadata::ClrMetadataError
//! [`PeLoadError`]: crate::pe_image::PeLoadError
//! [`PeLoadError::DirectoryPastImage`]: crate::pe_image::PeLoadError::DirectoryPastImage
//! [`PeLoadError::MalformedRelocations`]: crate::pe_image::PeLoadError::MalformedRelocations
//! [`PeLoadError::SectionPastImage`]: crate::pe_image::PeLoadError::SectionPastImage
//! [`PeLoadError::SectionsOverlap`]: crate::pe_image::PeLoadError::SectionsOverlap
//! [`PeLoadError::ImageTooLarge`]: crate::pe_image::PeLoadError::ImageTooLarge
//! [`PeLoadError::ManagedImage`]: crate::pe_image::PeLoadError::ManagedImage
//! [`PeLoadError::NotPe`]: crate::pe_image::PeLoadError::NotPe
//! [`PeLoadError::TruncatedFile`]: crate::pe_image::PeLoadError::TruncatedFile
//! [`PeLoadError::NotRelocatable`]: crate::pe_image::PeLoadError::NotRelocatable
//! [`PeLoadError::UnsupportedMachine`]: crate::pe_image::PeLoadError::UnsupportedMachine
//! [`PeLoadError::MachineWidthMismatch`]: crate::pe_image::PeLoadError::MachineWidthMismatch
//! [`PeLoadError::DirectoryZeroRva`]: crate::pe_image::PeLoadError::DirectoryZeroRva
//! [`PeLoadError::HeaderGeometry`]: crate::pe_image::PeLoadError::HeaderGeometry
//! [`PeLoadError::SectionAlignmentBelowPage`]: crate::pe_image::PeLoadError::SectionAlignmentBelowPage
//! [`PeImage::truncated_ranges`]: crate::pe_image::PeImage::truncated_ranges
//! [`DirectoryPolicy::Lenient`]: crate::pe_image::DirectoryPolicy::Lenient
//! [`TruncatedFilePolicy::MapWhatIsThere`]: crate::pe_image::TruncatedFilePolicy::MapWhatIsThere
//! [`DynamicRelocsPolicy::Note`]: crate::pe_image::DynamicRelocsPolicy::Note
//! [`LoadNote`]: crate::pe_load_note::LoadNote

use core::fmt;

use crate::pe_load_note::LoadNote;

/// How bad one finding is. Ordered: `Refused > Degraded > Note`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Severity {
    /// The reader took a leniency the loader takes, or found something worth
    /// naming; the result is complete.
    Note,
    /// Completeness or reliability is not established; the message says why.
    Degraded,
    /// The reader produced no result.
    Refused,
}

impl Severity {
    /// The lower-case word `Display` prints: `refused`, `degraded`, `note`.
    pub fn word(self) -> &'static str {
        match self {
            Severity::Refused => "refused",
            Severity::Degraded => "degraded",
            Severity::Note => "note",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.word())
    }
}

/// One finding: a code from the registry, a severity, the thing it is about
/// (`"relocations"`, `"directory 12 (IAT)"`, `"section .vmp0"`) and the
/// sentence a person reads.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct Refusal {
    /// The registry code, `PE0001`-style — stable, never renumbered. Under
    /// the `serde` feature a code is deserialized by looking it up in the
    /// two issued ranges ([`REGISTRY`], [`LoadNote::CODES`]), so a code no
    /// `rdex` ever printed is refused rather than leaked in (the manual
    /// `Deserialize` below).
    pub code: &'static str,
    /// How bad.
    pub severity: Severity,
    /// What it is about.
    pub subject: String,
    /// The sentence, without the code (`Display` puts the code in front).
    pub message: String,
}

impl Refusal {
    /// A finding with every field named — the constructor, since the struct
    /// is `#[non_exhaustive]` and a later task may add a field.
    pub fn new(
        severity: Severity,
        subject: impl Into<String>,
        message: impl Into<String>,
        code: &'static str,
    ) -> Self {
        Refusal {
            code,
            severity,
            subject: subject.into(),
            message: message.into(),
        }
    }

    /// A [`Severity::Degraded`] finding.
    pub fn degraded(
        subject: impl Into<String>,
        message: impl Into<String>,
        code: &'static str,
    ) -> Self {
        Refusal::new(Severity::Degraded, subject, message, code)
    }

    /// A [`Severity::Note`] finding.
    pub fn note(
        subject: impl Into<String>,
        message: impl Into<String>,
        code: &'static str,
    ) -> Self {
        Refusal::new(Severity::Note, subject, message, code)
    }

    /// The registry line for this finding's code, when the code is in the
    /// `PE0xxx` table (a `PE1xxx` code's line is `LoadNote`'s catalogue).
    pub fn registry_entry(&self) -> Option<&'static CodeEntry> {
        REGISTRY.iter().find(|entry| entry.code == self.code)
    }
}

impl fmt::Display for Refusal {
    /// `PE0002: directory 12 (IAT) at 0x…+0x… lies past SizeOfImage 0x…`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl From<LoadNote> for Refusal {
    /// A wave-5 leniency as a `Note` (the walk's ceiling, `PE0134`, as
    /// `Degraded`), code unchanged, the subject read off
    /// the variant, the message the note's own sentence without its
    /// `PE1nnn: ` prefix (which `Display` puts back).
    fn from(note: LoadNote) -> Self {
        let code = note.code();
        // One arm per variant and no wildcard: the next `LoadNote` does not
        // compile until it says what it is about (fix round 1, L2).
        let subject = match &note {
            LoadNote::UnalignedRelocationBlock { .. }
            | LoadNote::RelocationBlockSizeZeroEndsTheTable { .. }
            | LoadNote::RelocationsNotWalked { .. }
            | LoadNote::HighAdjRelocation { .. }
            | LoadNote::RelocationEntriesInZeroFill { .. }
            | LoadNote::RelocationSitesCapped { .. } => "relocations".to_string(),
            LoadNote::SectionRawDataRoundedToSector { section, .. } => {
                format!("section {section}")
            }
            LoadNote::ExportTableOutsideDirectory { .. }
            | LoadNote::ExportNameRvaZero
            | LoadNote::ExportEntryOutsideImage { .. }
            | LoadNote::ExportNameOutsideImage { .. }
            | LoadNote::ExportNamesNotSorted { .. }
            | LoadNote::ExportNameIndexPastTable { .. }
            | LoadNote::ExportAddressTableAtRvaZero { .. }
            | LoadNote::ExportNameUnterminated { .. }
            | LoadNote::ExportNamesInZeroFill { .. }
            | LoadNote::ExportNamesRepeated { .. } => "exports".to_string(),
        };
        let text = note.to_string();
        let message = text
            .strip_prefix(code)
            .and_then(|rest| rest.strip_prefix(": "))
            .unwrap_or(&text)
            .to_string();
        // The walk's ceiling is no leniency: the answer lacks what the file
        // declared (task R26.1). Every other variant is a `Note`.
        let severity = match note {
            LoadNote::RelocationSitesCapped { .. } => Severity::Degraded,
            _ => Severity::Note,
        };
        Refusal::new(severity, subject, message, code)
    }
}

/// Everything a load (or a caller folding reader errors in) found, in the
/// order it was found. Empty for a file nothing was said about.
#[non_exhaustive]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Diagnostics {
    /// Every entry, in the order it was recorded.
    pub entries: Vec<Refusal>,
}

impl Diagnostics {
    /// No findings yet.
    pub fn new() -> Self {
        Diagnostics::default()
    }

    /// Record one finding.
    pub fn push(&mut self, entry: Refusal) {
        self.entries.push(entry);
    }

    /// Nothing was found.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// How many findings.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Every entry, in order.
    pub fn iter(&self) -> impl Iterator<Item = &Refusal> {
        self.entries.iter()
    }

    /// The entries of one severity, in order.
    pub fn with_severity(&self, severity: Severity) -> impl Iterator<Item = &Refusal> {
        self.entries
            .iter()
            .filter(move |entry| entry.severity == severity)
    }

    /// The `Refused` entries.
    pub fn refused(&self) -> Vec<&Refusal> {
        self.with_severity(Severity::Refused).collect()
    }

    /// The `Degraded` entries.
    pub fn degraded(&self) -> Vec<&Refusal> {
        self.with_severity(Severity::Degraded).collect()
    }

    /// The `Note` entries.
    pub fn notes(&self) -> Vec<&Refusal> {
        self.with_severity(Severity::Note).collect()
    }

    /// Every entry carrying `code`.
    pub fn by_code(&self, code: &str) -> Vec<&Refusal> {
        self.entries
            .iter()
            .filter(|entry| entry.code == code)
            .collect()
    }

    /// The worst severity recorded, or `None` when empty.
    pub fn worst(&self) -> Option<Severity> {
        self.entries.iter().map(|entry| entry.severity).max()
    }
}

impl fmt::Display for Diagnostics {
    /// One line per entry, severity first: `degraded PE0002: directory 12 (IAT) …`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, entry) in self.entries.iter().enumerate() {
            if index > 0 {
                f.write_str("\n")?;
            }
            write!(f, "{} {entry}", entry.severity)?;
        }
        Ok(())
    }
}

impl IntoIterator for Diagnostics {
    type Item = Refusal;
    type IntoIter = std::vec::IntoIter<Refusal>;
    fn into_iter(self) -> Self::IntoIter {
        self.entries.into_iter()
    }
}

impl<'a> IntoIterator for &'a Diagnostics {
    type Item = &'a Refusal;
    type IntoIter = std::slice::Iter<'a, Refusal>;
    fn into_iter(self) -> Self::IntoIter {
        self.entries.iter()
    }
}

/// The `&'static str` for a code any range of the table knows, or `None`.
pub fn known_code(code: &str) -> Option<&'static str> {
    REGISTRY
        .iter()
        .map(|entry| entry.code)
        .chain(LoadNote::CODES.iter().copied())
        .find(|known| *known == code)
}

/// `serde`: the wire shape of a [`Refusal`] — the same four fields, the
/// code as owned text — looked up through [`known_code`] on the way in, so
/// the in-memory type keeps its `&'static str`.
#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for Refusal {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(serde::Deserialize)]
        struct Wire {
            code: String,
            severity: Severity,
            subject: String,
            message: String,
        }
        let wire = Wire::deserialize(deserializer)?;
        let code = known_code(&wire.code).ok_or_else(|| {
            serde::de::Error::custom(format!(
                "`{}` is not a code any range of rdex's diagnostics registry knows (PE0xxx, PE1xxx)",
                wire.code
            ))
        })?;
        Ok(Refusal {
            code,
            severity: wire.severity,
            subject: wire.subject,
            message: wire.message,
        })
    }
}

/// One line of the `PE0xxx` registry.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodeEntry {
    /// `PE0001`..
    pub code: &'static str,
    /// The kebab-case name, as the module doc's table spells it.
    pub name: &'static str,
    /// The severities the code is raised at.
    pub severities: &'static [Severity],
}

/// `PE0001` — see the module doc's table.
pub const RELOCATIONS_MALFORMED: &str = "PE0001";
/// `PE0002`.
pub const DIRECTORY_PAST_IMAGE: &str = "PE0002";
/// `PE0003`.
pub const SECTION_PAST_IMAGE: &str = "PE0003";
/// `PE0004`.
pub const SECTIONS_OVERLAP: &str = "PE0004";
/// `PE0005`.
pub const IMAGE_TOO_LARGE: &str = "PE0005";
/// `PE0006`.
pub const MANAGED_IMAGE: &str = "PE0006";
/// `PE0007`.
pub const NOT_PE: &str = "PE0007";
/// `PE0008`.
pub const FILE_TRUNCATED: &str = "PE0008";
/// `PE0009`.
pub const NOT_RELOCATABLE: &str = "PE0009";
/// `PE0010`.
pub const UNSUPPORTED_MACHINE: &str = "PE0010";
/// `PE0011`.
pub const MACHINE_WIDTH_MISMATCH: &str = "PE0011";
/// `PE0012`.
pub const DIRECTORY_ZERO_RVA: &str = "PE0012";
/// `PE0013`.
pub const HEADER_GEOMETRY: &str = "PE0013";
/// `PE0014`.
pub const DYNAMIC_VALUE_RELOCATION_TABLE: &str = "PE0014";
/// `PE0015`.
pub const SECTION_ALIGNMENT_BELOW_PAGE: &str = "PE0015";
/// `PE0016`.
pub const READ_FROM_TRUNCATED_TAIL: &str = "PE0016";
/// `PE0017`.
pub const IMPORT_SIZE_IGNORED: &str = "PE0017";
/// `PE0018`.
pub const SEED_OUTSIDE_CODE: &str = "PE0018";
/// `PE0019`.
pub const GUARD_TABLE_DECLARATION_INCONSISTENT: &str = "PE0019";
/// `PE0020`.
pub const VIRTUAL_SIZE_FAR_ABOVE_RAW: &str = "PE0020";
/// `PE0021`.
pub const WRITABLE_AND_EXECUTABLE: &str = "PE0021";
/// `PE0022`.
pub const PACKER_SECTION_NAME: &str = "PE0022";
/// `PE0023`.
pub const HIGH_ENTROPY: &str = "PE0023";
/// `PE0024`.
pub const ENTRY_POINT_OUTSIDE_CODE: &str = "PE0024";
/// `PE0025`.
pub const ENTRY_POINT_ZERO: &str = "PE0025";
/// `PE0026`.
pub const HEADERS_TOO_SMALL_FOR_SECTION_TABLE: &str = "PE0026";
/// `PE0027`.
pub const RICH_HEADER_ERASED_OR_FORGED: &str = "PE0027";
/// `PE0028`.
pub const IMPORTS_DESTROYED: &str = "PE0028";
/// `PE0029`.
pub const STRING_BLOCK_NAMED: &str = "PE0029";
// Wave 6 task 3's range, `PE0030`..`PE0039`. **These declarations, the
// corresponding `CodeEntry` values below and the module-doc rows above must stay
// after task 5's `PE0020`..`PE0029` when the branches merge** — the
// registry is asserted to be in code order, and a union that kept each
// side's hunk where its diff put it would interleave them (fix round 1,
// M1). Nothing between here and the end of the list is this task's.
/// `PE0030` (wave 6 task 3; `PE0020`..`PE0029` are task 5's range).
pub const HANDLER_IDENTIFIED_BY_CODE_SHAPE: &str = "PE0030";
/// `PE0031`.
pub const CXX_FUNC_INFO_REFUSED: &str = "PE0031";
/// `PE0032`: incomplete evidence for C++ exception-handler classification.
pub const CXX_HANDLER_COVERAGE_UNKNOWN: &str = "PE0032";
// Wave 6 task 7 (imports out of a dump, forwarders, the API set): the
// range PE0050..PE0059 was reserved for it by the wave's controller, so the
// numbers are not the next free ones; a gap in the table is a gap, never a
// renumbering.
/// `PE0050`.
pub const IAT_SLOT_UNRESOLVED: &str = "PE0050";
/// `PE0051`.
pub const FORWARDER_CHAIN_TOO_DEEP: &str = "PE0051";
/// `PE0052`.
pub const FORWARDER_TARGET_NOT_FOUND: &str = "PE0052";
/// `PE0053`.
pub const APISET_CONTRACT_WITHOUT_HOST: &str = "PE0053";
// Wave 6 task 8 (dumps: disk images, call stacks, hidden modules): the
// range PE0070..PE0079 was reserved for it by the wave's controller
// (task 6b holds PE0060..PE0069), so a union of the two is an append in
// code order, never a renumbering.
/// `PE0070`.
pub const DISK_IMAGE_NOT_FOUND: &str = "PE0070";
/// `PE0071`.
pub const DISK_IMAGE_IDENTITY_MISMATCH: &str = "PE0071";
/// `PE0072`.
pub const CALL_STACK_STOPPED: &str = "PE0072";
/// `PE0073`.
pub const HIDDEN_MODULE: &str = "PE0073";
/// `PE0074`.
pub const LDR_LIST_UNREADABLE: &str = "PE0074";
/// `PE0075`.
pub const MEMORY_INFO_ABSENT: &str = "PE0075";
/// `PE0076`.
pub const MEMORY_INFO_ROW_INCONSISTENT: &str = "PE0076";
/// `PE0077`.
pub const RECORDED_PATH_REFUSED: &str = "PE0077";
// Wave 6 task H1 (the host process must not die on hostile input):
// PE0080..PE0089, reserved by the wave's controller after task 8's range,
// so a union with task 6b (PE0060..PE0069) is an append in code order.
/// `PE0080`.
pub const MEMORY_INFO_TOO_MANY_ROWS: &str = "PE0080";
// Wave 6 task 6 (type recovery): `PE0040`..`PE0049`, after tasks 5, 3 and
// 7's ranges above and before task 7's `PE0050`..`PE0053` below. The
// registry is in code order and gaps are allowed — `PE0033`..`PE0039` and
// `PE0054`..`PE0059` are the tails of ranges their tasks did not fill, and
// a code is never renumbered to close one.
/// `PE0040`.
pub const RTTI_CANDIDATE_REJECTED: &str = "PE0040";
/// `PE0041`.
pub const BASE_CLASS_ARRAY_INCONSISTENT: &str = "PE0041";
/// `PE0042`.
pub const RTTI_CEILING: &str = "PE0042";
/// `PE0043`.
pub const TYPE_DESCRIPTOR_DUPLICATE_NAME: &str = "PE0043";
/// `PE0044`.
pub const TYPEINFO_VPTR_OUTSIDE_MODULE: &str = "PE0044";
/// `PE0045`.
pub const VTABLE_KIND_AMBIGUOUS: &str = "PE0045";
/// `PE0046`.
pub const RTTI_SCAN_SUMMARY: &str = "PE0046";
/// `PE0047`.
pub const VIRTUAL_BASE_OFFSET_UNRESOLVED: &str = "PE0047";
/// `PE0048`.
pub const ABI_SCANNER_SKIPPED: &str = "PE0048";
/// `PE0049`.
pub const VTABLE_NAME_NOT_DERIVED: &str = "PE0049";
// Wave 6 task 6b (pointer tables, jump tables, COM): `PE0060`..`PE0069`,
// reserved for it by the wave's controller; task 8 takes `PE0070`..`PE0079`.
/// `PE0060`.
pub const JUMP_TABLE_TARGET_OUTSIDE_FUNCTION: &str = "PE0060";
/// `PE0061`.
pub const INDIRECT_JUMP_NOT_DECODED: &str = "PE0061";
/// `PE0062`.
pub const JUMP_TABLE_CEILING: &str = "PE0062";
/// `PE0063`.
pub const POINTER_TABLE_CEILING: &str = "PE0063";
/// `PE0064`.
pub const POINTER_TABLES_SUMMARY: &str = "PE0064";
/// `PE0065`.
pub const NO_EXCEPTION_DIRECTORY: &str = "PE0065";
/// `PE0066`.
pub const FUNCTION_CHAIN_UNRESOLVED: &str = "PE0066";
/// `PE0067`.
pub const JUMP_TABLE_PAST_SECTION: &str = "PE0067";
/// `PE0068` (task R13).
pub const PDATA_ENTRIES_OVERLAP: &str = "PE0068";
// Wave 6 task 11 (the symbol map without a PDB): `PE0090`..`PE0099`,
// reserved for it by the wave's controller.
/// `PE0090`.
pub const MAPPED_PAGE_ABSENT: &str = "PE0090";
/// `PE0091`.
pub const FUNCTION_MAP_SOURCE_REFUSED: &str = "PE0091";
/// `PE0092`.
pub const FUNCTION_MAP_START_INSIDE_FUNCTION: &str = "PE0092";
/// `PE0093`.
pub const FUNCTION_MAP_SUMMARY: &str = "PE0093";
/// `PE0094`.
pub const FUNCTION_MAP_FRAGMENT_UNJOINED: &str = "PE0094";
/// `PE0095`.
pub const FUNCTION_MAP_VTABLE_NAME_AMBIGUOUS: &str = "PE0095";
// The .NET metadata block, `PE0100`..`PE0109`, reserved by the wave's controller
// (task 11b holds `PE0110`..`PE0119`): wave 6 task 12 (managed images, the
// .NET metadata tables) issued `PE0100`..`PE0105`, task R9 slice T1 (the
// signature decoder) `PE0106`..`PE0107`. `PE0108`..`PE0109` are unissued:
// R9 slice T2 needs four codes and the block has two left, so T2 took
// `PE0130`.. below.
/// `PE0100`.
pub const CLR_METADATA_MALFORMED: &str = "PE0100";
/// `PE0101`.
pub const CLR_METADATA_CEILING: &str = "PE0101";
/// `PE0102`.
pub const CLR_METADATA_UNSUPPORTED: &str = "PE0102";
/// `PE0103`.
pub const MANAGED_FUNCTION_MAP: &str = "PE0103";
/// `PE0104`.
pub const CLR_NAME_NOT_UTF8: &str = "PE0104";
/// `PE0105`.
pub const CLR_IL_BODY_UNREADABLE: &str = "PE0105";
// Task R9 slice T1 (the signature decoder), in the block task 12 reserved
// for the .NET metadata; allocated at merge, renumbered then if taken.
/// `PE0106`.
pub const CLR_SIGNATURE_MALFORMED: &str = "PE0106";
/// `PE0107`.
pub const CLR_SIGNATURE_CEILING: &str = "PE0107";
// Wave 6 task 11b (function discovery II): `PE0110`..`PE0119`, reserved
// for it by the wave's controller.
/// `PE0110`.
pub const SEH_UNWIND_INFO_UNREADABLE: &str = "PE0110";
/// `PE0111`.
pub const SCOPE_TABLE_BY_STRUCTURE: &str = "PE0111";
/// `PE0112`.
pub const SCOPE_TABLE_NOT_RECOGNISED: &str = "PE0112";
/// `PE0113`.
pub const SCOPE_TABLE_REFUSED: &str = "PE0113";
/// `PE0370`.
pub const X86_DISCOVERY_SUMMARY: &str = "PE0370";
/// `PE0371`.
pub const X86_SCOPE_TABLE_READ: &str = "PE0371";
/// `PE0372`.
pub const X86_SCOPE_TABLE_REFUSED: &str = "PE0372";
/// `PE0373`.
pub const X86_JUMP_TABLE_CEILING: &str = "PE0373";
/// `PE0374`.
pub const X86_PROMOTION_DEMOTED: &str = "PE0374";
/// `PE0375`.
pub const X86_PROMOTION_ROUNDS_CEILING: &str = "PE0375";
/// `PE0376`.
pub const X86_DISCOVERY_NO_RELOCATIONS: &str = "PE0376";
/// `PE0377`: accepted relocated starts may be dispatch case labels.
pub const X86_DISPATCH_LABEL_STARTS: &str = "PE0377";
/// `PE0378`: no PDB of the image's identity in the local stores.
pub const PDB_NOT_FOUND: &str = "PE0378";
/// `PE0379`: a PDB at the image's store path is another build's.
pub const PDB_IDENTITY_MISMATCH: &str = "PE0379";
/// `PE0380`: a file at the image's store path is not a readable PDB.
pub const PDB_UNREADABLE: &str = "PE0380";
/// `PE0381`: the store holds the PDB compressed (`.pd_`).
pub const PDB_COMPRESSED: &str = "PE0381";
/// `PE0114`.
pub const FUNCTION_DISCOVERY_SUMMARY: &str = "PE0114";
/// `PE0115`.
pub const FUNCTION_DISCOVERY_CEILING: &str = "PE0115";
// Wave 6 task PAD, in the block task 11b reserved.
/// `PE0116`.
pub const PDATA_BEGIN_IN_FILLER: &str = "PE0116";
// Task R2 fix round 1, in the block PE0120..PE0129 it takes.
/// `PE0120`.
pub const IMPORT_DESCRIPTOR_UNNAMED: &str = "PE0120";
// Task R38.2, in the same block (IMPORT-TERMINATOR-HOSTORACLE).
/// `PE0121`.
pub const IMPORT_CHAIN_ENDED: &str = "PE0121";
/// `PE0122`.
pub const DELAY_DESCRIPTOR_SKIPPED: &str = "PE0122";
// Task R9 slice T2 (custom-attribute and constant values, the interop
// tables), in a block of its own: T2 needs four codes and the .NET block has
// two left. Allocated at merge, renumbered then if taken.
/// `PE0130`.
pub const CLR_VALUE_MALFORMED: &str = "PE0130";
/// `PE0131`.
pub const CLR_VALUE_CEILING: &str = "PE0131";
/// `PE0132`.
pub const CLR_VALUE_TYPE_UNRESOLVED: &str = "PE0132";
/// `PE0133`.
pub const CLR_INTEROP_ENTRY_WITHHELD: &str = "PE0133";
// `PE0134` is defined beside the `LoadNote` that carries it, below this
// module (task ARCH-AUDIT-1).
pub use crate::pe_load_note::RELOCATION_SITES_CAPPED;
/// `PE0135`. The export directory's size past the image, kept under a lenient
/// load (task R25.4).
pub const EXPORT_SIZE_PAST_IMAGE: &str = "PE0135";
// Task K1 fix round 1: the dump heap walk's refusals, one code per
// `dump_heap::HeapRefusalReason`, in the block PE0140..PE0169 it takes.
/// `PE0140`.
pub const HEAP_UNKNOWN_LAYOUT: &str = "PE0140";
/// `PE0141`.
pub const HEAP_AMBIGUOUS_LAYOUT: &str = "PE0141";
/// `PE0142`.
pub const HEAP_HEAD_INVALID: &str = "PE0142";
/// `PE0143`.
pub const HEAP_UNENCODED: &str = "PE0143";
/// `PE0144`.
pub const HEAP_NOT_CAPTURED: &str = "PE0144";
/// `PE0145`.
pub const HEAP_ZERO_FILLED: &str = "PE0145";
/// `PE0146`.
pub const HEAP_HEADER_CHECKSUM: &str = "PE0146";
/// `PE0147`.
pub const HEAP_BLOCK_SIZE_ZERO: &str = "PE0147";
/// `PE0148`.
pub const HEAP_UNUSED_BYTES_INVALID: &str = "PE0148";
/// `PE0149`.
pub const HEAP_BLOCK_PAST_SEGMENT_END: &str = "PE0149";
/// `PE0150`.
pub const HEAP_PREVIOUS_SIZE_MISMATCH: &str = "PE0150";
/// `PE0151`.
pub const HEAP_LIST_BROKEN: &str = "PE0151";
/// `PE0152`.
pub const HEAP_LIMIT_REACHED: &str = "PE0152";
/// `PE0153`.
pub const HEAP_SEGMENT_INVALID: &str = "PE0153";
/// `PE0154`.
pub const HEAP_VIRTUAL_BLOCK_INVALID: &str = "PE0154";
/// `PE0155`.
pub const HEAP_SUBSEGMENT_INVALID: &str = "PE0155";
/// `PE0156`.
pub const HEAP_LFH_KEY_NOT_PROVEN: &str = "PE0156";
/// `PE0157`.
pub const HEAP_KIND_UNSUPPORTED: &str = "PE0157";
/// `PE0158`.
pub const HEAP_NO_PROCESS_ENVIRONMENT: &str = "PE0158";
/// `PE0159`.
pub const HEAP_LIST_AMBIGUOUS: &str = "PE0159";
/// `PE0160`.
pub const HEAP_LIST_NOT_FOUND: &str = "PE0160";
/// `PE0161`.
pub const HEAP_FRONT_END_UNKNOWN: &str = "PE0161";
/// `PE0162`.
pub const HEAP_KEY_NOT_PROVEN: &str = "PE0162";
/// `PE0163`.
pub const HEAP_VS_CHUNK_INVALID: &str = "PE0163";
/// `PE0164`.
pub const HEAP_RANGE_INVALID: &str = "PE0164";
/// `PE0165`.
pub const HEAP_LARGE_TREE_ENCODED: &str = "PE0165";
/// `PE0166`.
pub const HEAP_RANGE_OVERLAP: &str = "PE0166";
/// `PE0167`.
pub const HEAP_NTDLL_REVISION_UNMEASURED: &str = "PE0167";
// Task PEB-TEB64: the TEB/PEB proof's refusals, one code per
// `teb_worlds::TebRefusal` variant, in the block PE0170..PE0179 it takes.
/// `PE0170`.
pub const TEB_NO_THREADS: &str = "PE0170";
/// `PE0171`.
pub const TEB_UNSUPPORTED_ARCHITECTURE: &str = "PE0171";
/// `PE0172`.
pub const TEB_NOT_CAPTURED: &str = "PE0172";
/// `PE0173`.
pub const TEB_NOT_A_TEB: &str = "PE0173";
/// `PE0174`.
pub const TEB_AMBIGUOUS: &str = "PE0174";
/// `PE0175`.
pub const TEB_SIBLING_NOT_PROVEN: &str = "PE0175";
/// `PE0176`.
pub const TEB_PEB_NOT_CAPTURED: &str = "PE0176";
/// `PE0177`.
pub const TEB_PEB_ZERO: &str = "PE0177";
/// `PE0178`.
pub const TEB_NO_SUCH_WORLD: &str = "PE0178";
/// `PE0179`.
pub const TEB_LISTED_WIDTHS_DISAGREE: &str = "PE0179";
/// `PE0180`. A note, not a refusal: a TEB used at its lowest tier.
pub const TEB_UNVERIFIED: &str = "PE0180";
/// `PE0190` — see the module doc's table (task K2).
pub const CENSUS_TYPES_NOT_RECOVERED: &str = "PE0190";
/// `PE0191`.
pub const CENSUS_STACK_UNBOUNDED: &str = "PE0191";
/// `PE0192`.
pub const CENSUS_FUNCTIONS_NOT_RECOVERED: &str = "PE0192";
/// `PE0193`.
pub const CENSUS_CAPPED: &str = "PE0193";
/// `PE0194`.
pub const CENSUS_ANALYSIS_CAPPED: &str = "PE0194";
/// `PE0195`.
pub const CENSUS_CODE_NOT_CAPTURED: &str = "PE0195";
/// `PE0196`.
pub const CENSUS_OBJECT_SUPPRESSED: &str = "PE0196";
/// `PE0197` (task K2 fix round G3).
pub const CENSUS_LIFECYCLE_UNDECIDED: &str = "PE0197";

// Task WOW64-CTX: the refusals of a thread's context of a width, one code
// per `wow64_context::Wow64ContextRefusal` variant, in the block from PE0200.
/// `PE0200`.
pub const CONTEXT_RECORDED_UNREADABLE: &str = "PE0200";
/// `PE0201`.
pub const CONTEXT_NO_SUCH_THREAD: &str = "PE0201";
/// `PE0202`.
pub const CONTEXT_UNSUPPORTED_ARCHITECTURE: &str = "PE0202";
/// `PE0203`.
pub const CONTEXT_NOT_RECORDED: &str = "PE0203";
/// `PE0204`.
pub const CONTEXT_TEB64_NOT_PROVEN: &str = "PE0204";
/// `PE0205`.
pub const CONTEXT_NOT_SHOWN_WOW64: &str = "PE0205";
/// `PE0206`.
pub const CONTEXT_UNKNOWN_CODE_SEGMENT: &str = "PE0206";
/// `PE0207`.
pub const CONTEXT_CPU_SLOT_NOT_CAPTURED: &str = "PE0207";
/// `PE0208`.
pub const CONTEXT_CPU_SLOT_ZERO: &str = "PE0208";
/// `PE0209`.
pub const CONTEXT_CPU_AREA_NOT_CAPTURED: &str = "PE0209";
/// `PE0210`.
pub const CONTEXT_CPU_AREA_NOT_I386: &str = "PE0210";
/// `PE0211`.
pub const CONTEXT_CPU_AREA_FLAGS_UNKNOWN: &str = "PE0211";
/// `PE0212`.
pub const CONTEXT_CPU_AREA_CONTEXT_INCOMPLETE: &str = "PE0212";

// Task MODSRC's block, `PE0220`..`PE0226` — the authoritative module set
// (`minidump_modules::module_set`). It starts at `PE0220` rather than at the
// next free number because wave B's `PE0190`..`PE0194` and `PE0200`..`PE0212`
// were issued in parallel on another branch: codes are never renumbered, so
// each strand takes a block of its own.

/// `PE0220`. An image of the set no source names.
pub const MODULE_SET_UNNAMED: &str = "PE0220";
/// `PE0221`. `PEB.Ldr` was not readable, so that source was not consulted.
pub const MODULE_SET_LOADER_LISTS_UNREADABLE: &str = "PE0221";
/// `PE0222`. No usable memory-info list, so the `MEM_IMAGE` source was not
/// consulted and a swept header's region type is not known.
pub const MODULE_SET_NO_MEMORY_INFO: &str = "PE0222";
/// `PE0223`. Images of the set the dump holds no byte of, counted once.
pub const MODULE_SET_WITHOUT_BYTES: &str = "PE0223";
/// `PE0224`. A note: two images of the set at one base.
pub const MODULE_SET_DUPLICATE_BASE: &str = "PE0224";
/// `PE0225`. A note: a page-aligned PE header that is not a module.
pub const MODULE_SET_NOT_A_MAPPED_IMAGE: &str = "PE0225";
/// `PE0226`. A page-aligned PE header that nothing decides: no executable
/// evidence, and no memory-manager evidence that it is a data view. Either no
/// memory-info row holds it, or the rows of its allocation cannot be read
/// because the writer does not record `AllocationBase`. Its layout is only a
/// hint.
pub const MODULE_SET_LAYOUT_UNDECIDED: &str = "PE0226";
/// `PE0227`. An image whose extent rests on its claim alone.
pub const MODULE_SET_EXTENT_NOT_PROVEN: &str = "PE0227";
/// `PE0228`. Two images of the set claim overlapping ranges.
pub const MODULE_SET_IMAGES_OVERLAP: &str = "PE0228";
/// `PE0229`. The set reached its ceiling and stopped, naming the base it did not
/// add.
pub const MODULE_SET_CEILING: &str = "PE0229";
/// `PE0230`. A header inside another image's claimed range that this dump cannot
/// decide: in the set, and named as undecided.
pub const MODULE_SET_INSIDE_CLAIMED_RANGE: &str = "PE0230";
/// `PE0231`. The dump's `AllocationBase` is not evidence: named once per dump.
pub const MODULE_SET_ALLOCATION_BASES_UNRECORDED: &str = "PE0231";
/// `PE0232`. Most images record `AllocationBase` and some do not: the dump is
/// inconsistent with itself, named once with the images listed.
pub const MODULE_SET_ALLOCATION_BASES_INCONSISTENT: &str = "PE0232";
/// `PE0233`. A note: the sources disagree about an image's name.
pub const MODULE_SET_NAMES_DISAGREE: &str = "PE0233";
/// `PE0234`. Memory-info rows at one base disagree about the region.
pub const MEMORY_INFO_ROWS_DISAGREE: &str = "PE0234";
/// `PE0235`. A note: the other world's loader lists were not read.
pub const MODULE_SET_LOADER_WORLD_UNREAD: &str = "PE0235";

// Task FACTS20 (VectRE request R30): the refusals of the debug-directory
// readers, one code per `pe_debug::PeDebugError` variant, from the next free
// number after MODSRC's block.

/// `PE0236`. A module's headers or its debug slot could not be read.
pub const DEBUG_DIRECTORY_HEADERS_UNREADABLE: &str = "PE0236";
/// `PE0237`. The directory is not a whole number of 28-byte entries.
pub const DEBUG_DIRECTORY_NOT_WHOLE_ENTRIES: &str = "PE0237";
/// `PE0238`. The directory declares more entries than the ceiling.
pub const DEBUG_DIRECTORY_TOO_MANY_ENTRIES: &str = "PE0238";
/// `PE0239`. The directory's or a payload's `rva + size` overflows.
pub const DEBUG_RANGE_OVERFLOWS_RVA: &str = "PE0239";
/// `PE0240`. The directory or a payload ends past `SizeOfImage`.
pub const DEBUG_RANGE_PAST_IMAGE: &str = "PE0240";
/// `PE0241`. A payload is larger than the ceiling.
pub const DEBUG_PAYLOAD_ABOVE_CEILING: &str = "PE0241";
/// `PE0242`. `base + rva` overflows a 64-bit address.
pub const DEBUG_RVA_ABOVE_BASE: &str = "PE0242";
/// `PE0243`. An entry or a payload the memory does not hold.
pub const DEBUG_DIRECTORY_UNREADABLE: &str = "PE0243";

// Task K3b (plan `2026-10-09-k3-data-map.md`): the data map. K3 holds
// `PE0244`..`PE0262` (`PE0262` by task K3h-g), with `PE0263`..`PE0269`
// reserved for its fix rounds;
// each task issues the codes its row names, so the gaps below are K3c..K3g's.

/// `PE0244`. An input reader of the data map refused; the map is built from
/// the rest.
pub const DATA_MAP_SOURCE_REFUSED: &str = "PE0244";
/// `PE0245`. A note: the image carries no POGO record.
pub const POGO_ABSENT: &str = "PE0245";
/// `PE0246`. A POGO range outside its section or overlapping another: ignored.
pub const POGO_RANGE_INVALID: &str = "PE0246";
/// `PE0247`. A CRT table searched for and not found: every method tried,
/// and why each failed.
pub const CRT_TABLE_NOT_FOUND: &str = "PE0247";
/// `PE0248`. The POGO groups, the consumer call's arguments and the bracket
/// bytes disagree on a CRT table's bounds: each source's bounds are listed.
pub const CRT_TABLE_BOUNDS_DISAGREE: &str = "PE0248";
/// `PE0249`. A non-null CRT table slot that is not a function entry by
/// evidence: the entry is kept, unconstructed.
pub const CRT_ENTRY_NOT_FUNCTION: &str = "PE0249";
/// `PE0250`. A candidate CRT function's emulation certificate failed: it
/// did not do what the CRT function does, it touched memory outside the
/// sandbox, or it ran out of budget.
pub const CRT_WRAPPER_UNCERTIFIED: &str = "PE0250";
/// `PE0251`. A dynamic initializer's global is constructed and its class is
/// not claimed: no final vptr store was found (task K3e).
pub const INITIALIZER_CLASS_OPEN: &str = "PE0251";
/// `PE0252`. The static sources of a global's class disagree: no class is
/// claimed (task K3e).
pub const INITIALIZER_CLASS_CONTESTED: &str = "PE0252";
/// `PE0253`. An `atexit` registration's argument is not a function entry
/// (task K3e).
pub const ATEXIT_TARGET_NOT_FUNCTION: &str = "PE0253";
/// `PE0254`. A DLL's module-local onexit table is not decoded from a dump:
/// a word is not captured, the CRT key cannot be read, or a decoded entry is
/// not a function entry (task K3g).
pub const ONEXIT_TABLE_UNDECODABLE: &str = "PE0254";
/// `PE0255`. A note: an EXE's `atexit` table lives in the CRT DLL and is not
/// read (task K3g; task K9 reads it).
pub const ONEXIT_TABLE_FOREIGN: &str = "PE0255";
/// `PE0256`. The TLS directory's callback array and the `__xl` groups or
/// their brackets disagree.
pub const TLS_CALLBACKS_DISAGREE: &str = "PE0256";
/// `PE0257`. Two incompatible claims at the same tier overlap: the item is
/// contested.
pub const DATA_CLAIMS_CONTESTED: &str = "PE0257";
/// `PE0258`. A referenced run of characters with no terminator within the
/// cap or its section: not a string of the map.
pub const STRING_UNTERMINATED: &str = "PE0258";
/// `PE0259`. A data-map ceiling was reached: the map is partial.
pub const DATA_MAP_CEILING: &str = "PE0259";
/// `PE0260`. A note: no relocation proves a pointer on this image.
pub const RELOCATIONS_STRIPPED: &str = "PE0260";
/// `PE0261`. A dump does not capture bytes of a data section no file can
/// stand in for: their items carry `ValueOrigin::NotCaptured` (task K3g).
pub const DATA_NOT_CAPTURED: &str = "PE0261";
/// `PE0262`. The dump door's captured module disagrees with its file on
/// disk: the captured bytes win, and the file is set aside when the section
/// tables differ (task K3h-g).
pub const DUMP_IMAGE_DIFFERS_FROM_FILE: &str = "PE0262";

// Task ARCH-AUDIT-2a1: the process snapshot. Item 2 of the architecture audit
// holds `PE0270`..`PE0289`: `PE0270`..`PE0279` this task, the upper half for
// task 2a2's dumper folder.

/// `PE0270`. Two captured pieces share an address (`PieceRefusal::Overlap`).
pub const PIECES_OVERLAP: &str = "PE0270";
/// `PE0271`. A piece ends past the address width, or its end overflows.
pub const PIECE_BEYOND_ADDRESS_WIDTH: &str = "PE0271";
/// `PE0272`. A piece of no bytes.
pub const PIECE_EMPTY: &str = "PE0272";
/// `PE0273`. A piece's file is not there or cannot be opened.
pub const PIECE_FILE_MISSING: &str = "PE0273";
/// `PE0274`. A piece runs past its file's end.
pub const PIECE_FILE_SHORT: &str = "PE0274";
/// `PE0275`. A piece's file is open for writing elsewhere, so it is not mapped.
pub const PIECE_FILE_HELD_FOR_WRITING: &str = "PE0275";
/// `PE0276`. More pieces than `MAX_SNAPSHOT_PIECES`.
pub const TOO_MANY_PIECES: &str = "PE0276";
/// `PE0277`. A snapshot's parts refused as a whole (`SnapshotRefusal`).
pub const SNAPSHOT_REFUSED: &str = "PE0277";
/// `PE0278`. A fact of a snapshot's module or process the producer's data
/// could not settle: the loader's ranges of a file not derivable (the file is
/// not used), no identity to check a file against, the loader's entry point
/// not captured, a declared PEB the TEBs contradict, a declared PEB used
/// where no TEB proves or refuses it (its `teb` names none), a producer edit
/// not wholly captured, overlapping modules or modules past the width,
/// duplicate thread ids.
pub const SNAPSHOT_FACT_UNSETTLED: &str = "PE0278";
/// `PE0279`. A structure a reader dropped because a page it lies on is not
/// held by the memory it read (task ARCH-AUDIT-2a1, item (c)).
pub const STRUCTURE_ON_ABSENT_PAGE: &str = "PE0279";

// Task ARCH-AUDIT-2a2: the dumper folder, the upper half of item 2's
// `PE0270`..`PE0289`.

/// `PE0280`. A dumper folder refused as a whole (`DumpFolderRefusal`).
pub const DUMP_FOLDER_REFUSED: &str = "PE0280";
/// `PE0281`. A kernel-driver capture, refused by its evidence.
pub const DUMP_FOLDER_KERNEL_CAPTURE: &str = "PE0281";
/// `PE0282`. A file the manifest lists, not used.
pub const DUMP_FOLDER_FILE_UNUSABLE: &str = "PE0282";
/// `PE0283`. A file's length differs from its declared size.
pub const DUMP_FOLDER_FILE_LENGTH: &str = "PE0283";
/// `PE0284`. An entry, or one of its facts, not settled.
pub const DUMP_FOLDER_ENTRY_UNSETTLED: &str = "PE0284";
/// `PE0285`. Two entries claim one thing.
pub const DUMP_FOLDER_ENTRIES_OVERLAP: &str = "PE0285";
/// `PE0286`. The producer's edits, per folder.
pub const DUMP_FOLDER_PRODUCER_EDITS: &str = "PE0286";
/// `PE0287`. The producer's own statements.
pub const DUMP_FOLDER_PRODUCER_FINDING: &str = "PE0287";
/// `PE0288`. A manifest field the reader does not know.
pub const DUMP_FOLDER_FIELD_UNKNOWN: &str = "PE0288";
/// `PE0289`. A file's SHA-256 differs from the manifest's: written by
/// [`KeyMismatch::code`](crate::process_snapshot::KeyMismatch::code), never
/// into a snapshot's diagnostics (the key is computed after the snapshot).
pub const DUMP_FOLDER_FILE_HASH_DIFFERS: &str = "PE0289";

// Task R40 (VectRE request R40, the first slice of R31): the resource tree's
// refusals and the `VS_VERSIONINFO` block's, one per `PeResourceError`
// variant, `PE0290`..`PE0304` (`PE0304` from the fuzz target's finding).

/// `PE0290`. The resource directory runs past the mapped image.
pub const RESOURCE_DIRECTORY_PAST_IMAGE: &str = "PE0290";
/// `PE0291`. Something the resource tree names lies past the directory.
pub const RESOURCE_OFFSET_PAST_DIRECTORY: &str = "PE0291";
/// `PE0292`. The resource tree loops.
pub const RESOURCE_DIRECTORY_LOOP: &str = "PE0292";
/// `PE0293`. A subdirectory below the language level.
pub const RESOURCE_TREE_TOO_DEEP: &str = "PE0293";
/// `PE0294`. A data entry where a subdirectory belongs.
pub const RESOURCE_DATA_ENTRY_MISPLACED: &str = "PE0294";
/// `PE0295`. An integer id wider than 16 bits.
pub const RESOURCE_ID_TOO_WIDE: &str = "PE0295";
/// `PE0296`. A string name at the language level.
pub const RESOURCE_LANGUAGE_NAMED: &str = "PE0296";
/// `PE0297`. A leaf's data runs past the mapped image.
pub const RESOURCE_DATA_PAST_IMAGE: &str = "PE0297";
/// `PE0298`. The byte source would not hand out bytes the tree names.
pub const RESOURCE_UNREADABLE: &str = "PE0298";
/// `PE0299`. The walk reached one of its ceilings.
pub const RESOURCE_WALK_CEILING: &str = "PE0299";
/// `PE0300`. The `VS_VERSIONINFO` leaf is shorter than its root declares.
pub const VERSION_INFO_TRUNCATED: &str = "PE0300";
/// `PE0301`. A version block's `wLength` or `wValueLength` lies.
pub const VERSION_INFO_LENGTH_LIES: &str = "PE0301";
/// `PE0302`. The version block's root key is wrong, or a key unterminated.
pub const VERSION_INFO_KEY: &str = "PE0302";
/// `PE0303`. A `Translation` value that is not whole four-byte pairs.
pub const VERSION_TRANSLATION_ODD_LENGTH: &str = "PE0303";
/// `PE0304`. Two resource directories' tables overlap.
pub const RESOURCE_DIRECTORIES_OVERLAP: &str = "PE0304";

// Task FACADE4 (VectRE R19′ and R20): the `UNWIND_INFO` reader's refusals
// (`PE0310`..`PE0316`), the frame-facts door's (`PE0317`..`PE0325`, and
// `PE0329` from the fuzz target's finding) and the mapped section table's
// (`PE0326`..`PE0328`). `PE0305`..`PE0309` are left
// to task R40, whose range ends at `PE0304`.

/// `PE0310`. An `UNWIND_INFO` RVA carrying `RUNTIME_FUNCTION_INDIRECT`.
pub const UNWIND_INFO_INDIRECT: &str = "PE0310";
/// `PE0311`. An address of an `UNWIND_INFO` part that does not fit.
pub const UNWIND_INFO_ADDRESS_OVERFLOW: &str = "PE0311";
/// `PE0312`. A part of an `UNWIND_INFO` the memory does not hold.
pub const UNWIND_INFO_UNREADABLE: &str = "PE0312";
/// `PE0313`. An `UNWIND_INFO` version other than 1 and 2.
pub const UNWIND_INFO_VERSION: &str = "PE0313";
/// `PE0314`. An unwind code whose slots run past `CountOfCodes`.
pub const UNWIND_CODES_PAST_COUNT: &str = "PE0314";
/// `PE0315`. `UWOP_SPARE_CODE`.
pub const UNWIND_SPARE_CODE: &str = "PE0315";
/// `PE0316`. An unwind op above `UWOP_PUSH_MACHFRAME`.
pub const UNWIND_UNKNOWN_OP: &str = "PE0316";
/// `PE0317`. A `RUNTIME_FUNCTION` with no `UNWIND_INFO`.
pub const FRAME_FACTS_NO_UNWIND_INFO: &str = "PE0317";
/// `PE0318`. An indirect `RUNTIME_FUNCTION` that does not resolve.
pub const FRAME_FACTS_INDIRECT_UNRESOLVED: &str = "PE0318";
/// `PE0319`. A chain whose parent is indirect.
pub const FRAME_FACTS_CHAINED_INDIRECT: &str = "PE0319";
/// `PE0320`. A chain that comes back to an info it passed.
pub const FRAME_FACTS_CHAIN_CYCLE: &str = "PE0320";
/// `PE0321`. A chain past `MAX_CHAIN_DEPTH`.
pub const FRAME_FACTS_CHAIN_TOO_DEEP: &str = "PE0321";
/// `PE0322`. Op 6 in a version-1 `UNWIND_INFO`.
pub const FRAME_FACTS_EPILOG_IN_VERSION_1: &str = "PE0322";
/// `PE0323`. `UWOP_SET_FPREG` with no frame register.
pub const FRAME_FACTS_SET_FPREG_WITHOUT_FRAME_REGISTER: &str = "PE0323";
/// `PE0324`. A frame register no `UWOP_SET_FPREG` establishes.
pub const FRAME_FACTS_FRAME_REGISTER_NEVER_SET: &str = "PE0324";
/// `PE0325`. A version-2 epilogue outside its function.
pub const FRAME_FACTS_EPILOG_OUTSIDE_FUNCTION: &str = "PE0325";
/// `PE0326`. A mapped module's headers, refused for its section table.
pub const MAPPED_SECTIONS_HEADERS: &str = "PE0326";
/// `PE0327`. A section table past `SizeOfHeaders`.
pub const MAPPED_SECTIONS_TABLE_OUTSIDE_HEADERS: &str = "PE0327";
/// `PE0328`. A section header the memory does not hold.
pub const MAPPED_SECTIONS_UNREADABLE: &str = "PE0328";
/// `PE0329`. An `UNWIND_INFO` whose codes state two frames.
pub const FRAME_FACTS_INCONSISTENT: &str = "PE0329";
/// `PE0330`. A machine frame that is not the first code run, or a second.
pub const FRAME_FACTS_MACHINE_FRAME_MISPLACED: &str = "PE0330";
/// `PE0331`. The stack pointer as a frame operand.
pub const FRAME_FACTS_STACK_POINTER_OPERAND: &str = "PE0331";

// Task R22: the CRT helper certificates' findings.

/// `PE0332`. A CRT helper candidate whose certificate refused the role.
pub const CRT_HELPER_CANDIDATE_REFUSED: &str = "PE0332";
/// `PE0333`. A named CRT helper whose certificate run left the contract.
pub const CRT_HELPER_NAME_DISAGREES: &str = "PE0333";
/// `PE0334`. A CRT helper search ceiling reached: the answer is partial.
pub const CRT_HELPER_CEILING: &str = "PE0334";
/// `PE0335`. A CRT helper certificate run reached its own budget.
pub const CRT_HELPER_CERTIFICATE_BUDGET: &str = "PE0335";
/// `PE0336`. A probe run stopped at an import with no model.
pub const PROBE_STOPPED_AT_UNMODELLED_IMPORT: &str = "PE0336";
/// `PE0337`. A probe run reached its instruction budget.
pub const PROBE_STEP_LIMIT: &str = "PE0337";
/// `PE0338`. A probe run continued past an unmodelled call with a placeholder.
pub const PROBE_CONTINUED_UNCHECKED: &str = "PE0338";
/// `PE0339`. A probe's `ContinueUnchecked` was refused.
pub const PROBE_CONTINUE_REFUSED: &str = "PE0339";
/// `PE0340`. A probe report's write list was truncated.
pub const PROBE_WRITES_TRUNCATED: &str = "PE0340";
/// `PE0341`. A probe report's call list was truncated.
pub const PROBE_CALLS_TRUNCATED: &str = "PE0341";
/// `PE0342`. A probe stepped over a call by a CRT helper contract.
pub const PROBE_CRT_CONTRACT_APPLIED: &str = "PE0342";
/// `PE0343`. A probe run ended by an untyped engine error.
pub const PROBE_ENGINE_STOPPED: &str = "PE0343";
/// `PE0349`. A model shim refused an input outside the process model.
pub const PROBE_SHIM_REFUSED: &str = "PE0349";
/// `PE0344`. A probe run reached a work bound (bytes written or accesses).
pub const PROBE_WORK_LIMIT: &str = "PE0344";
/// `PE0345`. A probe run asked the environment for what it does not model.
pub const PROBE_ENVIRONMENT_REFUSED: &str = "PE0345";
/// `PE0346`. A probe's CRT helper contract was not applied.
pub const PROBE_CONTRACT_REFUSED: &str = "PE0346";
/// `PE0347`. A probe run stopped at a dump IAT slot it could not name.
pub const PROBE_STOPPED_AT_UNBOUND_SLOT: &str = "PE0347";
/// `PE0348`. A probe environment could not read a module's metadata.
pub const PROBE_MODULE_UNREADABLE: &str = "PE0348";

/// The `PE0xxx` table, in code order — the module doc's table as data, so a
/// test can hold the two to each other and a consumer can list what a code
/// means. `PE1xxx` is [`LoadNote::CODES`]; `PE2xxx` is reserved.
pub const REGISTRY: &[CodeEntry] = &[
    CodeEntry {
        code: RELOCATIONS_MALFORMED,
        name: "relocations-malformed",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: DIRECTORY_PAST_IMAGE,
        name: "directory-past-image",
        severities: &[Severity::Refused, Severity::Degraded],
    },
    CodeEntry {
        code: SECTION_PAST_IMAGE,
        name: "section-past-image",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: SECTIONS_OVERLAP,
        name: "sections-overlap",
        severities: &[Severity::Refused, Severity::Note],
    },
    CodeEntry {
        code: IMAGE_TOO_LARGE,
        name: "image-too-large",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: MANAGED_IMAGE,
        name: "managed-image",
        severities: &[Severity::Refused, Severity::Note],
    },
    CodeEntry {
        code: NOT_PE,
        name: "not-pe",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: FILE_TRUNCATED,
        name: "file-truncated",
        severities: &[Severity::Refused, Severity::Degraded],
    },
    CodeEntry {
        code: NOT_RELOCATABLE,
        name: "not-relocatable",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: UNSUPPORTED_MACHINE,
        name: "unsupported-machine",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: MACHINE_WIDTH_MISMATCH,
        name: "machine-width-mismatch",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: DIRECTORY_ZERO_RVA,
        name: "directory-zero-rva",
        severities: &[Severity::Refused, Severity::Degraded],
    },
    CodeEntry {
        code: HEADER_GEOMETRY,
        name: "header-geometry",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: DYNAMIC_VALUE_RELOCATION_TABLE,
        name: "dynamic-value-relocation-table",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: SECTION_ALIGNMENT_BELOW_PAGE,
        name: "section-alignment-below-page",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: READ_FROM_TRUNCATED_TAIL,
        name: "read-from-truncated-tail",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: IMPORT_SIZE_IGNORED,
        name: "import-size-ignored",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: SEED_OUTSIDE_CODE,
        name: "seed-outside-code",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: GUARD_TABLE_DECLARATION_INCONSISTENT,
        name: "guard-table-declaration-inconsistent",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: VIRTUAL_SIZE_FAR_ABOVE_RAW,
        name: "virtual-size-far-above-raw",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: WRITABLE_AND_EXECUTABLE,
        name: "writable-and-executable",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: PACKER_SECTION_NAME,
        name: "packer-section-name",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: HIGH_ENTROPY,
        name: "high-entropy",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: ENTRY_POINT_OUTSIDE_CODE,
        name: "entry-point-outside-code",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: ENTRY_POINT_ZERO,
        name: "entry-point-zero",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: HEADERS_TOO_SMALL_FOR_SECTION_TABLE,
        name: "headers-too-small-for-section-table",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: RICH_HEADER_ERASED_OR_FORGED,
        name: "rich-header-erased-or-forged",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: IMPORTS_DESTROYED,
        name: "imports-destroyed",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: STRING_BLOCK_NAMED,
        name: "string-block-named",
        severities: &[Severity::Note],
    },
    // Wave 6 task 3, after task 5's `PE0020`..`PE0029` at the merge (M1).
    CodeEntry {
        code: HANDLER_IDENTIFIED_BY_CODE_SHAPE,
        name: "handler-identified-by-code-shape",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: CXX_FUNC_INFO_REFUSED,
        name: "cxx-func-info-refused",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: CXX_HANDLER_COVERAGE_UNKNOWN,
        name: "cxx-handler-coverage-unknown",
        severities: &[Severity::Degraded],
    },
    // Wave 6 task 6 — type recovery.
    CodeEntry {
        code: RTTI_CANDIDATE_REJECTED,
        name: "rtti-candidate-rejected",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: BASE_CLASS_ARRAY_INCONSISTENT,
        name: "base-class-array-inconsistent",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: RTTI_CEILING,
        name: "rtti-ceiling",
        severities: &[Severity::Degraded, Severity::Note],
    },
    CodeEntry {
        code: TYPE_DESCRIPTOR_DUPLICATE_NAME,
        name: "type-descriptor-duplicate-name",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: TYPEINFO_VPTR_OUTSIDE_MODULE,
        name: "typeinfo-vptr-outside-module",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: VTABLE_KIND_AMBIGUOUS,
        name: "vtable-kind-ambiguous",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: RTTI_SCAN_SUMMARY,
        name: "rtti-scan-summary",
        severities: &[Severity::Degraded, Severity::Note],
    },
    CodeEntry {
        code: VIRTUAL_BASE_OFFSET_UNRESOLVED,
        name: "virtual-base-offset-unresolved",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: ABI_SCANNER_SKIPPED,
        name: "abi-scanner-skipped",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: VTABLE_NAME_NOT_DERIVED,
        name: "vtable-name-not-derived",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: IAT_SLOT_UNRESOLVED,
        name: "iat-slot-unresolved",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: FORWARDER_CHAIN_TOO_DEEP,
        name: "forwarder-chain-too-deep",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: FORWARDER_TARGET_NOT_FOUND,
        name: "forwarder-target-not-found",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: APISET_CONTRACT_WITHOUT_HOST,
        name: "apiset-contract-without-host",
        severities: &[Severity::Degraded],
    },
    // Wave 6 task 6b.
    CodeEntry {
        code: JUMP_TABLE_TARGET_OUTSIDE_FUNCTION,
        name: "jump-table-target-outside-function",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: INDIRECT_JUMP_NOT_DECODED,
        name: "indirect-jump-not-decoded",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: JUMP_TABLE_CEILING,
        name: "jump-table-ceiling",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: POINTER_TABLE_CEILING,
        name: "pointer-table-ceiling",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: POINTER_TABLES_SUMMARY,
        name: "pointer-tables-summary",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: NO_EXCEPTION_DIRECTORY,
        name: "no-exception-directory",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: FUNCTION_CHAIN_UNRESOLVED,
        name: "function-chain-unresolved",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: JUMP_TABLE_PAST_SECTION,
        name: "jump-table-past-section",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: PDATA_ENTRIES_OVERLAP,
        name: "pdata-entries-overlap",
        severities: &[Severity::Degraded],
    },
    // Wave 6 task 8 (PE0070..PE0079).
    CodeEntry {
        code: DISK_IMAGE_NOT_FOUND,
        name: "disk-image-not-found",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: DISK_IMAGE_IDENTITY_MISMATCH,
        name: "disk-image-identity-mismatch",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: CALL_STACK_STOPPED,
        name: "call-stack-stopped",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: HIDDEN_MODULE,
        name: "hidden-module",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: LDR_LIST_UNREADABLE,
        name: "ldr-list-unreadable",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: MEMORY_INFO_ABSENT,
        name: "memory-info-absent",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: MEMORY_INFO_ROW_INCONSISTENT,
        name: "memory-info-row-inconsistent",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: RECORDED_PATH_REFUSED,
        name: "recorded-path-refused",
        severities: &[Severity::Note],
    },
    // Wave 6 task H1 (PE0080..PE0089).
    CodeEntry {
        code: MEMORY_INFO_TOO_MANY_ROWS,
        name: "memory-info-too-many-rows",
        severities: &[Severity::Degraded],
    },
    // Wave 6 task 11 (PE0090..PE0099).
    CodeEntry {
        code: MAPPED_PAGE_ABSENT,
        name: "mapped-page-absent",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: FUNCTION_MAP_SOURCE_REFUSED,
        name: "function-map-source-refused",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: FUNCTION_MAP_START_INSIDE_FUNCTION,
        name: "function-map-start-inside-function",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: FUNCTION_MAP_SUMMARY,
        name: "function-map-summary",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: FUNCTION_MAP_FRAGMENT_UNJOINED,
        name: "function-map-fragment-unjoined",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: FUNCTION_MAP_VTABLE_NAME_AMBIGUOUS,
        name: "function-map-vtable-name-ambiguous",
        severities: &[Severity::Note],
    },
    // Wave 6 task 12 (PE0100..PE0109).
    CodeEntry {
        code: CLR_METADATA_MALFORMED,
        name: "clr-metadata-malformed",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: CLR_METADATA_CEILING,
        name: "clr-metadata-ceiling",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: CLR_METADATA_UNSUPPORTED,
        name: "clr-metadata-unsupported",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: MANAGED_FUNCTION_MAP,
        name: "managed-function-map",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: CLR_NAME_NOT_UTF8,
        name: "clr-name-not-utf8",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: CLR_IL_BODY_UNREADABLE,
        name: "clr-il-body-unreadable",
        severities: &[Severity::Degraded],
    },
    // Task R9 slice T1 (in the PE0100..PE0109 block).
    CodeEntry {
        code: CLR_SIGNATURE_MALFORMED,
        name: "clr-signature-malformed",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: CLR_SIGNATURE_CEILING,
        name: "clr-signature-ceiling",
        severities: &[Severity::Refused],
    },
    // Wave 6 task 11b (PE0110..PE0119).
    CodeEntry {
        code: SEH_UNWIND_INFO_UNREADABLE,
        name: "seh-unwind-info-unreadable",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: SCOPE_TABLE_BY_STRUCTURE,
        name: "scope-table-by-structure",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: SCOPE_TABLE_NOT_RECOGNISED,
        name: "scope-table-not-recognised",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: SCOPE_TABLE_REFUSED,
        name: "scope-table-refused",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: FUNCTION_DISCOVERY_SUMMARY,
        name: "function-discovery-summary",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: FUNCTION_DISCOVERY_CEILING,
        name: "function-discovery-ceiling",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: PDATA_BEGIN_IN_FILLER,
        name: "pdata-begin-in-filler",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: IMPORT_DESCRIPTOR_UNNAMED,
        name: "import-descriptor-unnamed",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: IMPORT_CHAIN_ENDED,
        name: "import-chain-ended",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: DELAY_DESCRIPTOR_SKIPPED,
        name: "delay-descriptor-skipped",
        severities: &[Severity::Degraded],
    },
    // Task R9 slice T2 (PE0130..PE0133, allocated at merge).
    CodeEntry {
        code: CLR_VALUE_MALFORMED,
        name: "clr-value-malformed",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: CLR_VALUE_CEILING,
        name: "clr-value-ceiling",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: CLR_VALUE_TYPE_UNRESOLVED,
        name: "clr-value-type-unresolved",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: CLR_INTEROP_ENTRY_WITHHELD,
        name: "clr-interop-entry-withheld",
        severities: &[Severity::Degraded],
    },
    // Task FUZZ-F1: the relocation walk stops at half the file (PE0134).
    CodeEntry {
        code: RELOCATION_SITES_CAPPED,
        name: "relocation-sites-capped",
        severities: &[Severity::Degraded],
    },
    // Task R25.4: an export directory's size past the image, kept (PE0135).
    CodeEntry {
        code: EXPORT_SIZE_PAST_IMAGE,
        name: "export-size-past-image",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: HEAP_UNKNOWN_LAYOUT,
        name: "heap-unknown-layout",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: HEAP_AMBIGUOUS_LAYOUT,
        name: "heap-ambiguous-layout",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: HEAP_HEAD_INVALID,
        name: "heap-head-invalid",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: HEAP_UNENCODED,
        name: "heap-unencoded",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: HEAP_NOT_CAPTURED,
        name: "heap-not-captured",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: HEAP_ZERO_FILLED,
        name: "heap-zero-filled",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: HEAP_HEADER_CHECKSUM,
        name: "heap-header-checksum",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: HEAP_BLOCK_SIZE_ZERO,
        name: "heap-block-size-zero",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: HEAP_UNUSED_BYTES_INVALID,
        name: "heap-unused-bytes-invalid",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: HEAP_BLOCK_PAST_SEGMENT_END,
        name: "heap-block-past-segment-end",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: HEAP_PREVIOUS_SIZE_MISMATCH,
        name: "heap-previous-size-mismatch",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: HEAP_LIST_BROKEN,
        name: "heap-list-broken",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: HEAP_LIMIT_REACHED,
        name: "heap-limit-reached",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: HEAP_SEGMENT_INVALID,
        name: "heap-segment-invalid",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: HEAP_VIRTUAL_BLOCK_INVALID,
        name: "heap-virtual-block-invalid",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: HEAP_SUBSEGMENT_INVALID,
        name: "heap-subsegment-invalid",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: HEAP_LFH_KEY_NOT_PROVEN,
        name: "heap-lfh-key-not-proven",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: HEAP_KIND_UNSUPPORTED,
        name: "heap-kind-unsupported",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: HEAP_NO_PROCESS_ENVIRONMENT,
        name: "heap-no-process-environment",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: HEAP_LIST_AMBIGUOUS,
        name: "heap-list-ambiguous",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: HEAP_LIST_NOT_FOUND,
        name: "heap-list-not-found",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: HEAP_FRONT_END_UNKNOWN,
        name: "heap-front-end-unknown",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: HEAP_KEY_NOT_PROVEN,
        name: "heap-key-not-proven",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: HEAP_VS_CHUNK_INVALID,
        name: "heap-vs-chunk-invalid",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: HEAP_RANGE_INVALID,
        name: "heap-range-invalid",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: HEAP_LARGE_TREE_ENCODED,
        name: "heap-large-tree-encoded",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: HEAP_RANGE_OVERLAP,
        name: "heap-range-overlap",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: HEAP_NTDLL_REVISION_UNMEASURED,
        name: "heap-ntdll-revision-unmeasured",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: TEB_NO_THREADS,
        name: "teb-no-threads",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: TEB_UNSUPPORTED_ARCHITECTURE,
        name: "teb-unsupported-architecture",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: TEB_NOT_CAPTURED,
        name: "teb-not-captured",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: TEB_NOT_A_TEB,
        name: "teb-not-a-teb",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: TEB_AMBIGUOUS,
        name: "teb-ambiguous",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: TEB_SIBLING_NOT_PROVEN,
        name: "teb-sibling-not-proven",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: TEB_PEB_NOT_CAPTURED,
        name: "teb-peb-not-captured",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: TEB_PEB_ZERO,
        name: "teb-peb-zero",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: TEB_NO_SUCH_WORLD,
        name: "teb-no-such-world",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: TEB_LISTED_WIDTHS_DISAGREE,
        name: "teb-listed-widths-disagree",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: TEB_UNVERIFIED,
        name: "teb-unverified",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: CENSUS_TYPES_NOT_RECOVERED,
        name: "census-types-not-recovered",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: CENSUS_STACK_UNBOUNDED,
        name: "census-stack-unbounded",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: CENSUS_FUNCTIONS_NOT_RECOVERED,
        name: "census-functions-not-recovered",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: CENSUS_CAPPED,
        name: "census-capped",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: CENSUS_ANALYSIS_CAPPED,
        name: "census-analysis-capped",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: CENSUS_CODE_NOT_CAPTURED,
        name: "census-code-not-captured",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: CENSUS_OBJECT_SUPPRESSED,
        name: "census-object-suppressed",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: CENSUS_LIFECYCLE_UNDECIDED,
        name: "census-lifecycle-undecided",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: CONTEXT_RECORDED_UNREADABLE,
        name: "context-recorded-unreadable",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: CONTEXT_NO_SUCH_THREAD,
        name: "context-no-such-thread",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: CONTEXT_UNSUPPORTED_ARCHITECTURE,
        name: "context-unsupported-architecture",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: CONTEXT_NOT_RECORDED,
        name: "context-not-recorded",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: CONTEXT_TEB64_NOT_PROVEN,
        name: "context-teb64-not-proven",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: CONTEXT_NOT_SHOWN_WOW64,
        name: "context-not-shown-wow64",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: CONTEXT_UNKNOWN_CODE_SEGMENT,
        name: "context-unknown-code-segment",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: CONTEXT_CPU_SLOT_NOT_CAPTURED,
        name: "context-cpu-slot-not-captured",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: CONTEXT_CPU_SLOT_ZERO,
        name: "context-cpu-slot-zero",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: CONTEXT_CPU_AREA_NOT_CAPTURED,
        name: "context-cpu-area-not-captured",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: CONTEXT_CPU_AREA_NOT_I386,
        name: "context-cpu-area-not-i386",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: CONTEXT_CPU_AREA_FLAGS_UNKNOWN,
        name: "context-cpu-area-flags-unknown",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: CONTEXT_CPU_AREA_CONTEXT_INCOMPLETE,
        name: "context-cpu-area-context-incomplete",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: MODULE_SET_UNNAMED,
        name: "module-set-unnamed",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: MODULE_SET_LOADER_LISTS_UNREADABLE,
        name: "module-set-loader-lists-unreadable",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: MODULE_SET_NO_MEMORY_INFO,
        name: "module-set-no-memory-info",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: MODULE_SET_WITHOUT_BYTES,
        name: "module-set-without-bytes",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: MODULE_SET_DUPLICATE_BASE,
        name: "module-set-duplicate-base",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: MODULE_SET_NOT_A_MAPPED_IMAGE,
        name: "module-set-not-a-mapped-image",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: MODULE_SET_LAYOUT_UNDECIDED,
        name: "module-set-layout-undecided",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: MODULE_SET_EXTENT_NOT_PROVEN,
        name: "module-set-extent-not-proven",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: MODULE_SET_IMAGES_OVERLAP,
        name: "module-set-images-overlap",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: MODULE_SET_CEILING,
        name: "module-set-ceiling",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: MODULE_SET_INSIDE_CLAIMED_RANGE,
        name: "module-set-inside-a-claimed-range",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: MODULE_SET_ALLOCATION_BASES_UNRECORDED,
        name: "module-set-allocation-bases-unrecorded",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: MODULE_SET_ALLOCATION_BASES_INCONSISTENT,
        name: "module-set-allocation-bases-inconsistent",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: MODULE_SET_NAMES_DISAGREE,
        name: "module-set-names-disagree",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: MEMORY_INFO_ROWS_DISAGREE,
        name: "memory-info-rows-disagree",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: MODULE_SET_LOADER_WORLD_UNREAD,
        name: "module-set-loader-world-unread",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: DEBUG_DIRECTORY_HEADERS_UNREADABLE,
        name: "debug-directory-headers-unreadable",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: DEBUG_DIRECTORY_NOT_WHOLE_ENTRIES,
        name: "debug-directory-not-whole-entries",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: DEBUG_DIRECTORY_TOO_MANY_ENTRIES,
        name: "debug-directory-too-many-entries",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: DEBUG_RANGE_OVERFLOWS_RVA,
        name: "debug-range-overflows-rva",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: DEBUG_RANGE_PAST_IMAGE,
        name: "debug-range-past-image",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: DEBUG_PAYLOAD_ABOVE_CEILING,
        name: "debug-payload-above-ceiling",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: DEBUG_RVA_ABOVE_BASE,
        name: "debug-rva-above-base",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: DEBUG_DIRECTORY_UNREADABLE,
        name: "debug-directory-unreadable",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: DATA_MAP_SOURCE_REFUSED,
        name: "data-map-source-refused",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: POGO_ABSENT,
        name: "pogo-absent",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: POGO_RANGE_INVALID,
        name: "pogo-range-invalid",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: CRT_TABLE_NOT_FOUND,
        name: "crt-table-not-found",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: CRT_TABLE_BOUNDS_DISAGREE,
        name: "crt-table-bounds-disagree",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: CRT_ENTRY_NOT_FUNCTION,
        name: "crt-entry-not-function",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: CRT_WRAPPER_UNCERTIFIED,
        name: "crt-wrapper-uncertified",
        severities: &[Severity::Degraded, Severity::Note],
    },
    CodeEntry {
        code: INITIALIZER_CLASS_OPEN,
        name: "initializer-class-open",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: INITIALIZER_CLASS_CONTESTED,
        name: "initializer-class-contested",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: ATEXIT_TARGET_NOT_FUNCTION,
        name: "atexit-target-not-function",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: ONEXIT_TABLE_UNDECODABLE,
        name: "onexit-table-undecodable",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: ONEXIT_TABLE_FOREIGN,
        name: "onexit-table-foreign",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: TLS_CALLBACKS_DISAGREE,
        name: "tls-callbacks-disagree",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: DATA_CLAIMS_CONTESTED,
        name: "data-claims-contested",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: STRING_UNTERMINATED,
        name: "string-unterminated",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: DATA_MAP_CEILING,
        name: "data-map-ceiling",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: RELOCATIONS_STRIPPED,
        name: "relocations-stripped",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: DATA_NOT_CAPTURED,
        name: "data-not-captured",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: DUMP_IMAGE_DIFFERS_FROM_FILE,
        name: "dump-image-differs-from-file",
        severities: &[Severity::Degraded, Severity::Note],
    },
    CodeEntry {
        code: PIECES_OVERLAP,
        name: "pieces-overlap",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: PIECE_BEYOND_ADDRESS_WIDTH,
        name: "piece-beyond-address-width",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: PIECE_EMPTY,
        name: "piece-empty",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: PIECE_FILE_MISSING,
        name: "piece-file-missing",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: PIECE_FILE_SHORT,
        name: "piece-file-short",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: PIECE_FILE_HELD_FOR_WRITING,
        name: "piece-file-held-for-writing",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: TOO_MANY_PIECES,
        name: "too-many-pieces",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: SNAPSHOT_REFUSED,
        name: "snapshot-refused",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: SNAPSHOT_FACT_UNSETTLED,
        name: "snapshot-fact-unsettled",
        severities: &[Severity::Degraded, Severity::Note],
    },
    CodeEntry {
        code: STRUCTURE_ON_ABSENT_PAGE,
        name: "structure-on-absent-page",
        severities: &[Severity::Degraded, Severity::Note],
    },
    CodeEntry {
        code: DUMP_FOLDER_REFUSED,
        name: "dump-folder-refused",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: DUMP_FOLDER_KERNEL_CAPTURE,
        name: "dump-folder-kernel-capture",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: DUMP_FOLDER_FILE_UNUSABLE,
        name: "dump-folder-file-unusable",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: DUMP_FOLDER_FILE_LENGTH,
        name: "dump-folder-file-length",
        severities: &[Severity::Degraded, Severity::Note],
    },
    CodeEntry {
        code: DUMP_FOLDER_ENTRY_UNSETTLED,
        name: "dump-folder-entry-unsettled",
        severities: &[Severity::Degraded, Severity::Note],
    },
    CodeEntry {
        code: DUMP_FOLDER_ENTRIES_OVERLAP,
        name: "dump-folder-entries-overlap",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: DUMP_FOLDER_PRODUCER_EDITS,
        name: "dump-folder-producer-edits",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: DUMP_FOLDER_PRODUCER_FINDING,
        name: "dump-folder-producer-finding",
        severities: &[Severity::Note, Severity::Degraded],
    },
    CodeEntry {
        code: DUMP_FOLDER_FIELD_UNKNOWN,
        name: "dump-folder-field-unknown",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: DUMP_FOLDER_FILE_HASH_DIFFERS,
        name: "dump-folder-file-hash-differs",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: RESOURCE_DIRECTORY_PAST_IMAGE,
        name: "resource-directory-past-image",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: RESOURCE_OFFSET_PAST_DIRECTORY,
        name: "resource-offset-past-directory",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: RESOURCE_DIRECTORY_LOOP,
        name: "resource-directory-loop",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: RESOURCE_TREE_TOO_DEEP,
        name: "resource-tree-too-deep",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: RESOURCE_DATA_ENTRY_MISPLACED,
        name: "resource-data-entry-misplaced",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: RESOURCE_ID_TOO_WIDE,
        name: "resource-id-too-wide",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: RESOURCE_LANGUAGE_NAMED,
        name: "resource-language-named",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: RESOURCE_DATA_PAST_IMAGE,
        name: "resource-data-past-image",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: RESOURCE_UNREADABLE,
        name: "resource-unreadable",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: RESOURCE_WALK_CEILING,
        name: "resource-walk-ceiling",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: VERSION_INFO_TRUNCATED,
        name: "version-info-truncated",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: VERSION_INFO_LENGTH_LIES,
        name: "version-info-length-lies",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: VERSION_INFO_KEY,
        name: "version-info-key",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: VERSION_TRANSLATION_ODD_LENGTH,
        name: "version-translation-odd-length",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: RESOURCE_DIRECTORIES_OVERLAP,
        name: "resource-directories-overlap",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: UNWIND_INFO_INDIRECT,
        name: "unwind-info-indirect",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: UNWIND_INFO_ADDRESS_OVERFLOW,
        name: "unwind-info-address-overflow",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: UNWIND_INFO_UNREADABLE,
        name: "unwind-info-unreadable",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: UNWIND_INFO_VERSION,
        name: "unwind-info-version",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: UNWIND_CODES_PAST_COUNT,
        name: "unwind-codes-past-count",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: UNWIND_SPARE_CODE,
        name: "unwind-spare-code",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: UNWIND_UNKNOWN_OP,
        name: "unwind-unknown-op",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: FRAME_FACTS_NO_UNWIND_INFO,
        name: "frame-facts-no-unwind-info",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: FRAME_FACTS_INDIRECT_UNRESOLVED,
        name: "frame-facts-indirect-unresolved",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: FRAME_FACTS_CHAINED_INDIRECT,
        name: "frame-facts-chained-indirect",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: FRAME_FACTS_CHAIN_CYCLE,
        name: "frame-facts-chain-cycle",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: FRAME_FACTS_CHAIN_TOO_DEEP,
        name: "frame-facts-chain-too-deep",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: FRAME_FACTS_EPILOG_IN_VERSION_1,
        name: "frame-facts-epilog-in-version-1",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: FRAME_FACTS_SET_FPREG_WITHOUT_FRAME_REGISTER,
        name: "frame-facts-set-fpreg-without-frame-register",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: FRAME_FACTS_FRAME_REGISTER_NEVER_SET,
        name: "frame-facts-frame-register-never-set",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: FRAME_FACTS_EPILOG_OUTSIDE_FUNCTION,
        name: "frame-facts-epilog-outside-function",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: MAPPED_SECTIONS_HEADERS,
        name: "mapped-sections-headers",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: MAPPED_SECTIONS_TABLE_OUTSIDE_HEADERS,
        name: "mapped-sections-table-outside-headers",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: MAPPED_SECTIONS_UNREADABLE,
        name: "mapped-sections-unreadable",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: FRAME_FACTS_INCONSISTENT,
        name: "frame-facts-inconsistent",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: FRAME_FACTS_MACHINE_FRAME_MISPLACED,
        name: "frame-facts-machine-frame-misplaced",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: FRAME_FACTS_STACK_POINTER_OPERAND,
        name: "frame-facts-stack-pointer-operand",
        severities: &[Severity::Refused],
    },
    CodeEntry {
        code: CRT_HELPER_CANDIDATE_REFUSED,
        name: "crt-helper-candidate-refused",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: CRT_HELPER_NAME_DISAGREES,
        name: "crt-helper-name-disagrees",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: CRT_HELPER_CEILING,
        name: "crt-helper-ceiling",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: CRT_HELPER_CERTIFICATE_BUDGET,
        name: "crt-helper-certificate-budget",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: PROBE_STOPPED_AT_UNMODELLED_IMPORT,
        name: "probe-stopped-at-unmodelled-import",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: PROBE_STEP_LIMIT,
        name: "probe-step-limit",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: PROBE_CONTINUED_UNCHECKED,
        name: "probe-continued-unchecked",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: PROBE_CONTINUE_REFUSED,
        name: "probe-continue-refused",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: PROBE_WRITES_TRUNCATED,
        name: "probe-writes-truncated",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: PROBE_CALLS_TRUNCATED,
        name: "probe-calls-truncated",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: PROBE_CRT_CONTRACT_APPLIED,
        name: "probe-crt-contract-applied",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: PROBE_ENGINE_STOPPED,
        name: "probe-engine-stopped",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: PROBE_WORK_LIMIT,
        name: "probe-work-limit",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: PROBE_ENVIRONMENT_REFUSED,
        name: "probe-environment-refused",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: PROBE_CONTRACT_REFUSED,
        name: "probe-contract-refused",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: PROBE_STOPPED_AT_UNBOUND_SLOT,
        name: "probe-stopped-at-unbound-slot",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: PROBE_MODULE_UNREADABLE,
        name: "probe-module-unreadable",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: PROBE_SHIM_REFUSED,
        name: "probe-shim-refused",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: X86_DISCOVERY_SUMMARY,
        name: "x86-discovery-summary",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: X86_SCOPE_TABLE_READ,
        name: "x86-scope-table-read",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: X86_SCOPE_TABLE_REFUSED,
        name: "x86-scope-table-refused",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: X86_JUMP_TABLE_CEILING,
        name: "x86-jump-table-ceiling",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: X86_PROMOTION_DEMOTED,
        name: "x86-promotion-demoted",
        severities: &[Severity::Note],
    },
    CodeEntry {
        code: X86_PROMOTION_ROUNDS_CEILING,
        name: "x86-promotion-rounds-ceiling",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: X86_DISCOVERY_NO_RELOCATIONS,
        name: "x86-discovery-no-relocations",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: X86_DISPATCH_LABEL_STARTS,
        name: "x86-dispatch-label-starts",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: PDB_NOT_FOUND,
        name: "pdb-not-found",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: PDB_IDENTITY_MISMATCH,
        name: "pdb-identity-mismatch",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: PDB_UNREADABLE,
        name: "pdb-unreadable",
        severities: &[Severity::Degraded],
    },
    CodeEntry {
        code: PDB_COMPRESSED,
        name: "pdb-compressed",
        severities: &[Severity::Degraded],
    },
];

/// The first code of the range reserved for wave 6 task 10.
pub const UNPACK_RANGE_FIRST: &str = "PE2001";

#[cfg(test)]
mod tests {
    use super::*;

    /// The registry is `PE0001..` in strictly increasing order, every code
    /// four digits, no repeat, and every name distinct — the shape
    /// `LoadNote::CODES` has one range up. Gaps are allowed since wave 6
    /// wave B: codes are never renumbered and each task of the wave was
    /// given a range (`PE0020..PE0029` task 5, `PE0030..PE0039` task 3,
    /// `PE0040..` task 6, `PE0050..` task 7, `PE0060..` task 6b, `PE0070..`
    /// task 8, `PE0090..` task 11, `PE0100..` task 12) so that
    /// task 8, `PE0090..` task 11, `PE0110..` task 11b) so that
    /// parallel work does not
    /// collide on "the next free number"; the table lists what is issued.
    #[test]
    fn the_registry_is_ordered_and_distinct() {
        let mut previous = 0u32;
        for entry in REGISTRY {
            let number: u32 = entry
                .code
                .strip_prefix("PE0")
                .and_then(|digits| digits.parse().ok())
                .unwrap_or_else(|| panic!("{} is not a PE0xxx code", entry.code));
            assert_eq!(entry.code, format!("PE{number:04}"), "{}", entry.name);
            assert!(
                number > previous,
                "{} follows PE{previous:04}; the registry is in code order",
                entry.code
            );
            previous = number;
            assert!(!entry.severities.is_empty(), "{}", entry.name);
        }
        assert_eq!(REGISTRY[0].code, "PE0001");
        let mut names: Vec<&str> = REGISTRY.iter().map(|e| e.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), REGISTRY.len());
        // The two other ranges do not collide with this one.
        assert!(LoadNote::CODES.iter().all(|c| c.starts_with("PE1")));
        assert!(UNPACK_RANGE_FIRST.starts_with("PE2"));
    }

    /// The module doc's table and the data agree line for line.
    #[test]
    fn the_module_doc_table_lists_every_registry_code_once() {
        let source = include_str!("diagnostics.rs");
        for entry in REGISTRY {
            let row = format!("//! | `{}` | `{}` |", entry.code, entry.name);
            assert_eq!(
                source.matches(&row).count(),
                1,
                "the doc table must carry `{}` exactly once as `{row}`",
                entry.code
            );
        }
    }

    /// The doc table's severity column says what the registry line says, in
    /// its order (task R38.1: `PE0046`'s row said `Note` while rdex wrote
    /// it `Degraded`, and a consumer reads either).
    #[test]
    fn the_module_doc_table_states_each_codes_registry_severities() {
        let source = include_str!("diagnostics.rs");
        let mut wrong = Vec::new();
        for entry in REGISTRY {
            let row = format!("//! | `{}` | `{}` | ", entry.code, entry.name);
            let Some(at) = source.find(&row) else {
                continue; // the test above names a missing row
            };
            let rest = &source[at + row.len()..];
            let column = rest.split(" | ").next().unwrap_or("");
            let words: Vec<String> = entry
                .severities
                .iter()
                .map(|s| {
                    let w = s.word();
                    w[..1].to_uppercase() + &w[1..]
                })
                .collect();
            if column != words.join(" / ") {
                wrong.push(format!(
                    "{}: the doc row says `{column}`, REGISTRY says `{}`",
                    entry.code,
                    words.join(" / ")
                ));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// Since task R30.2 a payload range's refusal is that entry's
    /// `DebugPayload::NotRead`, while a refusal about the directory itself
    /// still refuses the whole directory: the rows of the codes that can be
    /// either say both, and the ceiling's row says it is one payload's.
    #[test]
    fn the_debug_range_rows_say_a_payload_refusal_is_per_entry() {
        let source = include_str!("diagnostics.rs");
        for code in ["PE0239", "PE0240", "PE0241", "PE0242", "PE0243"] {
            let prefix = format!("//! | `{code}` |");
            let row = source
                .lines()
                .find(|l| l.starts_with(&prefix))
                .unwrap_or_else(|| panic!("no doc row for {code}"));
            assert!(
                row.contains("DebugPayload::NotRead") && row.contains("for that entry alone")
                    || code == "PE0241" && row.contains("always one payload's refusal"),
                "{code}'s row must say a payload's refusal is per entry: {row}"
            );
            if code != "PE0241" {
                assert!(
                    row.contains("refuse the whole directory")
                        || row.contains("refuses the whole directory"),
                    "{code}'s row must say a directory-level refusal still refuses the directory: {row}"
                );
            }
        }
    }

    #[test]
    fn known_code_answers_both_ranges_and_nothing_else() {
        assert_eq!(known_code("PE0002"), Some("PE0002"));
        assert_eq!(known_code("PE1013"), Some("PE1013"));
        assert_eq!(known_code("PE0099"), None);
        assert_eq!(
            known_code("PE0108"),
            None,
            "task 12 issued PE0100..PE0105 and R9 slice T1 PE0106..PE0107, nothing past them"
        );
        assert_eq!(known_code("PE0133"), Some("PE0133"));
        assert_eq!(known_code("PE0134"), Some("PE0134"));
        assert_eq!(known_code("PE0135"), Some("PE0135"));
        assert_eq!(
            known_code("PE0136"),
            None,
            "R25.4 issued PE0135, nothing past it"
        );
        assert_eq!(known_code("PE0140"), Some("PE0140"));
        assert_eq!(known_code("PE0166"), Some("PE0166"));
        assert_eq!(known_code("PE0167"), Some("PE0167"));
        assert_eq!(
            known_code("PE0168"),
            None,
            "K1 issued PE0140..PE0167 (PE0167 in its fix round 2), nothing past it"
        );
        assert_eq!(known_code("PE0170"), Some("PE0170"));
        assert_eq!(known_code("PE0179"), Some("PE0179"));
        assert_eq!(known_code("PE0180"), Some("PE0180"));
        assert_eq!(
            known_code("PE0181"),
            None,
            "PEB-TEB64 issued PE0170..PE0180 (PE0180 in its fix round 1), nothing past it"
        );
        assert_eq!(known_code("PE0190"), Some("PE0190"));
        assert_eq!(known_code("PE0193"), Some("PE0193"));
        assert_eq!(known_code("PE0194"), Some("PE0194"));
        assert_eq!(known_code("PE0195"), Some("PE0195"));
        assert_eq!(known_code("PE0196"), Some("PE0196"));
        assert_eq!(known_code("PE0197"), Some("PE0197"));
        assert_eq!(
            known_code("PE0198"),
            None,
            "K2 issued PE0190..PE0197 (PE0194 in its resource-bound round, PE0195 and PE0196 in stage GREEN part 2, PE0197 in fix round G3), nothing past it"
        );
        assert_eq!(known_code("PE0200"), Some("PE0200"));
        assert_eq!(known_code("PE0212"), Some("PE0212"));
        assert_eq!(
            known_code("PE0213"),
            None,
            "WOW64-CTX issued PE0200..PE0212, nothing past it"
        );
        assert_eq!(known_code("PE0220"), Some("PE0220"));
        assert_eq!(known_code("PE0235"), Some("PE0235"));
        assert_eq!(
            known_code("PE0236"),
            Some("PE0236"),
            "MODSRC issued PE0220..PE0235 (PE0227..PE0229 in its fix round 1, PE0230 in round 2, PE0231 in round 3, PE0232 after its security review, PE0233..PE0235 in round M-FINAL); FACTS20 continues at PE0236"
        );
        assert_eq!(known_code("PE0243"), Some("PE0243"));
        assert_eq!(
            known_code("PE0244"),
            Some("PE0244"),
            "FACTS20 issued PE0236..PE0243, one per PeDebugError variant; K3 continues at PE0244"
        );
        for issued in ["PE0244", "PE0245", "PE0246", "PE0257", "PE0259", "PE0260"] {
            assert_eq!(known_code(issued), Some(issued), "K3b issued {issued}");
        }
        for issued in ["PE0247", "PE0248", "PE0249", "PE0256"] {
            assert_eq!(known_code(issued), Some(issued), "K3c issued {issued}");
        }
        assert_eq!(known_code("PE0258"), Some("PE0258"), "K3f issued PE0258");
        assert_eq!(known_code("PE0250"), Some("PE0250"), "K3d issued PE0250");
        for issued in ["PE0251", "PE0252", "PE0253"] {
            assert_eq!(known_code(issued), Some(issued), "K3e issued {issued}");
        }
        for issued in ["PE0254", "PE0255", "PE0261"] {
            assert_eq!(known_code(issued), Some(issued), "K3g issued {issued}");
        }
        assert_eq!(known_code("PE0262"), Some("PE0262"), "K3h-g issued PE0262");
        assert_eq!(
            known_code("PE0263"),
            None,
            "K3 issued PE0244..PE0262; PE0263..PE0269 are reserved for its fix rounds"
        );
        assert_eq!(
            known_code("PE0219"),
            None,
            "MODSRC's block starts at PE0220; PE0190..PE0197 (K2) and PE0200..PE0212 (WOW64-CTX) belong to other strands and PE0213..PE0219 are unissued"
        );
        assert_eq!(known_code("PE0290"), Some("PE0290"));
        assert_eq!(known_code("PE0303"), Some("PE0303"));
        assert_eq!(known_code("PE0304"), Some("PE0304"));
        assert_eq!(
            known_code("PE0305"),
            None,
            "R40 issued PE0290..PE0304, one per PeResourceError variant, nothing past it"
        );
        assert_eq!(known_code("PE2001"), None, "reserved, not yet issued");
    }

    #[test]
    fn a_load_note_folds_into_a_note_with_its_code_and_without_a_doubled_prefix() {
        let note = LoadNote::RelocationsNotWalked {
            reason: "the image is mapped at its preferred base",
        };
        let text = note.to_string();
        let refusal = Refusal::from(note);
        assert_eq!(refusal.severity, Severity::Note);
        assert_eq!(refusal.code, "PE1003");
        assert_eq!(refusal.subject, "relocations");
        assert_eq!(
            refusal.to_string(),
            text,
            "the fold prints the note's own line"
        );
        assert!(!refusal.message.starts_with("PE1003"));
    }

    #[test]
    fn diagnostics_display_is_one_line_per_entry_severity_first() {
        let mut diagnostics = Diagnostics::new();
        diagnostics.push(Refusal::degraded(
            "directory 12 (IAT)",
            "directory 12 (IAT) at 0x9000+0x40 lies past SizeOfImage 0x6000",
            DIRECTORY_PAST_IMAGE,
        ));
        diagnostics.push(Refusal::from(LoadNote::ExportNameRvaZero));
        assert_eq!(
            diagnostics.to_string(),
            "degraded PE0002: directory 12 (IAT) at 0x9000+0x40 lies past SizeOfImage 0x6000\nnote PE1005: the export directory's Name is 0: a DLL that names itself nothing, which the loader never reads"
        );
        assert_eq!(diagnostics.degraded().len(), 1);
        assert_eq!(diagnostics.notes().len(), 1);
        assert!(diagnostics.refused().is_empty());
        assert_eq!(diagnostics.by_code("PE1005").len(), 1);
        assert_eq!(diagnostics.worst(), Some(Severity::Degraded));
        assert!(Severity::Refused > Severity::Degraded && Severity::Degraded > Severity::Note);
    }
}
