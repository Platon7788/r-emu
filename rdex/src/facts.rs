//! The versioned facade VectRE imports: one module, one number, one record.
//!
//! VectRE request R11 (`docs/handoff/2026-09-23-remu64-requests.md` in the
//! VectRE repository, task R11 here). Before this module `vect-image` named
//! eleven rdex modules and the crate root directly and `vect-ui` two more
//! paths, so a change that touched what VectRE relies on could land anywhere
//! in rdex. This module is the one place it now shows up: **import from
//! `rdex::facts`**, and pin [`FACTS_VERSION`], which moves on every change to
//! what this module holds and on every declared break.
//!
//! # What it is, and what it is not
//!
//! * **Re-exports only.** Every item below is a `pub use` of the item that
//!   defines the behaviour, from the module that defines it. Nothing here is a
//!   wrapper, an alias or a second signature, so the facade cannot drift from
//!   the modules: it *is* them, and a path that stops resolving is a compile
//!   error in this file. The one item defined here is [`FACTS_VERSION`].
//! * **Additive to the old paths.** `rdex::pe_image::PeImage`,
//!   `rdex::Frame` and the rest keep working; VectRE moves its imports at its
//!   own pace.
//! * **What is in it:** every item VectRE's sources name from rdex (pinned in
//!   `rdex/tests/vectre_imports.recorded` with the date and commit it was
//!   taken from); the readers VectRE asked for on 2026-09-23 and that landed
//!   since (R2's imports out of memory with their notes and typed errors, R4's
//!   [`CapturedRegion`] and [`ProtectionSource`], R1's [`ParsedImage`] and the
//!   three seed and pointer-table readers over it, since version 4); the typed-error doors of
//!   the readers VectRE already calls (a typed refusal instead of
//!   `anyhow::Error::downcast_ref`, VectRE's IMG-6); and the rdex types one
//!   field or one signature away from those, which VectRE's code handles
//!   without naming ([`ModuleInfo`] out of `list_modules`, [`ModuleHit`] and
//!   [`WalkStop`] inside a [`Frame`], [`Refusal`] inside [`Diagnostics`],
//!   [`PtrTable`] out of [`pointer_tables_with_diagnostics`], …). Stated
//!   exactly, and checked by hand on 2026-09-24: **the free functions here,
//!   and the [`ProcessTrait`] methods VectRE calls (`list_modules`,
//!   `create_memory`, `get_architecture`, `captured_ranges`, `handles`),
//!   name no type outside this module** other than `std`'s and `anyhow`'s —
//!   which is why [`TypeInfo`] (the optional argument of
//!   [`pointer_tables_with_diagnostics`]) is here, and why three items are
//!   remu64's rather than rdex's, [`MemoryTrait`], [`Permission`] and
//!   (since version 7) [`MemoryRegionRef`], what `MemoryTrait::find_region`
//!   answers.
//!   [`ThreadContext`] and [`DynamicFunctionTable`] are here as dump facts
//!   (a thread's registers, a dump's runtime function tables), which is
//!   what the facade is for. The inherent methods of the types here
//!   (`PeImage`'s, `MinidumpLoader`'s) and the other `ProcessTrait` methods
//!   are not covered by that sentence.
//! * **Since version 2 (R7):** the function map as an analysis input —
//!   [`FunctionMap`] with its content [`FunctionMapFingerprint`], the answer
//!   of its `lookup` ([`Hit`]), and the vocabulary its facts are written in:
//!   [`Function`], [`Candidate`], [`DataSymbol`], [`DataKind`], [`Evidence`],
//!   [`Name`], [`HeaderName`], [`NameSource`], [`FunctionCode`], and [`Token`]
//!   (inside [`Evidence::MethodDef`]). A consumer can neither build nor
//!   exhaustively match any of them: every enum here and every struct with
//!   public fields is `#[non_exhaustive]` ([`Hit`] since version 3, a
//!   declared break); [`FunctionMap`] and [`FunctionMapFingerprint`] have only
//!   private fields; [`Token`] is the exception, a `pub u32` newtype, because
//!   an ECMA-335 token is a `u32` by definition. `FunctionMap`'s `==` means
//!   "the same facts", diagnostics excluded — see its doc.
//! * **Since version 7 (task FACADE2, the owner-relayed request of
//!   2026-09-24):** what VectRE still reached past the facade for. A
//!   [`PeImage`]'s sections ([`MappedSection`], out of `PeImage::sections`)
//!   and the image as read-only guest memory ([`ImageMemory`], out of
//!   `PeImage::as_memory`); [`MemoryRegionRef`]; and the imports rebuilt out
//!   of a dump by address — [`rebuild_imports_from_memory`] and its typed
//!   and diagnostics doors, [`rebuild_delay_imports_from_memory`],
//!   [`find_iat_candidates`] — with what their signatures name
//!   ([`ExportsOf`], [`RebuiltImports`], [`UnresolvedSlot`],
//!   [`PeImportsRebuildError`]) and the reader of the range the rebuild takes
//!   ([`iat_range_from_memory`]). [`MappedSection`] is `#[non_exhaustive]`
//!   since version 8 (a declared break: only the loader builds one);
//!   [`ImageMemory`] has a private field; [`RebuiltImports`],
//!   [`UnresolvedSlot`] and [`PeImportsRebuildError`] were `#[non_exhaustive]`
//!   already — which, on an error enum here, admits new variants, not new
//!   fields in a variant, and does not stop code outside rdex building a
//!   variant. [`MemoryRegionRef`] is built by every `MemoryTrait`
//!   implementor, so it stays a plain struct of public fields.
//! * **Since version 9 (R8, cancellation):** the cancellation vocabulary —
//!   [`CancelProbe`] (an owned `Arc<dyn Fn() -> bool + Send + Sync>`), the
//!   one-line adapter [`probe_from_flag`] for an `Arc<AtomicBool>` token, the
//!   typed refusal [`Cancelled`] and [`is_cancelled`] for an `anyhow` door's
//!   error — and the options the long doors take: [`FunctionMapOptions`]
//!   (the `_with` builders of [`FunctionMap`]), [`PointerTableOptions`]
//!   ([`pointer_tables_from_parsed_with`], which names [`SymbolLookup`]) and
//!   [`ReadOptions`] ([`scope_seeds_from_parsed_with`],
//!   [`cxx_seeds_from_parsed_with`], [`find_iat_candidates_with`], and the
//!   inherent `PeImage::from_mapped_memory_with` and
//!   `MinidumpLoader::hidden_modules_with`). Every options type has private
//!   fields and builder methods only; [`Cancelled`] is `#[non_exhaustive]`.
//! * **Since version 10 (task FACADE3, VectRE requests R14.5, R15, R17,
//!   R18):** what VectRE still reached past the facade for, or held a copy
//!   of. The demangler, [`any`] with its answer [`Demangled`], the
//!   [`Flavor`] that answer names and its refusal [`DemangleError`] (R18);
//!   the base-relocation walk over any bytes, [`relocation_blocks_of`] with
//!   [`RelocationSource`] (a dump module's directory read out of captured
//!   pages is one: see the trait), its [`RelocationBlock`], the
//!   [`LoadNote`] it names what it accepted with (and the [`ExportTable`]
//!   one of its variants names), the six `IMAGE_REL_BASED_*` constants, and
//!   the typed door [`relocation_blocks_of_typed`], whose refusal
//!   [`RelocationWalkError`] carries the blocks walked before it with a
//!   typed [`RelocationRefusal`] (R17.1, fix round 1: a broken chain's
//!   blocks in front of the break are kept); type recovery without the function
//!   map, [`recover_types_typed`], [`recover_types_from_memory_typed`] and
//!   their `_with` doors, with [`RecoverOptions`] and [`PeRttiError`]
//!   (R17.2); [`pdata_start`] and its answer [`PdataStart`], the map's own
//!   rule for where a `.pdata` primary's code begins, made public as a pure
//!   function, with [`MAX_PDATA_FILLER_RUN`], the ceiling its window is
//!   sized by (R15); and [`ImageSource`], what `PeImage::source` answers
//!   (R14.5). [`Demangled`] is `#[non_exhaustive]` since version 11 (a
//!   declared break: only the demangler builds one); [`Flavor`], [`DemangleError`], [`LoadNote`], [`PeRttiError`],
//!   [`PdataStart`], [`ImageSource`], [`RelocationWalkError`] and
//!   [`RelocationRefusal`] are `#[non_exhaustive]`; [`ExportTable`] stays
//!   exhaustive, because the export directory has exactly three tables;
//!   [`RecoverOptions`] has a private field; [`RelocationBlock`] stays a
//!   plain struct of public fields, because it is also the input of
//!   `pe_relocations::apply_relocations`, which callers build by hand; and
//!   [`RelocationSource`] stays an open trait, because implementing it is
//!   how a caller hands the walk its bytes.
//! * **Since version 13 (task DEMANGLE-SIG, VectRE's stage CS):** the
//!   structure of a demangled MSVC name beside its text,
//!   [`msvc_structured`] and its answer [`MsvcStructured`]: a
//!   [`MsvcSymbol`] ([`MsvcFunction`] with its [`FunctionClass`],
//!   [`Member`], [`MemberKind`], [`Access`], [`Thunk`] and [`FunctionType`]
//!   with its [`CallingConvention`] and [`RefQualifier`]; [`MsvcVariable`]
//!   with its [`StorageClass`]), the type tree ([`MsvcType`], [`Builtin`],
//!   [`ClassKind`], [`Qualifiers`], [`PointerType`], [`PointerKind`],
//!   [`ArrayType`]), names ([`MsvcName`], [`NameComponent`],
//!   [`TemplateArgument`], [`SymbolArgumentKind`], [`Operator`]), and the
//!   named refusal ([`StructureRefusal`], [`SymbolKind`], [`Construct`],
//!   [`LimitKind`]), and [`KEY_VERSION`], the version of the canonical key
//!   `MsvcFunction::key_bytes` answers.
//!   Every type is `#[non_exhaustive]`; none names a type of the demangler
//!   crate.
//! * **Since version 14 (task R25, VectRE request R25):** the export walk's
//!   notes — [`read_pe_exports_with_notes`] and its typed door, the same two
//!   over a module mapped in a dump, and [`read_pe_exports_with_diagnostics`]
//!   — so every [`LoadNote`] the walk takes (`PE1004`…`PE1014` and, since R25.4, `PE1016`, each
//!   [`LoadNote::code`]) and every `PE0016` read from a zeroed tail reaches a
//!   consumer that imports from here (R25.2: `PE1014` could not). And a
//!   declared break: [`PeExport`] carries every name of its slot — `name`
//!   is the first in name-table order (it was the last), `aliases` the rest,
//!   `names()` all of them — and is `#[non_exhaustive]` (R25.3).
//! * **Since version 15 (task R27, VectRE requests R27 and, in part, R24):**
//!   a dump module's image from disk and the answer of the search for it —
//!   [`DumpWithDiskImages`] (what `MinidumpLoader::memory_with_disk_images`
//!   answers), which searches each module once and keeps a typed
//!   [`DiskImageOutcome`] per module (`disk_image_outcome`), with what that
//!   answer names ([`DiskImageRefusal`], [`IdentityCheck`],
//!   [`RecordedPathShape`]), and [`DiskImageOptions`], the options of
//!   `MinidumpLoader::module_image_from_disk_with`, whose `Default` is the
//!   view's search; and [`MinidumpMemory`], the dump's own view that
//!   `DumpWithDiskImages::dump` answers. The three enums and the refusal
//!   are `#[non_exhaustive]`; [`DumpWithDiskImages`] and [`MinidumpMemory`]
//!   have private fields; [`DiskImageOptions`] has private fields and
//!   builder methods only — a declared break (its fields were `pub` before
//!   it entered the facade), which is why version 15 is `breaking:`.
//! * **Since version 16 (task P4, the virtual-call query VectRE signed off
//!   on 2026-09-29):** the query and its answer — [`VirtualCallIndex`]
//!   with its [`VirtualCallIndexBuilder`] and [`SlotCode`], the question
//!   ([`VirtualCallQuery`], [`Receiver`], [`SlotRef`]), the answer
//!   ([`VirtualCallAnswer`], [`VirtualTarget`], [`VirtualSlotKind`],
//!   [`Completeness`], [`OpenReason`], [`XfgNarrowing`]), the class key
//!   ([`ClassKey`], [`PersistableClassKey`] and its [`ClassKeyRefusal`],
//!   [`CLASS_KEY_VERSION`]) — the evidence vocabulary every class-recovery
//!   phase shares ([`Tier`], [`ObservedEvidence`], [`ProofStep`]), and the
//!   two ids an answer names, [`ClassId`] and [`VTableId`] (`pub u32`
//!   newtypes, like [`Token`]: an index into one [`TypeInfo`]). Every enum
//!   and every struct with public fields is `#[non_exhaustive]`; the index,
//!   its builder and [`SlotCode`] have private fields.
//! * **Since version 17 (task K1, the heaps of a dump, the program-model
//!   kit's first piece):** [`walk_dump_heaps`], its options
//!   ([`HeapWalkOptions`], [`HeapWalkLimits`]) and its answer — every heap
//!   ([`Heap`], [`HeapKind`], [`HeapWidth`], [`FrontEnd`], [`Discovery`],
//!   [`LayoutFamily`], [`HeapSegment`]), every block ([`HeapBlock`],
//!   [`BlockState`], [`InternalKind`], [`BlockOrigin`], [`BlockProof`]), the
//!   debug CRT's refinement ([`CrtDebugBlock`], [`CrtBlockUse`]), what is not
//!   a block and why ([`HeapGap`], [`HeapGapKind`]), and what could not be
//!   walked ([`HeapRefusal`], [`HeapRefusalReason`] with its registry code,
//!   [`HeapLimit`]), all in [`DumpHeaps`] with its lookups ([`HeapPlace`]).
//!   Every enum and every struct with public fields is `#[non_exhaustive]`;
//!   [`DumpHeaps`] keeps its indexes private, and the options and limits
//!   their fields.
//! * **Since version 18 (task PEB-TEB64, the defect K1's pilot found):**
//!   the PEB of each world of a dump, what
//!   `MinidumpLoader::process_environment_blocks` answers —
//!   [`ProcessEnvironmentBlocks`] (the 32-bit and the 64-bit world, each a
//!   [`ProvenPeb`] or a [`TebRefusal`]), the [`ProvenTeb`] each PEB was read
//!   out of with its [`TebProof`] (a self-pointer check, on the listed TEB or
//!   on its WOW64 sibling), [`TebWidth`], and [`WOW64_TEB_DISTANCE`].
//!   `MinidumpLoader::peb_address` and `get_teb_address` keep their
//!   signatures and answer the presented world's proven PEB and TEB; their
//!   errors downcast to [`TebRefusal`], whose `code()` is one of
//!   `PE0170`..`PE0179`. `MinidumpLoader::thread_teb` / `main_thread_teb`
//!   and `ProcessTrait::teb_proof` answer a [`ProvenTeb`] with its tier; the
//!   lowest, `TebProof::Unverified` (no TEB page captured, the thread
//!   list's address by convention), is noted `PE0180` at every use (task
//!   PEB-TEB64 fix round 1, still before version 18 is published).
//!   [`TebProof`], [`ProvenTeb`],
//!   [`ProvenPeb`], [`TebRefusal`] and [`ProcessEnvironmentBlocks`] are
//!   `#[non_exhaustive]`; [`TebWidth`] stays exhaustive, because Windows has
//!   exactly two x86 worlds.
//! * **Since version 19 (task K2):** the object census of a dump.
//!   [`census_of_dump`] is the door: a [`crate::MinidumpLoader`] and its
//!   heap walk in, under [`CensusOptions`] (a cancel probe), a [`Census`]
//!   out — [`ReportedObject`]s with state, tier, location and proofs, and
//!   the refusals `PE0190`..`PE0197`. [`census`] is the same rule over
//!   inputs a caller gathered ([`CensusInput`]: captured ranges, the heap
//!   walk, the [`Prepared`] catalog, each thread's [`ThreadRoots`] per
//!   world, and the memory code is read from). [`prepare`] builds the
//!   catalog from each module's [`ImageTypes`] ([`TypeInfo`] and its
//!   [`FunctionSpan`]s, [`function_spans`] of a [`FunctionMap`]);
//!   [`heads_of`] is its heads from one [`TypeInfo`]; [`VftableHead`],
//!   [`VptrStore`] and [`ImageSpan`] are its parts; [`write_facts`] is the
//!   `census` / `cobject` / `vword` / `crefusal` lines.
//!   [`MAX_CANDIDATE_WORDS`] is the ceiling. A [`ReportedObject`]'s words are
//!   typed: [`ObjectState`], [`ObjectTier`], [`ObjectLocation`],
//!   [`ClassExactness`] and [`ObjectProof`], with [`CensusStatus`] on the
//!   [`Census`]; each has a `name()`, and [`write_facts`] is their string
//!   projection, so the corpus format is unchanged (stage GREEN part 2).
//!   [`ObjectTier`] is the method's three tiers and not
//!   [`Tier`]: that one carries an
//!   [`ObservedEvidence`] inside `Observed`
//!   and has an `Inferred` tier the census never uses, while a census
//!   object's `observed` names no witness. [`ThreadRoots`]`::no_context` holds
//!   the [`Wow64ContextRefusal`] itself. Every struct and every enum is
//!   `#[non_exhaustive]`. No program-owned object table is read.
//!   Also in version 19 (task WOW64-CTX, folded in before it is published):
//!   a thread's register file at a width, what
//!   [`MinidumpLoader::thread_context_of_width`](crate::MinidumpLoader::thread_context_of_width)
//!   answers — [`ContextOfWidth`] (the [`ThreadContext`] and its
//!   [`ContextSource`]: the dump's own record, the WOW64 CPU area named by a
//!   proven TEB64's `TlsSlots[1]`, or a compatibility-mode frame's low
//!   halves) or a [`Wow64ContextRefusal`] whose `code()` is one of
//!   `PE0200`..`PE0212`. All three are `#[non_exhaustive]`. The census asks
//!   it for each world's stack pointer, and a world it refuses carries the
//!   refusal itself as [`ThreadRoots`]`::no_context`, whose sentence leads the
//!   `PE0191` message.
//!   Also in version 19 (task MODSRC, folded in before it is published): the
//!   authoritative module set of a dump, what
//!   [`MinidumpLoader::module_set`](crate::MinidumpLoader::module_set) and
//!   `module_set_with` answer — a [`ModuleSet`] of [`SetModule`]s, each with
//!   its [`ModuleProvenance`] (the module list, `PEB.Ldr`, a `MEM_IMAGE`
//!   allocation, the header sweep, or a header inside another image's claim,
//!   with its [`HeaderLayout`]), its [`ModuleExtent`] (and [`TypedRun`]), its
//!   [`ModuleName`] and where it came from ([`ModuleNameSource`]), and how
//!   much of it the dump holds ([`ModuleCapture`]), plus the set's diagnostics
//!   `PE0220`..`PE0235`; the two limits on the names it reads,
//!   [`MAX_MODULE_SET_NAME`] and [`MAX_MODULE_SET_NAMES_PER_BASE`]. Every
//!   struct and enum is `#[non_exhaustive]`. `hidden_modules` and its two
//!   lenient doors keep their signatures and share the set's judgement of a
//!   header: the strict door now also refuses on `PE0226`, `PE0230`, `PE0231`
//!   and `PE0234`, and the lenient doors return `PE0225`, `PE0226`, `PE0230`,
//!   `PE0232` and `PE0234` among their diagnostics. [`census_of_dump`] takes
//!   its modules from the set, with the set's diagnostics among its refusals.
//! * **Since version 20 (VectRE request R30, task FACTS20):** the debug
//!   directory of an image or of a module mapped in a dump —
//!   [`read_pe_debug_directory`] and [`read_pe_debug_directory_from_memory`],
//!   every [`DebugEntry`] with its [`DebugPayload`] decoded by type, the
//!   `RSDS` record among them as a [`PdbInfo`] (the GUID and age a sidecar
//!   PDB is matched by) (R30.1). [`DebugPayload`] is `#[non_exhaustive]`;
//!   [`DebugEntry`] and [`PdbInfo`] stay plain structs of public fields, as
//!   they were before they entered the facade. Their refusal is typed and
//!   coded (R30-CODES): [`PeDebugError`], one variant per refusal, whose
//!   `code()` is one of `PE0236`..`PE0243`, naming the bytes it is about
//!   with a [`DebugRange`]; [`read_pe_debug_directory_typed`] and
//!   [`read_pe_debug_directory_from_memory_typed`] answer it, and the two
//!   `anyhow` doors' errors downcast to it. Both enums are
//!   `#[non_exhaustive]`. And the census answers an address:
//!   `Census::object_at(addr)`, a binary search over a sorted index built
//!   with the census, names the innermost [`ReportedObject`] whose extent
//!   `[start, end)` holds it; a [`ReportedObject`] gains `end` and
//!   `extent`, an [`ObjectExtent`] (its heap block's end, or one past its
//!   last vptr word). [`Census`] is `Send + Sync`, pinned at compile time
//!   by `rdex/tests/census_send_sync_test.rs`.
//! * **Since version 21 (task K3b, plan K3, the facade VectRE signed off on
//!   2026-10-09; published 2026-10-11 by task K3i after task K3h's floors
//!   and a green gate):** the data map of a module — the three doors
//!   [`data_map`] (an image), [`data_map_of_dump_module`] (a module of a
//!   dump) and [`data_map_of_memory`] (an image mapped in any memory), their
//!   [`DataMapInputs`] and [`DataMapOptions`] (private fields, builders), and
//!   the answer, a [`DataMap`] (private fields; `Send + Sync`, pinned by
//!   `rdex/tests/data_map_test.rs`) of [`DataItem`]s — sorted, disjoint,
//!   children inside their parents — with [`DataMap::item_at`] (the path to
//!   the innermost item) and [`DataMap::innermost_at`], each item's
//!   [`ItemKind`] ([`ClassRef`], [`RttiKind`] since version 22, [`PointerTableShape`],
//!   [`CrtTableKind`], [`StringEncoding`], [`PointerTarget`], [`GlobalType`],
//!   [`HeaderGlobal`], [`HeaderStructure`], [`Width`]), [`ItemExtent`],
//!   [`ItemName`], [`ContestedClaim`] and [`ValueOrigin`]; the CRT tables
//!   ([`CrtTables`], [`CrtTable`], [`CrtEntry`], [`CrtSearch`],
//!   [`GlobalConstruction`]), the `atexit` registrations
//!   ([`AtexitRegistration`], [`AtexitSource`]), the status
//!   ([`DataMapStatus`], [`PartialReason`]), and the two ceilings
//!   [`MAX_DATA_CLAIMS_PER_IMAGE`] and [`MAX_DATA_ITEMS_PER_IMAGE`]. Codes
//!   `PE0244`..`PE0249`, `PE0256`, `PE0257`, `PE0259` and `PE0260`. Every
//!   enum and every struct with public fields is `#[non_exhaustive]`. Task
//!   K3f adds the widths from the code's accesses ([`Width::Accessed`] with
//!   its access count), the referenced strings, the relocated pointers read
//!   from the relocation table itself, the ceilings
//!   [`MAX_DATA_REFERENCED_ADDRESSES`], [`MAX_DATA_STRING_BYTES`] and
//!   [`MAX_DATA_STRING_SCAN_BYTES`], and `PE0258`. Task K3d adds the
//!   emulation certificate: a static CRT's `_initterm` and `_initterm_e`,
//!   its `__dyn_tls_init` and its `atexit` wrapper, run in a sandbox and
//!   listed in [`CrtTables::wrappers`] as [`CrtWrapper`]s with their
//!   [`CrtWrapperRole`]; the `crt.emulation-certificate` proof step;
//!   `PE0250`; and the switch [`DataMapOptions::emulation_certificates`].
//!   Task K3e adds a global's class from its initializer's final vptr store
//!   ([`GlobalType::Class`], [`GlobalType::ClassArray`] through the
//!   certified vector constructor iterator,
//!   [`CrtWrapperRole::VectorConstructorIterator`]), the static `atexit`
//!   registrations, `PE0251`..`PE0253`, and the ceilings
//!   [`MAX_DATA_INITIALIZERS`], [`MAX_INITIALIZER_BYTES`],
//!   [`MAX_INITIALIZER_FLOW_STEPS`], [`MAX_DATA_GLOBALS_WORK`],
//!   [`MAX_GLOBAL_EXTENT_BYTES`] and [`MAX_VECTOR_ITERATOR_CERTIFICATES`].
//!   Task K3e-R1: a vtable item starts at its RTTI meta word, its first
//!   child, and [`DataItem::address_point`] gives the address point. Task
//!   K3g fills the dump door: each item's [`ValueOrigin`] against the
//!   module's file and its current value ([`DataItem::current`], a
//!   [`DumpValue`] whose pointer carries an [`ObjectEdge`] into the census),
//!   the census join (a class global `Observed`, or contested with
//!   `PE0252`), a DLL's onexit table decoded
//!   ([`AtexitSource::DumpTable`]), [`DataMapOptions::dump_identity`],
//!   `PE0254`, `PE0255`, `PE0261`, and the ceilings
//!   [`MAX_DATA_DUMP_COMPARE_BYTES`], [`MAX_DATA_ITEM_VALUE_BYTES`],
//!   [`MAX_DATA_CENSUS_JOIN_OBJECTS`] and [`MAX_ONEXIT_ENTRIES`].
//!   Task R30.2 (VectRE request R30.2, no item of its own) splits the
//!   debug directory's refusals by level: a fault of the directory or of
//!   an entry's own 28 bytes (`PE0236`..`PE0238`, and `PE0239`, `PE0240`,
//!   `PE0242`, `PE0243` about [`DebugRange::Directory`] or
//!   [`DebugRange::Entry`]) still refuses the whole directory, while a
//!   payload's (`PE0239`..`PE0243` about [`DebugRange::Payload`]) is that
//!   entry's [`DebugPayload::NotRead`], carrying the same [`PeDebugError`],
//!   beside every other entry with its header fields; a payload only in
//!   the file (`AddressOfRawData` zero, `SizeOfData` not) is
//!   [`DebugPayload::FileOnly`], read by neither door. `PeSymbolizer`
//!   reads the public reader and names the refusal that denies it the
//!   `RSDS` record (`PeSymbolizer::debug_directory_refusal`).
//!   Task K3h
//!   re-exports every other ceiling the data map runs under, so each is a
//!   constant of `rdex::limits` the facade names: the arbiter's
//!   ([`MAX_DATA_NESTING_DEPTH`], [`MAX_DATA_CONTESTED_PER_ITEM`],
//!   [`MAX_DATA_CONTESTED_PER_IMAGE`], [`MAX_DATA_PROOFS_PER_ITEM`],
//!   [`MAX_DATA_DIAGNOSTICS_PER_IMAGE`], [`MAX_DATA_ARBITER_STEPS`]), the
//!   CRT search's ([`MAX_CRT_CONSUMER_CALLS`], [`MAX_CRT_TABLE_SLOTS`],
//!   [`MAX_CRT_SHAPE_WORDS_PER_IMAGE`], [`MAX_CRT_CERTIFICATES`]) and the
//!   emulation certificate's ([`MAX_CERTIFICATE_STEPS`],
//!   [`MAX_CERTIFICATE_PAGES`], [`MAX_CERTIFICATE_SENTINELS`]).
//!   Task K3h-g adds [`MAX_DATA_PROOFS_PER_RULE`]: an item keeps at most
//!   that many proofs of one rule and counts the rest per rule id
//!   (`DataItem::repeated_proofs`).
//! * **Since version 22 (task R38.4, VectRE request R38.4 widened by the
//!   owner's ruling of 2026-10-16; not yet published):** type recovery's
//!   whole vocabulary, the types [`TypeInfo`]'s fields are written in —
//!   [`Class`] with [`TypeDescriptorId`], [`BaseRef`], [`BaseOffset`],
//!   [`HierarchyStatus`], [`RttiObject`] and [`RttiKind`]; [`VTable`] with
//!   [`VTableKind`], [`VTableHeader`] ([`MsvcHeader`], [`ItaniumHeader`],
//!   [`RustHeader`]), [`Slot`], [`SlotKind`], [`SymbolSource`] and
//!   [`VTableEnd`]; [`RttilessVTable`] with [`VptrWrite`]; [`TypeDescriptor`]
//!   with [`TypeKind`]; [`Vtt`]; [`Abi`]; and [`ClassHierarchy`] with its
//!   path search's refusal [`PathSearchTruncated`] and [`PathSearchCap`].
//!   Every enum and every struct with public fields among them is
//!   `#[non_exhaustive]`, and so is **every variant that carries fields**,
//!   except [`VTableHeader`]'s three tuple variants, whose payloads are
//!   `#[non_exhaustive]` structs that can grow without a break; by the same
//!   break, so is every field-carrying variant of [`PeRttiError`] (in the
//!   facade since version 10)
//!   (task R38 fix round 1, review I3: the enum-level attribute alone lets a
//!   consumer build `BaseOffset::Fixed(0)` or match `VTableEnd::NotCode { at,
//!   value }` without `..`, so a field added to a variant would break it);
//!   [`ClassHierarchy`] has private fields only; and [`TypeDescriptorId`] is
//!   a `pub u32` index newtype, as [`ClassId`] and [`VTableId`] are (version
//!   16). The same version's declared break (fix round 1, the controller's
//!   M1 ruling): `data_map::RttiObject`, nine kinds that were `RttiKind`'s
//!   nine under another name, mapped by hand, is gone; [`ItemKind::Rtti`]
//!   carries an [`RttiKind`], and `rdex::facts::RttiObject` is type
//!   recovery's struct. [`TableEnd`], the third type VectRE named, has been
//!   here since version 1.
//! * **Since version 26 (task R40, VectRE request R40, the first slice of
//!   R31; written as 26 after R39's 25):** an image's language, as its
//!   resources state it — [`resource_facts`] (a [`PeImage`]) and
//!   [`resource_facts_from`] (any bytes, through a read closure: the seam
//!   R31's bounded file reader will feed), answering [`ResourceFacts`]: the
//!   `LANGID`s at the tree's third level with their leaves, per language
//!   and per type ([`LanguageCount`], [`TypeCount`], [`ResourceId`]), and
//!   the `VS_VERSIONINFO` the loader would read ([`VersionInfoState`]:
//!   absent, read, or refused — never conflated) with its `Translation`
//!   pairs ([`VersionInfo`], [`Translations`], [`Translation`]). Every
//!   refusal is a [`PeResourceError`] whose `code()` is one of
//!   `PE0290`..`PE0304`, naming the bytes with a [`ResourcePart`] or the
//!   ceiling with a [`ResourceCeiling`]; the walk's two ceilings are
//!   [`MAX_RESOURCE_ENTRIES`] and [`MAX_RESOURCE_NAME_UNITS`]. Every enum
//!   and every struct with public fields is `#[non_exhaustive]`, and so is
//!   every variant that carries fields except [`VersionInfoState`]'s two
//!   tuple variants, whose payloads are `#[non_exhaustive]`;
//!   [`ResourceId`] stays exhaustive, because a resource type or name is
//!   an integer or a string and nothing else (and it was public, at
//!   `rdex::ResourceId`, before it entered the facade).
//! * **Since version 27 (task FACADE4, VectRE requests R19′, R20 and the R8
//!   repeat; written as 26 on its branch and renumbered 27 when it was
//!   rebased onto R40's 26):** a function's frame from its `UNWIND_INFO` through one door,
//!   [`frame_facts`] (and [`frame_facts_resolving`], which also asks a
//!   handler-name resolver), its answer [`FrameFacts`] — the chain folded
//!   ([`ChainLink`]), every save with its slot ([`SavedRegister`],
//!   [`SaveHow`]), the frame register ([`FrameRegister`]), a machine frame
//!   ([`MachineFrame`]), the version-2 epilogues ([`Epilogs`]) and the
//!   primary's handler with its [`HandlerKind`] ([`Handler`]) — and its coded
//!   refusal [`FrameFactsError`]; beside the door, the readers it is made
//!   of, so a consumer can render `UNWIND_INFO` without a decoder of its own
//!   (R19′'s alternative): [`read_unwind_info`], its typed door
//!   [`read_unwind_info_typed`] with [`UnwindInfoError`] and
//!   [`UnwindInfoPart`] (`PE0310`..`PE0316`), [`UnwindInfo`],
//!   [`UnwindCode`], the three `UNW_FLAG_*` constants and
//!   [`RUNTIME_FUNCTION_INDIRECT`], [`identify_handler_by_code`],
//!   [`resolve_handler_kind`], [`MAX_CHAIN_DEPTH`], and the unwinder
//!   [`virtual_unwind`] with what its signature names ([`HandlerType`],
//!   [`Unwound`], [`ContextPointers`]) and [`epilogue_at`] with its answer
//!   ([`Epilogue`], [`StackAdjust`], [`Terminator`]). A mapped module's
//!   section table read out of its headers alone, [`mapped_sections`], and
//!   its refusal [`MappedSectionsError`] (R20). The rebuilds out of a dump
//!   under a cancel probe, [`rebuild_imports_from_memory_with`] and
//!   [`rebuild_delay_imports_from_memory_with`], and the inherent
//!   `MinidumpLoader::thread_stacks_all_with` (the R8 repeat). The new enums
//!   and every new struct with public fields are `#[non_exhaustive]`;
//!   [`UnwindInfo`], [`ContextPointers`] and [`Unwound`] stay plain structs
//!   of public fields and [`UnwindCode`], [`HandlerType`], [`Epilogue`],
//!   [`StackAdjust`] and [`Terminator`] exhaustive enums, as they were before
//!   they entered the facade: the unwinder's fixtures build them, and the
//!   `x64` unwind format they mirror is fixed. Codes `PE0310`..`PE0331`.
//! * **Since version 28 (task R22, VectRE request R22, CRT helpers by role
//!   and behaviour):** one door, [`crt_helpers`], over a parsed image and
//!   its function map, with its options [`CrtHelperOptions`] (a cancel
//!   probe, the caller's symbols as a resolver and, the fast path, as a
//!   list, and the image's own names on or off) and its answer
//!   [`CrtHelpers`]: each helper ([`CrtHelper`]) with its body
//!   ([`HelperBody`]), its role ([`CrtHelperKind`]), what decided the role
//!   ([`Identity`], [`IdentitySource`], [`CrtHelperNameSource`], [`AnchorShape`],
//!   [`ShapeEvidence`]) and where its effect on the caller comes from
//!   ([`Effect`]: observed on listed sandbox runs, by name, or refuted); the
//!   effect's ABI ([`HelperAbi`], [`ObservedAbi`], [`SpEffect`],
//!   [`StackTouch`], [`HelperExit`], [`MismatchPath`], [`FailureReport`],
//!   [`GprSet`]) and the runs behind it ([`CertificateRun`], [`RunInputs`],
//!   [`RunEnding`], [`RunLimit`]); the bodies proposed and not confirmed
//!   ([`CrtHelperCandidate`]) and why an answer is partial
//!   ([`CrtHelpersPartialReason`]); the two new ceilings
//!   [`MAX_CRT_HELPER_CANDIDATES_PER_SHAPE`] and
//!   [`MAX_CRT_HELPER_STEPS_PER_IMAGE`]. `crt_helpers::certify_at` (one body,
//!   one role) and what only it answers (`CertificateOutcome`,
//!   `CertificateRefusal`, `NotRunCause`) stay at their module path. Every
//!   new enum and every new struct with public fields is
//!   `#[non_exhaustive]`, except [`GprSet`], a bit set whose one field is
//!   the set. Two names carry the module's prefix because the facade holds
//!   the plain ones already (`function_map::NameSource`,
//!   `data_map::PartialReason`): [`CrtHelperNameSource`] and
//!   [`CrtHelpersPartialReason`]. Codes `PE0332`..`PE0335`.
//! * **Since version 29 (R21):** one-function probing, its input, report,
//!   provenance, import bindings, bounded handler trace and refusals; the
//!   sentinel helpers, limits and diagnostic codes (78 additive items).
//!   Only `probe_function` and `probe_function_with` require `oracle`;
//!   the vocabulary is available without it. [`ProbeNameSource`] is the
//!   probe's name witness; [`NameSource`] remains the function map's type.
//!   `rdex::winapi::RunError` (+NoModel, non_exhaustive) and
//!   `rdex::winapi::WinEnvState` (non_exhaustive)
//!   are declared breaks outside this facade, with construction/matching
//!   guidance in `docs/VECTRE-HANDOFF.md`.
//! * **Since version 31:** the C runtime's x87 helpers in [`CrtHelpers`]: each
//!   [`X87Helper`] with its [`X87Role`] (an [`X87Function`] or a conversion)
//!   and its [`X87Effect`] ([`X87Observed`] when its body was run).
//! * **Since version 38:** the x86 functions that set up or take down their
//!   caller's exception frame ([`FrameHelper`] in [`CrtHelpers`]), and the C++
//!   exception data of an x86 function ([`x86_cxx_frame`]).
//! * **Since version 41:** the mapped PE directory slot ([`mapped_data_directory`])
//!   and the export reader's bounds ([`MAX_EXPORT_ENTRIES`], [`MAX_EXPORT_NAME_LENGTH`]).
//! * **Since version 42:** the environment's cumulative [`Budget`] and the
//!   [`BudgetResource`] named by a refusal or stop.
//! * **Since version 47:** the C++ exception data of an x64 function as its metadata
//!   records it: [`cxx_func_info_of_typed`] (from a function's [`UnwindInfo`] and a
//!   [`resolve_handler_kind`]) and [`read_cxx_func_info_typed`] give a [`CxxFuncInfo`],
//!   [`FuncInfo3`] or [`FuncInfo4`], with its [`IpToState`] map and, for v4, its
//!   [`SeparatedSegment`]s. Read alone, a v3 clause's continuations are
//!   [`Continuations::Unknown`] ([`ContinuationGap::NotRead`]).
//! * **Since version 48:** [`x64_cxx_func_info_in`], which walks each `catch` clause
//!   of an x64 function within its own `.pdata` range, through a [`CxxContext`] (the
//!   context [`x86_cxx_frame_in`] takes too, once `X86CxxContext`).
//! * **Since version 49:** [`CatchHandler::caught`], what a `catch` clause catches as its
//!   descriptor names it ([`CaughtType`], [`CaughtTypeGap`]), and its adjectives one by one
//!   ([`CatchAdjectives`], `CatchHandler::adjectives_decoded`).
//! * **Since version 50:** [`NoReturnBasis`], why a call a clause walk ends at does not
//!   return: the import `_CxxThrowException`, or a body of the image that raises a C++
//!   exception non-continuably (a statically linked `_CxxThrowException`).
//! * **Since version 51:** the unwind funclet kinds `TailCall`, `Delete`,
//!   `ConditionalTailCall` and `CallThenReturn` ([`UnwindFuncletKind`]), with what `ecx`
//!   is ([`FrameThis`]) and where a call or jump leads, in the image or outside it
//!   ([`FuncletTarget`]).
//! * **Since version 52:** the unwind funclet kind `Call`, a call with its arguments
//!   ([`FuncletArg`]), what `ecx` holds ([`FuncletThis`]) and how it ends ([`CallEnd`]).
//! * **What is not in it:** the test hooks `cancel::reaper_backlog`,
//!   `cancel::stall_reaper` and `cancel::asked_by_a_wait` (`#[doc(hidden)]`, task R8 fix round 3: not
//!   supported items, no facts version guards them), the two x86 discovery seams
//!   `function_map::x86_counted_bytes_probe` (a test seam) and
//!   `X86DiscoveryTrace::validation_fields` (the validation build's
//!   comparison runner) — both `#[doc(hidden)]`, neither a fact nor a
//!   contract, no facts version guards them (task X86-REVIEWFIX, adversarial
//!   review Low 4), deeper payloads (the class and vtable ids inside a
//!   [`TableShape`] or a [`TypeInfo`], the jump-table sites), the managed metadata's own types
//!   (`clr_metadata::ManagedImage` and the rows under it, behind
//!   `FunctionMap::managed`), the raw emulator and executor surface (one-function
//!   execution is exported through the version-29 probe doors), such as the synthetic PEB
//!   (`ProcessTrait::synthetic_peb`, a default method VectRE does not call),
//!   and every reader VectRE does not call. Each stays
//!   reachable at its module path; if VectRE starts naming one, it comes in
//!   here with a version bump.
//!
//! # The version, and the instrument behind it
//!
//! `rdex/facts.recorded` is this module's history: one
//! `version N additive <date>` or `version N breaking: <why>` block per
//! version, each with the `rdex/semver-baseline.rev` it was written against
//! (`baseline: <hash>`) and the paths it added (`+`), removed (`-`) or kept
//! but changed by a declared break (`~`). The test `rdex/tests/facts_test.rs`
//! parses this file's `pub use` lines, folds the record's blocks, and is red
//! unless the two sets are equal, the last block's baseline is the current
//! `rdex/semver-baseline.rev`, and the last block's number is
//! [`FACTS_VERSION`]. So **`FACTS_VERSION` tracks membership plus every
//! declared break**: an item added or removed here needs a new block and a
//! new number; and since the baseline moves only with a declared break (the
//! gate's `api` step, `docs/VECTRE-HANDOFF.md` §5), a break to a facade
//! item's signature, or anywhere else in rdex or remu64, needs one too. A
//! new number without a change is red, and so is a removal, a `~` or a moved
//! baseline in a block not marked `breaking:`. The parser accepts only what
//! this file is made of — comments, `pub use` of named items, the one
//! constant, one `#[cfg(feature = "oracle")]` on the two probe execution
//! doors, and one `#[cfg(feature = "emulate")]` on the items of
//! `rdex::emulate`. The inventory counts them all; without its feature the
//! compiled facade omits exactly those. Other conditional exports,
//! globs, submodules, renames and function definitions are refused.
//!
//! What the files alone cannot show, a block edited in place rather than a
//! new one appended, the gate's `api` step refuses: the record must extend,
//! byte for byte, the copy this branch inherited from `origin/main` (what
//! was pushed) and from `refs/facts/published` (the file at the merge base
//! with each). That ref moves only at the end of a green `cargo xtask gate`
//! on `main`, forward only, to the commit it gated. So pin
//! [`FACTS_VERSION`] from a commit at or behind `refs/facts/published` or
//! `origin/main`: a block on local `main` past both is not yet final and
//! may be rewritten before the next green gate publishes it.

/// The version of this module: it moves by one every time an item is added
/// to or removed from [`facts`](self), and every time a declared break moves
/// `rdex/semver-baseline.rev` (a break to a facade item's signature or
/// anywhere else in rdex or remu64). It moves on nothing else: an additive
/// change outside this module leaves it alone. `rdex/facts.recorded` says
/// what each version changed.
///
/// To hear about every such change at one line of your build:
/// `const _: () = assert!(rdex::facts::FACTS_VERSION == 55);`.
pub const FACTS_VERSION: u32 = 55;

// ── PE image: a file, its sections, as memory, a mapped one's headers ──────
pub use crate::limits::{MAX_IMAGE_SIZE, MAX_PDATA_FILLER_RUN};
pub use crate::pe_image::{
    ImageMemory, ImageSource, MappedHeaders, MappedSection, PeImage, PeLoadError,
    mapped_data_directory, mapped_headers,
};
pub use crate::pe_inspect::PeInspect;
// What PeInspect's methods answer, nameable here (VectRE W1, 2026-12-10)
pub use crate::pe_anomalies::Anomaly;
pub use crate::pe_clr::ClrHeader;
pub use crate::pe_dvrt::{
    DvrtFixup, DvrtKind, DvrtPage, DynamicRelocation, DynamicRelocationTable,
};
pub use crate::pe_identity::DigestAlgorithm;
pub use crate::pe_rich::{MsvcBuild, RichEntry, RichHeader, RichToolKind};
pub use crate::pe_security::SecurityFeatures;

// ── Certificates and the load config with its guard tables (VectRE W5) ────
pub use crate::pe_certificates::{PeCertificate, read_pe_certificates};
pub use crate::pe_load_config::{
    GuardTable, GuardTableEntry, PeLoadConfig, read_guard_address_taken_iat_entry_table,
    read_guard_cf_function_table, read_guard_eh_continuation_table,
    read_guard_long_jump_target_table, read_guard_table, read_pe_load_config,
    read_se_handler_table,
};
pub use crate::sparse_image::SparseImage;
// How to read an image's bytes, whatever holds them (FUZZ-F1 fix round 1)
pub use crate::byte_source::{
    ByteSource, CANCEL_CHUNK, CancellableChunks, Chunk, Chunks, GapKind, ModuleBytes, SliceGap,
};

// ── Exports: of a file, of a module mapped in a dump ───────────────────────
pub use crate::limits::{MAX_EXPORT_ENTRIES, MAX_EXPORT_NAME_LENGTH};
pub use crate::pe_exports::{
    PeExport, PeExportTarget, PeExportsError, read_pe_exports, read_pe_exports_from_memory,
    read_pe_exports_from_memory_typed, read_pe_exports_typed,
};
// The export walk's notes, each with its PE code (R25.2)
pub use crate::pe_exports::{
    read_pe_exports_from_memory_with_notes, read_pe_exports_from_memory_with_notes_typed,
    read_pe_exports_with_diagnostics, read_pe_exports_with_notes, read_pe_exports_with_notes_typed,
};

// ── Imports and delay imports: of a file, of a module mapped in a dump (R2) ─
pub use crate::pe_imports::{
    ImportName, ImportNote, PeImport, PeImportsError, read_pe_delay_imports,
    read_pe_delay_imports_from_memory, read_pe_delay_imports_from_memory_typed,
    read_pe_delay_imports_typed, read_pe_delay_imports_with_diagnostics, read_pe_imports,
    read_pe_imports_from_memory, read_pe_imports_from_memory_typed,
    read_pe_imports_from_memory_with_notes, read_pe_imports_from_memory_with_notes_typed,
    read_pe_imports_typed, read_pe_imports_with_diagnostics, read_pe_imports_with_notes,
    read_pe_imports_with_notes_typed,
};
// Task R38.2 (FACTS 22): the memory door of the delay-load directory with
// the descriptors it leaves out named (PE0122), as the file door names them
pub use crate::pe_imports::read_pe_delay_imports_from_memory_with_diagnostics;

// ── Imports rebuilt out of a dump: the IAT read back by address (FACADE2) ──
pub use crate::pe_imports::iat_range_from_memory;
pub use crate::pe_imports_rebuild::{
    ExportsOf, ImportRebuildContext, PeImportsRebuildError, RebuiltImports, ShimRedirect,
    UnresolvedSlot, find_iat_candidates, find_iat_candidates_typed,
    rebuild_delay_imports_from_memory, rebuild_delay_imports_from_memory_typed,
    rebuild_imports_from_memory, rebuild_imports_from_memory_typed,
    rebuild_imports_from_memory_with_context_typed, rebuild_imports_from_memory_with_diagnostics,
};

// ── Debug directory: the PDB key and the other entries (R30.1) ─────────────
pub use crate::pe_debug::{
    DebugEntry, DebugPayload, PdbInfo, read_pe_debug_directory, read_pe_debug_directory_from_memory,
};
// Their refusal, coded `PE0236`..`PE0243`, and the typed doors (R30-CODES)
pub use crate::pe_debug::{
    DebugRange, PeDebugError, read_pe_debug_directory_from_memory_typed,
    read_pe_debug_directory_typed,
};

// ── Resources: the languages a tree uses, the Translation pairs (R40) ──────
pub use crate::limits::{MAX_RESOURCE_ENTRIES, MAX_RESOURCE_NAME_UNITS};
pub use crate::pe_resources::{
    LanguageCount, PeResourceError, ResourceCeiling, ResourceFacts, ResourceId, ResourcePart,
    Translation, Translations, TypeCount, VersionInfo, VersionInfoState, resource_facts,
    resource_facts_from,
};
// The tree itself, a resource by id, string tables and images embedded in
// resources (VectRE W5, 2026-12-10)
pub use crate::pe_resources::{
    EmbeddedImage, EmbeddedKind, PeResource, PeResourceDataError, StringTable, embedded_images,
    find_resource, read_pe_resources_typed, string_tables, string_tables_with_diagnostics,
};

// ── Exception directory: `.pdata`, chains, handler names ───────────────────
pub use crate::pe_exception::{
    HandlerNames, PeExceptionError, PeRuntimeFunction, chain_parent, read_pe_exception_directory,
    read_pe_exception_directory_from_memory, read_pe_exception_directory_from_memory_typed,
    read_pe_exception_directory_typed,
};

// ── Seeds: entry points, scope and C++ EH funclets, pointer tables ─────────
pub use crate::parsed_image::ParsedImage;
pub use crate::pe_seeds::{
    CxxFuncletKind, EntryKind, Seed, cxx_seeds, cxx_seeds_from_parsed,
    entry_points_with_diagnostics, scope_seeds, scope_seeds_from_parsed,
};
pub use crate::pointer_tables::{
    PointerTablesError, PtrTable, TableEnd, TableShape, pointer_tables_from_parsed,
    pointer_tables_with_diagnostics,
};
pub use crate::rtti::TypeInfo;
// Task R38.4 (FACTS 22): the vocabulary `TypeInfo`'s fields are written in.
// `RttiObject` is rtti's own since fix round 1 (the data map's copy of
// `RttiKind` under that name is gone); variant-level `#[non_exhaustive]`
// on every field-carrying variant (review I3).
pub use crate::rtti::{
    Abi, BaseOffset, BaseRef, Class, ClassHierarchy, HierarchyStatus, ItaniumHeader, MsvcHeader,
    PathSearchCap, PathSearchTruncated, RttiKind, RttiObject, RttilessVTable, RustHeader, Slot,
    SlotKind, SymbolSource, TypeDescriptor, TypeDescriptorId, TypeKind, VTable, VTableEnd,
    VTableHeader, VTableKind, VptrWrite, Vtt,
};

// ── Cancellation: the probe, the refusal, the long doors' options (R8) ─────
pub use crate::cancel::{CancelProbe, Cancelled, ReadOptions, is_cancelled, probe_from_flag};
pub use crate::function_map::FunctionMapOptions;
pub use crate::pe_imports_rebuild::find_iat_candidates_with;
pub use crate::pe_seeds::{cxx_seeds_from_parsed_with, scope_seeds_from_parsed_with};
pub use crate::pointer_tables::{PointerTableOptions, pointer_tables_from_parsed_with};
pub use crate::rtti::SymbolLookup;

// ── Function map: starts, extents, evidence, names with rank (R7) ──────────
pub use crate::clr_metadata::Token;
pub use crate::function_map::{
    Candidate, DataKind, DataSymbol, Evidence, Function, FunctionCode, FunctionMap,
    FunctionMapFingerprint, HeaderName, Hit, Name, NameSource,
};
// Where a `.pdata` primary's code begins: the map's rule, pure (FACADE3, R15)
pub use crate::function_map::{PdataStart, pdata_start};

// ── Minidump: the loader, its captured memory (R4), its streams ────────────
pub use crate::minidump_loader::{ExceptionRecord, MinidumpLoader};
pub use crate::minidump_memory::{CapturedRegion, MinidumpMemory, ProtectionSource};
pub use crate::minidump_streams::MiscInfo;

// ── Minidump: call stacks, the crash, hidden modules ───────────────────────
pub use crate::call_stack::{Frame, FrameKind, WalkStop};
pub use crate::minidump_modules::{CrashSummary, HiddenEvidence, HiddenModule};
pub use crate::peb::{LDR_FLAG_SHIM_DLL, LdrList};

// ── Minidump: modules' images from disk, each search's answer (R27) ──────
pub use crate::minidump_modules::{
    DiskImageOptions, DiskImageOutcome, DiskImageRefusal, DumpWithDiskImages, IdentityCheck,
    RecordedPathShape,
};
// A module's PDB from the same local stores, held to its RSDS identity
// (task PDB-STORE): `DiskImageOptions::find_pdb` answers with it.
pub use crate::pdb_store::FoundPdb;

// ── Process: what a dump (or any process source) answers ───────────────────
pub use crate::process_trait::{
    DynamicFunctionTable, HandleEntry, ModuleHit, ModuleInfo, ProcessArchitecture, ProcessTrait,
    VmMemory,
};
pub use crate::thread_context::ThreadContext;

// ── Base relocations: the loader's walk over any bytes (FACADE3, R17.1) ────
pub use crate::pe_load_note::{ExportTable, LoadNote};
pub use crate::pe_relocations::{
    IMAGE_REL_BASED_ABSOLUTE, IMAGE_REL_BASED_DIR64, IMAGE_REL_BASED_HIGH, IMAGE_REL_BASED_HIGHADJ,
    IMAGE_REL_BASED_HIGHLOW, IMAGE_REL_BASED_LOW, RelocationBlock, RelocationRefusal,
    RelocationSource, RelocationWalkError, relocation_blocks_of, relocation_blocks_of_typed,
    relocation_blocks_typed,
};

// ── Types without the function map (FACADE3, R17.2) ────────────────────────
pub use crate::rtti::{
    PeRttiError, RecoverOptions, recover_types_from_memory_typed, recover_types_from_memory_with,
    recover_types_typed, recover_types_with,
};

// ── Names: the one demangler (FACADE3, R18) ────────────────────────────────
pub use crate::demangle::{DemangleError, Demangled, Flavor, any};
// The structure of an MSVC name beside its text (DEMANGLE-SIG, stage CS)
pub use crate::demangle::msvc_signature::{
    Access, ArrayType, Builtin, CallingConvention, ClassKind, Construct, FunctionClass,
    FunctionType, KEY_VERSION, LimitKind, Member, MemberKind, MsvcFunction, MsvcName,
    MsvcStructured, MsvcSymbol, MsvcType, MsvcVariable, NameComponent, Operator, PointerKind,
    PointerType, Qualifiers, RefQualifier, StorageClass, StructureRefusal, SymbolArgumentKind,
    SymbolKind, TemplateArgument, Thunk,
};
pub use crate::demangle::msvc_structured;

// ── Diagnostics: what a reader skipped, noted or refused ───────────────────
pub use crate::diagnostics::{Diagnostics, Refusal, Severity};

// ── Memory: remu64's three types the signatures above take and return ──────
pub use remu64::memory::{MemoryRegionRef, MemoryTrait, Permission, Stretch};

// ── Classes: the virtual-call query and the evidence vocabulary (task P4) ──
pub use crate::evidence::{ObservedEvidence, ProofStep, Tier};
pub use crate::rtti::{ClassId, VTableId};
pub use crate::virtual_calls::{
    CLASS_KEY_VERSION, ClassKey, ClassKeyRefusal, Completeness, OpenReason, PersistableClassKey,
    Receiver, SlotCode, SlotRef, VirtualCallAnswer, VirtualCallIndex, VirtualCallIndexBuilder,
    VirtualCallQuery, VirtualSlotKind, VirtualTarget, XfgNarrowing,
};

// ── Dump heaps: every block of the captured process, from its metadata (K1) ─
pub use crate::dump_heap::{
    BlockOrigin, BlockProof, BlockState, CrtBlockUse, CrtDebugBlock, Discovery, DumpHeaps,
    FrontEnd, Heap, HeapBlock, HeapGap, HeapGapKind, HeapKind, HeapLimit, HeapPlace, HeapRefusal,
    HeapRefusalReason, HeapSegment, HeapWalkLimits, HeapWalkOptions, HeapWidth, InternalKind,
    LayoutFamily, walk_dump_heaps,
};

// ── The PEB and TEB of each world of a dump, each proven (PEB-TEB64) ───────
pub use crate::teb_worlds::{
    ProcessEnvironmentBlocks, ProvenPeb, ProvenTeb, TebProof, TebRefusal, TebWidth,
    WOW64_TEB_DISTANCE,
};

// ── Live C++ objects in a dump (task K2). No program-owned object table. ───
pub use crate::objects::{
    Census, CensusInput, CensusOptions, CensusStatus, ClassExactness, FunctionSpan, ImageSpan,
    ImageTypes, Lifecycle, LifecycleBasis, LifecycleReason, LifecycleState, MAX_CANDIDATE_WORDS,
    ObjectLocation, ObjectProof, ObjectState, ObjectTier, Prepared, ReportedObject, ThreadRoots,
    TypesReason, VftableHead, VptrStore, census, census_of_dump, function_spans, heads_of, prepare,
    write_facts,
};
// What an object's extent rests on, the range `Census::object_at` answers in (FACTS20)
pub use crate::objects::ObjectExtent;

// ── The data map of a module: claims arbitrated into items (task K3b) ──────
pub use crate::data_map::{
    AtexitRegistration, AtexitSource, ClassRef, ContestedClaim, CrtEntry, CrtSearch, CrtTable,
    CrtTableKind, CrtTables, DataItem, DataMap, DataMapInputs, DataMapOptions, DataMapStatus,
    GlobalConstruction, GlobalType, HeaderGlobal, HeaderStructure, ItemExtent, ItemKind, ItemName,
    PartialReason, PointerTableShape, PointerTarget, StringEncoding, ValueOrigin, Width, data_map,
    data_map_of_dump_module, data_map_of_memory,
};
pub use crate::limits::{MAX_DATA_CLAIMS_PER_IMAGE, MAX_DATA_ITEMS_PER_IMAGE};
// Task K3f: the ceilings of the widths and strings read from the code
pub use crate::limits::{
    MAX_DATA_REFERENCED_ADDRESSES, MAX_DATA_STRING_BYTES, MAX_DATA_STRING_SCAN_BYTES,
};
// Task K3d: the CRT functions an emulation certificate identified
pub use crate::data_map::{CrtWrapper, CrtWrapperRole};
// Task K3e: the ceilings of the initializer search (a global's class, class
// arrays, the static `atexit` registrations), PE0251..PE0253 and PE0259
pub use crate::limits::{
    MAX_DATA_GLOBALS_WORK, MAX_DATA_INITIALIZERS, MAX_GLOBAL_EXTENT_BYTES, MAX_INITIALIZER_BYTES,
    MAX_INITIALIZER_FLOW_STEPS, MAX_VECTOR_ITERATOR_CERTIFICATES,
};
// Task K3g: a dump item's current value and its edge into the census, and
// the dump door's ceilings, PE0254, PE0255, PE0261 and PE0259
pub use crate::data_map::{DumpValue, ObjectEdge};
pub use crate::limits::{
    MAX_DATA_CENSUS_JOIN_OBJECTS, MAX_DATA_DUMP_COMPARE_BYTES, MAX_DATA_ITEM_VALUE_BYTES,
    MAX_ONEXIT_ENTRIES,
};
// Task K3h (VectRE's sign-off condition: the limits are constants in
// `rdex::limits`): every other ceiling the data map runs under — the
// arbiter's (K3b), the CRT search's and the emulation certificate's (K3c,
// K3d) — each a PE0259 or a PE0250 naming the count reached
pub use crate::limits::{
    MAX_CERTIFICATE_PAGES, MAX_CERTIFICATE_SENTINELS, MAX_CERTIFICATE_STEPS, MAX_CRT_CERTIFICATES,
    MAX_CRT_CONSUMER_CALLS, MAX_CRT_SHAPE_WORDS_PER_IMAGE, MAX_CRT_TABLE_SLOTS,
    MAX_DATA_ARBITER_STEPS, MAX_DATA_CONTESTED_PER_IMAGE, MAX_DATA_CONTESTED_PER_ITEM,
    MAX_DATA_DIAGNOSTICS_PER_IMAGE, MAX_DATA_NESTING_DEPTH, MAX_DATA_PROOFS_PER_ITEM,
};

// Task K3h-g: the proofs of one rule an item keeps; the rest are counted on
// the item (`DataItem::repeated_proofs`)
pub use crate::limits::MAX_DATA_PROOFS_PER_RULE;

// ── A thread's context at a width; the 32-bit one of a WOW64 thread (WOW64-CTX) ─
pub use crate::wow64_context::{ContextOfWidth, ContextSource, Wow64ContextRefusal};

// ── The authoritative module set of a dump, each image with its evidence (MODSRC) ─
pub use crate::limits::{MAX_MODULE_SET_NAME, MAX_MODULE_SET_NAMES_PER_BASE};
pub use crate::minidump_modules::{
    HeaderLayout, HeaderVerdict, ModuleCapture, ModuleExtent, ModuleName, ModuleNameSource,
    ModuleProvenance, ModuleSet, SetModule, TypedRun,
};

// ── One process, as captured, every byte with its origin (ARCH-AUDIT-2a1) ───────
pub use crate::limits::{MAX_SNAPSHOT_MODULES, MAX_SNAPSHOT_PIECES, MAX_SNAPSHOT_THREADS};
pub use crate::loader_written::{LoadConfigSlot, LoaderWrittenKind};
pub use crate::origin::{
    InitialKind, Origin, OriginClass, OriginSet, OriginSpan, ProducerEdit, ProducerEditKind,
};
pub use crate::piece_memory::{AddressWidth, Piece, PieceMemory, PieceRefusal};
pub use crate::process_snapshot::{
    DeclaredIdentity, LayoutCheck, ModulePart, PieceRef, ProcessSnapshot, RegionKind, RegionState,
    SnapshotMemory, SnapshotModule, SnapshotParts, SnapshotProducer, SnapshotRefusal,
    SnapshotRegion, SnapshotThread, ThreadPart,
};

// ── A dumper's folder as one process snapshot, its key, both WoW64 worlds (ARCH-AUDIT-2a2) ─
pub use crate::dump_folder::{
    DumpFolder, DumpFolderRefusal, DumperInfo, FolderDialect, FolderModule, FolderPassport,
    FolderRegion, FolderRegionKind, ProcessInfo, SkippedModule,
};
pub use crate::limits::{
    MAX_DUMP_ARTIFACTS, MAX_DUMP_HOLES, MAX_DUMP_MANIFEST_BYTES, MAX_DUMP_OBSERVATIONS,
    MAX_DUMP_PRODUCER_WARNING_CODES, MAX_DUMP_REGION_ROWS, MAX_PRODUCER_APPENDIX_BYTES,
};
pub use crate::process_snapshot::{
    ContextGroups, KeyMismatch, KeyRefusal, ProcessWorlds, SnapshotKey, SnapshotKeyVersion,
};

// ── The digest of the code that produced this rdex, for a consumer's cache (R39) ─────
pub use crate::producer::PRODUCER_DIGEST;

// ── A function's frame from its `UNWIND_INFO`, the chain folded (FACADE4, R19′) ──────
pub use crate::frame_facts::{
    ChainLink, Epilogs, FrameFacts, FrameFactsError, FrameRegister, Handler, MachineFrame, SaveHow,
    SavedRegister, frame_facts, frame_facts_resolving,
};
// The readers under the door, so a consumer renders `UNWIND_INFO` without a
// decoder of its own (R19′'s alternative, kept beside the door)
pub use crate::limits::MAX_CHAIN_DEPTH;
pub use crate::pe_exception::{
    HandlerKind, RUNTIME_FUNCTION_INDIRECT, UNW_FLAG_CHAININFO, UNW_FLAG_EHANDLER,
    UNW_FLAG_UHANDLER, UnwindCode, UnwindInfo, UnwindInfoError, UnwindInfoPart,
    identify_handler_by_code, read_unwind_info, read_unwind_info_typed, resolve_handler_kind,
};
pub use crate::unwind::{
    ContextPointers, Epilogue, HandlerType, StackAdjust, Terminator, Unwound, epilogue_at,
    virtual_unwind,
};

// ── A mapped module's section table without a copy of the image (FACADE4, R20) ───────
pub use crate::pe_image::{MappedSectionsError, mapped_sections};

// ── The rebuilds out of a dump, cancellable (FACADE4, R8 repeat) ───────────────────
pub use crate::pe_imports_rebuild::{
    rebuild_delay_imports_from_memory_with, rebuild_imports_from_memory_with,
};

// ── The CRT helpers by role and behaviour (R22) ─────────────────────────────────────
pub use crate::crt_helpers::{
    AnchorShape, CertificateRun, CrtHelper, CrtHelperCandidate, CrtHelperKind, CrtHelperNameSource,
    CrtHelperOptions, CrtHelpers, CrtHelpersPartialReason, CxxContext, Effect, FailureReport,
    FrameEffect, FrameEntry, FrameHandler, FrameHelper, GprSet, HelperAbi, HelperBody, HelperExit,
    Identity, IdentitySource, MismatchPath, ObservedAbi, RunEnding, RunInputs, RunLimit,
    ShapeEvidence, SpEffect, StackTouch, X87Effect, X87Function, X87Helper, X87Observed, X87Role,
    crt_helpers, x64_cxx_func_info_in, x86_cxx_frame_in, x86_cxx_frame_with,
};
pub use crate::limits::{MAX_CRT_HELPER_CANDIDATES_PER_SHAPE, MAX_CRT_HELPER_STEPS_PER_IMAGE};

// ── The C++ exception data of an x86 function ───────────────────────────────────────
pub use crate::pe_cxx_eh::{
    CallEnd, CatchAdjectives, CatchFunclet, CatchHandler, CaughtType, CaughtTypeGap,
    ContinuationGap, Continuations, FrameThis, FuncletArg, FuncletExit, FuncletTarget, FuncletThis,
    HOPS, HandlerTargetKind, NoReturnBasis, PeCxxEhError, PrologForm, RecordAt, RecordBase,
    RecordGap, RecordPlace, TargetGap, TryBlock, UnwindAction, UnwindEntry, UnwindFunclet,
    UnwindFuncletKind, X86CxxFrame, X86EhProlog, X86HandlerTarget, x86_cxx_frame,
};

// ── The C++ exception data of an x64 function, as its metadata records it ─────────────
pub use crate::pe_cxx_eh::{
    CxxFuncInfo, CxxHandlerKind, EH_MAGIC_NUMBER1, EH_MAGIC_NUMBER2, EH_MAGIC_NUMBER3,
    FI_DYNSTKALIGN_FLAG, FI_EHNOEXCEPT_FLAG, FI_EHS_FLAG, FuncInfo3, FuncInfo4, IpToState, Layout,
    SeparatedSegment, cxx_func_info_of_typed, read_cxx_func_info_typed,
};

// One function on explicit synthetic inputs (R21).
pub use crate::diagnostics::{
    PROBE_CALLS_TRUNCATED, PROBE_CONTINUE_REFUSED, PROBE_CONTINUED_UNCHECKED,
    PROBE_CONTRACT_REFUSED, PROBE_CRT_CONTRACT_APPLIED, PROBE_ENGINE_STOPPED,
    PROBE_ENVIRONMENT_REFUSED, PROBE_MODULE_UNREADABLE, PROBE_SHIM_REFUSED, PROBE_STEP_LIMIT,
    PROBE_STOPPED_AT_UNBOUND_SLOT, PROBE_STOPPED_AT_UNMODELLED_IMPORT, PROBE_WORK_LIMIT,
    PROBE_WRITES_TRUNCATED,
};
pub use crate::function_probe::{
    ARG_SLOT_BASE, BoundAs, CallModel, CallsByModel, EngineStopKind, EngineStopReason,
    EnvironmentCause, EnvironmentRefusal, FileIdentity, FileKey, HOME_SLOT_BASE, ImportCalls,
    ImportPops, NameAgreement, PopSource, ProbeAbi, ProbeArg, ProbeCall, ProbeEnding,
    ProbeEnvironment, ProbeImportSlot, ProbeInput, ProbeLimitName, ProbeLimits, ProbeNameSource,
    ProbeOptions, ProbeRefusal, ProbeReport, ProbeSentinels, Provenance, RegisterFile,
    RegisterProvenance, SCRATCH_SLOTS, STACK_SLOT_BASE, SentinelKind, SlotBinding, UnboundReason,
    UnmodelledPolicy, WorkBound, WriteRange, WriteRegion, plain_sentinel, scratch_pointer,
    xmm_sentinel,
};
pub use crate::limits::{
    PROBE_MAX_ACCESSES, PROBE_MAX_ACCESSES_CEILING, PROBE_MAX_ARG_SLOTS, PROBE_MAX_BYTES_WRITTEN,
    PROBE_MAX_BYTES_WRITTEN_CEILING, PROBE_MAX_CALLS_RECORDED, PROBE_MAX_CALLS_RECORDED_CEILING,
    PROBE_MAX_FORWARD_HOPS, PROBE_MAX_STACK_WORDS, PROBE_MAX_STEPS, PROBE_MAX_STEPS_CEILING,
    PROBE_MAX_UNCHECKED_CALLS, PROBE_MAX_WRITES_RECORDED, PROBE_MAX_WRITES_RECORDED_CEILING,
    PROBE_POP_DECODE_MAX_INSTRUCTIONS,
};
pub use crate::winapi::{
    HandlerEnd, HandlerRegistration, HandlerRole, ProbeHandlerRun, ShimRefusalReason,
    UnsupportedInstructionKind,
};
// "Run this function" (R34, FACTS 32): the process a run starts from, the
// ceilings of its limits, and everything `rdex::emulate` has.
#[cfg(feature = "emulate")]
pub use crate::emulate::{
    ApiCalled, Arg, Author, Call, EmulateLimits, EmulateOptions, Emulated, EmulationEnvironment,
    EndRegisters, EngineStats, F80, Measured, OriginWriter, Place, ProgramFile, Reg, RegisterValue,
    RegistryValue, ReturnRegisters, RunStats, SavedState, StepRecord, Trace, Traced, TracedOrigin,
    Truncated, Used, World, WorldConnection, WorldFile, WorldLibrary, WorldProcess, WorldRegistry,
    WorldThread, Written,
};
pub use crate::limits::{EMULATE_MAX_ORIGIN, EMULATE_MAX_RETURNED_CEILING, MAX_GUEST_COMMIT};
pub use crate::pe_process::PeProcess;
// The vocabulary of the cumulative engine budget is available in every shape.
pub use remu64::budget::{Budget, BudgetResource};
// Execution is opt-in; the vocabulary above is available in every shape.
#[cfg(feature = "oracle")]
pub use crate::function_probe::{probe_function, probe_function_with};

// X86 discovery (FACTS 30): its refusal reasons, its diagnostics, its shared
// ceilings, the largest work scale a caller may ask
// (`FunctionMapOptions::with_x86_work_scale`), and the build accounting a map
// keeps when its options ask for it
// (`FunctionMapOptions::with_x86_discovery_trace`), which
// `FunctionMap::x86_discovery_trace` returns.
pub use crate::diagnostics::{
    X86_DISCOVERY_NO_RELOCATIONS, X86_DISCOVERY_SUMMARY, X86_JUMP_TABLE_CEILING,
    X86_PROMOTION_DEMOTED, X86_PROMOTION_ROUNDS_CEILING, X86_SCOPE_TABLE_READ,
    X86_SCOPE_TABLE_REFUSED,
};
pub use crate::function_map::{CandidateReason, DiscoveryBound, X86DiscoveryTrace};
pub use crate::limits::{
    MAX_X86_JUMP_TABLE_ENTRIES, MAX_X86_PROMOTION_ROUNDS, MAX_X86_SCOPE_RECORDS, MAX_X86_WORK_SCALE,
};
