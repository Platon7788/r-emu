//! `deny` rather than `forbid`, because unlike `remu64` this crate has
//! `unsafe` and cannot honestly claim otherwise: the mmap keepalive in
//! `minidump_memory.rs`, which extends an `Arc`'s target to `'static` and
//! carries a page of argument for why that is sound; the mapping of a
//! captured piece's file in `piece_memory.rs` (task ARCH-AUDIT-2a1, Windows
//! only), whose argument rests on share-mode facts of the host that
//! `tests/piece_memory_share_mode.rs` measures; and, beside it, the one
//! question that decides whether that argument holds for a file — ntdll's
//! `NtQueryVolumeInformationFile`, its declaration and its one call (fix
//! round 1: a file is mapped only on a local fixed disk). Each is marked with
//! an explicit `#[expect(unsafe_code)]` at the site — `expect` rather than
//! `allow`, so the attribute is also red if the `unsafe` it covers goes away.
//! Grep for `unsafe_code` inside `#[expect(` (most are written over several
//! lines, `#[expect(` then `unsafe_code,` then the reason); there are
//! exactly four.
//!
//! The difference matters: `deny` means the next `unsafe` block here is a
//! compile error until someone writes an `allow` or an `expect` for it, and
//! either is a line a reviewer sees in the diff. A crate that already contains
//! `unsafe` cannot use `forbid`, but it can still make each instance argue for
//! itself.
#![deny(unsafe_code)]
// Every public item carries a doc comment, and this is what keeps it that way:
// `cargo xtask gate` runs clippy with `-D warnings`, so a new `pub` item with
// nothing to say about itself fails the gate rather than accumulating quietly.
#![warn(missing_docs)]
// A dependency this crate declares and never uses is a compile error (task
// DEPS, fix round 1). The instrument that found rdex's dead `memmap2` was
// rustc's own `unused_crate_dependencies` lint on the library target, and
// `cargo udeps` missed it because a test used the crate. Denying the lint here
// makes both clippy steps of the gate enforce it. `not(test)`: the unit-test
// build of this target also receives every dev-dependency, which the library
// is not supposed to use.
#![cfg_attr(not(test), deny(unused_crate_dependencies))]

// The immutable laboratory is compiled only by the library's oracle tests.
#[cfg(any(test, rdex_x86_validation))]
extern crate self as rdex;

// `clap` belongs to the `rdex` binary (`src/main.rs`), not to this library. A
// cargo feature enables a dependency for every target of the package, so
// with `cli` on (the default) the library sees it too. This anchor is the
// one declared exception, and it exists only in that shape: the publishable
// shape has no `clap` to anchor.
#[cfg(feature = "cli")]
use clap as _;
// `memmap2` maps a snapshot's pieces on Windows only (`piece_memory`); other
// hosts read each piece on its first touch, so there the dependency is
// anchored here rather than declared per target (tests name it on every host).
#[cfg(not(windows))]
use memmap2 as _;

pub mod address_space;
pub mod api_census;
pub mod demangle;
pub mod diagnostics;
pub mod dump_folder;
pub mod dump_heap;
pub mod execution_controller;
pub mod executor;
pub mod fastcall;
pub mod limits;
pub mod minidump_loader;
pub mod minidump_memory;
pub mod minidump_streams;
pub mod pe_certificates;
pub mod pe_debug;
pub mod pe_exception;
pub mod pe_exports;
pub mod pe_image;
pub mod pe_imports;
pub mod pe_inspect;
pub mod pe_load_config;
pub mod pe_load_note;
pub mod pe_process;
pub mod pe_relocations;
pub mod pe_resources;
pub mod pe_seeds;
pub mod pe_symbolizer;
pub mod peb;
pub mod process_trait;
pub mod sparse_image;
pub mod symbolizer;
pub mod syscall;
pub mod teb_worlds;
pub mod thread_context;
pub mod tracer;
pub mod unwind;
pub mod vm_context;
pub mod win32_call;
pub mod winapi;
pub mod wow64_context;
pub mod zero_fill;
// Wave 6 task 4: provenance and identity (kept together, after the
// alphabetical list, so the hunk is one).
pub mod clr_metadata;
pub mod pe_clr;
pub mod pe_dvrt;
mod pe_file;
pub mod pe_identity;
mod pe_ordinals;
pub mod pe_provenance;
pub mod pe_rich;
pub mod pe_security;
// Wave 6 task 5: anomalies (item 18); strings and resources land in
// `pe_resources`.
pub mod pe_anomalies;
// Wave 6 task 3: C++ EH handler data.
pub mod pe_cxx_eh;
// Wave 6 task 7: the API set, forwarders to the end, imports out of a dump
// (one hunk, after task 4's, for the same reason).
pub mod apiset;
pub mod byte_source;
pub mod pe_imports_rebuild;
// Task FUZZ: a length a file declares, read a page at a time.
mod read_in_pieces;
// Task ARCH-AUDIT-3a: one source of a module's bytes and header facts for a
// reader, a file image or a module in memory, and one rule for holes.
mod module_source;
// Wave 6 task 6: type recovery (RTTI and class hierarchies for MSVC, Itanium
// and Rust).
pub mod rtti;
// Class recovery P4: the evidence vocabulary every phase shares (at the top
// level: it names evidence for classes, objects, globals and prototypes, not
// only RTTI), and the virtual-call query.
pub mod evidence;
pub mod virtual_calls;
// Task K2: live C++ objects in a dump. The census, not an engine registry.
pub mod objects;
// Task K3b: the data map of a module, claims arbitrated into items.
pub mod data_map;
// Wave 6 task 8: dumps — call stacks, hidden modules, module images from disk,
// comment and misc-info streams (one hunk, after task 6's).
pub mod call_stack;
// The x86 frame-data program evaluator (task x86-call-stack, tier 1).
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the call-stack walk's tier 1 calls it next; built and tested alone first"
    )
)]
pub(crate) mod frame_program;
// Stack height from 32-bit code (task x86-call-stack, tier 2).
pub mod minidump_modules;
pub(crate) mod stack_height;
// Task ARCH-AUDIT-2a1: the disk-image search and its vocabulary, moved down
// from `minidump_modules` (layer 2) to layer 1; every public item keeps its
// path there through a `pub use`.
mod disk_image;
pub mod pdb_store;
// Wave 6 task 6b: pointer tables with their shape, jump tables decoded from
// the code, C-style COM vtables.
pub mod pointer_tables;
// Wave 6 task 11: the symbol map without a PDB.
pub mod function_map;
// Wave 6 task 11b: exception handlers and scope tables (VectRE's
// `read_pe_seh_targets`).
pub mod pe_seh;
mod pe_seh_x86;
// VectRE request R11: the versioned facade VectRE imports, re-exports only.
pub mod facts;
// VectRE request R1: one image's directories, read once and shared by the
// seed and pointer-table readers.
pub mod parsed_image;
// VectRE request R8: cancellation of the long readers, one probe type and
// one refusal.
pub mod cancel;

// The data map's independent work meter (task K3h): a test seam for the
// `data_map` fuzz oracle, not a supported item.
#[doc(hidden)]
pub mod work_meter;

// Task ARCH-AUDIT-2a0: the ranges of a mapped module the loader writes after
// mapping the file, derived from the image's own tables and held to this
// host by `tests/loaded_image_host_oracle.rs`. Crate-private; the re-export
// is that oracle's test hook, not a supported item.
mod loader_written;
// Task ARCH-AUDIT-2a1: where a byte of a process snapshot comes from, the
// sets of origins a question accepts, and the per-module origin table.
pub mod origin;
// Task ARCH-AUDIT-2a1, VectRE request R37.1: captured memory as pieces of files,
// mapped, with the crate's second argued `unsafe`.
pub mod piece_memory;
// Task ARCH-AUDIT-2a1: one process, as captured, from whichever producer, every
// byte with its origin.
pub mod process_snapshot;
// Task R39: the digest of the code that produced this rdex, for a consumer's
// cache to key what rdex answered (computed by `build.rs`).
pub mod producer;
// Task FACADE4, VectRE request R19′: what a function's `UNWIND_INFO` proves
// about its frame, the chain folded, through the one `UWOP_*` reader.
pub mod frame_facts;
// Task R22 S1: the certificate sandbox, moved down from `data_map` so the
// CRT helper certificates can run in it. Crate-private.
mod sandbox;
// Task R22: statically linked CRT helpers by role and behaviour (slice S0a:
// the answer's shape, answering nothing, so its oracle lands red by name).
pub mod crt_helpers;
// Task R21: one function run on synthetic inputs and reported (VectRE's
// R21). The vocabulary is compiled in every shape, so the facade can name it
// without a `cfg`; the environment and the doors are behind the
// off-by-default `oracle` feature (the coordinator's ruling at S0).
pub mod function_probe;
// VectRE's R34: the same run as a product door.
#[cfg(feature = "emulate")]
pub mod emulate;
#[doc(hidden)]
pub use loader_written::{classify_differences_for_oracle, loader_written_ranges_for_oracle};

pub use address_space::{
    AddressSpaceLayout, Band, MAX_USER_ADDRESS_32, MAX_USER_ADDRESS_64, SHARED_USER_DATA_32,
    TYPICAL_IMAGE_BASE_32,
};
pub use diagnostics::{Diagnostics, Refusal, Severity};
pub use execution_controller::{ExecutionController, ExecutionHooks};
pub use executor::{
    FunctionCallOutcome, FunctionExecutor, FunctionStoppedEarly, IncompleteEnvironmentInstall,
    Win32CallOutcome, Win32StackMismatch, Win64ScalarRegisters,
};
pub use fastcall::{ArgumentType, CallingConvention, FName, FString, MarshalledCall, ReturnKind};
pub use minidump_loader::{ExceptionRecord, MinidumpLoader, ThreadInfo, TokenInfo, Wow64View};
pub use minidump_memory::{
    CapturedRegion, MinidumpMemory, ProtectionSource, protection_to_permission,
};
pub use minidump_streams::{
    JobCommitUsage, ProcessVmCounters, SystemBasicInfo, SystemBasicPerformanceInfo,
    SystemFileCacheInfo, SystemMemoryInfo, SystemPerformanceInfo, parse_function_table_stream,
    parse_process_vm_counters, parse_system_memory_info,
};
pub use pe_certificates::{PeCertificate, read_pe_certificates};
pub use pe_debug::{
    DebugEntry, DebugPayload, DebugRange, MAX_DEBUG_ENTRIES, MAX_DEBUG_PAYLOAD_SIZE, PdbInfo,
    PeDebugError, read_pe_debug_directory, read_pe_debug_directory_from_memory,
    read_pe_debug_directory_from_memory_typed, read_pe_debug_directory_typed,
};
pub use pe_exception::{
    GsHandlerData, HandlerKind, HandlerNames, MAX_EXCEPTION_DIRECTORY_SIZE, MAX_SCOPE_RECORDS,
    PeExceptionError, PeRuntimeFunction, RUNTIME_FUNCTION_INDIRECT, SCOPE_EXECUTE_HANDLER,
    ScopeEntry, ScopeTable, UNW_FLAG_CHAININFO, UNW_FLAG_EHANDLER, UNW_FLAG_UHANDLER, UnwindCode,
    UnwindInfo, chain_parent, gs_handler_data_of, handler_name_in_image, lookup_runtime_function,
    lookup_runtime_function_index, mapped_exception_directory, mapped_exception_directory_typed,
    read_gs_handler_data, read_pe_exception_directory, read_pe_exception_directory_from_memory,
    read_pe_exception_directory_from_memory_typed, read_pe_exception_directory_typed,
    read_scope_table, read_unwind_info, scope_table_of,
};
pub use pe_exports::{
    MAX_EXPORT_ENTRIES, MAX_EXPORT_NAME_LENGTH, PeExport, PeExportTarget, PeExportsError,
    read_pe_exports, read_pe_exports_from_memory, read_pe_exports_from_memory_typed,
    read_pe_exports_from_memory_with_notes, read_pe_exports_from_memory_with_notes_typed,
    read_pe_exports_typed, read_pe_exports_with_diagnostics, read_pe_exports_with_notes,
    read_pe_exports_with_notes_typed,
};
pub use pe_image::{
    DirectoryPolicy, DynamicRelocsPolicy, ImageMemory, LoadOptions, MappedHeaders, MappedSection,
    PeImage, PeLoadError, RelocationKind, RelocationSite, TlsDirectory, TruncatedFilePolicy,
    characteristics_to_permission, mapped_data_directory, mapped_headers,
};
pub use pe_imports::{
    BoundImport, ImportBinding, ImportName, ImportNote, PeImport, PeImportsError, ThunkWidth,
    read_pe_delay_imports, read_pe_delay_imports_from_memory,
    read_pe_delay_imports_from_memory_typed, read_pe_delay_imports_from_memory_with_diagnostics,
    read_pe_delay_imports_typed, read_pe_delay_imports_with_diagnostics, read_pe_imports,
    read_pe_imports_from_memory, read_pe_imports_from_memory_typed,
    read_pe_imports_from_memory_with_notes, read_pe_imports_from_memory_with_notes_typed,
    read_pe_imports_typed, read_pe_imports_with_diagnostics, read_pe_imports_with_notes,
    read_pe_imports_with_notes_typed,
};
pub use pe_inspect::PeInspect;
pub use pe_load_config::{
    DEFAULT_SECURITY_COOKIE_32, DEFAULT_SECURITY_COOKIE_64, GuardTable, GuardTableEntry,
    MAX_GUARD_CF_ENTRIES, PeLoadConfig, guard_table_stride,
    read_guard_address_taken_iat_entry_table, read_guard_cf_function_table,
    read_guard_eh_continuation_table, read_guard_long_jump_target_table, read_guard_table,
    read_guard_table_declaration, read_pe_load_config, read_se_handler_table,
};
pub use pe_load_note::{ExportTable, LoadNote};
pub use pe_process::PeProcess;
pub use pe_relocations::{
    MAX_RELOCATION_BLOCKS, RelocationBlock, apply_relocations, relocation_blocks,
};
pub use pe_resources::{
    PeResource, ResourceId, ResourceLanguages, ResourceMiss, find_resource, lookup_resource,
    read_pe_resources,
};
pub use pe_seeds::{
    EntryKind, Seed, entry_points, entry_points_with_diagnostics, handler_data_seeds, scope_seeds,
    xfg_hash_of,
};
pub use peb::{SYNTHETIC_PEB_SIZE, SyntheticPeb};
pub use process_trait::{DynamicFunctionTable, HandleEntry, ModuleHit, ModuleInfo, ProcessTrait};
/// Interpreter causes retained by the bare [`ExecutionController`]. Downcast the
/// returned error to [`EmulatorError`] rather than matching its display text.
pub use remu64::{
    AccessKind, Budget, BudgetResource, BudgetSpent, EmulatorError, MaskedSimdRunError,
};
pub use syscall::{CallAbi, GuestEngine, NtStatus, SyscallDispatcher};
pub use thread_context::{ProcessArchitecture, ThreadContext, apply_thread_context};
pub use unwind::{
    ContextPointers, Epilogue, HandlerType, MAX_CHAIN_DEPTH, StackAdjust, Terminator, Unwound,
    epilogue_at, virtual_unwind,
};
pub use vm_context::{VMContext, call_site_rsp};
pub use win32_call::{
    Abi, MarshalledWin32Call, Win32Argument, return_kind_for_aggregate, setup_win32_call,
};
pub use winapi::{ApiCall, ApiHandler, TebLayout, WinEnvState, WindowsEnvironment};
pub use zero_fill::ZeroPageFiller;
// Wave 6 task 4: provenance and identity.
pub use pe_clr::{ClrHeader, read_clr_header, read_clr_header_typed};
// Wave 6 task 12: managed images, the .NET metadata tables.
pub use clr_metadata::{
    ClrMetadataError, ManagedImage, ManagedMethod, ManagedType, read_clr_metadata,
    read_managed_image,
};
pub use pe_dvrt::{
    DvrtFixup, DvrtKind, DvrtPage, DynamicRelocation, DynamicRelocationTable,
    read_dynamic_relocation_table, read_dynamic_relocation_table_typed,
};
pub use pe_identity::{
    DigestAlgorithm, authentihash, authentihash_typed, imphash, imphash_of, imphash_string,
};
pub use pe_image::{
    checksum, checksum_matches, checksum_matches_typed, checksum_typed, overlay, overlay_typed,
};
pub use pe_provenance::PeProvenanceError;
pub use pe_rich::{MsvcBuild, RichEntry, RichHeader, RichToolKind, read_rich_header, rich_hash};
pub use pe_security::{SecurityFeatures, security_features, security_features_typed};
// Wave 6 task 5: anomalies, strings and resources.
pub use pe_anomalies::{
    Anomaly, ENTROPY_THRESHOLD, PACKER_SECTION_NAMES, VIRTUAL_TO_RAW_RATIO, packer_family,
    read_pe_anomalies, read_pe_anomalies_typed, shannon_entropy,
};
pub use pe_resources::{
    EmbeddedImage, EmbeddedKind, PeResourceDataError, RT_BITMAP, RT_RCDATA, RT_STRING, StringTable,
    embedded_images, embedded_images_in, resource_entries_of_kind, string_table, string_table_with,
    string_table_with_diagnostics, string_tables, string_tables_with_diagnostics,
};
// Wave 6 task 3: C++ EH handler data.
pub use pe_cxx_eh::{
    CallEnd, CatchAdjectives, CatchFunclet, CatchHandler, CaughtType, CaughtTypeGap,
    ContinuationGap, Continuations, CxxFuncInfo, CxxHandlerKind, FrameThis, FuncInfo3, FuncInfo4,
    FuncletArg, FuncletExit, FuncletTarget, FuncletThis, HOPS, HandlerTargetKind, IpToState,
    Layout, MAX_CXX_EH_HANDLERS, MAX_CXX_EH_IP_ENTRIES, MAX_CXX_EH_SEGMENTS, MAX_CXX_EH_STATES,
    MAX_CXX_EH_TRY_BLOCKS, NoReturnBasis, PeCxxEhError, PrologForm, RecordAt, RecordBase,
    RecordGap, RecordPlace, SeparatedSegment, TargetGap, TryBlock, UnwindAction, UnwindEntry,
    UnwindFunclet, UnwindFuncletKind, X86CxxFrame, X86EhProlog, X86EhThunk, X86HandlerTarget,
    cxx_func_info_of, cxx_func_info_of_typed, read_cxx_func_info, read_cxx_func_info_typed,
    read_func_info3, read_func_info3_typed, read_func_info4, read_func_info4_typed, x86_cxx_frame,
    x86_eh_thunk,
};
pub use pe_exception::{
    identify_handler_by_code, resolve_handler_kind, resolve_handler_kind_with_evidence,
};
pub use pe_seeds::{CxxFuncletKind, cxx_handler_data_seeds, cxx_seeds};
// Wave 6 task 7: the API set, forwarders to the end, imports out of a dump.
pub use apiset::{ApiSetEntry, ApiSetError, ApiSetMap};
pub use pe_exports::{
    ForwarderError, ForwarderResolution, ForwarderStop, MAX_FORWARDER_DEPTH, ResolvedForwarder,
    resolve_forwarder, resolve_forwarder_from, resolve_forwarder_from_typed,
    resolve_forwarder_typed,
};
pub use pe_imports::{iat_range, iat_range_from_memory};
pub use pe_imports_rebuild::{
    ExportsOf, ImportDirectoryBuilder, ImportRebuildContext, PeImportsRebuildError,
    RebuiltImportDirectory, RebuiltImports, ShimRedirect, UnresolvedSlot, find_iat_candidates,
    find_iat_candidates_typed, rebuild_delay_imports_from_memory,
    rebuild_delay_imports_from_memory_typed, rebuild_imports_from_memory,
    rebuild_imports_from_memory_typed, rebuild_imports_from_memory_with_context_typed,
    rebuild_imports_from_memory_with_diagnostics,
};
pub use peb::{api_set_map_offset, api_set_map_pointer};
// Wave 6 task 6: type recovery.
pub use rtti::{
    PeRttiError, RecoverOptions, SymbolLookup, TypeInfo, recover_types, recover_types_from_memory,
    recover_types_from_memory_typed, recover_types_from_memory_with, recover_types_typed,
    recover_types_with,
};
// Wave 6 task 8: dumps.
pub use call_stack::{
    CallStackOptions, Frame, FrameKind, UnwindTables, WalkStop, call_stack, call_stack_with,
    check_table,
};
pub use minidump_modules::{
    CrashSummary, DiskImageOptions, DiskImageOutcome, DiskImageRefusal, DumpWithDiskImages,
    HeaderLayout, HeaderVerdict, HiddenEvidence, HiddenModule, IdentityCheck, ModuleCapture,
    ModuleExtent, ModuleName, ModuleNameSource, ModuleProvenance, ModuleSet, RecordedPathShape,
    SetModule, TypedRun,
};
pub use minidump_streams::{
    MiscInfo, parse_comment_stream_a, parse_comment_stream_w, parse_misc_info,
};
pub use pe_image::ImageSource;
pub use peb::{
    LDR_FLAG_PROCESS_ATTACH_CALLED, LDR_FLAG_SHIM_DLL, LdrEntry, LdrList, ldr_pointer,
    peb_image_base_address, walk_ldr_list,
};
// Wave 6 task 6b: pointer tables.
pub use pointer_tables::{
    JumpTableKind, PointerTablesError, PtrTable, TableEnd, TableShape, jump_tables_in,
    pointer_tables, pointer_tables_from_memory,
};
// Wave 6 task 11: the symbol map without a PDB.
pub use function_map::{Candidate, DataSymbol, Function, FunctionCode, FunctionMap, NameSource};
// Wave 6 task 11b.
pub use pe_seh::{
    ScopeRecognition, SehFunction, SehTargets, read_pe_seh_targets, read_pe_seh_targets_with,
    scope_structure_mismatch,
};
pub use symbolizer::SymbolSource;
// Task R1: one parsed-image context the seed and pointer-table readers share.
pub use parsed_image::ParsedImage;
pub use pe_seeds::{cxx_seeds_from_parsed, scope_seeds_from_parsed};
pub use pointer_tables::{pointer_tables_from_parsed, pointer_tables_from_parsed_with_symbols};

use anyhow::Result;
use minidump::MmapMinidump;

use crate::symbolizer::Symbolizer;

/// The crate's front door: the two-step *load a dump, get an executor* path,
/// without importing the four types it goes through.
///
/// Every function here forwards to an inherent constructor and adds nothing.
/// It exists so that the common case reads as two lines — see
/// `examples/string_encryption_fun.rs` — while a caller doing anything else
/// uses [`MinidumpLoader`] and [`FunctionExecutor`] directly. A process source
/// that is not a minidump (a [`PeProcess`], say) skips the first step and goes
/// straight to [`create_executor`](Self::create_executor).
pub struct DumpExec;

impl DumpExec {
    /// Open and parse a minidump from disk, owning the mapping.
    ///
    /// The `'static` is real rather than a leak: the returned loader owns the
    /// `MmapMinidump` it borrows from. Use
    /// [`from_minidump`](Self::from_minidump) when the mapping is already open
    /// and should outlive or be shared with the loader.
    pub fn load_minidump<P: AsRef<std::path::Path>>(path: P) -> Result<MinidumpLoader<'static>> {
        MinidumpLoader::load(path)
    }

    /// Parse a minidump the caller has already mapped, borrowing it.
    ///
    /// The loader is tied to `dump`'s lifetime, which is what lets two loaders
    /// share one mapping — a WoW64 dump's two views, for instance.
    pub fn from_minidump<'a>(dump: &'a MmapMinidump) -> Result<MinidumpLoader<'a>> {
        MinidumpLoader::from_minidump(dump)
    }

    /// Build a guest over `process` and return the executor that calls into
    /// it. Trace lines will carry bare addresses; use
    /// [`create_executor_with_symbolizer`](Self::create_executor_with_symbolizer)
    /// for names.
    pub fn create_executor<P: ProcessTrait>(process: &P) -> Result<FunctionExecutor<'_>> {
        FunctionExecutor::new(process)
    }

    /// [`create_executor`](Self::create_executor) with symbol resolution
    /// installed, so a trace reads `module!function+0x…`.
    ///
    /// The symbolizer is consulted only while tracing, so this costs nothing
    /// on a run that never turns tracing on.
    pub fn create_executor_with_symbolizer<P: ProcessTrait>(
        process: &P,
        symbolizer: Box<dyn Symbolizer>,
    ) -> Result<FunctionExecutor<'_>> {
        FunctionExecutor::new_with_symbolizer(process, symbolizer)
    }
}
