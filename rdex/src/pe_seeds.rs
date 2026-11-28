//! Function seeds: every address a PE names as a place code starts, gathered
//! from the tables a disassembler's `call`-following discovery cannot reach
//! — wave 6, task 2 (VectRE items 9 and 10a; audit decisions D4, D8, D9).
//!
//! # What a seed is, and to whom
//!
//! The consumer's `discover_functions` (`vect-analysis/src/discovery.rs`)
//! takes a list of addresses it treats as function starts and grows the set
//! from there — direct calls, code addresses used as values, pointer
//! tables. Its seeds were the entry point, the exports and `.pdata`; on
//! `vectre.exe` it measured **616 of 14,700** functions reachable only
//! through pointer tables, most of which the linker had already listed for
//! Control Flow Guard. [`entry_points`] is that list: the entry point (named
//! [`EntryKind::DllMain`] for a DLL so the consumer can label it), the TLS
//! callbacks, every `GuardCFFunctionTable` entry with its flags and, where
//! the entry says so, its XFG hash, the `GuardEHContinuationTable`, the
//! `GuardLongJumpTargetTable`, the `GuardAddressTakenIatEntryTable` (IAT
//! *slots*, named apart so a consumer does not disassemble them), the PE32
//! `SEHandlerTable`, and the exports — deduplicated by `(va, kind)`, sorted
//! by VA. [`scope_seeds`] adds the `__try` funclets: every `__except`
//! filter and every `__finally` handler the `.pdata` table's
//! `__C_specific_handler` / `__GSHandlerCheck_SEH` scope tables name (item
//! 10a), through [`crate::pe_exception::scope_table_of`].
//!
//! # Every seed is held to a code section — D4's bitmap
//!
//! A table entry is a promise the linker made, and this reader checks it
//! before handing it on: every seed of a code kind must lie in an
//! executable section ([`PeImage::is_code_rva`], one bit test on the page
//! bitmap built at load), and an address-taken IAT entry must lie inside
//! the image. One that does not is **dropped and named** — a
//! [`Severity::Degraded`](crate::Severity::Degraded) `PE0018` entry in the [`Diagnostics`] beside the
//! list, never a silent omission and never a seed the consumer would
//! disassemble as garbage. An export that names data (an exported table,
//! `seeds_dispatch_table` in the fixture) is not a seed and not a finding:
//! a data export is a legitimate thing, not a broken table entry. The
//! `__except` landing pad a scope record's `JumpTarget` names is not a
//! seed either — it lies inside its parent's body (`seh_simple`'s at
//! `0x106e` inside `0x1060..0x1076`, measured), and a seed there would split
//! the function; it is available from the [`ScopeTable`] itself, and under
//! `/guard:ehcont` the EH-continuation table lists it as a continuation.
//!
//! # Ceilings
//!
//! Every table's count is held to
//! [`MAX_GUARD_CF_ENTRIES`](crate::limits::MAX_GUARD_CF_ENTRIES) and the
//! TLS array to [`MAX_TLS_CALLBACKS`](crate::limits::MAX_TLS_CALLBACKS) by
//! the readers this one calls; a table over its ceiling is a refusal by
//! name from the reader that owns it, and this reader passes it up whole
//! (item 24: full result or named refusal).
//!
//! # What was measured (2026-09-19, `tests/pe_seeds_host_oracle.rs`)
//!
//! The first leg is `tests/cxx_fixture/src/seeds.c` compiled by the host's
//! `cl.exe` (x64 with `/guard:cf /guard:xfg /guard:ehcont`, x86 with
//! `/guard:cf` — the x86 linker refuses XFG), where every table's contents
//! are known from the source and named by the PDB: two TLS callbacks the
//! host really calls on `LoadLibrary` (their hit counters read back through
//! the loaded module), three address-taken functions in the CFG table, one
//! `setjmp` return in the long-jump table, one address-taken import in the
//! IAT-entry table, three EH continuations. The second leg is the shipped
//! DLLs: `shlwapi.dll` and `dbghelp.dll` carry two TLS callbacks each,
//! compared against the loaded module's array through the relocation delta;
//! the Windows SDK's `dxil.dll` carries 536 real XFG hashes. And the scope tables
//! `seh.c`'s functions get are compared with the source's `__try` shapes and
//! read by the same reader the exception dispatcher's shim uses.

use crate::cancel::{self, Checkpoint, ReadOptions};
use crate::diagnostics::{self, Diagnostics, Refusal};
use crate::parsed_image::ParsedImage;
use crate::pe_cxx_eh::{CxxFuncInfo, cxx_func_info_of_typed};
use crate::pe_exception::{HandlerKind, resolve_handler_kind_with_evidence};
use crate::pe_exception::{
    RUNTIME_FUNCTION_INDIRECT, ScopeTable, UNW_FLAG_CHAININFO, UNW_FLAG_EHANDLER,
    UNW_FLAG_UHANDLER, read_unwind_info, scope_table_of,
};
use crate::pe_exports::{PeExportTarget, read_pe_exports};
/// The read-only [`MemoryTrait`](remu64::memory::MemoryTrait) view of a
/// [`PeImage`], kept at this path from the first draft; it lives in
/// [`crate::pe_image`] now (fix round 1, L13).
pub use crate::pe_image::ImageMemory;
use crate::pe_image::PeImage;
use crate::pe_load_config::{
    GuardTable, IMAGE_GUARD_FLAG_FID_XFG, read_guard_table, read_guard_table_declaration,
    read_pe_load_config, read_se_handler_table,
};
use anyhow::{Context, Result};
use std::collections::BTreeMap;

/// Where a seed came from. `#[non_exhaustive]`: task 3 adds the C++ EH
/// funclets (`CxxFunclet`), and a later reader may add more.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum EntryKind {
    /// `AddressOfEntryPoint` of an executable.
    EntryPoint,
    /// `AddressOfEntryPoint` of a DLL — `DllMain`'s CRT wrapper, named apart
    /// so the consumer can label it.
    DllMain,
    /// One entry of the TLS directory's callback array.
    TlsCallback,
    /// One `GuardCFFunctionTable` entry: a valid indirect-call target — a
    /// function whose address is taken, or an export.
    GuardCfFunction {
        /// The entry's `IMAGE_GUARD_FLAG_*` byte, `0` for a stride-4 table.
        flags: u8,
        /// The XFG hash in the eight bytes before the function, when the
        /// entry carries `IMAGE_GUARD_FLAG_FID_XFG`.
        xfg_hash: Option<u64>,
    },
    /// One `GuardEHContinuationTable` entry: an address an exception
    /// dispatch may resume at.
    GuardEhContinuation,
    /// One `GuardAddressTakenIatEntryTable` entry — an IAT **slot** whose
    /// contents are taken as a value; `va` is the slot, not code.
    GuardAddressTakenIatEntry,
    /// One `GuardLongJumpTargetTable` entry: a `setjmp` return address.
    GuardLongJumpTarget,
    /// One PE32 `SEHandlerTable` entry: a SafeSEH-registered handler.
    SeHandler,
    /// An export that names code.
    Export {
        /// The export's ordinal.
        ordinal: u32,
    },
    /// An `__except` filter funclet, from a scope table.
    ScopeFilter,
    /// A `__finally` funclet, from a scope table.
    ScopeHandler,
    /// A C++ EH funclet, from a `FuncInfo` (wave 6 task 3, item 10b).
    CxxFunclet {
        /// Which kind of funclet.
        kind: CxxFuncletKind,
    },
    /// The language-specific handler an x64 `UNWIND_INFO` names
    /// (`ExceptionHandler`, under `UNW_FLAG_EHANDLER` / `UNW_FLAG_UHANDLER`)
    /// — `__C_specific_handler`'s import thunk, a `__GSHandlerCheck*`, a
    /// runtime's own personality routine. Wave 6 task 11b (VectRE's
    /// `read_pe_seh_targets` request): [`crate::pe_seh::read_pe_seh_targets`].
    ExceptionHandler,
}

/// Which C++ EH funclet a [`EntryKind::CxxFunclet`] seed is.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum CxxFuncletKind {
    /// A `catch` funclet: a `HandlerType`'s `dispOfHandler`.
    Catch,
    /// An unwind action: an `UnwindMapEntry`'s `action` — a destructor
    /// (v4 `DtorWithObj`/`DtorWithPtrToObj`) or a funclet that knows what
    /// to destroy (v3; v4 `RVA`).
    UnwindAction,
    /// The start of a separated code segment of a v4 function
    /// (`SepIPtoStateMapEntry4::addrStartRVA`) — a fragment POGO or BBT
    /// moved, with its own `RUNTIME_FUNCTION`.
    SeparatedSegment,
}

impl EntryKind {
    /// Whether a seed of this kind is expected to be code — every kind but
    /// the IAT slot.
    pub fn is_code(&self) -> bool {
        !matches!(self, EntryKind::GuardAddressTakenIatEntry)
    }

    /// A short name for messages and listings.
    pub fn label(&self) -> &'static str {
        match self {
            EntryKind::EntryPoint => "entry point",
            EntryKind::DllMain => "DllMain",
            EntryKind::TlsCallback => "TLS callback",
            EntryKind::GuardCfFunction { .. } => "GuardCFFunctionTable entry",
            EntryKind::GuardEhContinuation => "GuardEHContinuationTable entry",
            EntryKind::GuardAddressTakenIatEntry => "GuardAddressTakenIatEntryTable entry",
            EntryKind::GuardLongJumpTarget => "GuardLongJumpTargetTable entry",
            EntryKind::SeHandler => "SEHandlerTable entry",
            EntryKind::Export { .. } => "export",
            EntryKind::ScopeFilter => "__except filter",
            EntryKind::ScopeHandler => "__finally handler",
            EntryKind::CxxFunclet {
                kind: CxxFuncletKind::Catch,
            } => "catch funclet",
            EntryKind::CxxFunclet {
                kind: CxxFuncletKind::UnwindAction,
            } => "unwind action",
            EntryKind::CxxFunclet {
                kind: CxxFuncletKind::SeparatedSegment,
            } => "separated code segment",
            EntryKind::ExceptionHandler => "exception handler",
        }
    }
}

/// One seed: an absolute address at the image's mapped base, and where it
/// came from. `#[non_exhaustive]` (fix round 1, L12): a later reader may
/// add a section or a name; match on the fields, build with [`Seed::new`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Seed {
    /// The address, at [`PeImage::base`].
    pub va: u64,
    /// Which table or field named it.
    pub kind: EntryKind,
}

impl Seed {
    /// A seed at `va` of `kind`.
    pub fn new(va: u64, kind: EntryKind) -> Self {
        Seed { va, kind }
    }
}

/// Every seed the image's headers and tables name — see the module doc —
/// deduplicated by `(va, kind)` and sorted by VA. The findings
/// ([`entry_points_with_diagnostics`]) are dropped here; a caller that wants
/// to know what was dropped and why asks that one.
pub fn entry_points(image: &PeImage) -> Result<Vec<Seed>> {
    entry_points_with_diagnostics(image).map(|(seeds, _)| seeds)
}

/// [`entry_points`] with the findings: every table entry dropped for
/// lying outside a code section (or, for an IAT entry, outside the image)
/// is a `PE0018` [`Severity::Degraded`](crate::Severity::Degraded) entry naming the table and the
/// address. A table a reader refuses (over its ceiling, outside the image)
/// is an error, never a shorter list.
pub fn entry_points_with_diagnostics(image: &PeImage) -> Result<(Vec<Seed>, Diagnostics)> {
    let mut seeds = Vec::new();
    let mut diagnostics = Diagnostics::new();
    let base = image.base();

    if let Some(entry) = image.entry_point() {
        let kind = if image.is_dll() {
            EntryKind::DllMain
        } else {
            EntryKind::EntryPoint
        };
        push_checked(image, &mut seeds, &mut diagnostics, entry, kind);
    }

    for callback in image
        .tls_callbacks()
        .context("reading the TLS callbacks for the seed list")?
    {
        push_checked(
            image,
            &mut seeds,
            &mut diagnostics,
            callback,
            EntryKind::TlsCallback,
        );
    }

    // L2: what the structure declares and the loader would not gate on —
    // a count with no table, a table whose PRESENT flag is clear — is a
    // note, never silent.
    let guard_flags = read_pe_load_config(image)
        .context("reading the load config for the seed list")?
        .and_then(|config| config.guard_flags);
    for table in [
        GuardTable::CfFunction,
        GuardTable::EhContinuation,
        GuardTable::AddressTakenIatEntry,
        GuardTable::LongJumpTarget,
    ] {
        let Some((va, count)) = read_guard_table_declaration(image, table)? else {
            continue;
        };
        if va == 0 && count != 0 {
            diagnostics.push(Refusal::note(
                table.field_name(),
                format!(
                    "the load config declares {count} {} entries with a zero table VA; nothing is read from it",
                    table.field_name()
                ),
                diagnostics::GUARD_TABLE_DECLARATION_INCONSISTENT,
            ));
        }
        if va != 0 && guard_flags.is_some_and(|flags| flags & table.present_flag() == 0) {
            diagnostics.push(Refusal::note(
                table.field_name(),
                format!(
                    "the load config declares a {} at {va:#x} ({count} entries) while GuardFlags ({:#x}) has its present bit ({:#x}) clear; the loader would ignore it, this reader reads what is declared",
                    table.field_name(),
                    guard_flags.unwrap_or(0),
                    table.present_flag()
                ),
                diagnostics::GUARD_TABLE_DECLARATION_INCONSISTENT,
            ));
        }
    }

    for entry in read_guard_table(image, GuardTable::CfFunction)
        .context("reading the CFG function table for the seed list")?
    {
        let xfg_hash = if entry.flags & IMAGE_GUARD_FLAG_FID_XFG != 0 {
            match xfg_hash_of(image, entry.rva) {
                Some(hash) => Some(hash),
                None => {
                    diagnostics.push(Refusal::note(
                        "GuardCFFunctionTable",
                        format!(
                            "the entry at RVA {:#x} carries IMAGE_GUARD_FLAG_FID_XFG but the eight bytes before it are not in the function's code section; the seed is kept without a hash",
                            entry.rva
                        ),
                        diagnostics::GUARD_TABLE_DECLARATION_INCONSISTENT,
                    ));
                    None
                }
            }
        } else {
            None
        };
        push_checked(
            image,
            &mut seeds,
            &mut diagnostics,
            base.wrapping_add(u64::from(entry.rva)),
            EntryKind::GuardCfFunction {
                flags: entry.flags,
                xfg_hash,
            },
        );
    }

    for (table, kind) in [
        (GuardTable::EhContinuation, EntryKind::GuardEhContinuation),
        (GuardTable::LongJumpTarget, EntryKind::GuardLongJumpTarget),
        (
            GuardTable::AddressTakenIatEntry,
            EntryKind::GuardAddressTakenIatEntry,
        ),
    ] {
        for entry in read_guard_table(image, table)
            .with_context(|| format!("reading the {} for the seed list", table.field_name()))?
        {
            push_checked(
                image,
                &mut seeds,
                &mut diagnostics,
                base.wrapping_add(u64::from(entry.rva)),
                kind,
            );
        }
    }

    for rva in
        read_se_handler_table(image).context("reading the SafeSEH table for the seed list")?
    {
        push_checked(
            image,
            &mut seeds,
            &mut diagnostics,
            base.wrapping_add(u64::from(rva)),
            EntryKind::SeHandler,
        );
    }

    for export in read_pe_exports(image).context("reading the exports for the seed list")? {
        if let PeExportTarget::Address { rva } = export.target
            && image.is_code_rva(rva)
        {
            seeds.push(Seed::new(
                base.wrapping_add(u64::from(rva)),
                EntryKind::Export {
                    ordinal: u32::from(export.ordinal),
                },
            ));
        }
    }

    seeds.sort_unstable();
    seeds.dedup();
    Ok((seeds, diagnostics))
}

/// Push `va` as a seed of `kind` when it lies where that kind belongs —
/// in an executable section for a code kind, inside the image for an IAT
/// slot — else record a `PE0018` and drop it.
pub(crate) fn push_checked(
    image: &PeImage,
    seeds: &mut Vec<Seed>,
    diagnostics: &mut Diagnostics,
    va: u64,
    kind: EntryKind,
) {
    let rva = va
        .checked_sub(image.base())
        .filter(|rva| *rva < image.size_of_image())
        .and_then(|rva| u32::try_from(rva).ok());
    let placed = match (kind.is_code(), rva) {
        (true, Some(rva)) => image.is_code_rva(rva),
        (false, Some(_)) => true,
        (_, None) => false,
    };
    if placed {
        seeds.push(Seed::new(va, kind));
        return;
    }
    diagnostics.push(Refusal::degraded(
        kind.label(),
        format!(
            "the {} at {va:#x} lies {} of the image mapped at {:#x} ({:#x} bytes); it is dropped from the seed list rather than handed on as code",
            kind.label(),
            if rva.is_some() {
                "outside every executable section"
            } else {
                "outside"
            },
            image.base(),
            image.size_of_image()
        ),
        diagnostics::SEED_OUTSIDE_CODE,
    ));
}

/// The XFG hash of the function at `rva`: the eight bytes before its first
/// instruction, or `None` when they are not in code — the hash sits in the
/// function's own section, so `rva - 8` must be code too (page granularity
/// suffices, sections are page-aligned), else the read would hand back the
/// previous section's or the headers' last eight bytes as a hash (fix round
/// 1, L1). Reads what is there and checks nothing else — the flag byte is
/// what says whether the bytes are a hash (`IMAGE_GUARD_FLAG_FID_XFG`), and
/// the caller asks only then. Measured on the `appverifUI.dll` of 2026-09-19
/// (42 entries; its later builds have none): the
/// hash's **low byte** — the first of the eight in the file — is
/// `0x71`..`0x7f` on every entry (`7148da56963ef185` on disk is
/// `0x85f13e9656da4871`), the low bits the XFG scheme sets to mark a hash.
pub fn xfg_hash_of(image: &PeImage, rva: u32) -> Option<u64> {
    let before = rva.checked_sub(8)?;
    if !image.is_code_rva(before) || !image.is_code_rva(rva) {
        return None;
    }
    image.image().read_u64(before as usize)
}

/// The funclets a scope table names, as seeds above `base`: every
/// `__except` filter as [`EntryKind::ScopeFilter`] and every `__finally`
/// handler as [`EntryKind::ScopeHandler`]. A constant
/// `EXCEPTION_EXECUTE_HANDLER` has no filter and yields nothing; the
/// `__except` landing pad is not a function (module doc) and yields nothing.
/// Not deduplicated — the same funclet can serve two scopes — and not held
/// to a code section: the caller that has the image does that
/// ([`scope_seeds`] does).
pub fn handler_data_seeds(table: &ScopeTable, base: u64) -> Vec<Seed> {
    let mut seeds = Vec::new();
    for entry in &table.entries {
        if let Some(filter) = entry.filter_rva() {
            seeds.push(Seed::new(
                base.wrapping_add(u64::from(filter)),
                EntryKind::ScopeFilter,
            ));
        }
        if let Some(handler) = entry.finally_rva() {
            seeds.push(Seed::new(
                base.wrapping_add(u64::from(handler)),
                EntryKind::ScopeHandler,
            ));
        }
    }
    seeds
}

/// The context's exception directory, its refusal as the `anyhow::Error`
/// [`crate::pe_exception::read_pe_exception_directory`] gives for it — the
/// same typed error inside, so a caller's `downcast_ref` still finds it.
fn exception_directory_of<'p>(
    parsed: &'p ParsedImage<'_>,
) -> Result<&'p [crate::pe_exception::PeRuntimeFunction]> {
    parsed
        .exception_directory()
        .map_err(|error| anyhow::Error::from(error.clone()))
}

/// The scope-table funclets of every function in the image's `.pdata`
/// table whose handler `handler_names` resolves to a scope-table kind
/// (`__C_specific_handler`, `__GSHandlerCheck_SEH`), as seeds, each held to
/// a code section like [`entry_points`]'s (`PE0018` otherwise), deduplicated
/// and sorted. Chained entries and entries without a handler contribute
/// nothing; an entry whose `UNWIND_INFO` cannot be read is an error naming
/// it. Empty for an image without an exception directory (every PE32).
///
/// The resolver is the caller's — [`crate::pe_exception::handler_name_in_image`]
/// over the image's imports and exports (and a PDB, when there is one) is
/// the one for a file.
pub fn scope_seeds(
    image: &PeImage,
    handler_names: &dyn Fn(u64) -> Option<String>,
) -> Result<(Vec<Seed>, Diagnostics)> {
    scope_seeds_from_parsed(&ParsedImage::new(image), handler_names)
}

/// [`scope_seeds`] over a [`ParsedImage`]: the exception directory is the
/// context's — read once for every reader that shares the context, or handed
/// in by the caller — rather than read again here (VectRE request R1). The
/// same seeds, diagnostics and errors as [`scope_seeds`] on the context's
/// image: a refused exception directory is the same
/// [`PeExceptionError`](crate::pe_exception::PeExceptionError), inside the
/// same `anyhow::Error`.
pub fn scope_seeds_from_parsed(
    parsed: &ParsedImage<'_>,
    handler_names: &dyn Fn(u64) -> Option<String>,
) -> Result<(Vec<Seed>, Diagnostics)> {
    scope_seeds_under(parsed, handler_names, &Checkpoint::never())
}

/// [`scope_seeds_from_parsed`] under `options` (task R8): the same seeds
/// and diagnostics, or an error whose root is
/// [`Cancelled`](crate::cancel::Cancelled) once the options' probe answers
/// `true` — never a list read in part. [`scope_seeds`] over an image is this
/// over `ParsedImage::new(image)`.
pub fn scope_seeds_from_parsed_with(
    parsed: &ParsedImage<'_>,
    handler_names: &dyn Fn(u64) -> Option<String>,
    options: &ReadOptions,
) -> Result<(Vec<Seed>, Diagnostics)> {
    let checkpoint = options.checkpoint();
    let found = scope_seeds_under(parsed, handler_names, &checkpoint)?;
    Ok(checkpoint.finish(found)?)
}

/// The body of the scope-seed doors: one `UNWIND_INFO` and at most one
/// scope table per entry, asked every [`cancel::PER_READ`] entries.
fn scope_seeds_under(
    parsed: &ParsedImage<'_>,
    handler_names: &dyn Fn(u64) -> Option<String>,
    checkpoint: &Checkpoint<'_>,
) -> Result<(Vec<Seed>, Diagnostics)> {
    let image = parsed.image();
    let mut seeds = Vec::new();
    let mut diagnostics = Diagnostics::new();
    let memory = image.as_memory();
    let base = image.base();
    let mut stride = checkpoint.stride(cancel::PER_READ);
    for entry in exception_directory_of(parsed)? {
        if stride.tick() {
            return Err(cancel::Cancelled.into());
        }
        if entry.unwind_info & RUNTIME_FUNCTION_INDIRECT != 0 {
            // A fragment registered through another entry: the primary's
            // scopes are read at the primary.
            continue;
        }
        let info = read_unwind_info(&memory, base, entry.unwind_info).with_context(|| {
            format!(
                "reading the UNWIND_INFO of the RUNTIME_FUNCTION {:#x}..{:#x} for the scope seeds",
                entry.begin, entry.end
            )
        })?;
        if info.flags & UNW_FLAG_CHAININFO != 0
            || info.flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER) == 0
        {
            continue;
        }
        let Some(table) = scope_table_of(&memory, base, &info, handler_names)? else {
            continue;
        };
        for seed in handler_data_seeds(&table, base) {
            push_checked(image, &mut seeds, &mut diagnostics, seed.va, seed.kind);
        }
    }
    seeds.sort_unstable();
    seeds.dedup();
    Ok((seeds, diagnostics))
}

// ===========================================================================
// C++ EH funclets (wave 6 task 3, item 10b)
// ===========================================================================

/// The funclets a C++ `FuncInfo` names, as seeds above `base`: every catch
/// handler as [`CxxFuncletKind::Catch`], every unwind action — a destructor
/// or an unwind funclet — as [`CxxFuncletKind::UnwindAction`], and every
/// separated code segment of a v4 function as
/// [`CxxFuncletKind::SeparatedSegment`]. A v4 catch clause's continuation
/// addresses are inside the parent's body (where normal flow resumes) and
/// are not seeds, like the `__except` landing pad. Not deduplicated and
/// not held to a code section: [`cxx_seeds`] does both.
pub fn cxx_handler_data_seeds(info: &CxxFuncInfo, base: u64) -> Vec<Seed> {
    let mut seeds = Vec::new();
    for entry in info.unwind_map() {
        if let Some(rva) = entry.action.action_rva() {
            seeds.push(Seed::new(
                base.wrapping_add(u64::from(rva)),
                EntryKind::CxxFunclet {
                    kind: CxxFuncletKind::UnwindAction,
                },
            ));
        }
    }
    for handler in info.catch_handlers() {
        seeds.push(Seed::new(
            base.wrapping_add(u64::from(handler.handler_rva)),
            EntryKind::CxxFunclet {
                kind: CxxFuncletKind::Catch,
            },
        ));
    }
    if let CxxFuncInfo::V4(v4) = info {
        for segment in &v4.separated_segments {
            seeds.push(Seed::new(
                base.wrapping_add(u64::from(segment.start_rva)),
                EntryKind::CxxFunclet {
                    kind: CxxFuncletKind::SeparatedSegment,
                },
            ));
        }
    }
    seeds
}

/// The C++ EH funclets of every function in the image's `.pdata` table
/// whose handler is a C++ kind — `__CxxFrameHandler3`, `__CxxFrameHandler4`,
/// `__GSHandlerCheck_EH`, `__GSHandlerCheck_EH4` — as seeds, each held to a
/// code section like [`entry_points`]'s (`PE0018` otherwise), deduplicated
/// and sorted. The handler is resolved by **name** through `handler_names`
/// first and by **code shape** second
/// ([`crate::pe_exception::resolve_handler_kind`]): a handler no name
/// knows and a shape identifies is a `PE0030` note, once per handler,
/// saying which shape and how many functions use it — that is how a `/MT`
/// binary's nameless CRT, or `ucrtbase.dll`'s, gets its funclets read. A
/// handler with neither a known layout nor a recognised code shape leaves
/// C++ coverage uncertain:
/// `PE0032` reports the affected counts once per result, without assuming
/// that each unknown handler is C++. A
/// `FuncInfo` the reader refuses is a `PE0031` `Degraded` entry naming the
/// function and the refusal, and that function's funclets are absent from
/// the list; chained entries and entries without a handler contribute
/// nothing; an entry whose `UNWIND_INFO` cannot be read is an error naming
/// it. Empty for an image without an exception directory (every PE32 —
/// on x86 the FuncInfo is reached only through the `__ehhandler$` thunk's
/// `mov eax, imm32`, a code question this reader does not ask).
pub fn cxx_seeds(
    image: &PeImage,
    handler_names: &dyn Fn(u64) -> Option<String>,
) -> Result<(Vec<Seed>, Diagnostics)> {
    cxx_seeds_from_parsed(&ParsedImage::new(image), handler_names)
}

/// [`cxx_seeds`] over a [`ParsedImage`]: the exception directory is the
/// context's — read once for every reader that shares the context, or handed
/// in by the caller — rather than read again here (VectRE request R1). The
/// same seeds, diagnostics and errors as [`cxx_seeds`] on the context's
/// image.
pub fn cxx_seeds_from_parsed(
    parsed: &ParsedImage<'_>,
    handler_names: &dyn Fn(u64) -> Option<String>,
) -> Result<(Vec<Seed>, Diagnostics)> {
    cxx_seeds_under(parsed, handler_names, &Checkpoint::never())
}

/// [`cxx_seeds_from_parsed`] under `options` (task R8): the same seeds and
/// diagnostics, or an error whose root is
/// [`Cancelled`](crate::cancel::Cancelled) once the options' probe answers
/// `true` — never a list read in part. [`cxx_seeds`] over an image is this
/// over `ParsedImage::new(image)`.
pub fn cxx_seeds_from_parsed_with(
    parsed: &ParsedImage<'_>,
    handler_names: &dyn Fn(u64) -> Option<String>,
    options: &ReadOptions,
) -> Result<(Vec<Seed>, Diagnostics)> {
    let checkpoint = options.checkpoint();
    let found = cxx_seeds_under(parsed, handler_names, &checkpoint)?;
    Ok(checkpoint.finish(found)?)
}

/// The body of the C++ seed doors, and what the function map runs: one
/// `UNWIND_INFO` and at most one `FuncInfo` per entry, asked every
/// [`cancel::PER_READ`] entries; a cancel is an error whose root is
/// [`Cancelled`](crate::cancel::Cancelled).
pub(crate) fn cxx_seeds_under(
    parsed: &ParsedImage<'_>,
    handler_names: &dyn Fn(u64) -> Option<String>,
    checkpoint: &Checkpoint<'_>,
) -> Result<(Vec<Seed>, Diagnostics)> {
    let image = parsed.image();
    let mut seeds = Vec::new();
    let mut diagnostics = Diagnostics::new();
    let memory = image.as_memory();
    let base = image.base();
    // Handler RVA -> (kind, shape toolset, functions using it), so the
    // shape note is written once per handler rather than once per function.
    let mut handlers: BTreeMap<u32, (Option<HandlerKind>, Option<&'static str>, usize)> =
        BTreeMap::new();
    let mut stride = checkpoint.stride(cancel::PER_READ);
    for entry in exception_directory_of(parsed)? {
        if stride.tick() {
            return Err(cancel::Cancelled.into());
        }
        if entry.unwind_info & RUNTIME_FUNCTION_INDIRECT != 0 {
            continue;
        }
        let info = read_unwind_info(&memory, base, entry.unwind_info).with_context(|| {
            format!(
                "reading the UNWIND_INFO of the RUNTIME_FUNCTION {:#x}..{:#x} for the C++ EH seeds",
                entry.begin, entry.end
            )
        })?;
        if info.flags & UNW_FLAG_CHAININFO != 0
            || info.flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER) == 0
        {
            continue;
        }
        let Some(handler_rva) = info.handler_rva else {
            continue;
        };
        let slot = handlers.entry(handler_rva).or_insert_with(|| {
            let resolved =
                resolve_handler_kind_with_evidence(&memory, base, handler_rva, handler_names);
            (
                resolved.as_ref().map(|(kind, _)| kind.clone()),
                resolved.and_then(|(_, toolset)| toolset),
                0,
            )
        });
        slot.2 += 1;
        let kind = slot.0.clone();
        let resolver = |_: u64| kind.clone();
        match cxx_func_info_of_typed(&memory, base, &info, entry.begin, &resolver) {
            Ok(Some(func_info)) => {
                for seed in cxx_handler_data_seeds(&func_info, base) {
                    push_checked(image, &mut seeds, &mut diagnostics, seed.va, seed.kind);
                }
            }
            Ok(None) => {}
            Err(error) => diagnostics.push(Refusal::degraded(
                "FuncInfo",
                format!(
                    "the FuncInfo of the function at RVA {:#x}..{:#x} (handler {}) was refused and its funclets are absent from the seed list: {error}",
                    entry.begin,
                    entry.end,
                    kind.as_ref().map(|k| k.to_string()).unwrap_or_default()
                ),
                diagnostics::CXX_FUNC_INFO_REFUSED,
            )),
        }
    }
    let mut unknown_handlers = 0usize;
    let mut affected_functions = 0usize;
    for (handler_rva, (kind, toolset, functions)) in &handlers {
        // An arbitrary provider label identifies an address, not a metadata
        // layout. Keep a known scope layout distinct from an opaque name.
        if kind
            .as_ref()
            .is_none_or(|kind| matches!(kind, HandlerKind::Other(_)) && !kind.has_scope_table())
        {
            unknown_handlers += 1;
            affected_functions += functions;
        }
        if let (Some(kind), Some(toolset)) = (kind, toolset) {
            diagnostics.push(Refusal::note(
                "handler",
                format!(
                    "the handler at RVA {handler_rva:#x} has no name in this image and was identified as {kind} by its code shape (the {toolset} layout); {functions} function(s) name it"
                ),
                diagnostics::HANDLER_IDENTIFIED_BY_CODE_SHAPE,
            ));
        }
    }
    if unknown_handlers != 0 {
        diagnostics.push(Refusal::degraded(
            "C++ handler coverage",
            format!(
                "{unknown_handlers} unclassified exception handler(s) used by {affected_functions} function(s); C++ funclet coverage is not established for those functions"
            ),
            diagnostics::CXX_HANDLER_COVERAGE_UNKNOWN,
        ));
    }
    seeds.sort_unstable();
    seeds.dedup();
    Ok((seeds, diagnostics))
}
