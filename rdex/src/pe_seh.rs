//! Exception handlers and scope tables as the x64 `UNWIND_INFO`s declare
//! them — wave 6 task 11b, VectRE's `read_pe_seh_targets` request
//! (`VectRE/docs/rdex-requests-unwind-info.md`, 2026-09-22).
//!
//! # What is read
//!
//! For every **primary** `RUNTIME_FUNCTION` (a chained fragment carries no
//! handler of its own — `UNW_FLAG_CHAININFO` and the handler flags exclude
//! each other — so the handler of a fragment is its primary's, and a
//! `RUNTIME_FUNCTION_INDIRECT` entry is a fragment too) whose `UNWIND_INFO`
//! sets `UNW_FLAG_EHANDLER` or `UNW_FLAG_UHANDLER`: the handler's RVA, where
//! its language-specific data starts, the handler's kind when a name or a
//! measured code shape says it, and — when the data is a
//! `SCOPE_TABLE_AMD64` — the table, record by record ([`SehFunction`]).
//! [`SehTargets::handlers`] is every distinct handler RVA.
//!
//! # When the data is a scope table, and when it is not said to be
//!
//! `ExceptionData` is whatever the handler wants: a `SCOPE_TABLE_AMD64` for
//! `__C_specific_handler` and `__GSHandlerCheck_SEH`, the RVA of a C++
//! `FuncInfo` for `__CxxFrameHandler3/4`, a `/GS` cookie offset for
//! `__GSHandlerCheck`, anything at all for a runtime's own personality
//! routine. Reading it as a scope table without knowing is how a consumer
//! gets four "code addresses" that are the fields of a `FuncInfo`. So a
//! table is read only when one of three things says it is one
//! ([`ScopeRecognition`]):
//!
//! 1. **the handler's name** — an import thunk, an export, the caller's
//!    symbols ([`crate::pe_exception::HandlerNames`]);
//! 2. **the handler's code**, when it has no name — one of the measured
//!    `__C_specific_handler` / `__GSHandlerCheck_SEH` bodies
//!    ([`crate::pe_exception::identify_handler_by_code`]);
//! 3. **the data's structure**, when neither knows the handler — in
//!    **every** function naming that handler, the data is a
//!    `SCOPE_TABLE_AMD64` by [`scope_structure_mismatch`]'s test: a `Count`
//!    within [`MAX_SCOPE_RECORDS`], every record's `BeginAddress <
//!    EndAddress` inside one range of the owning function (its `.pdata`
//!    extent or a chained fragment), `HandlerAddress` either `1`
//!    (`EXCEPTION_EXECUTE_HANDLER`) or an executable RVA (for a
//!    `__finally`, whose `JumpTarget` is 0, it must be code), and
//!    `JumpTarget` either 0 or inside the same function — and at least one
//!    record among them. One function that fails is enough to read none of
//!    that handler's tables (`PE0112` names the function and the check): a
//!    rule that holds "mostly" is a guess.
//!
//! A handler whose name or shape is a kind without a scope table (C++ EH,
//! `__GSHandlerCheck`) is never tested as one. The structural rule is held
//! by `tests/pe_seh_host_oracle.rs` against the names: over the reference
//! DLLs, with every name withheld, it recognises the tables the names
//! recognise and no other.
//!
//! # `JumpTarget` is not a function
//!
//! A scope record's `JumpTarget` is the **`__except` block** — the code the
//! dispatcher resumes at after the filter said `EXCEPTION_EXECUTE_HANDLER`
//! — and it lies **inside the function that owns the scope** (the structural
//! test requires it). It is not a function start, and seeding one splits the
//! function in two. [`SehTargets::seeds`] seeds the handler, every filter
//! (`HandlerAddress` of an `__except` with a filter function) and every
//! `__finally` funclet (`HandlerAddress` of a record whose `JumpTarget` is
//! 0) — exactly what [`crate::pe_seeds::handler_data_seeds`] seeds — and
//! never a `JumpTarget`. [`SehTargets::scopes`] hands the raw four RVAs over
//! in the shape VectRE asked for, with this caveat in its doc.
//!
//! # Degraded, never all-or-nothing
//!
//! A refused exception directory is the one error (there is nothing to read
//! handlers from). An `UNWIND_INFO` that cannot be read is a `PE0110` entry
//! and that function is left out; a table the kind says is there and that
//! cannot be read is a `PE0113` entry; the per-image record budget
//! ([`MAX_SCOPE_RECORDS_PER_IMAGE`]) bounds the reading. A PE32 image has
//! no `.pdata` and answers an empty [`SehTargets`] — its handlers are the
//! SafeSEH table's ([`crate::pe_load_config::read_se_handler_table`]).

use std::collections::BTreeMap;
use std::ops::Range;

use anyhow::Result;
use remu64::memory::MemoryTrait;

use crate::cancel::{self, Checkpoint, ReadOptions};
use crate::diagnostics::{self, Diagnostics, Refusal};
use crate::limits::{MAX_SCOPE_RECORDS, MAX_SCOPE_RECORDS_PER_IMAGE};
use crate::pe_exception::{
    HandlerKind, HandlerNames, PeRuntimeFunction, RUNTIME_FUNCTION_INDIRECT, SCOPE_EXECUTE_HANDLER,
    ScopeEntry, ScopeTable, UNW_FLAG_CHAININFO, UNW_FLAG_EHANDLER, UNW_FLAG_UHANDLER, chain_parent,
    read_pe_exception_directory, read_unwind_info, resolve_handler_kind_with_evidence,
};
use crate::pe_image::PeImage;
use crate::pe_seeds::{EntryKind, Seed, handler_data_seeds, push_checked};

/// What said a function's handler data is a `SCOPE_TABLE_AMD64` — see the
/// module doc.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ScopeRecognition {
    /// The handler's name establishes its scope-table layout (from an
    /// import, an export, or the caller's symbols).
    Name,
    /// No name; the handler's code is a measured `__C_specific_handler` or
    /// `__GSHandlerCheck_SEH` body.
    Shape,
    /// Neither: the data is a scope table by structure in every function
    /// naming the handler.
    Structure,
}

/// One primary function whose `UNWIND_INFO` names a language handler.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SehFunction {
    /// The primary `RUNTIME_FUNCTION`'s `BeginAddress`.
    pub begin: u32,
    /// Its `EndAddress`.
    pub end: u32,
    /// The chained fragments `.pdata` joins to it, in address order — part
    /// of the function for the structural test.
    pub fragments: Vec<Range<u32>>,
    /// `UNWIND_INFO.Flags`: [`UNW_FLAG_EHANDLER`], [`UNW_FLAG_UHANDLER`] or
    /// both.
    pub flags: u8,
    /// `ExceptionHandler`: the handler's RVA.
    pub handler_rva: u32,
    /// Where the handler's data starts: the four bytes after
    /// `ExceptionHandler`.
    pub language_data_rva: Option<u32>,
    /// The handler's kind, when a name or a measured code shape says it
    /// (`None` for a handler only the structure recognised, or nothing).
    pub handler_kind: Option<HandlerKind>,
    /// The scope table, when [`recognised`](Self::recognised) says the data
    /// is one and it could be read.
    pub scope_table: Option<ScopeTable>,
    /// What recognised the data as a scope table; `None` when nothing did.
    pub recognised: Option<ScopeRecognition>,
}

impl SehFunction {
    /// The primary's extent and every fragment.
    pub fn ranges(&self) -> Vec<Range<u32>> {
        std::iter::once(self.begin..self.end)
            .chain(self.fragments.iter().cloned())
            .collect()
    }
}

/// What [`read_pe_seh_targets`] answers.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct SehTargets {
    /// Every distinct handler RVA, ascending.
    pub handlers: Vec<u32>,
    /// Every primary function naming a handler, by `begin`.
    pub functions: Vec<SehFunction>,
    /// What was not read, and why; what the structure recognised.
    pub diagnostics: Diagnostics,
}

impl SehTargets {
    /// VectRE's requested shape: one `(handler_rva, [begin, end, handler,
    /// target, begin, …])` per function **whose scope table was
    /// recognised** — the four RVAs of each record exactly as the file
    /// stores them, `HandlerAddress` `1` and `JumpTarget` `0` included.
    ///
    /// **`target` (`JumpTarget`) is the `__except` block inside the same
    /// function, not a function start**; a `handler` of `1` is the constant
    /// `EXCEPTION_EXECUTE_HANDLER`, not an address. Seed through
    /// [`seeds`](Self::seeds), which knows both.
    pub fn scopes(&self) -> Vec<(u32, Vec<u32>)> {
        self.functions
            .iter()
            .filter_map(|function| {
                let table = function.scope_table.as_ref()?;
                Some((
                    function.handler_rva,
                    table
                        .entries
                        .iter()
                        .flat_map(|e| [e.begin, e.end, e.handler, e.jump_target])
                        .collect(),
                ))
            })
            .collect()
    }

    /// The function starts this answer names, above `image`'s base: every
    /// handler as [`EntryKind::ExceptionHandler`], every filter as
    /// [`EntryKind::ScopeFilter`], every `__finally` funclet as
    /// [`EntryKind::ScopeHandler`] — never a `JumpTarget` (module doc) —
    /// each held to an executable section (`PE0018` otherwise),
    /// deduplicated and sorted.
    pub fn seeds(&self, image: &PeImage) -> (Vec<Seed>, Diagnostics) {
        let base = image.base();
        let mut seeds = Vec::new();
        let mut diagnostics = Diagnostics::new();
        for &handler in &self.handlers {
            push_checked(
                image,
                &mut seeds,
                &mut diagnostics,
                base.wrapping_add(u64::from(handler)),
                EntryKind::ExceptionHandler,
            );
        }
        for function in &self.functions {
            if let Some(table) = &function.scope_table {
                for seed in handler_data_seeds(table, base) {
                    push_checked(image, &mut seeds, &mut diagnostics, seed.va, seed.kind);
                }
            }
        }
        seeds.sort_unstable();
        seeds.dedup();
        (seeds, diagnostics)
    }
}

/// Every handler and scope table `image`'s `.pdata` declares — see the
/// module doc — with the handlers named through `image`'s own imports and
/// exports. A refused import or export directory leaves that directory's
/// names out (a `PE0113` entry says so) and the kinds are then decided by
/// shape and structure. An error only when the exception directory itself
/// is refused. Empty for a PE32 image.
pub fn read_pe_seh_targets(image: &PeImage) -> Result<SehTargets> {
    read_pe_seh_targets_with(image, &|_| None)
}

/// [`read_pe_seh_targets`] with the caller's `symbols` (a PDB's) consulted
/// first for a handler's name.
pub fn read_pe_seh_targets_with(
    image: &PeImage,
    symbols: &dyn Fn(u64) -> Option<String>,
) -> Result<SehTargets> {
    targets_under(image, symbols, &Checkpoint::never())
}

/// [`read_pe_seh_targets_with`] under `options` (task R8): the same answer,
/// or an error whose root is [`Cancelled`](crate::cancel::Cancelled) once
/// the options' probe answers `true` — never a list read in part.
pub fn read_pe_seh_targets_with_options(
    image: &PeImage,
    symbols: &dyn Fn(u64) -> Option<String>,
    options: &ReadOptions,
) -> Result<SehTargets> {
    let checkpoint = options.checkpoint();
    let targets = targets_under(image, symbols, &checkpoint)?;
    Ok(checkpoint.finish(targets)?)
}

/// The body of both doors; a cancel is an error whose root is
/// [`Cancelled`](crate::cancel::Cancelled), and never happens on
/// [`Checkpoint::never`].
fn targets_under(
    image: &PeImage,
    symbols: &dyn Fn(u64) -> Option<String>,
    checkpoint: &Checkpoint<'_>,
) -> Result<SehTargets> {
    let mut diagnostics = Diagnostics::new();
    let imports = crate::pe_imports::read_pe_imports(image).unwrap_or_else(|error| {
        diagnostics.push(names_refused("import directory", &error));
        Vec::new()
    });
    let exports = crate::pe_exports::read_pe_exports(image).unwrap_or_else(|error| {
        diagnostics.push(names_refused("export directory", &error));
        Vec::new()
    });
    let names = HandlerNames::new(image, &imports, &exports);
    let table = read_pe_exception_directory(image)?;
    let memory = image.as_memory();
    let mut work = 0u64;
    let primary_of = primaries(
        &table,
        &memory,
        image.base(),
        &mut diagnostics,
        &mut work,
        checkpoint,
    );
    checkpoint.check()?;
    let mut targets = seh_targets_of(
        image,
        &table,
        &primary_of,
        &|va| names.resolve_with(symbols, va),
        MAX_SCOPE_RECORDS_PER_IMAGE,
        checkpoint,
    );
    checkpoint.check()?;
    diagnostics.entries.append(&mut targets.diagnostics.entries);
    targets.diagnostics = diagnostics;
    Ok(targets)
}

fn names_refused(what: &str, error: &anyhow::Error) -> Refusal {
    Refusal::degraded(
        what.to_string(),
        format!(
            "the {what} was refused, so no handler is named from it and handler kinds come from code shape and structure only: {error:#}"
        ),
        diagnostics::SCOPE_TABLE_REFUSED,
    )
}

/// The core over an already-read `.pdata` and its join (`primary_of[i]` is
/// the index of entry `i`'s primary, [`crate::function_map::primaries`]):
/// what the function map calls with the tables it has already read.
/// `record_budget` is [`MAX_SCOPE_RECORDS_PER_IMAGE`] everywhere but the
/// ceiling's own test.
pub(crate) fn seh_targets_of(
    image: &PeImage,
    table: &[PeRuntimeFunction],
    primary_of: &[usize],
    resolve: &dyn Fn(u64) -> Option<String>,
    record_budget: u64,
    checkpoint: &Checkpoint<'_>,
) -> SehTargets {
    let base = image.base();
    let memory = image.as_memory();
    let mut diagnostics = Diagnostics::new();
    let mut fragments: BTreeMap<usize, Vec<Range<u32>>> = BTreeMap::new();
    // Stopped early (task R8), every loop below leaves its list partial and
    // the caller refuses the call: `SehTargets` is never returned from here
    // to a caller whose checkpoint was cancelled.
    let mut stride = checkpoint.stride(cancel::PER_ITEM);
    for (index, entry) in table.iter().enumerate() {
        if stride.tick() {
            break;
        }
        let primary = primary_of.get(index).copied().unwrap_or(index);
        if primary != index {
            fragments
                .entry(primary)
                .or_default()
                .push(entry.begin..entry.end);
        }
    }
    let mut functions: Vec<SehFunction> = Vec::new();
    let mut stride = checkpoint.stride(cancel::PER_READ);
    for (index, entry) in table.iter().enumerate() {
        if stride.tick() {
            break;
        }
        if primary_of.get(index).copied().unwrap_or(index) != index
            || entry.unwind_info & RUNTIME_FUNCTION_INDIRECT != 0
        {
            continue;
        }
        let info = match read_unwind_info(&memory, base, entry.unwind_info) {
            Ok(info) => info,
            Err(error) => {
                diagnostics.push(Refusal::degraded(
                    format!("RUNTIME_FUNCTION at RVA {:#x}", entry.begin),
                    format!(
                        "the UNWIND_INFO of the function at RVA {:#x}..{:#x} could not be read, so its handler and scope table are absent: {error:#}",
                        entry.begin, entry.end
                    ),
                    diagnostics::SEH_UNWIND_INFO_UNREADABLE,
                ));
                continue;
            }
        };
        if info.flags & UNW_FLAG_CHAININFO != 0
            || info.flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER) == 0
        {
            continue;
        }
        let Some(handler_rva) = info.handler_rva else {
            continue;
        };
        let mut own = fragments.remove(&index).unwrap_or_default();
        own.sort_by_key(|f| f.start);
        functions.push(SehFunction {
            begin: entry.begin,
            end: entry.end,
            fragments: own,
            flags: info.flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER),
            handler_rva,
            language_data_rva: info.language_data_rva,
            handler_kind: None,
            scope_table: None,
            recognised: None,
        });
    }
    functions.sort_by_key(|f| f.begin);

    // Group by handler, in handler order, so a handler's kind is decided
    // once and the structural test sees every function naming it.
    let mut by_handler: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
    for (index, function) in functions.iter().enumerate() {
        by_handler
            .entry(function.handler_rva)
            .or_default()
            .push(index);
    }
    let mut budget = record_budget;
    let mut budget_lost = 0usize;
    let mut stride = checkpoint.stride(cancel::PER_READ);
    'handlers: for (&handler, members) in &by_handler {
        if stride.tick() {
            break;
        }
        let resolved = resolve_handler_kind_with_evidence(&memory, base, handler, resolve);
        let kind = resolved.as_ref().map(|(kind, _)| kind.clone());
        for &member in members {
            functions[member].handler_kind = kind.clone();
        }
        match &resolved {
            Some((kind, toolset)) if kind.has_scope_table() => {
                let how = if toolset.is_some() {
                    ScopeRecognition::Shape
                } else {
                    ScopeRecognition::Name
                };
                for &member in members {
                    if stride.tick() {
                        break 'handlers;
                    }
                    let function = &mut functions[member];
                    match read_table(&memory, base, function, &mut budget, None) {
                        Ok(table) => {
                            function.scope_table = Some(table);
                            function.recognised = Some(how);
                        }
                        Err(TableFailure::Budget) => budget_lost += 1,
                        Err(TableFailure::Mismatch(why)) => diagnostics.push(Refusal::degraded(
                            format!("scope table of RVA {:#x}", function.begin),
                            format!(
                                "the handler at RVA {handler:#x} is {kind}, whose data is a scope table, and the one of the function at RVA {:#x}..{:#x} could not be read: {why}",
                                function.begin, function.end
                            ),
                            diagnostics::SCOPE_TABLE_REFUSED,
                        )),
                    }
                }
            }
            // A known non-scope layout (such as a C++ FuncInfo) must never
            // be reinterpreted by the structural fallback.
            Some((kind, _)) if !matches!(kind, HandlerKind::Other(_)) => continue,
            _ => {
                // No name and no shape, or a name this crate does not
                // know: the structure decides, for every member or none.
                let mut tables = Vec::with_capacity(members.len());
                let mut failed: Option<(usize, String)> = None;
                for &member in members {
                    if stride.tick() {
                        break 'handlers;
                    }
                    let function = &functions[member];
                    let ranges = function.ranges();
                    match read_table(&memory, base, function, &mut budget, Some((image, &ranges))) {
                        Ok(table) => tables.push(table),
                        Err(TableFailure::Budget) => {
                            failed = Some((
                                member,
                                "the image's MAX_SCOPE_RECORDS_PER_IMAGE was spent".to_string(),
                            ));
                            budget_lost += members.len();
                            break;
                        }
                        Err(TableFailure::Mismatch(why)) => {
                            failed = Some((member, why));
                            break;
                        }
                    }
                }
                let records: usize = tables.iter().map(|t| t.entries.len()).sum();
                let label = match &kind {
                    Some(kind) => format!("named {kind}"),
                    None => "with no name and no measured shape".to_string(),
                };
                match failed {
                    None if records > 0 => {
                        for (&member, table) in members.iter().zip(tables) {
                            functions[member].scope_table = Some(table);
                            functions[member].recognised = Some(ScopeRecognition::Structure);
                        }
                        diagnostics.push(Refusal::note(
                            format!("handler at RVA {handler:#x}"),
                            format!(
                                "the handler at RVA {handler:#x} ({label}) is named by {} function(s), and the data of every one is a SCOPE_TABLE_AMD64 by structure ({records} record(s)): read as scope tables",
                                members.len()
                            ),
                            diagnostics::SCOPE_TABLE_BY_STRUCTURE,
                        ));
                    }
                    None => diagnostics.push(Refusal::note(
                        format!("handler at RVA {handler:#x}"),
                        format!(
                            "the handler at RVA {handler:#x} ({label}) is named by {} function(s) whose data reads as scope tables of no record: no evidence it is one, nothing read",
                            members.len()
                        ),
                        diagnostics::SCOPE_TABLE_NOT_RECOGNISED,
                    )),
                    Some((member, why)) => diagnostics.push(Refusal::note(
                        format!("handler at RVA {handler:#x}"),
                        format!(
                            "the handler at RVA {handler:#x} ({label}) is named by {} function(s); the data of the function at RVA {:#x}..{:#x} is not a scope table ({why}), so no table of this handler is read",
                            members.len(),
                            functions[member].begin,
                            functions[member].end
                        ),
                        diagnostics::SCOPE_TABLE_NOT_RECOGNISED,
                    )),
                }
            }
        }
    }
    if budget_lost > 0 {
        diagnostics.push(Refusal::degraded(
            "scope tables",
            format!(
                "the image's MAX_SCOPE_RECORDS_PER_IMAGE ({record_budget}) records were read; {budget_lost} function(s) after it have no scope table"
            ),
            diagnostics::SCOPE_TABLE_REFUSED,
        ));
    }
    let mut handlers: Vec<u32> = by_handler.keys().copied().collect();
    handlers.sort_unstable();
    SehTargets {
        handlers,
        functions,
        diagnostics,
    }
}

enum TableFailure {
    Budget,
    Mismatch(String),
}

/// Read `function`'s handler data as a `SCOPE_TABLE_AMD64`, charging every
/// record to `budget` before it is read. With `structure`, every record is
/// held to [`scope_structure_mismatch`]'s test as it is read and the first
/// that fails ends the read.
fn read_table(
    memory: &dyn MemoryTrait,
    base: u64,
    function: &SehFunction,
    budget: &mut u64,
    structure: Option<(&PeImage, &[Range<u32>])>,
) -> std::result::Result<ScopeTable, TableFailure> {
    let data = function
        .language_data_rva
        .ok_or_else(|| TableFailure::Mismatch("the UNWIND_INFO has no handler data".into()))?;
    let address = base.checked_add(u64::from(data)).ok_or_else(|| {
        TableFailure::Mismatch(format!("RVA {data:#x} does not fit above the base"))
    })?;
    let count = memory.read_u32(address).map_err(|error| {
        TableFailure::Mismatch(format!(
            "its Count at RVA {data:#x} cannot be read: {error:#}"
        ))
    })?;
    if count > MAX_SCOPE_RECORDS {
        return Err(TableFailure::Mismatch(format!(
            "its Count is {count}, above MAX_SCOPE_RECORDS ({MAX_SCOPE_RECORDS})"
        )));
    }
    let mut entries = Vec::new();
    for index in 0..u64::from(count) {
        if *budget == 0 {
            return Err(TableFailure::Budget);
        }
        *budget -= 1;
        let at = address
            .checked_add(4)
            .and_then(|first| first.checked_add(index.checked_mul(16)?))
            .filter(|at| at.checked_add(16).is_some())
            .ok_or_else(|| {
                TableFailure::Mismatch(format!("record {index} runs past the address space"))
            })?;
        let mut raw = [0u8; 16];
        memory.read(at, &mut raw).map_err(|error| {
            TableFailure::Mismatch(format!("record {index} cannot be read: {error:#}"))
        })?;
        let word = |i: usize| u32::from_le_bytes([raw[i], raw[i + 1], raw[i + 2], raw[i + 3]]);
        let entry = ScopeEntry::new(word(0), word(4), word(8), word(12));
        if let Some((image, ranges)) = structure
            && let Some(why) = record_mismatch(image, ranges, &entry)
        {
            return Err(TableFailure::Mismatch(format!("record {index}: {why}")));
        }
        entries.push(entry);
    }
    Ok(ScopeTable { entries })
}

/// Why `table` is not a `SCOPE_TABLE_AMD64` of the function whose `.pdata`
/// ranges (extent and chained fragments) are `ranges`, or `None` when it
/// passes — the structural test of the module doc, record by record.
pub fn scope_structure_mismatch(
    image: &PeImage,
    ranges: &[Range<u32>],
    table: &ScopeTable,
) -> Option<String> {
    if table.entries.len() > MAX_SCOPE_RECORDS as usize {
        return Some(format!(
            "{} records, above MAX_SCOPE_RECORDS ({MAX_SCOPE_RECORDS})",
            table.entries.len()
        ));
    }
    table.entries.iter().enumerate().find_map(|(index, entry)| {
        record_mismatch(image, ranges, entry).map(|why| format!("record {index}: {why}"))
    })
}

/// One record's test.
fn record_mismatch(image: &PeImage, ranges: &[Range<u32>], entry: &ScopeEntry) -> Option<String> {
    let inside = |rva: u32| ranges.iter().any(|r| r.contains(&rva));
    if entry.begin >= entry.end {
        return Some(format!(
            "BeginAddress {:#x} is not below EndAddress {:#x}",
            entry.begin, entry.end
        ));
    }
    if !ranges
        .iter()
        .any(|r| r.start <= entry.begin && entry.end <= r.end)
    {
        return Some(format!(
            "the __try range {:#x}..{:#x} is not inside one range of the function ({ranges:x?})",
            entry.begin, entry.end
        ));
    }
    if entry.jump_target == 0 {
        // A `__finally`: the handler is the termination funclet.
        if entry.handler == SCOPE_EXECUTE_HANDLER || !image.is_code_rva(entry.handler) {
            return Some(format!(
                "JumpTarget is 0 (a __finally) and HandlerAddress {:#x} is not code",
                entry.handler
            ));
        }
    } else {
        if entry.handler != SCOPE_EXECUTE_HANDLER && !image.is_code_rva(entry.handler) {
            return Some(format!(
                "HandlerAddress {:#x} is neither 1 (EXCEPTION_EXECUTE_HANDLER) nor code",
                entry.handler
            ));
        }
        if !inside(entry.jump_target) {
            return Some(format!(
                "JumpTarget {:#x} is not inside the function",
                entry.jump_target
            ));
        }
    }
    None
}

// Here rather than in `function_map`, which builds on this module (task
// ARCH-AUDIT-1).
/// `.pdata`'s primaries and the fragments joined to each, by the rule
/// `crate::pointer_tables` uses (task 6b, fix round 1, review I-7): a
/// `UNW_FLAG_CHAININFO` entry is a fragment of what [`chain_parent`]
/// answers; a `RUNTIME_FUNCTION_INDIRECT` entry is a fragment of the entry
/// its `UnwindData` names (`RtlLookupFunctionEntry` answers that entry for
/// any address in the indirect one's range). A chain that cannot be
/// resolved leaves the entry a function of its own, named (`PE0094`).
pub(crate) fn primaries(
    table: &[PeRuntimeFunction],
    memory: &dyn MemoryTrait,
    base: u64,
    diagnostics: &mut Diagnostics,
    work: &mut u64,
    checkpoint: &Checkpoint<'_>,
) -> Vec<usize> {
    let mut primary_of: Vec<usize> = (0..table.len()).collect();
    let unjoined = |diagnostics: &mut Diagnostics, entry: &PeRuntimeFunction, why: String| {
        diagnostics.push(Refusal::degraded(
            format!("RUNTIME_FUNCTION at RVA {:#x}", entry.begin),
            format!(
                "the chain of the entry (begin {:#x}, end {:#x}) could not be resolved, so the function map lists it as a function of its own: {why}",
                entry.begin, entry.end
            ),
            diagnostics::FUNCTION_MAP_FRAGMENT_UNJOINED,
        ))
    };
    let index_of = |begin: u32| table.binary_search_by_key(&begin, |e| e.begin).ok();
    // Reads an `UNWIND_INFO` per entry (task R8). Stopped early, the join is
    // partial, and every caller refuses its call on the same checkpoint.
    let mut stride = checkpoint.stride(cancel::PER_READ);
    for (index, entry) in table.iter().enumerate() {
        if stride.tick() {
            return primary_of;
        }
        let from = if entry.unwind_info & RUNTIME_FUNCTION_INDIRECT != 0 {
            let target_rva = entry.unwind_info & !RUNTIME_FUNCTION_INDIRECT;
            let mut raw = [0u8; 12];
            let read = base
                .checked_add(u64::from(target_rva))
                .is_some_and(|va| memory.read(va, &mut raw).is_ok());
            let target = PeRuntimeFunction::from_bytes(&raw);
            match index_of(target.begin).filter(|&i| read && table[i] == target) {
                Some(i) if i != index => i,
                _ => {
                    unjoined(
                        diagnostics,
                        entry,
                        format!(
                            "its UnwindData is RUNTIME_FUNCTION_INDIRECT to RVA {target_rva:#x}, which holds no entry of the exception directory"
                        ),
                    );
                    continue;
                }
            }
        } else {
            index
        };
        let from_entry = table[from];
        let chained = from_entry.unwind_info & RUNTIME_FUNCTION_INDIRECT != 0
            || match read_unwind_info(memory, base, from_entry.unwind_info) {
                Ok(info) => info.flags & UNW_FLAG_CHAININFO != 0,
                // A structure dropped because a page is not held is named
                // (task ARCH-AUDIT-2a1, item (c)): its chain is not known,
                // and the entry stays a function of its own, as before.
                Err(error) => {
                    let at = base.saturating_add(u64::from(from_entry.unwind_info));
                    if matches!(
                        memory.stretch_at(at),
                        remu64::memory::Stretch::Absent { .. }
                    ) {
                        diagnostics.push(Refusal::note(
                            format!("RUNTIME_FUNCTION at RVA {:#x}", entry.begin),
                            format!(
                                "the entry's UNWIND_INFO at RVA {:#x} lies on a page the memory does not hold, so whether it chains to a primary is not known; it is listed as a function of its own: {error:#}",
                                from_entry.unwind_info
                            ),
                            diagnostics::STRUCTURE_ON_ABSENT_PAGE,
                        ));
                    }
                    false
                }
            };
        let primary = if chained {
            match chain_parent(table, memory, base, from) {
                Ok(parent) => parent.unwrap_or(from),
                Err(error) => {
                    unjoined(diagnostics, entry, format!("{error:#}"));
                    continue;
                }
            }
        } else {
            from
        };
        primary_of[index] = primary;
    }
    // An indirect entry may name an entry that is itself a fragment: follow
    // to the root. Each entry is resolved once (its root memoised), so the
    // whole pass is linear in the table (fix round 1, M6); a loop is refused.
    let direct = primary_of.clone();
    // 0 = unresolved, 1 = on the current path, 2 = resolved.
    let mut state = vec![0u8; table.len()];
    let mut stride = checkpoint.stride(cancel::PER_ITEM);
    for start in 0..table.len() {
        if stride.tick() {
            return primary_of;
        }
        if state[start] == 2 {
            continue;
        }
        let mut path = Vec::new();
        let mut at = start;
        let root = loop {
            *work += 1;
            match state[at] {
                2 => break Some(primary_of[at]),
                1 => break None,
                _ => {}
            }
            if direct[at] == at {
                state[at] = 2;
                break Some(at);
            }
            state[at] = 1;
            path.push(at);
            at = direct[at];
        };
        for &entry in &path {
            state[entry] = 2;
            match root {
                Some(root) => primary_of[entry] = root,
                None => {
                    unjoined(
                        diagnostics,
                        &table[entry],
                        "its chain of indirect and chained entries loops".to_string(),
                    );
                    primary_of[entry] = entry;
                }
            }
        }
    }
    primary_of
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::function_map::test_image::{self, CODE, RDATA};

    /// Four `.pdata` functions of 0x40 bytes naming one nameless handler
    /// (`ret` at 0x1800), each with a three-record scope table that passes
    /// the structural test.
    fn four_scoped_functions() -> PeImage {
        let code = vec![0xC3u8; 0x1000];
        let mut xdata = vec![0u8; 0x400];
        let mut entries = Vec::new();
        for i in 0..4u32 {
            let f = 0x1000 + i * 0x40;
            let at = (i * 0x100) as usize;
            // Version 1, UNW_FLAG_EHANDLER, no codes; then the handler.
            xdata[at..at + 4].copy_from_slice(&[0x09, 0, 0, 0]);
            xdata[at + 4..at + 8].copy_from_slice(&0x1800u32.to_le_bytes());
            xdata[at + 8..at + 12].copy_from_slice(&3u32.to_le_bytes());
            let records = [
                [f, f + 0x10, 0x1810, f + 0x08],
                [f + 0x10, f + 0x20, 1, f + 0x18],
                [f + 0x20, f + 0x30, 0x1810, 0],
            ];
            for (r, record) in records.iter().enumerate() {
                for (w, word) in record.iter().enumerate() {
                    let o = at + 12 + r * 16 + w * 4;
                    xdata[o..o + 4].copy_from_slice(&word.to_le_bytes());
                }
            }
            entries.push((f, f + 0x40, 0x2000 + i * 0x100));
        }
        let pdata = test_image::pdata(&entries);
        test_image::build(
            true,
            &[
                (".text", 0x1000, CODE, code),
                (".xdata", 0x2000, RDATA, xdata),
                (".pdata", 0x3000, RDATA, pdata.clone()),
            ],
            &[(3, 0x3000, pdata.len() as u32)],
            0,
        )
    }

    fn targets(image: &PeImage, budget: u64) -> SehTargets {
        let table = read_pe_exception_directory(image).expect("the .pdata reads");
        let primary_of: Vec<usize> = (0..table.len()).collect();
        seh_targets_of(
            image,
            &table,
            &primary_of,
            &|_| None,
            budget,
            &Checkpoint::never(),
        )
    }

    /// `MAX_SCOPE_RECORDS_PER_IMAGE` bounds the reading: the twelve records
    /// read whole at a budget of twelve; at seven, the handler's group
    /// cannot be tested whole, so no table is read and `PE0113` names the
    /// budget.
    #[test]
    fn the_scope_record_budget_bounds_the_reading_and_says_so() {
        let image = four_scoped_functions();
        let whole = targets(&image, 12);
        assert_eq!(whole.functions.len(), 4);
        assert!(
            whole
                .functions
                .iter()
                .all(|f| f.recognised == Some(ScopeRecognition::Structure)),
            "{:#?}",
            whole.functions
        );
        assert!(whole.diagnostics.by_code("PE0113").is_empty());

        let spent = targets(&image, 7);
        assert!(
            spent.functions.iter().all(|f| f.scope_table.is_none()),
            "a group cut by the budget is not read in part"
        );
        let refused = spent.diagnostics.by_code("PE0113");
        assert_eq!(refused.len(), 1, "{}", spent.diagnostics);
        assert!(
            refused[0]
                .message
                .contains("MAX_SCOPE_RECORDS_PER_IMAGE (7)"),
            "{}",
            refused[0]
        );
    }
}
