//! The orchestration and the data scan.
//!
//! One pass per image, in this order:
//!
//! 1. **Vtables** from [`TypeInfo`] (the caller's, or a private recovery
//!    over the same module view): each becomes a table whole, its header
//!    words and slots claimed; each VTT too; every RTTI object is claimed
//!    by address (the x86 base-class array is a run of absolute pointers).
//!    The directories the image names are claimed too: the IAT, the
//!    exception, resource, relocation and debug directories.
//! 2. **Jump tables** from the code: x64 decodes every primary
//!    `RUNTIME_FUNCTION` with its chained fragments (`.pdata` vouches), then
//!    the code no entry covers — leaf functions — each dispatch there held
//!    to the range between the nearest function starts the evidence states
//!    (`.pdata`, direct `call` targets, the Guard CF table, exports, the
//!    entry point, TLS callbacks, vtable slots); x86 decodes the caller's
//!    ranges. Each function is decoded once.
//! 3. **The data scan** over every readable, initialised, non-discardable,
//!    non-code section — per section, under `parallel` — forming runs of
//!    code pointers by the slot rule, splitting them where a slot reaches a
//!    recognised `QueryInterface`, and classifying each.
//!
//! Every table and slot is charged against the image's budget before it is
//! held. Everything is sorted by VA after the join, so the result is the
//! same with and without `parallel`.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};

use remu64::memory::MemoryTrait;

use super::com::{
    QueryInterface, forwards_to, known_interface, query_interface, takes_only_this, thunk_body,
};
use super::jump::{DecodeBudget, Extents, Registry, TableBudget, Unit, analyse};
use super::{
    ComIid, ExtentEvidence, PointerTablesError, PtrTable, SlotsBound, TableEnd, TableShape,
};
use crate::cancel::{self, Checkpoint, Chunked};
use crate::diagnostics::{self, Diagnostics};
use crate::limits::{MAX_POINTER_TABLE_SLOTS, MAX_TLS_CALLBACKS};
use crate::module_source::{HoleKind, MappedModule, ModuleSource, read_rva};
use crate::parsed_image::ParsedImage;
use crate::pe_exception::{
    PeRuntimeFunction, RUNTIME_FUNCTION_INDIRECT, UNW_FLAG_CHAININFO, chain_parent,
};
use crate::pe_image::PeImage;
use crate::rtti::SymbolLookup;
use crate::rtti::scan::{Module, Scope, SectionView, Sink, over_sections};
use crate::rtti::{
    PeRttiError, RecoverOptions, SlotKind, TypeInfo, VTable, VTableEnd, VTableHeader,
};

type Found = Result<(Vec<PtrTable>, Diagnostics), PointerTablesError>;

/// `IMAGE_DIRECTORY_ENTRY_RESOURCE`.
const DIRECTORY_RESOURCE: usize = 2;
/// `IMAGE_DIRECTORY_ENTRY_EXCEPTION`.
const DIRECTORY_EXCEPTION: usize = 3;
/// `IMAGE_DIRECTORY_ENTRY_BASERELOC`.
const DIRECTORY_BASERELOC: usize = 5;
/// `IMAGE_DIRECTORY_ENTRY_DEBUG`.
const DIRECTORY_DEBUG: usize = 6;
/// `IMAGE_DIRECTORY_ENTRY_TLS`.
const DIRECTORY_TLS: usize = 9;
/// `IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG`.
const DIRECTORY_LOAD_CONFIG: usize = 10;
/// `IMAGE_DIRECTORY_ENTRY_IAT`.
const DIRECTORY_IAT: usize = 12;

/// The most functions of a run decoded ahead of their analysis (task R39,
/// under `parallel`).
#[cfg(feature = "parallel")]
const UNITS_AHEAD: usize = 256;
/// The most bytes a run hands the decoder ahead: the run's instructions
/// are held until the run is replayed, about ten bytes each per byte of
/// code, so 4 MiB of code is some 40 MB held at once.
#[cfg(feature = "parallel")]
const BYTES_AHEAD: usize = 4 << 20;

fn module_error(error: PeRttiError) -> PointerTablesError {
    match error {
        PeRttiError::UnsupportedMachine { machine } => {
            PointerTablesError::UnsupportedMachine { machine }
        }
        PeRttiError::Headers { reason } => PointerTablesError::Headers { reason },
        PeRttiError::Cancelled => PointerTablesError::Cancelled,
        other => PointerTablesError::TypeRecovery(other),
    }
}

/// The options the module is read with: with the caller's types nothing is
/// recovered here, so the code scan's relocation facts are not read; without
/// them the recovery here keeps the scan's cuts (the vtables' ends) and
/// leaves out the vtables without RTTI, which no pointer table reads (task
/// P2 fix round 1, review I5c).
fn module_options(types: Option<&TypeInfo>) -> RecoverOptions {
    if types.is_some() {
        RecoverOptions::new().without_code_scan()
    } else {
        RecoverOptions::new().without_rttiless()
    }
}

/// The file door: the module of `parsed`'s image, read by
/// [`Module::from_source`], scanned by the one body ([`run`]).
pub(crate) fn from_parsed(
    parsed: &ParsedImage<'_>,
    types: Option<&TypeInfo>,
    functions: &[PeRuntimeFunction],
    symbols: Option<&dyn SymbolLookup>,
    decode_budget: &DecodeBudget,
    table_budget: &TableBudget,
    checkpoint: &Checkpoint<'_>,
) -> Found {
    let module = Module::from_parsed_under(parsed, &module_options(types), checkpoint)
        .map_err(module_error)?;
    run(
        &module,
        parsed.image(),
        None,
        types,
        functions,
        symbols,
        (decode_budget, table_budget),
        checkpoint,
    )
}

/// The memory door: the module mapped at `base`, read by
/// [`Module::from_source`] through a [`MappedModule`], scanned by the one
/// body ([`run`]) under the caller's budgets, as the file door is (task
/// ARCH-AUDIT-3d, E5: the memory body ran under `DecodeBudget::new()` and
/// `TableBudget::new()` whatever the caller passed). A pointer into another
/// module the memory holds ends a run as [`TableEnd::Foreign`].
#[expect(
    clippy::too_many_arguments,
    reason = "the scan's inputs, its two budgets and its checkpoint, as from_parsed"
)]
pub(crate) fn from_memory(
    memory: &dyn MemoryTrait,
    base: u64,
    types: Option<&TypeInfo>,
    functions: &[PeRuntimeFunction],
    symbols: Option<&dyn SymbolLookup>,
    decode_budget: &DecodeBudget,
    table_budget: &TableBudget,
    checkpoint: &Checkpoint<'_>,
) -> Found {
    let source = MappedModule::new(memory, base).map_err(|error| PointerTablesError::Headers {
        reason: format!("{error:#}"),
    })?;
    let module = Module::from_mapped(&source, memory, &module_options(types), checkpoint)
        .map_err(module_error)?;
    let found = run(
        &module,
        &source,
        Some(memory),
        types,
        functions,
        symbols,
        (decode_budget, table_budget),
        checkpoint,
    );
    if checkpoint.was_cancelled() {
        module.bury(checkpoint);
    }
    found
}

/// `base + rva`, checked (item 26).
fn va_of(module: &Module<'_>, rva: u32) -> Option<u64> {
    module.base.checked_add(u64::from(rva))
}

/// The `.pdata` entry that begins exactly at `begin` (`BeginAddress` is
/// verified strictly ascending by the reader, so a binary search on it is
/// exact).
fn entry_at(module: &Module<'_>, begin: u32) -> Option<usize> {
    module
        .functions
        .binary_search_by_key(&begin, |f| f.begin)
        .ok()
}

/// How the decoder takes `.pdata` when its entries overlap (task R13,
/// VectRE R13). Indexed like `module.functions`.
///
/// The PE format has `RUNTIME_FUNCTION`s disjoint, and the reader verifies
/// only that `BeginAddress` ascends. The table is walked once, keeping the
/// last entry that is decoded as its own function; an entry that begins
/// inside it is one of two shapes:
///
/// * **Nested** — it also ends inside it. Its bytes are the containing
///   entry's: the code after the nested entry's end stays the outer
///   function's (review M-1 of task 6b), and [`Fold`] decides, once the
///   chains are known, which unit decodes it (named there, `PE0068`).
///   VectRE's fuzz inputs are this shape: 1,064 entries each to the end of
///   `.text`, 143 MB decoded for a 245 KB file before.
/// * **Partial** — it ends past it. The earlier entry is **clipped** to this
///   one's begin (named here, `PE0068`): every address from there is this
///   entry's by `RtlLookupFunctionEntry`'s rule (the greatest `BeginAddress`
///   at or below the address), which is also how
///   [`crate::function_map::FunctionMap::function_containing`] answers. The
///   bytes the two share are decoded once, as this entry's. The clipped
///   extent is what a jump table of the earlier function carries
///   ([`super::FunctionExtent::Pdata`]); `function_map` keeps the table's
///   extent for that function, so the two differ there, while a point
///   lookup agrees.
///
/// So the entries kept as their own functions are disjoint. The sink keeps
/// the first [`crate::limits::MAX_RTTI_DIAGNOSTICS_PER_CODE`] findings and
/// counts the rest; the rest of the table is read as it is — one bad entry
/// never refuses it. Asks `checkpoint` every [`cancel::PER_ITEM`] entries;
/// `None` once it says the call is cancelled.
struct PdataLayout {
    /// Each entry's `EndAddress` as decoded: the table's, or a later entry's
    /// begin when that one overlaps it partially.
    ends: Vec<u32>,
    /// For a nested entry, the entry that contains it.
    within: Vec<Option<u32>>,
}

impl PdataLayout {
    fn of(module: &Module<'_>, sink: &mut Sink, checkpoint: &Checkpoint<'_>) -> Option<Self> {
        let table = &module.functions;
        let mut layout = PdataLayout {
            ends: Vec::with_capacity(table.len()),
            within: Vec::with_capacity(table.len()),
        };
        let mut kept: Option<usize> = None;
        let mut stride = checkpoint.stride(cancel::PER_ITEM);
        for (index, entry) in table.iter().enumerate() {
            if stride.tick() {
                return None;
            }
            layout.ends.push(entry.end);
            layout.within.push(None);
            let Some(outer) = kept else {
                kept = Some(index);
                continue;
            };
            let (outer_begin, reach) = (table[outer].begin, layout.ends[outer]);
            if entry.begin >= reach {
                kept = Some(index);
                continue;
            }
            if entry.end <= reach {
                layout.within[index] = Some(outer as u32);
                continue;
            }
            layout.ends[outer] = entry.begin;
            kept = Some(index);
            sink.push_with(
                crate::diagnostics::Severity::Degraded,
                diagnostics::PDATA_ENTRIES_OVERLAP,
                "pdata overlap",
                || {
                    (
                        format!("RUNTIME_FUNCTION at RVA {outer_begin:#x}"),
                        format!(
                            "the entry RVA {outer_begin:#x}..{reach:#x} runs past the entry RVA {:#x}..{:#x}, which begins inside it and ends past it: RUNTIME_FUNCTION entries do not overlap, and RtlLookupFunctionEntry answers the later entry for every address from its begin, so this entry is decoded as RVA {outer_begin:#x}..{:#x} and the {} byte(s) the two share (RVA {:#x}..{reach:#x}) are decoded once, as the later entry's",
                            entry.begin,
                            entry.end,
                            entry.begin,
                            reach - entry.begin,
                            entry.begin,
                        ),
                    )
                },
            );
        }
        Some(layout)
    }
}

/// Which unit decodes each `.pdata` entry, once the chains are known (task
/// R13 fix rounds 1 and 2, the reviews' I-1 and I-2). Indexed like
/// `module.functions`.
///
/// An entry's unit is found from its **primary** (the entry itself, or the
/// primary its chain names), so both doors attribute a fragment alike. Each
/// primary has at most one successor: when it is nested, the primary of the
/// entry that contains it. A primary with none is its own unit; every other
/// primary takes the unit its successor resolves to — the end of the path,
/// or, where the path closes on itself (a hostile table can chain an entry
/// to one nested inside it), the member of that cycle with the smallest
/// index, for every member and every path into it. The resolution is one
/// iterative walk with three states per entry (unvisited, in progress,
/// done): every entry is walked once, so the work is linear, and there is no
/// step limit and no recursion.
///
/// A primary whose unit is not itself is **folded** into that unit: its
/// chained fragments join the unit's ranges. Its own range lies inside the
/// entry that contains it — a fragment of its successor, which is folded into
/// the same unit, or that unit's own range — so the path or cycle is decoded
/// in one unit. A unit whose ranges overlap, folded or not (fragments of one
/// primary nested in each other, fix round 3), is decoded as their union
/// ([`Fold::ranges`]).
///
/// So **a byte is decoded once per distinct unit whose ranges cover it**.
/// Several units cover a byte only through a nested entry that is a
/// **fragment** whose chain resolves to a unit other than the unit of the
/// entry that contains it (its primary lies outside that entry, or is nested
/// in another): its bytes are the container's, and its chain's unit decodes
/// them again — once for each such distinct unit, because folding that chain
/// into the container would move its primary's own extent into another
/// function. The image decode budget
/// (`MAX_DECODE_BYTES_PER_IMAGE_BYTE × SizeOfImage`, `PE0063`) holds those
/// repeats. Every nested entry is named (`PE0068`), saying which case
/// applies.
///
/// The walk asks the door's checkpoint per entry, and per node of a path
/// longer than one (fix round 3, M-7: only a hostile table has one).
struct Fold {
    /// Each entry's unit: the entry whose ranges decode it.
    owner: Vec<u32>,
    /// `(unit, nested primary)` for every primary folded into another unit,
    /// sorted.
    folded: Vec<(u32, u32)>,
}

/// [`Fold`]'s resolution states, in the unit slot of an entry not yet done.
const UNVISITED: u32 = u32::MAX;
const IN_PROGRESS: u32 = u32::MAX - 1;

impl Fold {
    fn of(
        module: &Module<'_>,
        layout: &PdataLayout,
        chains: &Chains,
        sink: &mut Sink,
        checkpoint: &Checkpoint<'_>,
    ) -> Option<Self> {
        let table = &module.functions;
        let primary = |index: usize| chains.primary_of.get(&index).copied().unwrap_or(index);
        // The unit of every primary reached, resolved once. A table of more
        // than `IN_PROGRESS` entries cannot be read (`MAX_EXCEPTION_DIRECTORY_SIZE`).
        let mut unit: Vec<u32> = vec![UNVISITED; table.len()];
        let mut path: Vec<usize> = Vec::new();
        let mut stride = checkpoint.stride(cancel::PER_ITEM);
        for index in 0..table.len() {
            if stride.tick() {
                return None;
            }
            let start = primary(index);
            if unit[start] < IN_PROGRESS {
                continue;
            }
            path.clear();
            let mut at = start;
            let resolved = loop {
                match unit[at] {
                    UNVISITED => {
                        unit[at] = IN_PROGRESS;
                        path.push(at);
                        // A path longer than one node is a hostile table's
                        // (an honest one nests nothing): asked per node, so
                        // a chain or cycle through the whole table is not
                        // walked in one piece (fix round 3, M-7).
                        if path.len() > 1 && stride.tick() {
                            return None;
                        }
                        match layout.within[at] {
                            Some(outer) => at = primary(outer as usize),
                            None => break at,
                        }
                    }
                    // The path closed on itself: `at` and everything pushed
                    // after it are the cycle.
                    IN_PROGRESS => {
                        let from = path.iter().rposition(|&p| p == at).unwrap_or(0);
                        break path[from..].iter().copied().min().unwrap_or(at);
                    }
                    done => break done as usize,
                }
            };
            for &member in &path {
                unit[member] = resolved as u32;
            }
        }
        let mut fold = Fold {
            owner: Vec::with_capacity(table.len()),
            folded: Vec::new(),
        };
        for index in 0..table.len() {
            // Asked per entry here too (task K3h-f: two map lookups per entry
            // over `msedge.dll`'s table were 44 to 65 ms with no ask, the
            // largest stretch left in the data map's file and memory doors).
            if stride.tick() {
                return None;
            }
            let unit = unit[primary(index)] as usize;
            fold.owner.push(unit as u32);
            if primary(index) == index && unit != index {
                fold.folded.push((unit as u32, index as u32));
            }
        }
        drop(unit);
        if !cancel::sort_by_key_under(&mut fold.folded, |&pair| pair, checkpoint) {
            return None;
        }
        for (index, entry) in table.iter().enumerate() {
            if stride.tick() {
                return None;
            }
            let Some(outer) = layout.within[index] else {
                continue;
            };
            let outer = outer as usize;
            let (unit, outer_unit) = (fold.owner[index] as usize, fold.owner[outer] as usize);
            sink.push_with(
                crate::diagnostics::Severity::Degraded,
                diagnostics::PDATA_ENTRIES_OVERLAP,
                "pdata overlap",
                || {
                    let inside = format!(
                        "the entry RVA {:#x}..{:#x} lies inside the entry RVA {:#x}..{:#x}: RUNTIME_FUNCTION entries do not overlap",
                        entry.begin, entry.end, table[outer].begin, layout.ends[outer]
                    );
                    let bytes = entry.end.saturating_sub(entry.begin);
                    let head = table[unit].begin;
                    let message = if unit == outer_unit {
                        let chain = if primary(index) != index {
                            format!(
                                ", with the chain of the entry at RVA {:#x} it is a fragment of folded in",
                                table[primary(index)].begin
                            )
                        } else if chains.has_fragments(index) {
                            ", with its chained fragments folded in".to_string()
                        } else {
                            String::new()
                        };
                        format!(
                            "{inside}, so its {bytes} byte(s) are decoded once, in the unit of the function at RVA {head:#x}{chain}, and not again as its own"
                        )
                    } else {
                        format!(
                            "{inside}, and it is a chained fragment of the entry at RVA {:#x}, whose chain is decoded in the unit of the function at RVA {head:#x}, not in that entry's: its {bytes} byte(s) are decoded again, with that chain — once in that unit as well as in the container's, as a byte is decoded once per distinct unit covering it — and the image decode budget (MAX_DECODE_BYTES_PER_IMAGE_BYTE × SizeOfImage, PE0063) bounds such repeats",
                            table[primary(index)].begin
                        )
                    };
                    (format!("RUNTIME_FUNCTION at RVA {:#x}", entry.begin), message)
                },
            );
        }
        Some(fold)
    }

    /// The ranges of `unit`: its chain's ([`Chains::ranges_of`]), and, when
    /// a nested primary is folded into it, that primary's fragments too. A
    /// folded primary's own range lies inside its container, whose unit
    /// decodes it (or, past a clip, the later entry's does), so it is not
    /// added again. When any two of the ranges overlap — a folded chain, or
    /// fragments of one primary nested in each other (fix round 3, I-3) —
    /// they are sorted and the overlaps merged, so the unit decodes each byte
    /// once; ranges that only abut stay apart, and with no overlap the chain's
    /// own order is kept. A unit can hold a range per entry of the table: the
    /// collect and the merge tick `stride` once per range and a long sort asks
    /// `checkpoint` (review M-6); stopped, the ranges are partial and the
    /// caller, which sees the checkpoint, refuses.
    fn ranges(
        &self,
        chains: &Chains,
        table: &[PeRuntimeFunction],
        ends: &[u32],
        unit: usize,
        checkpoint: &Checkpoint<'_>,
        stride: &mut cancel::Stride<'_, '_>,
    ) -> Vec<(u32, u32)> {
        let mut ranges = chains.ranges_of(table, ends, unit);
        let from = self.folded.partition_point(|&(of, _)| (of as usize) < unit);
        for &(_, nested) in self.folded[from..]
            .iter()
            .take_while(|&&(of, _)| of as usize == unit)
        {
            if stride.tick_by(1) {
                return ranges;
            }
            ranges.extend(
                chains
                    .ranges_of(table, ends, nested as usize)
                    .into_iter()
                    .skip(1),
            );
        }
        if ranges.len() < 2 {
            return ranges;
        }
        // Sorted, to look for two ranges that overlap (fix round 3, I-3):
        // fragments of one primary nested in each other are decoded once, in
        // the one unit, as the union of its ranges. Ranges that only abut
        // are not an overlap, and a unit with no overlap keeps its ranges in
        // the order its chain gives them — every honest table's.
        let mut sorted = ranges.clone();
        if sorted.len() <= cancel::PER_ITEM as usize {
            sorted.sort_unstable();
        } else if !cancel::sort_by_key_under(&mut sorted, |&range| range, checkpoint) {
            return ranges;
        }
        if sorted.windows(2).all(|pair| pair[1].0 >= pair[0].1) {
            return ranges;
        }
        let mut merged: Vec<(u32, u32)> = Vec::with_capacity(sorted.len());
        for (begin, end) in sorted {
            if stride.tick_by(1) {
                break;
            }
            match merged.last_mut() {
                Some(last) if begin < last.1 => last.1 = last.1.max(end),
                _ => merged.push((begin, end)),
            }
        }
        merged
    }
}

pub(crate) fn jump_tables_of_image_function(
    image: &PeImage,
    function: &PeRuntimeFunction,
) -> Found {
    let module = Module::from_image(image, &RecoverOptions::new().without_code_scan())
        .map_err(module_error)?;
    let mut sink = Sink::new();
    let budget = DecodeBudget::new().fitted_to(u64::from(module.size_of_image));
    let table_budget = TableBudget::new();
    let mut registry = Registry::new(&table_budget);
    match entry_at(&module, function.begin) {
        Some(index) => {
            let entry = module.functions[index];
            if entry.end != function.end {
                return Err(PointerTablesError::FunctionNotInImage {
                    begin: function.begin,
                    end: function.end,
                });
            }
            let chains = chain_map(&module, image, &mut sink, &Checkpoint::never());
            let never = Checkpoint::never();
            let Some(layout) = PdataLayout::of(&module, &mut sink, &never) else {
                return Err(PointerTablesError::Cancelled);
            };
            let Some(fold) = Fold::of(&module, &layout, &chains, &mut sink, &never) else {
                return Err(PointerTablesError::Cancelled);
            };
            let unit = fold.owner[index] as usize;
            let ranges = fold.ranges(
                &chains,
                &module.functions,
                &layout.ends,
                unit,
                &never,
                &mut never.stride(1),
            );
            let unit = Unit::decode(&module, &ranges, &budget, &mut sink);
            analyse(
                &module,
                &unit,
                &Extents::Pdata(va_ranges(&module, &ranges)),
                &mut registry,
                &mut sink,
                &mut Checkpoint::never().stride(1),
            )?;
        }
        None => {
            // A range that begins inside an entry but is not it.
            if module
                .functions
                .iter()
                .any(|f| function.begin > f.begin && function.begin < f.end)
            {
                return Err(PointerTablesError::FunctionNotInImage {
                    begin: function.begin,
                    end: function.end,
                });
            }
            let ranges = [(function.begin, function.end)];
            let unit = Unit::decode(&module, &ranges, &budget, &mut sink);
            let Some(&range) = va_ranges(&module, &ranges).first() else {
                return Ok((Vec::new(), sink.finish()));
            };
            analyse(
                &module,
                &unit,
                &Extents::Caller(range),
                &mut registry,
                &mut sink,
                &mut Checkpoint::never().stride(1),
            )?;
        }
    }
    name_unread(&registry, &mut sink);
    let mut tables = registry.into_tables(&module);
    tables.sort_by_key(sort_key);
    Ok((tables, sink.finish()))
}

/// `PE0063` for the image's table read budget, once, when it stopped a site.
fn name_unread(registry: &Registry<'_>, sink: &mut Sink) {
    if let Some((sites, cap)) = registry.unread() {
        sink.degraded(
            diagnostics::POINTER_TABLE_CEILING,
            "table read budget",
            "pointer tables",
            format!(
                "the image's table read budget of {cap} entries (MAX_JUMP_TABLE_ENTRIES_READ_PER_IMAGE) was reached after {} entries read: {sites} dispatch site(s) after it were not read, their tables neither held nor refused",
                registry.entries_read()
            ),
        );
    }
}

fn va_ranges(module: &Module<'_>, ranges: &[(u32, u32)]) -> Vec<(u64, u64)> {
    ranges
        .iter()
        .filter_map(|&(b, e)| Some((va_of(module, b)?, va_of(module, e)?)))
        .collect()
}

/// Which `RUNTIME_FUNCTION`s are fragments of which primary.
#[derive(Default)]
struct Chains {
    /// fragment index → primary index.
    primary_of: HashMap<usize, usize>,
    /// `(primary, fragment)` for every fragment, sorted: a primary's
    /// fragments are one run, in table order. Flat, so it is freed in one
    /// piece: a `BTreeMap` holding a `Vec` per primary took 12–14 ms to free
    /// on `msedge.dll`, between two asks (fix round 4, measured).
    fragments: Vec<(usize, usize)>,
}

impl Chains {
    /// The ranges of `primary` and of every fragment chained to it, each
    /// ended where [`PdataLayout`] ends it.
    fn ranges_of(
        &self,
        table: &[PeRuntimeFunction],
        ends: &[u32],
        primary: usize,
    ) -> Vec<(u32, u32)> {
        let mut ranges = vec![(table[primary].begin, ends[primary])];
        let from = self.fragments.partition_point(|&(of, _)| of < primary);
        for &(_, fragment) in self.fragments[from..]
            .iter()
            .take_while(|&&(of, _)| of == primary)
        {
            ranges.push((table[fragment].begin, ends[fragment]));
        }
        ranges
    }

    /// Whether any fragment is chained to `primary`.
    fn has_fragments(&self, primary: usize) -> bool {
        let from = self.fragments.partition_point(|&(of, _)| of < primary);
        self.fragments
            .get(from)
            .is_some_and(|&(of, _)| of == primary)
    }
}

/// Follow `UNW_FLAG_CHAININFO` for every entry whose `UNWIND_INFO` sets it,
/// through `chain_parent` — the unwinder's own reader and its depth bound;
/// and take an entry that is `RUNTIME_FUNCTION_INDIRECT` as a fragment of
/// the entry its `UnwindData` names — `RtlLookupFunctionEntry` returns
/// that entry for any address in the indirect one's range, so the range
/// is that function's (fix round 1, review I-7 J7: before, the indirect
/// bit only chose whose `UNWIND_INFO` to read, and a fragment named this
/// way was decoded as a function of its own). A refused chain is `PE0066`
/// and the entry stays a function of its own.
///
/// Reads one `UNWIND_INFO` flag byte per entry, asking `checkpoint` every
/// [`cancel::PER_READ`] entries (task R8: 95 ms over `msedge.dll`'s table
/// in one piece); stopped, the map is partial and the scan refuses.
fn chain_map<S: ModuleSource + ?Sized>(
    module: &Module<'_>,
    source: &S,
    sink: &mut Sink,
    checkpoint: &Checkpoint<'_>,
) -> Chains {
    let mut chains = Chains {
        primary_of: HashMap::new(),
        fragments: Vec::new(),
    };
    let refuse = |sink: &mut Sink, entry: &PeRuntimeFunction, why: String| {
        sink.degraded(
            diagnostics::FUNCTION_CHAIN_UNRESOLVED,
            "chain",
            format!("RUNTIME_FUNCTION at RVA {:#x}", entry.begin),
            format!(
                "the chain of the entry (begin {:#x}, end {:#x}) was refused, so it is decoded as a function of its own: {why}",
                entry.begin, entry.end
            ),
        )
    };
    let mut stride = checkpoint.stride(cancel::PER_READ);
    for (index, entry) in module.functions.iter().enumerate() {
        if stride.tick() {
            return chains;
        }
        // The entry an indirect one names, by its own table position.
        let named = if entry.unwind_info & RUNTIME_FUNCTION_INDIRECT != 0 {
            let target_rva = entry.unwind_info & !RUNTIME_FUNCTION_INDIRECT;
            let mut raw = [0u8; 12];
            let read = match read_rva(source, target_rva, &mut raw) {
                Ok(_) => true,
                // A page the source does not hold: the entry it names is
                // not known (task ARCH-AUDIT-3d), not "no entry".
                Err(hole) if matches!(hole.kind, HoleKind::Absent | HoleKind::Unmapped) => {
                    refuse(
                        sink,
                        entry,
                        format!(
                            "its UnwindData is RUNTIME_FUNCTION_INDIRECT to RVA {target_rva:#x}, which the module's source does not hold: {}",
                            hole.reason
                        ),
                    );
                    continue;
                }
                Err(_) => false,
            };
            let target = PeRuntimeFunction::from_bytes(&raw);
            match entry_at(module, target.begin).filter(|&i| read && module.functions[i] == target)
            {
                Some(i) if i != index => Some(i),
                _ => {
                    refuse(
                        sink,
                        entry,
                        format!(
                            "its UnwindData is RUNTIME_FUNCTION_INDIRECT to RVA {target_rva:#x}, which holds no entry of the exception directory"
                        ),
                    );
                    continue;
                }
            }
        } else {
            None
        };
        let from = named.unwrap_or(index);
        let mut flags = [0u8; 1];
        let from_entry = module.functions[from];
        let chained = from_entry.unwind_info & RUNTIME_FUNCTION_INDIRECT != 0
            || match read_rva(source, from_entry.unwind_info, &mut flags) {
                Ok(_) => (flags[0] >> 3) & UNW_FLAG_CHAININFO != 0,
                // Whether the entry is chained is not known where its
                // UNWIND_INFO is not held (task ARCH-AUDIT-3d): named, and
                // decoded as a function of its own, as a refused chain is.
                Err(hole) if matches!(hole.kind, HoleKind::Absent | HoleKind::Unmapped) => {
                    refuse(
                        sink,
                        entry,
                        format!(
                            "its UNWIND_INFO at RVA {:#x}, whose flags say whether it is chained, is not held by the module's source: {}",
                            from_entry.unwind_info, hole.reason
                        ),
                    );
                    continue;
                }
                Err(_) => false,
            };
        let primary = if chained {
            match source
                .with_memory(|memory| chain_parent(&module.functions, memory, module.base, from))
            {
                Ok(parent) => parent.unwrap_or(from),
                Err(error) => {
                    refuse(sink, entry, format!("{error:#}"));
                    continue;
                }
            }
        } else {
            from
        };
        if primary != index {
            chains.primary_of.insert(index, primary);
        }
    }
    // An indirect entry may name an entry that is itself a fragment: follow
    // to the root, at most once round the table (a loop is refused).
    let direct = chains.primary_of.clone();
    let mut stride = checkpoint.stride(cancel::PER_ITEM);
    for (&fragment, &first) in &direct {
        if stride.tick() {
            return chains;
        }
        let mut primary = first;
        let mut steps = 0usize;
        while let Some(&next) = direct.get(&primary) {
            primary = next;
            steps += 1;
            if steps > direct.len() {
                break;
            }
        }
        if steps > direct.len() || primary == fragment {
            chains.primary_of.remove(&fragment);
            refuse(
                sink,
                &module.functions[fragment],
                "its chain of indirect and chained entries loops".to_string(),
            );
            continue;
        }
        chains.primary_of.insert(fragment, primary);
    }
    let mut fragments = Vec::with_capacity(chains.primary_of.len());
    for (&fragment, &primary) in &chains.primary_of {
        if stride.tick() {
            return chains;
        }
        fragments.push((primary, fragment));
    }
    // By primary, then table order: the pairs are distinct, so the order is
    // total and the sort's stability does not matter.
    if cancel::sort_by_key_under(&mut fragments, |&pair| pair, checkpoint) {
        chains.fragments = fragments;
    }
    chains
}

fn sort_key(table: &PtrTable) -> (u64, u64) {
    let site = match &table.shape {
        TableShape::JumpTable { sites, .. } => sites.first().map_or(0, |s| s.index.dispatch_site),
        _ => 0,
    };
    (table.va, site)
}

/// What a data word is, for the slot rule.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Word {
    /// A function entry by evidence.
    Entry,
    /// Code no evidence names an entry.
    Code,
    /// Inside a `RUNTIME_FUNCTION`, not at its start.
    Mid,
}

/// A run the data scan formed, before classification.
struct Run {
    va: u64,
    slots: Vec<(u64, Word)>,
    ended_by: TableEnd,
    section: String,
    writable: bool,
}

/// The claimed ranges, sorted and non-overlapping after `normalise`.
struct Claims {
    ranges: Vec<(u64, u64)>,
}

impl Claims {
    /// The claims sorted (through [`cancel::sort_by_key_under`], by the
    /// whole pair — the order `sort_unstable` gives, equal pairs being
    /// indistinguishable) and merged, `checkpoint` asked every
    /// [`cancel::PER_ITEM`] ranges of the merge; once cancelled the claims
    /// are partial and the caller refuses. Fix round 2: the sort of the
    /// Chromium image's claims — a vtable, a descriptor, every RTTI object,
    /// every jump table — in one piece was the longest stretch of the scan
    /// without an ask, 59 ms on a loaded host, every millisecond of it the
    /// thread's own CPU time.
    fn normalise_under(mut ranges: Vec<(u64, u64)>, checkpoint: &Checkpoint<'_>) -> Self {
        ranges.retain(|&(start, end)| end > start);
        if !cancel::sort_by_key_under(&mut ranges, |&range| range, checkpoint) {
            return Claims { ranges: Vec::new() };
        }
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
        let mut stride = checkpoint.stride(cancel::PER_ITEM);
        for (start, end) in ranges {
            if stride.tick() {
                break;
            }
            match merged.last_mut() {
                Some(last) if start <= last.1 => last.1 = last.1.max(end),
                _ => merged.push((start, end)),
            }
        }
        Claims { ranges: merged }
    }

    /// The claimed range containing `va`, as its end.
    fn end_of_claim_at(&self, va: u64) -> Option<u64> {
        let index = self.ranges.partition_point(|&(start, _)| start <= va);
        let (_, end) = *self.ranges.get(index.checked_sub(1)?)?;
        (va < end).then_some(end)
    }
}

/// The code no `RUNTIME_FUNCTION` covers, as maximal `(begin, end)` RVA
/// ranges inside each code section. The covered set is built by sorting and
/// merging the entries' ranges, each ended where [`PdataLayout`] ends it
/// (task R13), **linearly** — `.pdata` is verified ascending
/// by `BeginAddress`, not free of overlaps, so its `EndAddress`es are not
/// monotone on a hostile table and cannot be binary-searched (review M-1).
/// Empty when the image has no `.pdata`: then nothing vouches for any
/// range, and a whole section is too wide to hold a table's targets to.
///
/// A million entries on `msedge.dll`, 10–15 ms in one piece before the
/// first ask of the gap decode (fix round 4, measured): `checkpoint` is
/// asked every [`cancel::PER_ITEM`] entries of each pass and through the
/// sort; `None` once it says the call is cancelled.
fn uncovered_code(
    module: &Module<'_>,
    ends: &[u32],
    checkpoint: &Checkpoint<'_>,
) -> Option<Vec<(u32, u32)>> {
    if module.functions.is_empty() {
        return Some(Vec::new());
    }
    let mut stride = checkpoint.stride(cancel::PER_ITEM);
    let mut covered: Vec<(u32, u32)> = Vec::with_capacity(module.functions.len());
    for (f, &end) in module.functions.iter().zip(ends) {
        if stride.tick() {
            return None;
        }
        if end > f.begin {
            covered.push((f.begin, end));
        }
    }
    // Equal pairs are identical, so the stable sort is the unstable one's
    // order.
    if !cancel::sort_by_key_under(&mut covered, |&range| range, checkpoint) {
        return None;
    }
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(covered.len());
    for (b, e) in covered {
        if stride.tick() {
            return None;
        }
        match merged.last_mut() {
            Some(last) if b <= last.1 => last.1 = last.1.max(e),
            _ => merged.push((b, e)),
        }
    }
    let mut out = Vec::new();
    for section in module
        .sections
        .iter()
        .filter(|s| s.is_code && s.initialised)
    {
        let (start, end) = (section.rva, section.end_rva());
        let mut at = start;
        for &(b, e) in &merged {
            if stride.tick() {
                return None;
            }
            if e <= start {
                continue;
            }
            if b >= end {
                break;
            }
            if b > at {
                out.push((at, b));
            }
            at = at.max(e);
        }
        if at < end {
            out.push((at, end));
        }
    }
    Some(out)
}

/// The nearest function starts around a site, from sorted boundary
/// evidence, as `((begin, evidence), (end, evidence))`.
fn between(
    boundaries: &[(u64, ExtentEvidence)],
    site: u64,
    fallback: ((u64, ExtentEvidence), (u64, ExtentEvidence)),
) -> ((u64, ExtentEvidence), (u64, ExtentEvidence)) {
    let at = boundaries.partition_point(|&(va, _)| va <= site);
    let begin = at
        .checked_sub(1)
        .and_then(|i| boundaries.get(i))
        .copied()
        .unwrap_or(fallback.0);
    let end = boundaries.get(at).copied().unwrap_or(fallback.1);
    (begin, end)
}

#[expect(
    clippy::too_many_arguments,
    reason = "the scan's inputs, its two budgets and its checkpoint (task R8): each is a separate caller's choice"
)]
fn run<S: ModuleSource + ?Sized>(
    module: &Module<'_>,
    source: &S,
    foreign: Option<&dyn MemoryTrait>,
    types: Option<&TypeInfo>,
    functions: &[PeRuntimeFunction],
    symbols: Option<&dyn SymbolLookup>,
    budgets: (&DecodeBudget, &TableBudget),
    checkpoint: &Checkpoint<'_>,
) -> Found {
    // Asked between the passes and inside every long loop (task R8); a loop
    // stopped by it leaves its pass partial, and the next check refuses.
    let (decode_budget, budget) = budgets;
    // Every door comes through here: the budget is the image's before the
    // first decode (task R13).
    let decode_budget = &decode_budget.fitted_to(u64::from(module.size_of_image));
    let mut sink = Sink::new();
    let w = module.width() as u64;
    // Every range the source does not hold, named (task ARCH-AUDIT-3d: the
    // scan read such a page as zeros on both doors and said nothing), asked
    // every `PER_ITEM` as type recovery asks over the same list.
    let mut stride = checkpoint.stride(cancel::PER_ITEM);
    for (section, rva, len) in &module.missing {
        if stride.tick() {
            return Err(PointerTablesError::Cancelled);
        }
        sink.degraded(
            diagnostics::MAPPED_PAGE_ABSENT,
            "missing page",
            format!("section {section}"),
            format!(
                "RVA {rva:#x}+{len:#x} of section `{section}` is not held by the module's source: no table was read in it, and a table that reaches it ends there (TableEnd::NotRead)"
            ),
        );
    }

    // 1. Vtables, VTTs and RTTI objects.
    // A private type recovery is buried on a cancel, not freed here: its
    // classes and vtables of `msedge.dll` took 2–10 ms to free on the
    // caller's thread (fix round 2, measured).
    let mut private = checkpoint.heavy(None::<TypeInfo>);
    let (info, ids) = match types {
        Some(types) => {
            if types.image_base != module.base || types.is_64_bit != module.is_64 {
                return Err(PointerTablesError::TypesForAnotherImage {
                    image_base: module.base,
                    types_base: types.image_base,
                });
            }
            (types, true)
        }
        None => {
            *private = Some(crate::rtti::scan::recover(
                module,
                symbols,
                &RecoverOptions::new().without_rttiless(),
                foreign,
                checkpoint,
            )?);
            (private.as_ref().expect("recovered above"), false)
        }
    };
    let mut tables: Vec<PtrTable> = Vec::new();
    let mut claimed: Vec<(u64, u64)> = Vec::new();
    // Where a recognised table begins — its first word, header included —
    // for `TableEnd::NextTable`.
    let mut starts: HashSet<u64> = HashSet::new();
    // Function entries by evidence, and the evidence for the leaf extents:
    // collected in chunks and laid out once, sorted, when every source is in
    // (fix round 4, N1). A `HashSet` here grew, or was reserved for the
    // calls, by re-hashing everything it held into a fresh table in one piece
    // (70–145 ms between two asks on `msedge.dll` in the re-review), and a
    // `Vec` grows by copying itself whole; a [`Chunked`] list never moves an
    // element.
    let mut entries: Chunked<u64> = Chunked::new();
    let mut boundaries: Chunked<(u64, ExtentEvidence)> = Chunked::new();
    // A table per vtable, VTT, RTTI object, descriptor and export, asked
    // every `PER_ITEM` (fix round 2: this pass over the type recovery's
    // 60,000 vtables was 25 ms between two asks on `msedge.dll`).
    let mut stride = checkpoint.stride(cancel::PER_ITEM);
    for vtable in &info.vtables {
        if stride.tick() {
            return Err(PointerTablesError::Cancelled);
        }
        budget.table()?;
        budget.slots(vtable.slots.len())?;
        let table = vtable_table(module, vtable, ids);
        let end = table.va
            + if matches!(vtable.header, VTableHeader::Rust(_)) {
                3 * w
            } else {
                0
            }
            + w * table.slots.len() as u64;
        claimed.push((table.header_va, end));
        starts.insert(table.header_va);
        for slot in &vtable.slots {
            if matches!(
                slot.kind,
                SlotKind::FunctionEntry | SlotKind::Code | SlotKind::Thunk
            ) {
                entries.push(slot.va);
                boundaries.push((slot.va, ExtentEvidence::VtableSlot));
            }
        }
        tables.push(table);
    }
    let mut vtts = 0usize;
    for vtt in &info.vtts {
        if stride.tick() {
            return Err(PointerTablesError::Cancelled);
        }
        let slots: Vec<u64> = vtt
            .entries
            .iter()
            .filter_map(|id| info.try_vtable(*id).map(|v| v.va))
            .collect();
        budget.table()?;
        budget.slots(slots.len())?;
        let end = vtt.va + w * slots.len() as u64;
        claimed.push((vtt.va, end));
        starts.insert(vtt.va);
        let section = module.section_of(vtt.va);
        tables.push(PtrTable {
            va: vtt.va,
            header_va: vtt.va,
            ended_by: end_after(module, end, &starts),
            slots,
            shape: TableShape::Vtt {
                class: ids.then_some(vtt.class),
            },
            section: section.map(|s| s.name.clone()).unwrap_or_default(),
            writable: section.is_some_and(|s| s.writable),
        });
        vtts += 1;
    }
    let mut rtti_objects = 0usize;
    for class in &info.classes {
        if stride.tick() {
            return Err(PointerTablesError::Cancelled);
        }
        for object in &class.rtti_objects {
            claimed.push((object.va, object.va.saturating_add(u64::from(object.len))));
            rtti_objects += 1;
        }
    }
    for descriptor in &info.type_descriptors {
        if stride.tick() {
            return Err(PointerTablesError::Cancelled);
        }
        claimed.push((descriptor.va, descriptor.va.saturating_add(2 * w)));
    }

    // Directories the image names.
    let directory = |index: usize| {
        source
            .directory(index)
            .ok()
            .flatten()
            .and_then(|(rva, size)| {
                let start = va_of(module, rva)?;
                Some((start, start.checked_add(u64::from(size))?))
            })
    };
    let mut excluded: Vec<&'static str> = Vec::new();
    for (index, name) in [
        (DIRECTORY_IAT, "the IAT"),
        (DIRECTORY_EXCEPTION, "the exception directory"),
        (DIRECTORY_RESOURCE, "the resource directory"),
        (DIRECTORY_BASERELOC, "the relocation directory"),
        (DIRECTORY_DEBUG, "the debug directory"),
    ] {
        if let Some(range) = directory(index) {
            claimed.push(range);
            excluded.push(name);
        }
    }
    let load_config = directory(DIRECTORY_LOAD_CONFIG);
    let tls_callbacks = directory(DIRECTORY_TLS).and_then(|(tls, _)| {
        let field = tls.checked_add(if module.is_64 { 24 } else { 12 })?;
        module.read_ptr(field).filter(|&va| va != 0)
    });
    if let Some(start) = tls_callbacks {
        let mut walked = 0usize;
        let mut at = start;
        while let Some(callback) = module.read_ptr(at).filter(|&v| v != 0) {
            if walked == MAX_TLS_CALLBACKS {
                sink.degraded(
                    diagnostics::POINTER_TABLE_CEILING,
                    "tls callbacks",
                    format!("TLS callback array at {start:#x}"),
                    format!(
                        "the TLS callback array at {start:#x} holds more than MAX_TLS_CALLBACKS ({MAX_TLS_CALLBACKS}) entries; the first {MAX_TLS_CALLBACKS} were taken as function entries"
                    ),
                );
                break;
            }
            entries.push(callback);
            boundaries.push((callback, ExtentEvidence::TlsCallback));
            walked += 1;
            let Some(next) = at.checked_add(w) else {
                break;
            };
            at = next;
        }
    }
    for &export in module.exports.values() {
        if stride.tick() {
            return Err(PointerTablesError::Cancelled);
        }
        entries.push(export);
        boundaries.push((export, ExtentEvidence::Export));
    }
    checkpoint.check()?;
    let entry_rva = source.entry_rva();
    if entry_rva != 0
        && let Some(entry) = va_of(module, entry_rva)
    {
        entries.push(entry);
        boundaries.push((entry, ExtentEvidence::EntryPoint));
    }
    // The Guard CF function table's entries: function starts the image
    // declares, as the module read them through the one Guard-table reader
    // (`pe_load_config::guard_table_of`, task ARCH-AUDIT-3d fix round 1, O3:
    // the scan read the table a second time by rules of its own — the count
    // clamped rather than refused, a silent stop at an unreadable entry).
    // Up to a million entries, pushed with the probe asked every `PER_ITEM`
    // (fix round 4, N1: this stretch had no ask, 36–122 ms on `msedge.dll`).
    for &rva in module.guard_fids.iter().flatten() {
        if stride.tick() {
            return Err(PointerTablesError::Cancelled);
        }
        if let Some(start) = va_of(module, rva) {
            entries.push(start);
            boundaries.push((start, ExtentEvidence::GuardCf));
        }
    }
    checkpoint.check()?;

    // 2. Jump tables, each function decoded once.
    let mut registry = Registry::new(budget);
    let mut decoded_units = 0usize;
    let mut leaf_units = 0usize;
    let mut undecoded = 0usize;
    let mut not_tables = 0usize;
    let mut refused = 0usize;
    // Five million on `msedge.dll`, in chunks: a `Vec` that doubles to 40 MB
    // copies what it holds in one piece inside the decode loop (a 34 MB
    // growth measured 16 ms on an idle host; fix round 4).
    let mut calls: Chunked<u64> = Chunked::new();
    let mut tally = |c: super::jump::Counts| {
        undecoded += c.undecoded;
        not_tables += c.not_tables;
        refused += c.refused;
    };
    // `.pdata`'s entries as both doors decode them: an entry nested in another
    // is decoded as it, one that runs past a later begin is clipped to it, and
    // each is named (task R13).
    let Some(layout) = PdataLayout::of(module, &mut sink, checkpoint) else {
        return Err(PointerTablesError::Cancelled);
    };
    if module.is_64 && functions.is_empty() {
        if module.functions.is_empty() {
            let why = match &module.functions_refused {
                Some(reason) => format!(
                    "the x64 image's exception directory is present and was refused ({reason}), and the caller passed no function ranges"
                ),
                None => "the x64 image has no exception directory, and the caller passed no function ranges".to_string(),
            };
            sink.degraded(
                diagnostics::NO_EXCEPTION_DIRECTORY,
                "no .pdata",
                "pointer tables",
                format!(
                    "{why}: no jump table was decoded (a whole code section is too wide a range to hold a table's targets to), and a run's code slots cannot be told function entries from labels inside a function"
                ),
            );
        }
        // The chain map is buried on a cancel, not freed here: its fragment
        // lists for `msedge.dll` took 11–40 ms to free on the caller's
        // thread, most of a cancel's 50–65 ms (fix round 2, measured).
        let chains = checkpoint.heavy(chain_map(module, source, &mut sink, checkpoint));
        checkpoint.check()?;
        let Some(fold) = Fold::of(module, &layout, &chains, &mut sink, checkpoint) else {
            return Err(PointerTablesError::Cancelled);
        };
        // Asked by the bytes decoded, a function counting at least 1 KiB and
        // every instruction its length inside the decode ([`Unit::decode_under`]): a
        // megabyte of decode with instruction info is about 25 ms (task R8),
        // and a stride counted per function left one function's megabyte
        // between two asks (fix round 2).
        let mut stride = checkpoint.stride(cancel::PER_DECODED_KIB << 10);
        for (index, entry) in module.functions.iter().enumerate() {
            if stride.tick_by(1 << 10) {
                break;
            }
            if let Some(b) = va_of(module, entry.begin) {
                entries.push(b);
                boundaries.push((b, ExtentEvidence::PdataBegin));
            }
            if let Some(e) = va_of(module, entry.end) {
                boundaries.push((e, ExtentEvidence::PdataEnd));
            }
            // A fragment is decoded with its primary, and a nested entry in
            // the unit its fold names (task R13).
            if fold.owner[index] as usize != index {
                continue;
            }
            let ranges = fold.ranges(
                &chains,
                &module.functions,
                &layout.ends,
                index,
                checkpoint,
                &mut stride,
            );
            let unit = Unit::decode_under(module, &ranges, decode_budget, &mut sink, &mut stride);
            if checkpoint.was_cancelled() {
                break;
            }
            decoded_units += 1;
            calls.extend(unit.calls());
            if unit.has_dispatch() {
                tally(analyse(
                    module,
                    &unit,
                    &Extents::Pdata(va_ranges(module, &ranges)),
                    &mut registry,
                    &mut sink,
                    &mut stride,
                )?);
            }
        }
        // The code between the entries: decoded once, its call targets
        // taken; the units with a dispatch kept for after every function
        // start is known.
        checkpoint.check()?;
        let mut leaves: Vec<Unit> = Vec::new();
        let Some(gaps) = uncovered_code(module, &layout.ends, checkpoint) else {
            return Err(PointerTablesError::Cancelled);
        };
        for gap in gaps {
            // A gap is decoded up to a megabyte, and ticked like a function
            // (task R8: 261 ms between two asks when four gaps were one).
            if stride.tick_by(1 << 10) {
                break;
            }
            let unit = Unit::decode_under(module, &[gap], decode_budget, &mut sink, &mut stride);
            if checkpoint.was_cancelled() {
                break;
            }
            decoded_units += 1;
            calls.extend(unit.calls());
            if unit.has_dispatch() {
                leaves.push(unit);
            }
        }
        checkpoint.check()?;
        // The calls go into the entries with every other source, after both
        // branches; here they are boundaries. A push into a chunked list
        // moves nothing (fix round 4, N1: the `reserve` that stood here
        // re-hashed the whole entry set in one piece, 70–145 ms between two
        // asks in the re-review), and a stride of pushes is at most a few
        // first-touch page faults, so the pushes ask every `PER_ITEM`.
        let mut pushes = checkpoint.stride(cancel::PER_ITEM);
        'calls: for chunk in calls.slices() {
            for &call in chunk {
                if pushes.tick() {
                    break 'calls;
                }
                boundaries.push((call, ExtentEvidence::CallTarget));
            }
        }
        checkpoint.check()?;
        // The code's own ends: padding between functions in the gaps whose
        // leaves dispatch.
        for unit in &leaves {
            if pushes.tick() {
                return Err(PointerTablesError::Cancelled);
            }
            for (end, begin) in unit.padding_boundaries() {
                boundaries.push((end, ExtentEvidence::Padding));
                boundaries.push((begin, ExtentEvidence::Padding));
            }
        }
        // Laid out once at their final count, then sorted: seven million
        // boundaries on `msedge.dll`, whose stable sort in one piece held the
        // probe off for 185 ms (task R8). The stable sort keeps the push
        // order among equal addresses, so the dedup keeps the same evidence
        // for each address as before the chunked list (fix round 4).
        let Some(laid_out) = cancel::gather_under(&[&boundaries], checkpoint) else {
            return Err(PointerTablesError::Cancelled);
        };
        drop(boundaries);
        let mut boundaries = laid_out;
        if !cancel::sort_by_key_under(&mut boundaries, |&(va, _)| va, checkpoint) {
            return Err(PointerTablesError::Cancelled);
        }
        if !cancel::dedup_by_key_under(&mut boundaries, |&(va, _)| va, checkpoint) {
            return Err(PointerTablesError::Cancelled);
        }
        checkpoint.check()?;
        // One leaf unit's dispatch analysis per iteration, on a stride of
        // its own in the decode's units — a unit 1 KiB up front and its
        // table entries inside `analyse` — not the decode stride's leftover
        // count, which asked once per 256 leaves (fix round 2).
        let mut stride = checkpoint.stride(cancel::PER_DECODED_KIB << 10);
        for unit in &leaves {
            if stride.tick_by(1 << 10) {
                break;
            }
            leaf_units += 1;
            let lookup = |site: u64| {
                let section = module.section_of(site);
                let fallback = (
                    (
                        section.map_or(site, |s| module.base.saturating_add(u64::from(s.rva))),
                        ExtentEvidence::Section,
                    ),
                    (
                        section
                            .map_or(site, |s| module.base.saturating_add(u64::from(s.end_rva()))),
                        ExtentEvidence::Section,
                    ),
                );
                between(&boundaries, site, fallback)
            };
            tally(analyse(
                module,
                unit,
                &Extents::Between(&lookup),
                &mut registry,
                &mut sink,
                &mut stride,
            )?);
        }
    } else {
        // Only the branch above looks between boundaries.
        drop(boundaries);
        let chains = checkpoint.heavy(chain_map(module, source, &mut sink, checkpoint));
        checkpoint.check()?;
        let Some(fold) = Fold::of(module, &layout, &chains, &mut sink, checkpoint) else {
            return Err(PointerTablesError::Cancelled);
        };
        let mut seen: HashSet<usize> = HashSet::new();
        // The same weighing as the branch above: a function 1 KiB up front,
        // then every instruction inside the decode (fix round 2).
        let mut stride = checkpoint.stride(cancel::PER_DECODED_KIB << 10);
        // Under `parallel` the functions go in runs: a run's units are
        // planned in order (`Unit::plan`, which charges an account of the
        // budget as the decodes will charge the budget), decoded on every
        // thread (`Unit::decode_ahead`), and then taken in order below
        // exactly as one after the other, each decode's charges, ticks and
        // diagnostics replayed (`Unit::decode_replayed`) — task R39. Without
        // it, one run of every function, nothing decoded ahead.
        let decode = |ranges: &[(u32, u32)],
                      ahead: Option<Vec<Option<super::jump::Code>>>,
                      sink: &mut Sink,
                      stride: &mut cancel::Stride<'_, '_>|
         -> Unit {
            match ahead {
                Some(codes) => {
                    Unit::decode_replayed(module, ranges, decode_budget, sink, stride, codes)
                }
                None => Unit::decode_under(module, ranges, decode_budget, sink, stride),
            }
        };
        let mut next = 0usize;
        'runs: while next < functions.len() {
            let run = next;
            #[cfg(feature = "parallel")]
            let mut ahead = {
                use rayon::prelude::*;
                let never = Checkpoint::never();
                let mut quiet = never.stride(u32::MAX);
                let mut left = decode_budget.left();
                let mut claimed: HashSet<usize> = HashSet::new();
                let mut plans = Vec::new();
                let mut planned_bytes = 0usize;
                while next < functions.len()
                    && plans.len() < UNITS_AHEAD
                    && planned_bytes < BYTES_AHEAD
                {
                    let function = &functions[next];
                    let ranges = match entry_at(module, function.begin) {
                        Some(index) => {
                            let unit = fold.owner[index] as usize;
                            (!seen.contains(&unit) && claimed.insert(unit)).then(|| {
                                fold.ranges(
                                    &chains,
                                    &module.functions,
                                    &layout.ends,
                                    unit,
                                    &never,
                                    &mut quiet,
                                )
                            })
                        }
                        None => Some(vec![(function.begin, function.end)]),
                    };
                    let plan = ranges.map(|ranges| Unit::plan(module, &ranges, &mut left));
                    planned_bytes += plan
                        .iter()
                        .flatten()
                        .flatten()
                        .map(|&(_, len)| len)
                        .sum::<usize>();
                    plans.push(plan);
                    next += 1;
                }
                plans
                    .par_iter()
                    .map(|plan| plan.as_ref().map(|plan| Unit::decode_ahead(module, plan)))
                    .collect::<Vec<_>>()
                    .into_iter()
            };
            #[cfg(not(feature = "parallel"))]
            let mut ahead = {
                next = functions.len();
                std::iter::empty::<Option<Vec<Option<super::jump::Code>>>>()
            };
            for function in &functions[run..next] {
                let decoded = ahead.next().flatten();
                if stride.tick_by(1 << 10) {
                    break 'runs;
                }
                if let Some(b) = va_of(module, function.begin) {
                    entries.push(b);
                }
                match entry_at(module, function.begin) {
                    Some(index) => {
                        // The entry's primary first, then the fold (the review's
                        // M-1): the unit the empty door decodes it in.
                        let unit = fold.owner[index] as usize;
                        if !seen.insert(unit) {
                            continue;
                        }
                        let ranges = fold.ranges(
                            &chains,
                            &module.functions,
                            &layout.ends,
                            unit,
                            checkpoint,
                            &mut stride,
                        );
                        // Cut short by a cancel, the ranges are not the ones
                        // planned: the call is refused below either way.
                        if decoded.is_some() && checkpoint.was_cancelled() {
                            break 'runs;
                        }
                        let unit = decode(&ranges, decoded, &mut sink, &mut stride);
                        if checkpoint.was_cancelled() {
                            break 'runs;
                        }
                        decoded_units += 1;
                        calls.extend(unit.calls());
                        tally(analyse(
                            module,
                            &unit,
                            &Extents::Pdata(va_ranges(module, &ranges)),
                            &mut registry,
                            &mut sink,
                            &mut stride,
                        )?);
                    }
                    None => {
                        let ranges = [(function.begin, function.end)];
                        let unit = decode(&ranges, decoded, &mut sink, &mut stride);
                        if checkpoint.was_cancelled() {
                            break 'runs;
                        }
                        decoded_units += 1;
                        calls.extend(unit.calls());
                        let Some(&range) = va_ranges(module, &ranges).first() else {
                            continue;
                        };
                        tally(analyse(
                            module,
                            &unit,
                            &Extents::Caller(range),
                            &mut registry,
                            &mut sink,
                            &mut stride,
                        )?);
                    }
                }
            }
        }
        // A cancel in the decode loop refuses here, before the pushes below.
        checkpoint.check()?;
        // Every `.pdata` begin is an entry too: a million on `msedge.dll`,
        // pushed into the chunked list (the calls join them after both
        // branches), asked every `PER_ITEM` (fix round 4, N1: into the set
        // reserved for them, one stride of these was 60 ms in the re-review,
        // each insert a first-touch fault of the fresh table).
        let mut stride = checkpoint.stride(cancel::PER_ITEM);
        if module.is_64 {
            for function in &module.functions {
                if stride.tick() {
                    break;
                }
                if let Some(va) = va_of(module, function.begin) {
                    entries.push(va);
                }
            }
        }
    }
    checkpoint.check()?;
    // The entries, laid out once from every source — phase 1's, the `.pdata`
    // begins or the caller's ranges, and the call targets — then sorted and
    // de-duplicated under the checkpoint: 6.3 million pushed, 1.15 million
    // distinct on `msedge.dll`. A sorted `Vec` rather than a `HashSet` (fix
    // round 4, N1, measured on those values): built in 235–320 ms against
    // 275–460 ms for a set sized once for them all, every stride of the build
    // under 2.4 ms; 9 MB kept against a 75 MB table, because the set must be
    // sized for the 6.3 million pushes before the duplicates are known; and
    // the data scan's 638,000 lookups cost 22–41 ms by binary search against
    // 16–24 ms hashed, under 0.3 % of the run. Either answers the same
    // membership; this one is laid out the same way on every run.
    let entries: Vec<u64> = {
        let Some(mut all) = cancel::gather_under(&[&entries, &calls], checkpoint) else {
            return Err(PointerTablesError::Cancelled);
        };
        drop(calls);
        drop(entries);
        if !cancel::sort_by_key_under(&mut all, |&va| va, checkpoint)
            || !cancel::dedup_by_key_under(&mut all, |&va| va, checkpoint)
        {
            return Err(PointerTablesError::Cancelled);
        }
        // Compacted: the list was sized for every push, duplicates included
        // (50 MB on `msedge.dll`, 9 MB distinct), and it is held through
        // the data scan.
        let Some(entries) = cancel::compact_under(all, checkpoint) else {
            return Err(PointerTablesError::Cancelled);
        };
        entries
    };
    if decode_budget.skipped.get() > 0 {
        sink.degraded(
            diagnostics::POINTER_TABLE_CEILING,
            "image decode budget",
            "pointer tables",
            format!(
                "the image decode budget of {} bytes ({}) was spent: {} function range(s) after it were not decoded for jump tables",
                decode_budget.limit,
                decode_budget.named(),
                decode_budget.skipped.get()
            ),
        );
    }
    name_unread(&registry, &mut sink);
    claimed.extend(registry.claimed());
    let entries_read = registry.entries_read();
    let jump_tables = registry.into_tables(module);
    checkpoint.check()?;
    for table in &jump_tables {
        starts.insert(table.va);
    }
    let jump_count = jump_tables.len();
    let mut per_kind: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut per_bound: BTreeMap<String, usize> = BTreeMap::new();
    let mut inferred = 0usize;
    for table in &jump_tables {
        if let TableShape::JumpTable { kind, sites, .. } = &table.shape {
            *per_kind.entry(kind_name(kind)).or_default() += 1;
            for site in sites {
                *per_bound
                    .entry(format!("{:?}", site.index.bound_source))
                    .or_default() += 1;
                inferred += usize::from(site.base_inferred);
            }
        }
    }
    tables.extend(jump_tables);

    // 3. The data scan.
    checkpoint.check()?;
    let claims = Claims::normalise_under(claimed, checkpoint);
    checkpoint.check()?;
    let classify = |value: u64| -> Option<Word> {
        match module.slot_kind(value, None) {
            SlotKind::FunctionEntry => Some(Word::Entry),
            SlotKind::MidFunction => Some(Word::Mid),
            SlotKind::Code if entries.binary_search(&value).is_ok() => Some(Word::Entry),
            SlotKind::Code => Some(Word::Code),
            _ => None,
        }
    };
    let lone = std::sync::atomic::AtomicUsize::new(0);
    checkpoint.check()?;
    let scanned: Vec<Result<Vec<Run>, PointerTablesError>> =
        over_sections(module, Scope::Data, |section| {
            vec![scan_section(
                module, section, &claims, &starts, &classify, budget, &lone, checkpoint,
            )]
        });
    let mut runs: Vec<Run> = Vec::new();
    for result in scanned {
        runs.extend(result?);
    }
    // A dump: a run that ended at a pointer into another module the memory
    // holds says so.
    if let Some(foreign) = foreign {
        for run in &mut runs {
            if let TableEnd::NonPointer { at, value } = run.ended_by
                && !module.contains_va(value)
                && foreign.is_mapped(value)
            {
                run.ended_by = TableEnd::Foreign { at, value };
            }
        }
    }
    let ceilings = runs
        .iter()
        .filter(|r| matches!(r.ended_by, TableEnd::Ceiling { .. }))
        .count();
    if ceilings > 0 {
        sink.degraded(
            diagnostics::POINTER_TABLE_CEILING,
            "run ceiling",
            "pointer tables",
            format!(
                "{ceilings} run(s) reached MAX_POINTER_TABLE_SLOTS ({MAX_POINTER_TABLE_SLOTS}) and end with TableEnd::Ceiling; the scan continued after each as a new run"
            ),
        );
    }

    // COM: split each run where a slot reaches a recognised
    // `QueryInterface` — MSVC lays one class's vtables back to back — and
    // call a piece that starts at one (with at least `QueryInterface`,
    // `AddRef` and `Release`) a COM vtable. Slots 1 and 2 are `AddRef` and
    // `Release`, `ULONG (this)`: they read no second argument, and slot 1
    // is no `QueryInterface` that compares IIDs. A run also splits where a
    // delegating IUnknown begins — three slots forwarding to offsets 0, 8,
    // 16 of another object's vtable (one slot alone says little: an
    // `AddRef` may forward to slot 0 of a helper, as twinapi.appcore's do).
    // That is what places the start (fix round 2, review N-2): combase's
    // `SerializableQueryInterface`, the previous vtable's QI-shaped last
    // method, is followed by a delegating IUnknown, so the split leaves it a
    // lone pointer rather than the first slot of a claim. A COM vtable also ends where a later
    // pair of slots reaches its own `AddRef` and `Release` through thunks —
    // the next interface of the same object — and, given the PDB's
    // symbols, every run ends where a symbol begins another object (review
    // N-3).
    let mut qi_cache: HashMap<u64, Option<QueryInterface>> = HashMap::new();
    let mut is_qi = |value: u64| -> Option<QueryInterface> {
        qi_cache
            .entry(value)
            .or_insert_with(|| query_interface(module, value))
            .clone()
    };
    let mut body_cache: HashMap<u64, Option<u64>> = HashMap::new();
    let mut body = |value: u64| -> Option<u64> {
        *body_cache
            .entry(value)
            .or_insert_with(|| thunk_body(module, value).map(|(b, _)| b))
    };
    // Slots 1 and 2 of a COM vtable are `AddRef` and `Release`, which take
    // only `this`.
    let mut this_only_cache: HashMap<u64, bool> = HashMap::new();
    let mut this_only = |value: u64| -> bool {
        *this_only_cache
            .entry(value)
            .or_insert_with(|| takes_only_this(module, value))
    };
    // A slot that forwards to another object's slot 0 is a
    // `QueryInterface` too.
    let mut forwards_cache: HashMap<u64, Option<u64>> = HashMap::new();
    let mut forwards = |value: u64| -> Option<u64> {
        *forwards_cache
            .entry(value)
            .or_insert_with(|| forwards_to(module, value))
    };
    let (mut slices, mut com, mut unknown) = (0usize, 0usize, 0usize);
    let mut com_splits = 0usize;
    let mut same_object_splits = 0usize;
    let mut symbol_splits = 0usize;
    checkpoint.check()?;
    // A run's slots are decoded for their `QueryInterface` shape, for
    // whether they forward and whether they take only `this` (each cached
    // per target): asked every `PER_READ` **slots**, in each of the three
    // passes — a run holds up to `MAX_POINTER_TABLE_SLOTS`, so a stride
    // counted per run left one run's decodes without an ask (fix round 2:
    // 111 ms on a loaded host).
    let mut stride = checkpoint.stride(cancel::PER_READ);
    for run in runs {
        if stride.tick() {
            return Err(PointerTablesError::Cancelled);
        }
        let n = run.slots.len();
        let mut qi_at: Vec<bool> = Vec::with_capacity(n);
        for &(v, _) in &run.slots {
            if stride.tick() {
                return Err(PointerTablesError::Cancelled);
            }
            qi_at.push(is_qi(v).is_some());
        }
        // A delegating IUnknown: three slots that forward to offsets 0, 8
        // and 16 of another object's vtable — its QueryInterface, AddRef and
        // Release handed on. A vtable begins there.
        let mut delegating: Vec<bool> = Vec::with_capacity(n);
        for k in 0..n {
            if stride.tick() {
                return Err(PointerTablesError::Cancelled);
            }
            delegating.push(
                k + 3 <= n
                    && forwards(run.slots[k].0) == Some(0)
                    && forwards(run.slots[k + 1].0) == Some(8)
                    && forwards(run.slots[k + 2].0) == Some(16),
            );
        }
        let mut com_at: Vec<bool> = Vec::with_capacity(n);
        for k in 0..n {
            if stride.tick() {
                return Err(PointerTablesError::Cancelled);
            }
            com_at.push(
                qi_at[k]
                    && n - k >= 3
                    && !qi_at[k + 1]
                    && this_only(run.slots[k + 1].0)
                    && this_only(run.slots[k + 2].0),
            );
        }
        let com_start = |k: usize| com_at[k];
        let delegation_starts = |k: usize| delegating[k];
        let symbol_at =
            |k: usize| symbols.is_some_and(|s| s.symbol_at(run.va + w * k as u64).is_some());
        let mut splits = vec![0usize];
        let mut boundaries: Vec<bool> = vec![false];
        let mut current = 0usize;
        for k in 1..n {
            if stride.tick() {
                return Err(PointerTablesError::Cancelled);
            }
            let by_symbol = symbol_at(k);
            let mut split = by_symbol || com_start(k) || delegation_starts(k);
            if !split && com_start(current) && k >= current + 3 && k + 2 < n {
                let same = body(run.slots[k + 1].0).is_some()
                    && body(run.slots[k + 1].0) == body(run.slots[current + 1].0)
                    && body(run.slots[k + 2].0) == body(run.slots[current + 2].0);
                if same {
                    same_object_splits += 1;
                    split = true;
                }
            }
            if split {
                if by_symbol {
                    symbol_splits += 1;
                }
                splits.push(k);
                boundaries.push(by_symbol);
                current = k;
            }
        }
        com_splits += splits.len() - 1;
        for (p, &from) in splits.iter().enumerate() {
            let to = splits.get(p + 1).copied().unwrap_or(n);
            let piece = &run.slots[from..to];
            let va = run.va + w * from as u64;
            let ended_by = if to < n {
                if boundaries[p + 1] {
                    TableEnd::Symbol {
                        at: run.va + w * to as u64,
                    }
                } else {
                    TableEnd::NextTable {
                        at: run.va + w * to as u64,
                    }
                }
            } else {
                run.ended_by.clone()
            };
            if piece.len() < 2 {
                // A lone code pointer before a split is a field, not a table.
                lone.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                continue;
            }
            let slots: Vec<u64> = piece.iter().map(|(v, _)| *v).collect();
            let qi = com_start(from).then(|| is_qi(slots[0])).flatten();
            let shape = if let Some(qi) = qi {
                com += 1;
                TableShape::ComVTable {
                    query_interface: qi.body,
                    subobject_offset: qi.subobject_offset,
                    slots_bound: if symbols.is_some() {
                        SlotsBound::Symbols
                    } else {
                        SlotsBound::UpperBound
                    },
                    iids: qi
                        .iids
                        .iter()
                        .map(|&(va, iid)| ComIid {
                            va,
                            iid,
                            interface: known_interface(&iid).map(|k| Cow::Borrowed(k.name)),
                        })
                        .collect(),
                }
            } else if piece.iter().all(|(_, kind)| *kind == Word::Entry) {
                slices += 1;
                let origin = if Some(va) == tls_callbacks {
                    Some(Cow::Borrowed("tls-callbacks"))
                } else if load_config.is_some_and(|(start, end)| va >= start && va < end) {
                    Some(Cow::Borrowed("load-config"))
                } else {
                    None
                };
                TableShape::FnSlice {
                    len: slots.len(),
                    origin,
                }
            } else {
                unknown += 1;
                TableShape::Unknown {
                    code_slots: slots.len() as u32,
                    entry_slots: piece.iter().filter(|(_, k)| *k == Word::Entry).count() as u32,
                }
            };
            budget.table()?;
            tables.push(PtrTable {
                va,
                header_va: va,
                slots,
                shape,
                ended_by,
                section: run.section.clone(),
                writable: run.writable,
            });
        }
    }
    tables.sort_by_key(sort_key);
    let scanned: Vec<&str> = module
        .sections
        .iter()
        .filter(|s| s.scanned)
        .map(|s| s.name.as_str())
        .collect();
    let (_, slots_held) = budget.spent();
    sink.note(
        diagnostics::POINTER_TABLES_SUMMARY,
        "summary",
        "pointer tables",
        format!(
            "scanned {} data section(s) [{}] of the {} image ({}); {} vtable(s) from {} type recovery, {} VTT(s); {} jump table(s) decoded from {} function range(s), {} of them leaf code no RUNTIME_FUNCTION covers [{}], {} byte(s) of code decoded for them of a decode budget of {} bytes ({}), {} table entr(ies) read to check or hold them (index-table bytes included; the budget is MAX_JUMP_TABLE_ENTRIES_READ_PER_IMAGE), sites by bound source [{}], {} site(s) with an inferred image base, {} decoded table(s) refused, {} indirect jump(s) reading an indexed entry not decoded, {} indirect jump(s) that are not table dispatches; data-scan runs: {} function slice(s), {} COM vtable(s) ({} split from a longer run, {} of those at the next interface of the same object and {} at a symbol; {} distinct slot target(s) examined for a QueryInterface{}), {} unknown, {} lone code pointer(s) not reported as tables; {} slot(s) held of MAX_POINTER_TABLE_SLOTS_PER_IMAGE; excluded by name: {} RTTI object(s){}",
            scanned.len(),
            scanned.join(", "),
            if module.is_64 { "PE32+" } else { "PE32" },
            module.source,
            info.vtables.len(),
            if ids { "the caller's" } else { "a private" },
            vtts,
            jump_count,
            decoded_units,
            leaf_units,
            per_kind
                .iter()
                .map(|(k, n)| format!("{k} {n}"))
                .collect::<Vec<_>>()
                .join(", "),
            decode_budget.decoded(),
            decode_budget.limit,
            decode_budget.named(),
            entries_read,
            per_bound
                .iter()
                .map(|(k, n)| format!("{k} {n}"))
                .collect::<Vec<_>>()
                .join(", "),
            inferred,
            refused,
            undecoded,
            not_tables,
            slices,
            com,
            com_splits,
            same_object_splits,
            symbol_splits,
            qi_cache.len(),
            if module.is_64 {
                ""
            } else {
                " — x86 COM is not recognised: an x86 QueryInterface reads its IID from the stack, and no x86 rule has been measured"
            },
            unknown,
            lone.load(std::sync::atomic::Ordering::Relaxed),
            slots_held,
            rtti_objects,
            if excluded.is_empty() {
                String::new()
            } else {
                format!(", {}", excluded.join(", "))
            }
        ),
    );
    Ok((tables, sink.finish()))
}

pub(crate) fn kind_name(kind: &super::JumpTableKind) -> &'static str {
    match kind {
        super::JumpTableKind::RvaFromImageBase => "RvaFromImageBase",
        super::JumpTableKind::RelativeToTable => "RelativeToTable",
        super::JumpTableKind::Absolute32 => "Absolute32",
        super::JumpTableKind::Absolute64 => "Absolute64",
        super::JumpTableKind::ByteIndexed { .. } => "ByteIndexed",
    }
}

/// A vtable as a table.
fn vtable_table(module: &Module<'_>, vtable: &VTable, ids: bool) -> PtrTable {
    let w = module.width() as u64;
    let (header_va, shape) = match &vtable.header {
        VTableHeader::Msvc(header) => (
            vtable.va.saturating_sub(w),
            TableShape::MsvcVTable {
                col_va: header.col_va,
                class: if ids { vtable.class } else { None },
                vtable: ids.then_some(vtable.id),
            },
        ),
        VTableHeader::Itanium(header) => (
            // ABI §2.5.2: vcall offsets, then vbase offsets, then
            // offset-to-top and the typeinfo, before the address point.
            vtable.va.saturating_sub(
                w * (2 + header.vcall_offsets.len() as u64 + header.vbase_offsets.len() as u64),
            ),
            TableShape::ItaniumVTable {
                typeinfo_va: header.typeinfo_va,
                class: if ids { vtable.class } else { None },
                vtable: ids.then_some(vtable.id),
            },
        ),
        VTableHeader::Rust(header) => {
            let trait_vptrs = vtable
                .slots
                .iter()
                .filter(|s| s.kind == SlotKind::TraitVPtr)
                .count() as u32;
            (
                vtable.va,
                TableShape::RustVTable {
                    size: header.size,
                    align: header.align,
                    methods: vtable.slots.len() as u32 - trait_vptrs,
                    drop_in_place: header.drop_in_place,
                    trait_vptrs,
                },
            )
        }
    };
    let section = module.section_of(vtable.va);
    let ended_by = match vtable.ended_by {
        // The next object begins where code names it (task P2).
        VTableEnd::NextHeader { at } | VTableEnd::Referenced { at } => TableEnd::NextTable { at },
        VTableEnd::NotCode { at, value } | VTableEnd::NotAddressTaken { at, value } => {
            TableEnd::NonPointer { at, value }
        }
        VTableEnd::Foreign { at, value } => TableEnd::Foreign { at, value },
        VTableEnd::SectionEnd => TableEnd::SectionEnd,
        VTableEnd::Ceiling { slots } => TableEnd::Ceiling { slots },
        VTableEnd::ImageBudget { slots } => TableEnd::ImageBudget { slots },
        VTableEnd::NotRead { at } => TableEnd::NotRead { at },
    };
    PtrTable {
        va: vtable.va,
        header_va,
        slots: vtable.slots.iter().map(|s| s.va).collect(),
        shape,
        ended_by,
        section: vtable.section.clone(),
        writable: section.is_some_and(|s| s.writable),
    }
}

/// Why a run of pointers ends at `at` (the word after its last slot).
fn end_after(module: &Module<'_>, at: u64, starts: &HashSet<u64>) -> TableEnd {
    if starts.contains(&at) {
        return TableEnd::NextTable { at };
    }
    if !module.held(at, module.width() as u64) {
        return TableEnd::NotRead { at };
    }
    match module.read_ptr(at) {
        Some(value) => TableEnd::NonPointer { at, value },
        None => TableEnd::SectionEnd,
    }
}

/// The data scan of one section: maximal runs of code pointers, skipping
/// every claimed range; every slot charged before it is held, a run of one
/// refunded and counted as a lone pointer.
#[expect(
    clippy::too_many_arguments,
    reason = "one section's scan over the pass's shared state, and its checkpoint (task R8)"
)]
fn scan_section(
    module: &Module<'_>,
    section: &SectionView<'_>,
    claims: &Claims,
    starts: &HashSet<u64>,
    classify: &(dyn Fn(u64) -> Option<Word> + Sync),
    budget: &TableBudget,
    lone: &std::sync::atomic::AtomicUsize,
    checkpoint: &Checkpoint<'_>,
) -> Result<Vec<Run>, PointerTablesError> {
    let width = module.width();
    let base = module.base.saturating_add(u64::from(section.rva));
    let end = base + section.bytes.len() as u64;
    let mut runs = Vec::new();
    let mut current: Option<Run> = None;
    let finish = |current: &mut Option<Run>, runs: &mut Vec<Run>, ended_by: TableEnd| {
        if let Some(mut run) = current.take() {
            if run.slots.len() < 2 {
                budget.refund(run.slots.len());
                lone.fetch_add(run.slots.len(), std::sync::atomic::Ordering::Relaxed);
                return;
            }
            run.ended_by = ended_by;
            runs.push(run);
        }
    };
    let mut at = base;
    // One word classified per iteration, tens of nanoseconds each: asked
    // every `PER_ITEM` words, on every section's worker.
    let mut stride = checkpoint.stride(cancel::PER_ITEM);
    while at + width as u64 <= end {
        if stride.tick() {
            return Err(PointerTablesError::Cancelled);
        }
        if let Some(claim_end) = claims.end_of_claim_at(at) {
            let ended_by = if starts.contains(&at) {
                TableEnd::NextTable { at }
            } else if !module.held(at, width as u64) {
                TableEnd::NotRead { at }
            } else {
                TableEnd::NonPointer {
                    at,
                    value: module.read_ptr(at).unwrap_or(0),
                }
            };
            finish(&mut current, &mut runs, ended_by);
            let skip = claim_end.saturating_sub(at).div_ceil(width as u64) * width as u64;
            at = at.saturating_add(skip.max(width as u64));
            continue;
        }
        // A word the source does not hold ends the run there, and the scan
        // resumes past the range (task ARCH-AUDIT-3d): its zeros were never
        // the module's.
        if let Some(resume) = module.hole_end(at, width as u64) {
            finish(&mut current, &mut runs, TableEnd::NotRead { at });
            let resume = (resume.max(at + 1) - base).div_ceil(width as u64) * width as u64;
            at = base.saturating_add(resume);
            continue;
        }
        let Some(raw) = module.read_ptr(at) else {
            break;
        };
        match classify(raw) {
            Some(kind) => {
                budget.slots(1)?;
                let value = raw;
                let run = current.get_or_insert_with(|| Run {
                    va: at,
                    slots: Vec::new(),
                    ended_by: TableEnd::SectionEnd,
                    section: section.name.clone(),
                    writable: section.writable,
                });
                run.slots.push((value, kind));
                if run.slots.len() >= MAX_POINTER_TABLE_SLOTS {
                    finish(
                        &mut current,
                        &mut runs,
                        TableEnd::Ceiling {
                            slots: MAX_POINTER_TABLE_SLOTS,
                        },
                    );
                }
            }
            None => finish(
                &mut current,
                &mut runs,
                TableEnd::NonPointer { at, value: raw },
            ),
        }
        at += width as u64;
    }
    finish(&mut current, &mut runs, TableEnd::SectionEnd);
    Ok(runs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsed_image::pe_fixture::{Fixture, PREFERRED_BASE_64, Section, TEXT_RVA};
    use remu64::memory::OwnedMemory;

    /// An x64 image whose `.data` holds a run of four code pointers into
    /// `.text`: one data-scan table of four slots.
    fn image_with_a_table() -> Vec<u8> {
        let mut data = vec![0u8; 0x40];
        for (index, offset) in [0u64, 0x10, 0x20, 0x30].iter().enumerate() {
            let va = PREFERRED_BASE_64 + u64::from(TEXT_RVA) + offset;
            data[index * 8..index * 8 + 8].copy_from_slice(&va.to_le_bytes());
        }
        Fixture::x64()
            .section(Section::text(vec![0xC3; 0x40]))
            .section(Section::data(data))
            .build()
    }

    /// Task R39: the units planned (`Unit::plan`), decoded ahead
    /// (`Unit::decode_ahead`) and replayed in order (`Unit::decode_replayed`)
    /// are the units `Unit::decode_under` decodes one after the other — the
    /// same instructions and calls, the same budget charges and skips, the
    /// same diagnostics, the same asks of the probe — under budgets that pay
    /// for everything, run out inside the run, and pay for nothing; with a
    /// range past `MAX_FUNCTION_DECODE_BYTES` (the cap's diagnostic), one
    /// past the code section's end and one outside any section.
    #[test]
    fn units_decoded_ahead_answer_as_units_decoded_in_order() {
        use crate::cancel::CancelProbe;
        use crate::limits::MAX_FUNCTION_DECODE_BYTES;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        // 0x60 functions of 0x40 bytes: a `call` to the next, a `jmp rax`
        // in every third, then a NOP sled to past the decode cap.
        let mut code = Vec::new();
        for i in 0..0x60u32 {
            let mut body = vec![0x90u8; 0x40];
            body[0] = 0xE8;
            body[1..5].copy_from_slice(&(0x40i32 - 5).to_le_bytes());
            if i % 3 == 0 {
                body[5..7].copy_from_slice(&[0xFF, 0xE0]);
            }
            body[0x3F] = 0xC3;
            code.extend_from_slice(&body);
        }
        let sled = code.len() as u32;
        code.resize(
            sled as usize + MAX_FUNCTION_DECODE_BYTES as usize + 0x100,
            0x90,
        );
        let text_len = code.len() as u32;
        let file = Fixture::x64()
            .size_of_image((TEXT_RVA + text_len).next_multiple_of(0x1000) + 0x4000)
            .section(Section::text(code))
            .build();
        let image = PeImage::load(&file).unwrap();
        let never = Checkpoint::never();
        let parsed = ParsedImage::new(&image);
        let module = Module::from_parsed_under(&parsed, &module_options(None), &never).unwrap();
        let mut units: Vec<Vec<(u32, u32)>> = (0..0x60u32)
            .map(|i| vec![(TEXT_RVA + i * 0x40, TEXT_RVA + i * 0x40 + 0x40)])
            .collect();
        units.insert(
            5,
            vec![
                (TEXT_RVA, TEXT_RVA + 0x80),
                (TEXT_RVA + 0x100, TEXT_RVA + 0x140),
            ],
        );
        units.push(vec![(TEXT_RVA + sled, TEXT_RVA + text_len)]);
        units.push(vec![(
            TEXT_RVA + text_len - 0x10,
            TEXT_RVA + text_len + 0x1000,
        )]);
        units.push(vec![(0x10, 0x20)]);
        units.extend((0..0x10u32).map(|i| vec![(TEXT_RVA + i * 0x40, TEXT_RVA + i * 0x40 + 0x40)]));
        let total: u64 = {
            let budget = DecodeBudget::new();
            let mut sink = Sink::new();
            for ranges in &units {
                let _ = Unit::decode(&module, ranges, &budget, &mut sink);
            }
            budget.decoded()
        };
        assert!(total > u64::from(MAX_FUNCTION_DECODE_BYTES), "{total}");

        let counting = || -> (CancelProbe, Arc<AtomicUsize>) {
            let asked = Arc::new(AtomicUsize::new(0));
            let seen = asked.clone();
            (
                Arc::new(move || {
                    seen.fetch_add(1, Ordering::Relaxed);
                    false
                }),
                asked,
            )
        };
        type Seen = (
            Vec<(Vec<iced_x86::Instruction>, Vec<u64>)>,
            u64,
            usize,
            String,
            usize,
        );
        let seen =
            |units: &[Unit], budget: &DecodeBudget, sink: Sink, asked: &AtomicUsize| -> Seen {
                (
                    units
                        .iter()
                        .flat_map(|u| u.codes.iter().map(|c| (c.insns.clone(), c.calls.clone())))
                        .collect(),
                    budget.decoded(),
                    budget.skipped.get(),
                    format!("{:?}", sink.finish()),
                    asked.load(Ordering::Relaxed),
                )
            };
        for limit in [u64::MAX, total, total / 2, 0x1000 + 7, 3, 0] {
            let (probe, asked) = counting();
            let checkpoint = Checkpoint::new(Some(&probe));
            let mut stride = checkpoint.stride(cancel::PER_DECODED_KIB << 10);
            let budget = DecodeBudget::with_limit(limit);
            let mut sink = Sink::new();
            let decoded: Vec<Unit> = units
                .iter()
                .map(|ranges| Unit::decode_under(&module, ranges, &budget, &mut sink, &mut stride))
                .collect();
            let in_order = seen(&decoded, &budget, sink, &asked);

            let (probe, asked) = counting();
            let checkpoint = Checkpoint::new(Some(&probe));
            let mut stride = checkpoint.stride(cancel::PER_DECODED_KIB << 10);
            let budget = DecodeBudget::with_limit(limit);
            let mut sink = Sink::new();
            let mut left = budget.left();
            let plans: Vec<_> = units
                .iter()
                .map(|r| Unit::plan(&module, r, &mut left))
                .collect();
            let ahead: Vec<_> = plans
                .iter()
                .map(|p| Unit::decode_ahead(&module, p))
                .collect();
            let replayed: Vec<Unit> = units
                .iter()
                .zip(ahead)
                .map(|(ranges, codes)| {
                    Unit::decode_replayed(&module, ranges, &budget, &mut sink, &mut stride, codes)
                })
                .collect();
            assert!(
                seen(&replayed, &budget, sink, &asked) == in_order,
                "limit {limit}: the units decoded ahead differ from the units decoded in order"
            );
        }
    }

    /// E5 (task ARCH-AUDIT-3d): the caller's budgets reach the memory door
    /// as they reach the file door — one slot allowed, and a table of four
    /// refused whole on both.
    #[test]
    fn the_callers_budgets_reach_both_doors() {
        let file = image_with_a_table();
        let image = PeImage::load(&file).unwrap();
        let mut memory = OwnedMemory::new();
        image.map_into(&mut memory).unwrap();
        let never = Checkpoint::never();
        let (decode, table) = (DecodeBudget::new(), TableBudget::with_slot_cap(1));
        let on_file = from_parsed(
            &ParsedImage::new(&image),
            None,
            &[],
            None,
            &decode,
            &table,
            &never,
        );
        assert!(
            matches!(
                on_file,
                Err(PointerTablesError::TooManySlots { cap: 1, .. })
            ),
            "{on_file:?}"
        );
        let (decode, table) = (DecodeBudget::new(), TableBudget::with_slot_cap(1));
        let in_memory = from_memory(
            &memory,
            image.base(),
            None,
            &[],
            None,
            &decode,
            &table,
            &never,
        );
        assert!(
            matches!(
                in_memory,
                Err(PointerTablesError::TooManySlots { cap: 1, .. })
            ),
            "the memory door ran with its own budgets: {in_memory:?}"
        );
    }

    /// Task ARCH-AUDIT-3d: both doors give a section the loader's extent.
    /// `.rdata` declares `VirtualSize` 0x100 over 0x1200 bytes of raw data:
    /// the loader maps one page of it, and `.data` follows at 0x3000. The
    /// memory door took `max(VirtualSize, SizeOfRawData)` rounded to a page
    /// — two pages, over `.data` — and scanned `.data`'s table a second
    /// time as `.rdata`'s.
    #[test]
    fn both_doors_give_a_section_the_loaders_extent() {
        use crate::parsed_image::pe_fixture::{DATA_RVA, RDATA_RVA};
        let mut data = vec![0u8; 0x40];
        for (index, offset) in [0u64, 0x10, 0x20, 0x30].iter().enumerate() {
            let va = PREFERRED_BASE_64 + u64::from(TEXT_RVA) + offset;
            data[index * 8..index * 8 + 8].copy_from_slice(&va.to_le_bytes());
        }
        let mut rdata = Section::rdata(vec![0x11; 0x1200]);
        rdata.virtual_size = 0x100;
        assert_eq!((RDATA_RVA, DATA_RVA), (0x2000, 0x3000));
        let file = Fixture::x64()
            .section(Section::text(vec![0xC3; 0x40]))
            .section(rdata)
            .section(Section::data(data))
            .build();
        let image = PeImage::load(&file).unwrap();
        let mut memory = OwnedMemory::new();
        image.map_into(&mut memory).unwrap();
        let never = Checkpoint::never();
        let tables = |found: Found| found.map(|(tables, _)| tables).unwrap();
        let on_file = tables(from_parsed(
            &ParsedImage::new(&image),
            None,
            &[],
            None,
            &DecodeBudget::new(),
            &TableBudget::new(),
            &never,
        ));
        let in_memory = tables(from_memory(
            &memory,
            image.base(),
            None,
            &[],
            None,
            &DecodeBudget::new(),
            &TableBudget::new(),
            &never,
        ));
        assert_eq!(on_file.len(), 1, "{on_file:?}");
        assert_eq!(on_file[0].section, ".data");
        assert_eq!(in_memory, on_file);
    }
}
