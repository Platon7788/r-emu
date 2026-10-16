//! The artifact sources of the data map (task K3b): each reader's facts as
//! claims, and the relocated words the arbiter absorbs last.

use std::collections::{BTreeMap, BTreeSet};

use object::pe;

use super::arbiter::{Claim, Meta, Word};
use super::{
    Ceilings, ClassRef, CrtTableKind, CrtTables, DataMapInputs, DataMapOptions, HeaderGlobal,
    HeaderStructure, ItemExtent, ItemKind, ItemName, PartialReason, PointerTableShape,
    PointerTarget, RttiObject, ValueOrigin, Width,
};
use crate::cancel::{Cancelled, Checkpoint, PER_ITEM};
use crate::demangle::msvc_signature::{Builtin, MsvcSymbol, MsvcType};
use crate::diagnostics::{
    DATA_MAP_CEILING, DATA_MAP_SOURCE_REFUSED, Diagnostics, POGO_ABSENT, POGO_RANGE_INVALID,
    RELOCATIONS_STRIPPED, Refusal,
};
use crate::evidence::{ProofStep, Tier};
use crate::function_map::{DataKind, FunctionMap, FunctionMapOptions, NameSource};
use crate::parsed_image::ParsedImage;
use crate::pe_debug::{DebugPayload, read_pe_debug_directory_typed};
use crate::pe_image::PeImage;
use crate::pe_imports::{ImportName, PeImport};
use crate::pe_load_config::read_pe_load_config;
use crate::pe_relocations::{IMAGE_REL_BASED_DIR64, IMAGE_REL_BASED_HIGHLOW, relocation_blocks};
use crate::pointer_tables::{
    JumpEntryKind, JumpTableKind, PointerTableOptions, PointerTablesError, PtrTable, TableShape,
    pointer_tables_from_parsed_with,
};
use crate::rtti::{PeRttiError, RecoverOptions, RttiKind, TypeInfo, recover_types_with};
use crate::virtual_calls::ClassKey;

/// `IMAGE_DEBUG_TYPE_POGO`.
const DEBUG_TYPE_POGO: u32 = 13;

/// What the sources gathered.
pub(super) struct Gathered {
    pub(super) claims: Vec<Claim>,
    pub(super) words: Vec<Word>,
    pub(super) crt_tables: CrtTables,
    pub(super) diagnostics: Diagnostics,
    pub(super) partial: Vec<PartialReason>,
    /// The access groups of the data sections (task K3f).
    pub(super) groups: Vec<super::references::AccessGroup>,
    /// The static `atexit` registrations (task K3e).
    pub(super) atexit: Vec<super::AtexitRegistration>,
    /// Each RTTI vftable's meta word (task K3e-R1), for the arbiter to make
    /// the vtable's first child.
    pub(super) metas: Vec<Meta>,
    /// What the dump door reads past the map (task K3g).
    pub(super) hints: super::DumpHints,
}

/// A `PE0244`: `source` refused, and the map is built from the rest.
pub(super) fn source_refused(source: &str, why: &str) -> Refusal {
    Refusal::degraded(
        source.to_string(),
        format!("the data map is built without {source}, which refused: {why}"),
        DATA_MAP_SOURCE_REFUSED,
    )
}

/// The claims gathered so far, under the claim ceiling and the probe.
struct Sink<'c, 'p> {
    /// Behind a guard (task K3h): a cancel frees them off the caller's thread.
    claims: crate::cancel::Heavy<'c, 'p, Vec<Claim>>,
    cap: usize,
    offered: u64,
    dropped: u64,
    stride: crate::cancel::Stride<'c, 'p>,
}

impl Sink<'_, '_> {
    /// Keep `claim` unless the ceiling is reached; `Err` on a cancel.
    fn push(&mut self, claim: Claim) -> Result<(), Cancelled> {
        if self.stride.tick() {
            return Err(Cancelled);
        }
        if claim.end <= claim.start {
            return Ok(());
        }
        self.offered += 1;
        if self.claims.len() < self.cap {
            self.claims.push(claim);
        } else {
            self.dropped += 1;
        }
        Ok(())
    }
}

/// One claim, with every field named.
#[allow(clippy::too_many_arguments)]
fn claim(
    start: u32,
    end: u32,
    extent: ItemExtent,
    kind: ItemKind,
    name: Option<ItemName>,
    tier: Tier,
    proofs: Vec<ProofStep>,
) -> Claim {
    Claim {
        start,
        end,
        extent,
        kind,
        name,
        tier,
        proofs,
    }
}

fn named(text: &str, source: NameSource) -> Option<ItemName> {
    Some(ItemName {
        text: text.to_string(),
        source,
    })
}

fn header(directory: usize, field: &str) -> ProofStep {
    ProofStep::HeaderStated {
        directory: u8::try_from(directory).unwrap_or(u8::MAX),
        field: field.to_string(),
    }
}

/// `va` as an RVA of `image`, when it lies inside it.
fn rva_in(image: &PeImage, va: u64) -> Option<u32> {
    let rva = va.checked_sub(image.base())?;
    (rva < image.size_of_image())
        .then(|| u32::try_from(rva).ok())
        .flatten()
}

/// Every source's claims for `parsed`.
pub(super) fn gather(
    parsed: &ParsedImage<'_>,
    inputs: &DataMapInputs<'_>,
    options: &DataMapOptions,
    ceilings: &Ceilings,
    checkpoint: &Checkpoint<'_>,
) -> Result<Gathered, Cancelled> {
    let image = parsed.image();
    let width: u32 = if image.is_64_bit() { 8 } else { 4 };
    let mut diagnostics = Diagnostics::new();
    let mut partial = Vec::new();
    let mut refused = |diagnostics: &mut Diagnostics, source: &'static str, why: String| {
        diagnostics.push(source_refused(source, &why));
        partial.push(PartialReason::SourceRefused { source });
    };

    // --- Type recovery: handed in, or recovered under the same probe. What
    // rdex builds here is held behind a guard that frees it off the
    // caller's thread (task K3h: a Chromium image's type recovery and
    // function map, dropped on the caller's thread after a cancel, made the
    // cancel return 170 ms late).
    let owned_types = checkpoint.heavy(match inputs.types {
        Some(_) => None,
        None => {
            let mut recover = RecoverOptions::new();
            if let Some(probe) = options.probe() {
                recover = recover.with_cancel(probe.clone());
            }
            match recover_types_with(image, None, &recover) {
                Ok(types) => Some(types),
                Err(PeRttiError::Cancelled) => return Err(Cancelled),
                Err(error) => {
                    refused(&mut diagnostics, "type recovery", error.to_string());
                    None
                }
            }
        }
    });
    checkpoint.check()?;
    let types = inputs.types.or(owned_types.as_ref());
    let caller_types = inputs.types.is_some();

    // --- The function map.
    let owned_functions = checkpoint.heavy(match inputs.functions {
        Some(_) => None,
        None => {
            let mut maps = FunctionMapOptions::new();
            if let Some(probe) = options.probe() {
                maps = maps.with_cancel(probe.clone());
            }
            Some(FunctionMap::of_parsed_with(parsed, types, &maps)?)
        }
    });
    checkpoint.check()?;
    let functions = inputs
        .functions
        .or(owned_functions.as_ref())
        .ok_or(Cancelled)?;

    // --- The pointer tables.
    let owned_tables = checkpoint.heavy(match inputs.pointer_tables {
        Some(_) => None,
        None => {
            let mut scan = PointerTableOptions::new();
            if let Some(probe) = options.probe() {
                scan = scan.with_cancel(probe.clone());
            }
            let pdata = parsed.exception_directory().unwrap_or(&[]);
            match pointer_tables_from_parsed_with(parsed, types, pdata, None, &scan) {
                Ok((tables, _)) => Some(tables),
                Err(PointerTablesError::Cancelled) => return Err(Cancelled),
                Err(error) => {
                    refused(
                        &mut diagnostics,
                        "the pointer-table scan",
                        error.to_string(),
                    );
                    Some(Vec::new())
                }
            }
        }
    });
    checkpoint.check()?;
    let tables: &[PtrTable] = inputs
        .pointer_tables
        .or(owned_tables.as_deref())
        .unwrap_or(&[]);
    // A table's class ids index the `TypeInfo` it was scanned over: ours, or
    // the caller's when the caller handed both in.
    let table_types = if inputs.pointer_tables.is_none() || caller_types {
        types
    } else {
        None
    };

    let mut metas = Vec::new();
    let mut sink = Sink {
        claims: checkpoint.heavy(Vec::new()),
        cap: ceilings.claims,
        offered: 0,
        dropped: 0,
        stride: checkpoint.stride(PER_ITEM),
    };

    // --- Imports: one claim per slot, the IAT directory as their parent.
    let mut import_slots: BTreeSet<u32> = BTreeSet::new();
    match parsed.imports_with_notes() {
        Ok((imports, notes)) => {
            // A descriptor whose slots are not listed — names the loader
            // overwrote (`PE0120`), the chain ended at it (`PE0121`, task
            // R38.2) — is said, as a refused directory is.
            for note in notes {
                diagnostics.push(crate::diagnostics::Refusal::from(note));
            }
            import_claims(&mut sink, imports, false, width, &mut import_slots)?;
        }
        Err(error) => refused(&mut diagnostics, "imports", error.to_string()),
    }
    match parsed.delay_imports_with_diagnostics() {
        Ok((imports, found)) => {
            // A descriptor the walk left out is said, as a refused
            // directory is (`PE0122`, task R38.2).
            diagnostics.entries.extend(found.entries.iter().cloned());
            import_claims(&mut sink, imports, true, width, &mut import_slots)?
        }
        Err(error) => refused(&mut diagnostics, "delay imports", error.to_string()),
    }
    for (directory, kind) in [
        (
            pe::IMAGE_DIRECTORY_ENTRY_IMPORT,
            HeaderStructure::ImportDirectory,
        ),
        (
            pe::IMAGE_DIRECTORY_ENTRY_IAT,
            HeaderStructure::ImportAddressTable,
        ),
        (
            pe::IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT,
            HeaderStructure::DelayImportDirectory,
        ),
        (
            pe::IMAGE_DIRECTORY_ENTRY_RESOURCE,
            HeaderStructure::ResourceDirectory,
        ),
        (
            pe::IMAGE_DIRECTORY_ENTRY_EXCEPTION,
            HeaderStructure::ExceptionDirectory,
        ),
        (
            pe::IMAGE_DIRECTORY_ENTRY_BASERELOC,
            HeaderStructure::BaseRelocations,
        ),
        (
            pe::IMAGE_DIRECTORY_ENTRY_DEBUG,
            HeaderStructure::DebugDirectory,
        ),
        (
            pe::IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR,
            HeaderStructure::ClrHeader,
        ),
    ] {
        if let Some((rva, size)) = image.data_directory(directory)
            && u64::from(rva) + u64::from(size) <= image.size_of_image()
            && rva >= image.size_of_headers()
        {
            sink.push(claim(
                rva,
                rva + size,
                ItemExtent::Stated,
                ItemKind::Structure(kind),
                None,
                Tier::Proven,
                vec![header(directory, "")],
            ))?;
        }
    }

    // --- The function map's data symbols the other sources do not give.
    for symbol in functions.data() {
        function_map_claim(&mut sink, symbol, width)?;
    }

    // --- Type recovery: RTTI vtables and objects, vtables without RTTI.
    if let Some(types) = types {
        type_claims(&mut sink, &mut metas, image, types, caller_types, width)?;
    }

    // --- The pointer-table scan.
    for table in tables {
        if let Some(c) = table_claim(image, table, table_types, caller_types, width) {
            sink.push(c)?;
        }
    }

    // --- The globals the headers name.
    header_globals(&mut sink, image, width, &mut |source, why| {
        refused(&mut diagnostics, source, why)
    })?;

    // --- The debug directory: its payloads, and the POGO groups.
    let groups = match read_pe_debug_directory_typed(image) {
        Ok(entries) => {
            let mut groups = None;
            for entry in &entries {
                if entry.rva != 0
                    && entry.size != 0
                    && u64::from(entry.rva) + u64::from(entry.size) <= image.size_of_image()
                {
                    sink.push(claim(
                        entry.rva,
                        entry.rva + entry.size,
                        ItemExtent::Stated,
                        ItemKind::Structure(HeaderStructure::DebugPayload { kind: entry.kind }),
                        None,
                        Tier::Proven,
                        vec![header(pe::IMAGE_DIRECTORY_ENTRY_DEBUG, "AddressOfRawData")],
                    ))?;
                }
                if let (DEBUG_TYPE_POGO, DebugPayload::Pogo(ranges)) = (entry.kind, &entry.payload)
                {
                    groups
                        .get_or_insert_with(Vec::new)
                        .extend(ranges.iter().cloned());
                }
            }
            groups
        }
        Err(error) => {
            refused(&mut diagnostics, "the debug directory", error.to_string());
            Some(Vec::new())
        }
    };
    let pogo_absent = groups.is_none();
    let groups = match groups {
        None => {
            diagnostics.push(Refusal::note(
                "debug directory",
                "the image carries no POGO record: no group bounds come from the linker",
                POGO_ABSENT,
            ));
            Vec::new()
        }
        Some(groups) => valid_groups(image, groups, &mut diagnostics),
    };

    // --- The relocation table's sites, read once (task K3f's reader): the
    // CRT search's x86 argument check and the relocated words below.
    let relocation_sites = if image.is_relocatable() {
        Some(relocation_sites(image, checkpoint)?)
    } else {
        None
    };
    let relocation_sites = checkpoint.heavy(relocation_sites);
    let highlow_sites: Vec<u32> = match &*relocation_sites {
        Some(Ok(sites)) if !image.is_64_bit() => {
            let mut highlow: Vec<u32> = sites
                .iter()
                .filter(|&&(_, size)| size == 4)
                .map(|&(rva, _)| rva)
                .collect();
            highlow.sort_unstable();
            highlow
        }
        _ => Vec::new(),
    };

    // --- The code's data references (task K3f), read before the CRT search
    // (task K3h-g), which holds a table found by its bracket shape alone to
    // the code naming both its brackets.
    let mut scan_partial = Vec::new();
    let mut scan_diagnostics = Diagnostics::new();
    let scanned = super::references::scan(
        parsed,
        ceilings,
        checkpoint,
        &mut scan_diagnostics,
        &mut scan_partial,
    )?;

    // --- The CRT tables (task K3c): the POGO groups, the consumer calls and
    // the bracket bytes; the TLS callbacks tied to the TLS directory.
    let crt = super::crt::find(
        &super::crt::Inputs {
            image,
            functions,
            imports: parsed.imports_with_notes().ok().map(|(imports, _)| imports),
            groups: &groups,
            pogo: !pogo_absent,
            tables,
            width,
            relocated: &highlow_sites,
            certificates: options.runs_emulation_certificates(),
            named: scanned.named(),
        },
        checkpoint,
    )?;
    diagnostics.entries.extend(crt.diagnostics);
    let onexit_calls = crt.onexit;
    // Added after the last source refusal below, which borrows `partial`.
    let mut crt_partial = crt.partial;
    let mut crt_tables = crt.tables;
    for table in &crt_tables.found {
        if table.kind != CrtTableKind::TlsCallbacks {
            continue;
        }
        // The directory's array is the table's body: the table holds it.
        let end = table.end + width;
        sink.claims.retain(|c| {
            !(matches!(
                c.kind,
                ItemKind::PointerTable {
                    shape: PointerTableShape::TlsCallbacks,
                    ..
                }
            ) && table.start <= c.start
                && c.end <= end)
        });
    }
    for c in crt.claims {
        sink.push(c)?;
    }

    // --- Relocated words, absorbed last.
    let mut words = checkpoint.heavy(Vec::new());
    if let Some(sites) = &*relocation_sites {
        match sites {
            Ok(sites) => {
                let mut stride = checkpoint.stride(PER_ITEM);
                for &(rva, size) in sites {
                    if stride.tick() {
                        return Err(Cancelled);
                    }
                    // A site in code is an instruction's operand, read by
                    // the code scan: the map's pointers are data.
                    if image.is_code_rva(rva) {
                        continue;
                    }
                    let Some(value) = (if size == 8 {
                        crate::work_meter::image(image).read_u64(rva as usize)
                    } else {
                        crate::work_meter::image(image)
                            .read_u32(rva as usize)
                            .map(u64::from)
                    }) else {
                        continue;
                    };
                    sink.offered += 1;
                    if sink.claims.len() + words.len() >= ceilings.claims {
                        sink.dropped += 1;
                        continue;
                    }
                    let target = pointer_target(image, functions, &import_slots, value);
                    words.push(Word {
                        start: rva,
                        width: size,
                        target,
                    });
                }
            }
            Err(error) => refused(&mut diagnostics, "the base relocations", error.clone()),
        }
    } else {
        diagnostics.push(Refusal::note(
            "relocations",
            if image.relocations_are_stripped() {
                "the image's relocations are stripped: no word is proven a pointer by a base relocation"
            } else {
                "the image has no base relocation directory: no word is proven a pointer by a base relocation"
            },
            RELOCATIONS_STRIPPED,
        ));
    }

    // --- The classes of the globals the initializers construct, and their
    // static `atexit` registrations (task K3e).
    let globals = super::globals::find(
        &super::globals::Inputs {
            parsed,
            functions,
            types,
            caller_types,
            tables: &crt_tables,
            imports: parsed.imports_with_notes().ok().map(|(imports, _)| imports),
            words: &words,
            relocated: &highlow_sites,
            certificates: options.runs_emulation_certificates(),
        },
        ceilings.globals,
        checkpoint,
    )?;
    diagnostics.entries.extend(globals.diagnostics);
    crt_partial.extend(globals.partial);
    for table in &mut crt_tables.found {
        for entry in &mut table.entries {
            let Some(target) = entry.target else { continue };
            if let Some(constructs) = globals.constructs.get(&target) {
                entry.constructs.clone_from(constructs);
            }
            if let Some(registers) = globals.registers.get(&target) {
                entry.registers.clone_from(registers);
            }
        }
    }
    crt_tables.wrappers.extend(globals.wrappers);
    let atexit = globals.atexit;
    // A candidate class global (a relocated vptr word alone) that another
    // claim holds is that claim's word (a type descriptor's `type_info`
    // vptr), not an object: it is dropped. The others are claimed as found.
    let spans: Vec<(u32, u32)> = sink.claims.iter().map(|c| (c.start, c.end)).collect();
    let spans = super::arbiter::sorted_under(spans, |s| *s, checkpoint)?;
    let mut reach = Vec::new();
    let mut furthest = 0u32;
    for (_, end) in &spans {
        furthest = furthest.max(*end);
        reach.push(furthest);
    }
    let held = |start: u32, end: u32| {
        let after = spans.partition_point(|s| s.0 <= start);
        after
            .checked_sub(1)
            .and_then(|i| reach.get(i))
            .is_some_and(|furthest| *furthest >= end)
    };
    for c in globals.claims {
        if c.tier == Tier::Candidate && held(c.start, c.end) {
            continue;
        }
        sink.push(c)?;
    }
    partial.extend(crt_partial);
    partial.extend(scan_partial);
    diagnostics.entries.extend(scan_diagnostics.entries);

    // --- The code's access widths and the referenced strings (task K3f).
    let found = super::references::gather(
        parsed,
        scanned,
        &words,
        matches!(&*relocation_sites, Some(Ok(_))),
        ceilings,
        checkpoint,
        &mut diagnostics,
        &mut partial,
    )?;
    fn_slices_held_to_their_references(&mut sink.claims[..], &words[..], &found, checkpoint)?;
    vptr_candidates_the_code_rewrites_dropped(&mut sink.claims, image.base(), &found, checkpoint)?;
    // The strings share the claim ceiling with the claims and the words.
    sink.cap = ceilings.claims.saturating_sub(words.len());
    for string in found.strings {
        sink.push(string)?;
    }
    if sink.dropped > 0 {
        diagnostics.push(Refusal::degraded(
            "data map claims",
            format!(
                "the data map gathers at most {} claims (MAX_DATA_CLAIMS_PER_IMAGE) and reached {}: the {} past the ceiling are not in the map",
                ceilings.claims,
                sink.offered,
                sink.dropped
            ),
            DATA_MAP_CEILING,
        ));
        partial.push(PartialReason::Ceiling {
            limit: "MAX_DATA_CLAIMS_PER_IMAGE",
            cap: ceilings.claims as u64,
            reached: sink.offered,
        });
    }
    let claims = sink.claims.into_inner();
    // What the dump door reads past the map (task K3g): the onexit tables
    // the code locates, each with whether the call lies in the certified
    // `atexit` wrapper, and the function entries a decoded entry must be.
    let atexit_wrappers: BTreeSet<u32> = crt_tables
        .wrappers
        .iter()
        .filter(|w| w.role == super::CrtWrapperRole::Atexit)
        .map(|w| w.function)
        .collect();
    let mut function_starts: Vec<u32> = functions.functions().iter().map(|f| f.start).collect();
    function_starts.sort_unstable();
    function_starts.dedup();
    // The function a call lies in: the one whose `.pdata` extent holds it,
    // or the nearest start at or below it among the function map's and the
    // certified functions' (an x86 image has no `.pdata`, and its function
    // map may not hold the CRT's small functions the certificates found).
    let mut known_starts = function_starts.clone();
    known_starts.extend(crt_tables.wrappers.iter().map(|w| w.function));
    known_starts.sort_unstable();
    known_starts.dedup();
    let onexit = onexit_calls
        .into_iter()
        .map(|call| {
            let atexit = rva_in(image, call.site).is_some_and(|site| {
                let nearest = known_starts
                    .partition_point(|s| *s <= site)
                    .checked_sub(1)
                    .and_then(|i| known_starts.get(i))
                    .copied();
                let containing = functions.function_containing(site).map(|f| f.start);
                [nearest, containing]
                    .into_iter()
                    .flatten()
                    .any(|start| atexit_wrappers.contains(&start))
            });
            (call, atexit)
        })
        .collect();
    // The guards free what rdex built, on the reaper when there is a probe.
    drop((owned_types, owned_functions, owned_tables));
    Ok(Gathered {
        claims,
        words: words.into_inner(),
        crt_tables,
        diagnostics,
        partial,
        groups: found.groups,
        atexit,
        metas,
        hints: super::DumpHints {
            onexit,
            function_starts,
        },
    })
}

/// One slot claim per import.
fn import_claims(
    sink: &mut Sink<'_, '_>,
    imports: &[PeImport],
    delay: bool,
    width: u32,
    slots: &mut BTreeSet<u32>,
) -> Result<(), Cancelled> {
    let directory = if delay {
        pe::IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT
    } else {
        pe::IMAGE_DIRECTORY_ENTRY_IMPORT
    };
    for import in imports {
        slots.insert(import.iat_rva);
        let name = match &import.name {
            ImportName::Named(name) => format!("__imp_{name}"),
            ImportName::Ordinal(ordinal) => format!("__imp_{}#{ordinal}", import.library),
        };
        sink.push(claim(
            import.iat_rva,
            import.iat_rva.saturating_add(width),
            ItemExtent::Stated,
            ItemKind::ImportSlot {
                dll: import.library.clone(),
                import: import.name.clone(),
                delay,
            },
            named(&name, NameSource::ImportDirectory),
            Tier::Proven,
            vec![header(directory, "FirstThunk")],
        ))?;
    }
    Ok(())
}

/// The function map's name for the load config's SafeSEH handler table.
const SAFE_SEH_TABLE: &str = "__safe_se_handler_table";
/// The size of one SafeSEH table entry: a 4-byte RVA on every image.
const SAFE_SEH_ENTRY: u32 = 4;

/// A function-map data symbol the other sources do not already give: the
/// header structures, the Guard tables, the TLS callback array, the exports.
fn function_map_claim(
    sink: &mut Sink<'_, '_>,
    symbol: &crate::function_map::DataSymbol,
    width: u32,
) -> Result<(), Cancelled> {
    let start = symbol.start;
    let stated = symbol.extent.clone();
    let name = named(&symbol.name, symbol.source);
    let (kind, directory, field) = match symbol.kind {
        // RTTI's own objects come from type recovery, IAT slots from the
        // import directory: both richer than the symbol.
        DataKind::VTable | DataKind::Rtti | DataKind::TypeDescriptor
            if symbol.source == NameSource::Rtti =>
        {
            return Ok(());
        }
        DataKind::IatSlot => return Ok(()),
        // The SafeSEH handler table (x86): an array of handler RVAs the load
        // config states (`SEHandlerTable`, `SEHandlerCount`), a table of
        // pointers rather than a header structure.
        DataKind::GuardTable
            if symbol.source == NameSource::LoadConfig && symbol.name == SAFE_SEH_TABLE =>
        {
            let slots = stated
                .as_ref()
                .map_or(0, |r| (r.end - r.start) / SAFE_SEH_ENTRY);
            (
                ItemKind::PointerTable {
                    shape: PointerTableShape::SafeSehHandlers,
                    slots,
                },
                pe::IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG,
                "SEHandlerTable",
            )
        }
        DataKind::GuardTable => (
            ItemKind::Structure(HeaderStructure::GuardTable),
            pe::IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG,
            "GuardTable",
        ),
        DataKind::TlsDirectory => (
            ItemKind::Structure(HeaderStructure::TlsDirectory),
            pe::IMAGE_DIRECTORY_ENTRY_TLS,
            "",
        ),
        DataKind::TlsCallbackArray => {
            let slots = stated
                .as_ref()
                .map_or(0, |r| ((r.end - r.start) / width).saturating_sub(1));
            (
                ItemKind::PointerTable {
                    shape: PointerTableShape::TlsCallbacks,
                    slots,
                },
                pe::IMAGE_DIRECTORY_ENTRY_TLS,
                "AddressOfCallBacks",
            )
        }
        DataKind::LoadConfig => (
            ItemKind::Structure(HeaderStructure::LoadConfig),
            pe::IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG,
            "",
        ),
        DataKind::ExportDirectory => (
            ItemKind::Structure(HeaderStructure::ExportDirectory),
            pe::IMAGE_DIRECTORY_ENTRY_EXPORT,
            "",
        ),
        DataKind::ExportedData | DataKind::VTable | DataKind::Rtti | DataKind::TypeDescriptor => {
            let (kind, size) = exported_kind(&symbol.name, width);
            let (end, extent) = match (&stated, size) {
                (Some(r), _) => (r.end, ItemExtent::Stated),
                (None, Some(size)) => (start.saturating_add(size), ItemExtent::Stated),
                (None, None) => (start.saturating_add(1), ItemExtent::AtLeast),
            };
            return sink.push(claim(
                start,
                end,
                extent,
                kind,
                name,
                Tier::Proven,
                vec![ProofStep::ExportName {
                    name: symbol.name.clone(),
                }],
            ));
        }
    };
    let Some(range) = stated else {
        return Ok(());
    };
    sink.push(claim(
        range.start,
        range.end,
        ItemExtent::Stated,
        kind,
        name,
        Tier::Proven,
        vec![header(directory, field)],
    ))
}

/// What an exported name states about the data it names, and its size when
/// the name's type states one.
fn exported_kind(name: &str, width: u32) -> (ItemKind, Option<u32>) {
    let rtti = |object| (ItemKind::Rtti(object), None);
    if let Some(rest) = name.strip_prefix("??_R") {
        match rest.as_bytes().first() {
            Some(b'0') => return rtti(RttiObject::TypeDescriptor),
            Some(b'1') => return rtti(RttiObject::BaseClassDescriptor),
            Some(b'2') => return rtti(RttiObject::BaseClassArray),
            Some(b'3') => return rtti(RttiObject::ClassHierarchyDescriptor),
            Some(b'4') => return rtti(RttiObject::CompleteObjectLocator),
            _ => {}
        }
    }
    if name.starts_with("??_7") {
        let class = crate::demangle::msvc(name).ok().and_then(|text| {
            text.strip_prefix("const ")
                .and_then(|t| t.split("::`vftable'").next())
                .map(|display| ClassRef {
                    name: display.to_string(),
                    id: None,
                    key: None,
                })
        });
        return (ItemKind::VTable { class }, None);
    }
    if name.starts_with('?')
        && let Ok(answer) = crate::demangle::msvc_structured(name)
        && let Ok(MsvcSymbol::Variable(variable)) = &answer.structure
    {
        let size = match &variable.ty {
            MsvcType::Builtin { kind, .. } => builtin_size(*kind, width),
            _ => None,
        };
        return (
            ItemKind::Global {
                ty: super::GlobalType::FromMangledName {
                    type_text: variable.ty.to_string(),
                },
            },
            size,
        );
    }
    (
        ItemKind::Unknown {
            width: Width::NotAccessed,
        },
        None,
    )
}

/// The size of a builtin scalar, where the type alone states it.
fn builtin_size(kind: Builtin, _width: u32) -> Option<u32> {
    Some(match kind {
        Builtin::Bool
        | Builtin::Char
        | Builtin::SignedChar
        | Builtin::UnsignedChar
        | Builtin::Char8 => 1,
        Builtin::Short | Builtin::UnsignedShort | Builtin::Char16 | Builtin::WcharT => 2,
        Builtin::Int
        | Builtin::UnsignedInt
        | Builtin::Long
        | Builtin::UnsignedLong
        | Builtin::Char32
        | Builtin::Float => 4,
        Builtin::Int64 | Builtin::UnsignedInt64 | Builtin::Double | Builtin::LongDouble => 8,
        _ => return None,
    })
}

/// A class's display name without the `class `/`struct `/`union ` keyword
/// the canonical demangled form keeps: `ns::Foo`, as an exported `??_7`
/// spells it.
pub(super) fn display_name(name: &str) -> &str {
    ["class ", "struct ", "union "]
        .iter()
        .find_map(|k| name.strip_prefix(k))
        .unwrap_or(name)
}

/// A class of `types` as the map names it.
fn class_ref(types: &TypeInfo, id: crate::rtti::ClassId, caller_types: bool) -> Option<ClassRef> {
    let class = types.try_class(id)?;
    Some(ClassRef {
        name: display_name(&class.name).to_string(),
        id: caller_types.then_some(id),
        key: Some(ClassKey::RttiName(class.raw_name.clone())),
    })
}

/// Type recovery's claims, and (task K3e-R1) the meta word of each vftable
/// whose RTTI header names its complete object locator.
fn type_claims(
    sink: &mut Sink<'_, '_>,
    metas: &mut Vec<Meta>,
    image: &PeImage,
    types: &TypeInfo,
    caller_types: bool,
    width: u32,
) -> Result<(), Cancelled> {
    for vtable in &types.vtables {
        let Some(start) = rva_in(image, vtable.va) else {
            continue;
        };
        let slots = u32::try_from(vtable.slots.len()).unwrap_or(u32::MAX);
        let Some(end) = slots
            .checked_mul(width)
            .and_then(|len| start.checked_add(len))
            .filter(|&end| end > start)
        else {
            continue;
        };
        let class = vtable
            .class
            .and_then(|id| class_ref(types, id, caller_types));
        let name = vtable
            .symbol
            .as_deref()
            .filter(|_| vtable.symbol_va == vtable.va)
            .and_then(|s| named(s, NameSource::Rtti));
        let mut proofs = Vec::new();
        if let crate::rtti::VTableHeader::Msvc(header) = &vtable.header {
            proofs.push(ProofStep::RttiObject { va: header.col_va });
            metas.push(Meta {
                vftable: start,
                col: header.col_va,
                width: u8::try_from(width).unwrap_or(8),
            });
        }
        proofs.push(ProofStep::VtableSubobject {
            vtable: vtable.id,
            subobject_offset: vtable.subobject_offset,
        });
        sink.push(claim(
            start,
            end,
            ItemExtent::Stated,
            ItemKind::VTable { class },
            name,
            Tier::Proven,
            proofs,
        ))?;
    }
    let mut owned: BTreeSet<u64> = BTreeSet::new();
    for class in &types.classes {
        for object in &class.rtti_objects {
            owned.insert(object.va);
            let Some(start) = rva_in(image, object.va) else {
                continue;
            };
            let kind = match object.kind {
                RttiKind::TypeDescriptor => RttiObject::TypeDescriptor,
                RttiKind::ClassHierarchyDescriptor => RttiObject::ClassHierarchyDescriptor,
                RttiKind::BaseClassArray => RttiObject::BaseClassArray,
                RttiKind::BaseClassDescriptor => RttiObject::BaseClassDescriptor,
                RttiKind::CompleteObjectLocator => RttiObject::CompleteObjectLocator,
                RttiKind::TypeName => RttiObject::TypeName,
                RttiKind::VTableGroup => RttiObject::VTableGroup,
                RttiKind::ConstructionVTable => RttiObject::ConstructionVTable,
                RttiKind::Vtt => RttiObject::Vtt,
            };
            sink.push(claim(
                start,
                start.saturating_add(object.len),
                ItemExtent::Stated,
                ItemKind::Rtti(kind),
                named(&object.symbol, NameSource::Rtti),
                Tier::Proven,
                vec![ProofStep::RttiObject { va: object.va }],
            ))?;
        }
    }
    for descriptor in &types.type_descriptors {
        if owned.contains(&descriptor.va) {
            continue;
        }
        let Some(start) = rva_in(image, descriptor.va) else {
            continue;
        };
        // MSVC's `TypeDescriptor` is `pVFTable`, `spare`, then `name[]` with
        // its NUL; an Itanium `type_info`'s length its descriptor does not say.
        let (end, extent) = match descriptor.abi {
            crate::rtti::Abi::Msvc => match u32::try_from(descriptor.raw_name.len())
                .ok()
                .and_then(|n| n.checked_add(1)?.checked_add(2 * width)?.checked_add(start))
            {
                Some(end) => (end, ItemExtent::Stated),
                None => continue,
            },
            _ => (start.saturating_add(width), ItemExtent::AtLeast),
        };
        sink.push(claim(
            start,
            end,
            extent,
            ItemKind::Rtti(RttiObject::TypeDescriptor),
            named(&descriptor.symbol, NameSource::Rtti),
            Tier::Proven,
            vec![ProofStep::RttiObject { va: descriptor.va }],
        ))?;
    }
    for vtable in &types.rttiless {
        let Some(start) = rva_in(image, vtable.va) else {
            continue;
        };
        let slots = u32::try_from(vtable.slots.len()).unwrap_or(u32::MAX);
        let Some(end) = slots
            .checked_mul(width)
            .and_then(|len| start.checked_add(len))
            .filter(|&end| end > start)
        else {
            continue;
        };
        // One class named: that class. None, or a table folding shares: no
        // class, the proofs say which.
        let class = match vtable.classes.as_slice() {
            [one] => Some(ClassRef {
                name: display_name(one).to_string(),
                id: None,
                key: None,
            }),
            _ => None,
        };
        let name = vtable
            .symbols
            .first()
            .and_then(|s| named(s, NameSource::ExportTable));
        sink.push(claim(
            start,
            end,
            ItemExtent::Stated,
            ItemKind::VTable { class },
            name,
            vtable.tier.clone(),
            vtable.proof.clone(),
        ))?;
    }
    Ok(())
}

/// A pointer table's claim, at the tier its shape earns.
/// An `Inferred` function-slice table is held to what the code says of it
/// (task K3h): something must take its first slot's address (a `lea`, a
/// handed-on immediate, an indexed operand based there, a relocated word
/// pointing there), and the code must name no other slot of it on its own.
/// A run of function pointers that fails either is a `Candidate`: the run
/// may be the trailing fields of a struct array whose elements alternate
/// null and non-null pointers (`__acrt_initializers`: each element `{
/// _initialize, _uninitialize }`, a null `_initialize` starting the run
/// mid-element, at an address nothing takes), or two pointer globals side
/// by side (`__dyn_tls_init_callback`, then `__dyn_tls_dtor_callback`,
/// which the code loads and calls on its own). Every word is a function
/// pointer either way; what the bytes alone do not prove is that the words
/// are one table.
pub(super) fn fn_slices_held_to_their_references(
    claims: &mut [Claim],
    words: &[Word],
    found: &super::references::Found,
    checkpoint: &Checkpoint<'_>,
) -> Result<(), Cancelled> {
    let mut pointed_at: Vec<u32> = Vec::new();
    let mut stride = checkpoint.stride(PER_ITEM);
    for word in words {
        if stride.tick() {
            return Err(Cancelled);
        }
        if let PointerTarget::Data(rva) = word.target {
            pointed_at.push(rva);
        }
    }
    let pointed_at = super::arbiter::sorted_under(pointed_at, |r| *r, checkpoint)?;
    for claim in claims.iter_mut() {
        if stride.tick() {
            return Err(Cancelled);
        }
        if claim.tier != Tier::Inferred
            || !matches!(
                claim.kind,
                ItemKind::PointerTable {
                    shape: PointerTableShape::FnSlice,
                    ..
                }
            )
        {
            continue;
        }
        let (start, end) = (claim.start, claim.end);
        let referenced =
            found.starts.binary_search(&start).is_ok() || pointed_at.binary_search(&start).is_ok();
        let first_inside = found.named.partition_point(|rva| *rva <= start);
        let slot_named = found.named.get(first_inside).is_some_and(|rva| *rva < end);
        if !referenced || slot_named {
            claim.tier = Tier::Candidate;
        }
    }
    Ok(())
}

/// A `Candidate` class global stands on relocated vptr words alone
/// (`globals.rs`: an object the compiler initialised whole). Where the code
/// writes through one of those words, the word is only the object's first
/// value: MSVC `/O2` emits `g_multi`'s `Left` vptr in `.data` and its
/// dynamic initializer stores `Multi`'s over it, and `g_vderived`'s virtual
/// base `VBase` holds `VBase`'s vptr until the initializer stores
/// `VDerived`'s. Without the initializer's proof (no CRT table found, as on
/// an image with no debug directory) such a claim names a class the object
/// does not have, so it is dropped (task K3h).
pub(super) fn vptr_candidates_the_code_rewrites_dropped(
    claims: &mut Vec<Claim>,
    base: u64,
    found: &super::references::Found,
    checkpoint: &Checkpoint<'_>,
) -> Result<(), Cancelled> {
    let mut stride = checkpoint.stride(PER_ITEM);
    let mut cancelled = false;
    claims.retain(|claim| {
        if cancelled || stride.tick() {
            cancelled = true;
            return true;
        }
        let candidate_class = claim.tier == Tier::Candidate
            && matches!(
                claim.kind,
                ItemKind::Global {
                    ty: super::GlobalType::Class { .. }
                }
            );
        !(candidate_class
            && claim.proofs.iter().any(|proof| match proof {
                ProofStep::Relocation { at } => at
                    .checked_sub(base)
                    .and_then(|rva| u32::try_from(rva).ok())
                    .is_some_and(|rva| found.written.binary_search(&rva).is_ok()),
                _ => false,
            }))
    });
    if cancelled {
        return Err(Cancelled);
    }
    Ok(())
}

fn table_claim(
    image: &PeImage,
    table: &PtrTable,
    types: Option<&TypeInfo>,
    caller_types: bool,
    width: u32,
) -> Option<Claim> {
    let start = rva_in(image, table.va)?;
    let slots = u32::try_from(table.slots.len()).ok()?;
    let scan = ProofStep::PointerTableScan { va: table.va };
    let (kind, tier, proofs, entry) = match &table.shape {
        TableShape::MsvcVTable { class, .. } | TableShape::ItaniumVTable { class, .. } => {
            let class = class.and_then(|id| class_ref(types?, id, caller_types));
            (
                ItemKind::VTable { class },
                Tier::Candidate,
                vec![scan],
                width,
            )
        }
        TableShape::ComVTable { .. } => (
            ItemKind::VTable { class: None },
            Tier::Candidate,
            vec![scan],
            width,
        ),
        TableShape::RustVTable { .. } => (
            ItemKind::PointerTable {
                shape: PointerTableShape::RustVTable,
                slots,
            },
            Tier::Candidate,
            vec![scan],
            width,
        ),
        TableShape::JumpTable { kind, sites, .. } => {
            let entry = match kind {
                JumpTableKind::RvaFromImageBase
                | JumpTableKind::RelativeToTable
                | JumpTableKind::Absolute32 => 4,
                JumpTableKind::Absolute64 => 8,
                JumpTableKind::ByteIndexed { entries, .. } => match entries {
                    JumpEntryKind::Absolute64 => 8,
                    _ => 4,
                },
            };
            let proofs = sites
                .iter()
                .map(|site| ProofStep::JumpTableDispatch {
                    table: table.va,
                    site: site.index.dispatch_site,
                })
                .collect();
            (
                ItemKind::PointerTable {
                    shape: PointerTableShape::JumpTable,
                    slots,
                },
                Tier::Proven,
                proofs,
                entry,
            )
        }
        TableShape::FnSlice { origin, .. } => {
            if origin.as_deref() == Some("tls-callbacks") {
                // The TLS directory's own array: the function map's symbol
                // (or the CRT table) states it.
                return None;
            }
            (
                ItemKind::PointerTable {
                    shape: PointerTableShape::FnSlice,
                    slots,
                },
                Tier::Inferred,
                vec![scan],
                width,
            )
        }
        TableShape::Vtt { .. } => (
            ItemKind::PointerTable {
                shape: PointerTableShape::Vtt,
                slots,
            },
            Tier::Inferred,
            vec![scan],
            width,
        ),
        TableShape::Unknown { .. } => (
            ItemKind::PointerTable {
                shape: PointerTableShape::Unknown,
                slots,
            },
            Tier::Candidate,
            vec![scan],
            width,
        ),
    };
    let end = slots
        .checked_mul(entry)
        .and_then(|len| start.checked_add(len))
        .filter(|&end| end > start)?;
    Some(claim(
        start,
        end,
        ItemExtent::Stated,
        kind,
        None,
        tier,
        proofs,
    ))
}

/// The globals the headers name: the security cookie, the CFG check slot,
/// the TLS index.
fn header_globals(
    sink: &mut Sink<'_, '_>,
    image: &PeImage,
    width: u32,
    refused: &mut dyn FnMut(&'static str, String),
) -> Result<(), Cancelled> {
    let global = |sink: &mut Sink<'_, '_>,
                  va: u64,
                  size: u32,
                  which: HeaderGlobal,
                  directory: usize,
                  field: &str|
     -> Result<(), Cancelled> {
        if va == 0 {
            return Ok(());
        }
        let Some(start) = rva_in(image, va) else {
            return Ok(());
        };
        sink.push(claim(
            start,
            start.saturating_add(size),
            ItemExtent::Stated,
            ItemKind::Global {
                ty: super::GlobalType::Header(which),
            },
            None,
            Tier::Proven,
            vec![header(directory, field)],
        ))
    };
    match read_pe_load_config(image) {
        Ok(Some(config)) => {
            if let Some(va) = config.security_cookie_va {
                global(
                    sink,
                    va,
                    width,
                    HeaderGlobal::SecurityCookie,
                    pe::IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG,
                    "SecurityCookie",
                )?;
            }
            if let Some(va) = config.guard_cf_check_function_pointer_va {
                global(
                    sink,
                    va,
                    width,
                    HeaderGlobal::GuardCheckIcall,
                    pe::IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG,
                    "GuardCFCheckFunctionPointer",
                )?;
            }
        }
        Ok(None) => {}
        Err(error) => refused("the load config", format!("{error:#}")),
    }
    match image.tls_directory() {
        Ok(Some(tls)) => global(
            sink,
            tls.index_address,
            4,
            HeaderGlobal::TlsIndex,
            pe::IMAGE_DIRECTORY_ENTRY_TLS,
            "AddressOfIndex",
        )?,
        Ok(None) => {}
        Err(error) => refused("the TLS directory", format!("{error:#}")),
    }
    Ok(())
}

/// The POGO groups that lie inside one section each and overlap no other;
/// a `PE0246` for each one that does not.
fn valid_groups(
    image: &PeImage,
    mut groups: Vec<(u32, u32, String)>,
    diagnostics: &mut Diagnostics,
) -> Vec<(u32, u32, String)> {
    groups.sort();
    let sections = image.sections();
    let mut invalid: BTreeMap<usize, String> = BTreeMap::new();
    // The group reaching furthest so far: a later group starting before its
    // end overlaps it.
    let mut furthest: Option<(usize, u64)> = None;
    for (i, (rva, size, name)) in groups.iter().enumerate() {
        let end = u64::from(*rva) + u64::from(*size);
        let inside = sections
            .iter()
            .any(|s| *rva >= s.rva && end <= u64::from(s.end_rva()));
        if !inside {
            invalid.insert(
                i,
                format!(
                    "the POGO group `{name}` at RVA {rva:#x}, {size:#x} bytes, does not lie inside one section"
                ),
            );
        }
        if let Some((j, reach)) = furthest
            && u64::from(*rva) < reach
            && *size != 0
        {
            let (other_rva, other_size, other) = &groups[j];
            let why = format!(
                "the POGO group `{name}` at RVA {rva:#x}, {size:#x} bytes, overlaps `{other}` at RVA {other_rva:#x}, {other_size:#x} bytes"
            );
            invalid.entry(j).or_insert_with(|| why.clone());
            invalid.entry(i).or_insert(why);
        }
        if furthest.is_none_or(|(_, reach)| end > reach) {
            furthest = Some((i, end));
        }
    }
    for why in invalid.values() {
        diagnostics.push(Refusal::degraded(
            "POGO",
            format!("{why}: the group is ignored"),
            POGO_RANGE_INVALID,
        ));
    }
    groups
        .into_iter()
        .enumerate()
        .filter(|(i, _)| !invalid.contains_key(i))
        .map(|(_, g)| g)
        .collect()
}

/// Every pointer-sized site of the image's relocation table, `(rva, bytes)`
/// in table order: `DIR64` sites as 8, `HIGHLOW` sites as 4, every other
/// entry kind skipped. The table itself, not `PeImage::relocations`: a load
/// at the preferred base walks no table (`PE1003`), and the sites are the
/// same wherever the image is mapped (task K3f). The one reader of the
/// table for the data map: the relocated words and the CRT search's x86
/// argument check both read these sites. The inner `Err` is the table
/// reader's refusal, quoted.
pub(super) fn relocation_sites(
    image: &PeImage,
    checkpoint: &Checkpoint<'_>,
) -> Result<Result<Vec<(u32, u8)>, String>, Cancelled> {
    let blocks = match relocation_blocks(image) {
        Ok((blocks, _)) => blocks,
        Err(error) => return Ok(Err(format!("{error:#}"))),
    };
    let mut sites = Vec::new();
    let mut stride = checkpoint.stride(PER_ITEM);
    for block in &blocks {
        for &(kind, offset) in &block.entries {
            if stride.tick() {
                return Err(Cancelled);
            }
            let size: u8 = match kind {
                IMAGE_REL_BASED_DIR64 => 8,
                IMAGE_REL_BASED_HIGHLOW => 4,
                _ => continue,
            };
            if let Some(rva) = block.page_rva.checked_add(u32::from(offset)) {
                sites.push((rva, size));
            }
        }
    }
    Ok(Ok(sites))
}

/// What a relocated word's value points at.
fn pointer_target(
    image: &PeImage,
    functions: &FunctionMap,
    import_slots: &BTreeSet<u32>,
    value: u64,
) -> PointerTarget {
    let Some(rva) = rva_in(image, value) else {
        return PointerTarget::Outside(value);
    };
    if import_slots.contains(&rva) {
        PointerTarget::ImportSlot(rva)
    } else if functions.function_starting_at(rva).is_some() {
        PointerTarget::FunctionEntry(rva)
    } else if image.is_code_rva(rva) {
        PointerTarget::Code(rva)
    } else {
        PointerTarget::Data(rva)
    }
}

/// The sections of an image as the gap fill reads them.
pub(super) struct Layout {
    /// `(start, file_end, end, executable)` per section, by start.
    pub(super) sections: Vec<(u32, u32, u32, bool)>,
    /// The value of an item whose bytes the file (or the memory) holds.
    pub(super) origin: ValueOrigin,
}

impl Layout {
    pub(super) fn of(image: &PeImage, origin: ValueOrigin) -> Layout {
        let mut sections: Vec<(u32, u32, u32, bool)> = image
            .sections()
            .iter()
            .filter(|s| s.mapped_size != 0)
            .map(|s| {
                let declared = if s.virtual_size == 0 {
                    s.raw_size
                } else {
                    s.virtual_size
                };
                let file = s.raw_size.min(declared).min(s.mapped_size);
                let executable = s.characteristics & pe::IMAGE_SCN_MEM_EXECUTE.0 != 0
                    || s.characteristics & pe::IMAGE_SCN_CNT_CODE.0 != 0;
                (s.rva, s.rva + file, s.end_rva(), executable)
            })
            .collect();
        sections.sort_unstable();
        Layout { sections, origin }
    }

    /// The value of the bytes at `rva`.
    pub(super) fn value_at(&self, rva: u32) -> ValueOrigin {
        if self.origin != ValueOrigin::File {
            return self.origin;
        }
        let after = self.sections.partition_point(|s| s.0 <= rva);
        match after.checked_sub(1).and_then(|i| self.sections.get(i)) {
            Some(&(_, file_end, end, _)) if rva >= file_end && rva < end => ValueOrigin::ZeroFill,
            _ => ValueOrigin::File,
        }
    }
}
