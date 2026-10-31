//! The data map of one module: every item of its data sections, each with a
//! kind, a proof tier and the proofs behind it (task K3b, plan
//! `docs/superpowers/plans/2026-10-09-k3-data-map.md`, decision D1 and the
//! facade signed off by VectRE on 2026-10-09).
//!
//! # Claims and arbitration
//!
//! Every reader rdex already has emits **claims**: a range, a kind, a tier
//! and its proofs. One arbiter turns them into a sorted, disjoint list of
//! top-level items, each of which may hold children that lie inside it (the
//! slots of the import address table, the tables of a CRT group):
//!
//! * a claim inside another of a kind that holds it nests as a child;
//! * two claims of the same kind at the same start, with extents that agree,
//!   are one item: the better tier, every proof;
//! * a CRT table two sources found (`Inferred` or better) holds the run of
//!   function pointers a shape-only pointer-table claim saw inside it,
//!   whatever that claim's tier: the run is kept on the table as
//!   [`ContestedClaim`] (no code; task K3c);
//! * otherwise the better tier wins an overlap, and the loser is kept on the
//!   winner as [`ContestedClaim`] (no code);
//! * two incompatible claims at the same tier are never resolved by a pick:
//!   one item of [`ItemKind::Unknown`] covers both, both are its contested
//!   claims, and a `PE0257` names them.
//!
//! A relocated word is a pointer by the loader's own record. One that lies
//! inside a class global, a class array, a CRT table or a pointer table is
//! that item's **child** pointer, and so is a field the code accesses inside
//! one (task K3e, the controller's nesting ruling); one inside any other
//! item is that item's (a vtable's slot) and is not an item of its own; one
//! nothing claims is a top-level pointer. A vftable's RTTI meta word, the
//! word before its address point that holds its complete object locator,
//! is its vtable's first child, and the vtable item starts there (task
//! K3e-R1; [`DataItem::address_point`]). Bytes of a data section no claim
//! covers are [`ItemKind::Unknown`] with their [`Width`]: a fact, not a
//! guess.
//!
//! # Sources (task K3b: artifacts only)
//!
//! The function map's data symbols, type recovery ([`TypeInfo`]: RTTI
//! vtables and objects, vtables found without RTTI), the pointer-table scan,
//! the base relocations, the POGO groups of the debug directory, the header
//! structures (the data directories, the load config, the TLS directory) and
//! the import address table; and (task K3c) the CRT tables, from the POGO
//! groups, the `_initterm`/`_initterm_e` import calls and the bracket bytes
//! (`crt.rs`, design D2: `PE0247`, `PE0248`, `PE0249`, `PE0256`). The
//! relocated words are read from the relocation table itself, wherever the
//! image is mapped (task K3f: a load at the preferred base applies none,
//! `PE1003`).
//!
//! # Sources (task K3f: the code)
//!
//! One decode of the code gives the widths the data is accessed at
//! ([`Width::Accessed`], for the bytes no other claim covers) and, with the
//! relocated words, the addresses that are referenced: a referenced run of
//! characters with a terminator is an `Inferred` [`ItemKind::String`]. The
//! rules are in `data_map/references.rs`.
//!
//! # Sources (task K3d: the emulation certificate)
//!
//! A static CRT's `_initterm` and `_initterm_e` have no import name, and its
//! `__dyn_tls_init` is a TLS callback that takes no table argument. Each
//! candidate is run in remu64, in a sandbox with every import stubbed and
//! fixed step and page budgets, on sentinel tables it must walk in order
//! (`data_map/certificate.rs`, run in `sandbox.rs`). A certified function
//! makes the calls that pass it a table's bounds a consumer source, so the
//! table can reach `Proven` by the same three-source rule; the local
//! `atexit` wrapper is identified the same way. A candidate that fails is a
//! `PE0250`, and one whose run reached a budget also leaves the map partial.
//!
//! Since task R22 S1 the sandbox's thread block carries plausible fields
//! (`StackBase`, `StackLimit`, `Self`, a zeroed process block) for these
//! runs too, so a candidate that tests its environment finds one; any
//! sandbox stays detectable by code written to detect it. On 726 images
//! (the class-witness binaries and a sample of System32, SysWOW64, VS and
//! Git executables; the S1 review, 2026-10-23) the map's wrappers, tables
//! and diagnostics were byte-identical with the old thread block and the
//! new.
//! [`DataMapOptions::emulation_certificates`]`(false)` turns all of it off.
//!
//! # Sources (task K3e: the initializers)
//!
//! Each initializer of the `__xc` and `__xi` tables names the class of the
//! global it constructs by its final vptr store, directly or through the
//! constructor it calls one hop deep (design D3's S1); the `atexit`
//! destructor it registers corroborates it (S4); a certified vector
//! constructor iterator makes a class array. Every such class is
//! `Inferred`; a relocated vptr word no initializer accounts for names one
//! at `Candidate` only. The initializers' static `atexit` registrations are
//! [`DataMap::atexit`]. The rules, the codes (`PE0251`, `PE0252`, `PE0253`)
//! and the ceilings are in `data_map/globals.rs`.
//!
//! # The dump door (task K3g)
//!
//! [`data_map_of_dump_module`] builds the static map from the module's file
//! where this machine has it, then reads the dump: each item's
//! [`ValueOrigin`] and current bytes ([`DataItem::current`], with an
//! [`ObjectEdge`] for a pointer into a census object), the census join that
//! makes a class global [`Tier::Observed`] or contests it (`PE0252`), and a
//! DLL's module-local onexit table, decoded with the CRT DLL's cookie
//! (measured; `PE0254`, `PE0255`). Bytes no file stands in for and the dump
//! left out are `PE0261`. The rules and the measurement are in
//! `data_map/dump.rs`; the memory door reads values as
//! [`ValueOrigin::Memory`].
//!
//! # Names
//!
//! An item's [`ItemName`] comes only from an artifact (VectRE sign-off item
//! 1): an export, an import, an RTTI symbol computed by the compiler's rule,
//! a structure the function map names. rdex never suggests a label.
//!
//! # Ceilings and cancellation
//!
//! [`MAX_DATA_CLAIMS_PER_IMAGE`] and [`MAX_DATA_ITEMS_PER_IMAGE`] bound the
//! work, and so do the code's sources' own: the distinct addresses kept
//! from the code ([`MAX_DATA_REFERENCED_ADDRESSES`]), the length of a
//! string ([`MAX_DATA_STRING_BYTES`]) and the bytes the string reader
//! examines in all ([`MAX_DATA_STRING_SCAN_BYTES`]); reaching any gives a
//! `PE0259` naming the count reached and a [`DataMapStatus::Partial`] map. A source that refuses gives a `PE0244` and
//! a partial map built from the rest. [`DataMapOptions::cancel`] takes a
//! [`CancelProbe`]: the probe is asked by every reader the map runs, every
//! 1024 claims and items, and once per section; a cancelled build returns
//! [`Cancelled`], never a map built in part.
//!
//! # The work meter (task K3h)
//!
//! Every byte a data-map reader takes from an image or a dump, every
//! instruction decoded for the map and every instruction a certificate
//! executes is counted by `crate::work_meter`, a counter no budget reads
//! (`#[doc(hidden)]`, a test seam). The `data_map` fuzz target holds what
//! it counts to a bound linear in the image plus the budgets above, so a
//! reader whose work no budget charges is a finding; the unit test
//! `every_image_read_and_decode_in_the_data_map_is_metered` refuses a read
//! or a decode that goes around the meter.

use std::borrow::Cow;
use std::fmt;

use remu64::memory::MemoryTrait;

use crate::cancel::{CancelProbe, Cancelled, Checkpoint, HeldProbe};
use crate::diagnostics::Diagnostics;
use crate::evidence::{ProofStep, Tier};
use crate::function_map::{FunctionMap, NameSource};
use crate::minidump_loader::MinidumpLoader;
use crate::minidump_modules::SetModule;
use crate::objects::{Census, ClassExactness};
use crate::parsed_image::ParsedImage;
use crate::pe_image::PeImage;
use crate::pe_imports::ImportName;
use crate::pointer_tables::PtrTable;
use crate::rtti::{ClassId, RttiKind, TypeInfo};
use crate::virtual_calls::ClassKey;

pub use crate::limits::{
    MAX_CERTIFICATE_PAGES, MAX_CERTIFICATE_SENTINELS, MAX_CERTIFICATE_STEPS, MAX_CRT_CERTIFICATES,
    MAX_CRT_CONSUMER_CALLS, MAX_CRT_SHAPE_WORDS_PER_IMAGE, MAX_CRT_TABLE_SLOTS,
    MAX_DATA_ARBITER_STEPS, MAX_DATA_CENSUS_JOIN_OBJECTS, MAX_DATA_CLAIMS_PER_IMAGE,
    MAX_DATA_CONTESTED_PER_IMAGE, MAX_DATA_CONTESTED_PER_ITEM, MAX_DATA_DIAGNOSTICS_PER_IMAGE,
    MAX_DATA_DUMP_COMPARE_BYTES, MAX_DATA_GLOBALS_WORK, MAX_DATA_INITIALIZERS,
    MAX_DATA_ITEM_VALUE_BYTES, MAX_DATA_ITEMS_PER_IMAGE, MAX_DATA_NESTING_DEPTH,
    MAX_DATA_PROOFS_PER_ITEM, MAX_DATA_PROOFS_PER_RULE, MAX_DATA_REFERENCED_ADDRESSES,
    MAX_DATA_STRING_BYTES, MAX_DATA_STRING_SCAN_BYTES, MAX_GLOBAL_EXTENT_BYTES,
    MAX_INITIALIZER_BYTES, MAX_INITIALIZER_FLOW_STEPS, MAX_ONEXIT_ENTRIES,
    MAX_VECTOR_ITERATOR_CERTIFICATES,
};

mod arbiter;
mod certificate;
mod crt;
mod dump;
mod globals;
mod references;
mod sources;
#[cfg(test)]
mod tests;

// ===========================================================================
// The doors
// ===========================================================================

/// The data map of one module from its image (a file, or an image a caller
/// read out of memory into a [`PeImage`]).
///
/// `inputs` names what the caller already built; what it does not hand in,
/// rdex builds (type recovery, the function map, the pointer tables), under
/// the same probe. `Err` only for a cancel: a source that refuses is a
/// `PE0244` and a partial map.
pub fn data_map(
    parsed: &ParsedImage<'_>,
    inputs: &DataMapInputs<'_>,
    options: &DataMapOptions,
) -> Result<DataMap, Cancelled> {
    let checkpoint = options.checkpoint();
    let map = build(
        parsed,
        inputs,
        options,
        &Ceilings::default(),
        ValueOrigin::File,
        &checkpoint,
    );
    checkpoint.settle(map)
}

/// The data map of one module of a dump (task K3g): the static map of the
/// module's image, then what the dump says of it.
///
/// * **The static map** is built from the module **as the process had it**
///   (task K3h-g): its captured pages, the module's file (where this
///   machine has the one the dump recorded,
///   [`DumpWithDiskImages::disk_image`](crate::minidump_modules::DumpWithDiskImages::disk_image))
///   filling only the pages the dump did not capture (a writable section's
///   file bytes are what the process started from; its values still say
///   they were not captured). The headers and the section table
///   are the captured ones; a file whose section table differs is set aside
///   (it fills nothing and no value is compared with it), captured headers
///   that are not a PE's are laid out by the file's, and captured bytes that
///   differ from the file's where it would stand in are counted per
///   section; each is a `PE0262`, and the captured bytes win.
/// * **Each item's value** ([`DataItem::value`]): the dump's bytes against
///   the file's — [`DumpEqualsFile`](ValueOrigin::DumpEqualsFile) or
///   [`DumpDiffers`](ValueOrigin::DumpDiffers) — or, where the dump left
///   them out, the file's (a read-only section) or
///   [`NotCaptured`](ValueOrigin::NotCaptured) with a `PE0261`; and its
///   current bytes ([`DataItem::current`]). A pointer-sized value that lies
///   inside a census object carries the edge to it
///   ([`DumpValue::points_into`], [`Census::object_at`]).
/// * **The census join** (design D3's S2): a static class claim for a
///   global, matched by every census object at the global's start in the
///   module's data naming the same class, becomes
///   [`Tier::Observed`]; a census object naming another class makes the
///   item contested, both classes listed, with a `PE0252`, never a pick.
/// * **The onexit table** of a DLL, located statically as the constant first
///   argument of its `_register_onexit_function` calls, is read and decoded
///   with the `__security_cookie` of the CRT DLL the import resolves into
///   (measured on 2026-10-09: see `data_map/dump.rs`); every decoded entry
///   must lie in an executable section of the module, else `PE0254` and no
///   entry is reported; a registration is `Observed` only when its function
///   is a start the function map gives or a static `atexit` registration
///   names, and a `Candidate` with a `PE0249` otherwise (task K3h). An
///   EXE's table lives in the CRT DLL: `PE0255`.
///
/// `Err` only for a cancel.
pub fn data_map_of_dump_module(
    loader: &MinidumpLoader<'_>,
    module: &SetModule,
    census: Option<&Census>,
    options: &DataMapOptions,
) -> Result<DataMap, Cancelled> {
    let checkpoint = options.checkpoint();
    let map = dump::of_module(loader, module, census, options, &checkpoint);
    checkpoint.settle(map)
}

/// The data map of an image mapped in `memory` at `base` (VectRE sign-off
/// item 8): an image unpacked by emulation, an engine snapshot, a module of
/// any process source. Every item's value is [`ValueOrigin::Memory`].
///
/// Headers that do not read as a PE's give an empty map with a `PE0244`
/// naming the refusal, and a partial status.
pub fn data_map_of_memory(
    memory: &dyn MemoryTrait,
    base: u64,
    inputs: &DataMapInputs<'_>,
    options: &DataMapOptions,
) -> Result<DataMap, Cancelled> {
    let checkpoint = options.checkpoint();
    let image = PeImage::from_mapped_memory_under(memory, base, &checkpoint);
    if checkpoint.was_cancelled() {
        checkpoint.bury(image);
        return Err(Cancelled);
    }
    let map = match image {
        Ok(image) => {
            let parsed = ParsedImage::new(&image);
            let map = build(
                &parsed,
                inputs,
                options,
                &Ceilings::default(),
                ValueOrigin::Memory,
                &checkpoint,
            );
            drop(parsed);
            checkpoint.release(image);
            map
        }
        Err(error) => {
            let mut diagnostics = Diagnostics::new();
            diagnostics.push(sources::source_refused(
                "image headers",
                &format!("the image at {base:#x} was not read: {error:#}"),
            ));
            Ok(DataMap {
                base,
                items: Vec::new(),
                crt_tables: CrtTables::default(),
                atexit: Vec::new(),
                diagnostics,
                status: DataMapStatus::Partial(vec![PartialReason::SourceRefused {
                    source: "image headers",
                }]),
            })
        }
    };
    checkpoint.settle(map)
}

/// The build behind every door, with its ceilings.
pub(crate) fn build(
    parsed: &ParsedImage<'_>,
    inputs: &DataMapInputs<'_>,
    options: &DataMapOptions,
    ceilings: &Ceilings,
    origin: ValueOrigin,
    checkpoint: &Checkpoint<'_>,
) -> Result<DataMap, Cancelled> {
    build_with_hints(parsed, inputs, options, ceilings, origin, checkpoint).map(|(map, _)| map)
}

/// What the dump door reads of the static build past its map (task K3g).
#[derive(Debug, Clone, Default)]
pub(crate) struct DumpHints {
    /// Each `_register_onexit_function` call with a constant table, and
    /// whether it lies in the function certified as the `atexit` wrapper.
    pub(crate) onexit: Vec<(crt::OnexitCall, bool)>,
    /// The function map's entries, as RVAs, sorted.
    pub(crate) function_starts: Vec<u32>,
}

/// [`build`], and what the dump door reads past the map.
pub(crate) fn build_with_hints(
    parsed: &ParsedImage<'_>,
    inputs: &DataMapInputs<'_>,
    options: &DataMapOptions,
    ceilings: &Ceilings,
    origin: ValueOrigin,
    checkpoint: &Checkpoint<'_>,
) -> Result<(DataMap, DumpHints), Cancelled> {
    // Behind a guard (task K3h): a cancel in the arbiter frees what was
    // gathered off the caller's thread.
    let mut gathered = checkpoint.heavy(Some(sources::gather(
        parsed, inputs, options, ceilings, checkpoint,
    )?));
    let Some(gathered) = gathered.as_mut() else {
        return Err(Cancelled);
    };
    let hints = std::mem::take(&mut gathered.hints);
    let image = parsed.image();
    // The tree behind a guard: a cancel frees it off the caller's thread.
    let mut arbiter = checkpoint.heavy(Some(arbiter::Arbiter::new(ceilings, image.base())));
    let placing = arbiter.as_mut().ok_or(Cancelled)?;
    placing.place_all(std::mem::take(&mut gathered.claims), checkpoint)?;
    placing.absorb_words(std::mem::take(&mut gathered.words), checkpoint)?;
    placing.attach_meta_words(std::mem::take(&mut gathered.metas), checkpoint)?;
    let groups = std::mem::take(&mut gathered.groups);
    let (items, mut arbitration) = arbiter.take().ok_or(Cancelled)?.finish(
        &sources::Layout::of(image, origin),
        &groups,
        checkpoint,
    )?;
    gathered
        .diagnostics
        .entries
        .append(&mut arbitration.diagnostics.entries);
    gathered.partial.append(&mut arbitration.partial);
    let status = if gathered.partial.is_empty() {
        DataMapStatus::Complete
    } else {
        DataMapStatus::Partial(std::mem::take(&mut gathered.partial))
    };
    Ok((
        DataMap {
            base: image.base(),
            items,
            crt_tables: std::mem::take(&mut gathered.crt_tables),
            atexit: std::mem::take(&mut gathered.atexit),
            diagnostics: std::mem::take(&mut gathered.diagnostics),
            status,
        },
        hints,
    ))
}

/// The ceilings one build runs under: the registry's in every door, small
/// ones in the tests that reach them.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Ceilings {
    pub(crate) claims: usize,
    pub(crate) items: usize,
    pub(crate) depth: usize,
    pub(crate) contested_per_item: usize,
    pub(crate) contested: usize,
    pub(crate) proofs_per_item: usize,
    pub(crate) proofs_per_rule: usize,
    pub(crate) diagnostics: usize,
    pub(crate) steps: u64,
    pub(crate) references: usize,
    pub(crate) string_bytes: usize,
    pub(crate) string_scan: u64,
    /// The initializer search's (task K3e).
    pub(crate) globals: globals::Limits,
}

impl Default for Ceilings {
    fn default() -> Self {
        use crate::limits::{
            MAX_DATA_ARBITER_STEPS, MAX_DATA_CONTESTED_PER_IMAGE, MAX_DATA_CONTESTED_PER_ITEM,
            MAX_DATA_DIAGNOSTICS_PER_IMAGE, MAX_DATA_NESTING_DEPTH, MAX_DATA_PROOFS_PER_ITEM,
            MAX_DATA_PROOFS_PER_RULE, MAX_DATA_REFERENCED_ADDRESSES, MAX_DATA_STRING_BYTES,
            MAX_DATA_STRING_SCAN_BYTES,
        };
        Ceilings {
            claims: MAX_DATA_CLAIMS_PER_IMAGE,
            items: MAX_DATA_ITEMS_PER_IMAGE,
            depth: MAX_DATA_NESTING_DEPTH,
            contested_per_item: MAX_DATA_CONTESTED_PER_ITEM,
            contested: MAX_DATA_CONTESTED_PER_IMAGE,
            proofs_per_item: MAX_DATA_PROOFS_PER_ITEM,
            proofs_per_rule: MAX_DATA_PROOFS_PER_RULE,
            diagnostics: MAX_DATA_DIAGNOSTICS_PER_IMAGE,
            steps: MAX_DATA_ARBITER_STEPS,
            references: MAX_DATA_REFERENCED_ADDRESSES,
            string_bytes: MAX_DATA_STRING_BYTES,
            string_scan: MAX_DATA_STRING_SCAN_BYTES,
            globals: globals::Limits::default(),
        }
    }
}

// ===========================================================================
// Inputs and options
// ===========================================================================

/// What the caller already built for the image: each is used as it is, and
/// what is left out rdex builds itself. A [`ClassRef::id`] is set only when
/// the caller handed the [`TypeInfo`] in (an id into a recovery the caller
/// does not hold would index nothing).
#[derive(Clone, Copy, Default)]
pub struct DataMapInputs<'a> {
    types: Option<&'a TypeInfo>,
    functions: Option<&'a FunctionMap>,
    pointer_tables: Option<&'a [PtrTable]>,
}

impl<'a> DataMapInputs<'a> {
    /// Nothing handed in.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The image's type recovery.
    #[must_use]
    pub fn types(mut self, types: &'a TypeInfo) -> Self {
        self.types = Some(types);
        self
    }

    /// The image's function map.
    #[must_use]
    pub fn functions(mut self, functions: &'a FunctionMap) -> Self {
        self.functions = Some(functions);
        self
    }

    /// The image's pointer tables, from the scan over the same image (and,
    /// for their class ids to mean anything, over the [`TypeInfo`] handed to
    /// [`types`](Self::types)).
    #[must_use]
    pub fn pointer_tables(mut self, tables: &'a [PtrTable]) -> Self {
        self.pointer_tables = Some(tables);
        self
    }
}

impl fmt::Debug for DataMapInputs<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DataMapInputs")
            .field("types", &self.types.is_some())
            .field("functions", &self.functions.is_some())
            .field("pointer_tables", &self.pointer_tables.map(<[_]>::len))
            .finish()
    }
}

/// How a data map is built: a cancel probe, and whether emulation
/// certificates may be run (on by default; task K3d). Off, the map is the
/// one the artifact and code sources give alone: no function is run, no
/// `crt.emulation-certificate` proof or `PE0250` appears, and
/// [`CrtTables::wrappers`] is empty.
#[derive(Clone)]
pub struct DataMapOptions {
    cancel: Option<HeldProbe>,
    emulation_certificates: bool,
    /// The dump's name and digest an `Observed` tier names (task K3g).
    dump: Option<(String, String)>,
    /// [`without_x86_discovery`](Self::without_x86_discovery) was asked.
    x86_discovery_off: bool,
}

impl Default for DataMapOptions {
    fn default() -> Self {
        DataMapOptions {
            cancel: None,
            emulation_certificates: true,
            dump: None,
            x86_discovery_off: false,
        }
    }
}

impl DataMapOptions {
    /// No probe; emulation certificates on.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Ask `probe` while the map is built, and return [`Cancelled`] once it
    /// answers `true` — see [`crate::cancel`] for the contract.
    #[must_use]
    pub fn cancel(mut self, probe: CancelProbe) -> Self {
        self.cancel = Some(HeldProbe(probe));
        self
    }

    /// Whether emulation certificates may be run (default `true`).
    #[must_use]
    pub fn emulation_certificates(mut self, on: bool) -> Self {
        self.emulation_certificates = on;
        self
    }

    /// The probe, if one was given.
    #[must_use]
    pub fn probe(&self) -> Option<&CancelProbe> {
        self.cancel.as_ref().map(HeldProbe::get)
    }

    /// Whether emulation certificates may be run.
    #[must_use]
    pub fn runs_emulation_certificates(&self) -> bool {
        self.emulation_certificates
    }

    /// The dump's name and content digest, as the caller knows them (task
    /// K3g): what an [`Observed`](Tier::Observed) tier from
    /// [`data_map_of_dump_module`] names in its
    /// [`ObservedEvidence::Dump`](crate::evidence::ObservedEvidence::Dump).
    /// Unset, it names `minidump` with the digest `unspecified`: the loader
    /// knows neither.
    #[must_use]
    pub fn dump_identity(mut self, name: impl Into<String>, digest: impl Into<String>) -> Self {
        self.dump = Some((name.into(), digest.into()));
        self
    }

    /// Build the function map the data map needs, when the caller hands in
    /// none ([`DataMapInputs::functions`]), without x86 discovery
    /// ([`crate::function_map::FunctionMapOptions::without_x86_discovery`]):
    /// a PE32 image's map is then the one that option builds, at FACTS 29's
    /// time and memory; a PE32+ image's is unchanged. A map handed in is
    /// used as it is. Discovery is on by default (task X86-REVIEWFIX,
    /// adversarial review Medium 1).
    #[must_use]
    pub fn without_x86_discovery(mut self) -> Self {
        self.x86_discovery_off = true;
        self
    }

    /// Whether a function map built here runs x86 discovery: `true` unless
    /// [`without_x86_discovery`](Self::without_x86_discovery) was asked.
    #[must_use]
    pub fn x86_discovery(&self) -> bool {
        !self.x86_discovery_off
    }

    /// The options a function map built here is built under: this map's
    /// probe, and its x86 discovery setting.
    pub(crate) fn function_map_options(&self) -> crate::function_map::FunctionMapOptions {
        let mut maps = crate::function_map::FunctionMapOptions::new();
        if let Some(probe) = self.probe() {
            maps = maps.with_cancel(probe.clone());
        }
        if self.x86_discovery_off {
            maps = maps.without_x86_discovery();
        }
        maps
    }

    fn checkpoint(&self) -> Checkpoint<'_> {
        Checkpoint::new(self.probe())
    }
}

impl fmt::Debug for DataMapOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DataMapOptions")
            .field("cancel", &crate::cancel::probe_label(self.probe()))
            .field("emulation_certificates", &self.emulation_certificates)
            .field("dump", &self.dump)
            .field("x86_discovery", &!self.x86_discovery_off)
            .finish()
    }
}

// ===========================================================================
// The map
// ===========================================================================

/// The data map of one module. `Send + Sync`, pinned at compile time by
/// `rdex/tests/data_map_test.rs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataMap {
    base: u64,
    items: Vec<DataItem>,
    crt_tables: CrtTables,
    atexit: Vec<AtexitRegistration>,
    diagnostics: Diagnostics,
    status: DataMapStatus,
}

impl DataMap {
    /// The base every RVA of the map is relative to.
    #[must_use]
    pub fn base(&self) -> u64 {
        self.base
    }

    /// The top-level items, sorted by start and disjoint; each item's
    /// children are sorted, disjoint and inside it, at every level.
    #[must_use]
    pub fn items(&self) -> &[DataItem] {
        &self.items
    }

    /// The path from the top-level item holding `rva` to the innermost
    /// child holding it (VectRE sign-off item 2), in `O(depth · log n)`.
    /// Empty when no item holds `rva`.
    #[must_use]
    pub fn item_at(&self, rva: u32) -> Vec<&DataItem> {
        let mut path = Vec::new();
        let mut level = self.items.as_slice();
        while let Some(item) = holding(level, rva) {
            path.push(item);
            level = &item.children;
        }
        path
    }

    /// The innermost item holding `rva`: the last of
    /// [`item_at`](Self::item_at).
    #[must_use]
    pub fn innermost_at(&self, rva: u32) -> Option<&DataItem> {
        let mut found = None;
        let mut level = self.items.as_slice();
        while let Some(item) = holding(level, rva) {
            found = Some(item);
            level = &item.children;
        }
        found
    }

    /// The CRT tables found, the ones searched for and not found, and the
    /// ones not looked for.
    #[must_use]
    pub fn crt_tables(&self) -> &CrtTables {
        &self.crt_tables
    }

    /// The `atexit` registrations: the static ones the initializers make
    /// (task K3e) and, in a dump, the onexit table's (task K3g).
    #[must_use]
    pub fn atexit(&self) -> &[AtexitRegistration] {
        &self.atexit
    }

    /// What the build noted, degraded or refused: `PE0244`..`PE0261` and the
    /// codes of the readers it ran.
    #[must_use]
    pub fn diagnostics(&self) -> &Diagnostics {
        &self.diagnostics
    }

    /// Whether the map is whole.
    #[must_use]
    pub fn status(&self) -> &DataMapStatus {
        &self.status
    }

    /// Every item at every level, parents before their children, in address
    /// order.
    pub fn walk(&self) -> impl Iterator<Item = &DataItem> {
        let mut stack: Vec<&DataItem> = self.items.iter().rev().collect();
        std::iter::from_fn(move || {
            let item = stack.pop()?;
            stack.extend(item.children.iter().rev());
            Some(item)
        })
    }
}

/// The item of `level` (sorted, disjoint) whose `[start, end)` holds `rva`.
fn holding(level: &[DataItem], rva: u32) -> Option<&DataItem> {
    let after = level.partition_point(|item| item.start <= rva);
    let item = level.get(after.checked_sub(1)?)?;
    (rva < item.end).then_some(item)
}

/// Whether a map is whole.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DataMapStatus {
    /// Every source was read and no ceiling was reached.
    Complete,
    /// Something is missing, each reason with its code in the diagnostics.
    Partial(Vec<PartialReason>),
}

/// Why a map is partial.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PartialReason {
    /// A ceiling was reached (`PE0259`), or an emulation certificate's run
    /// reached its budget (`PE0250`, task K3d: `MAX_CERTIFICATE_STEPS` or
    /// `MAX_CERTIFICATE_PAGES`).
    #[non_exhaustive]
    Ceiling {
        /// The constant's name (`MAX_DATA_ITEMS_PER_IMAGE`).
        limit: &'static str,
        /// Its value.
        cap: u64,
        /// The count reached when the build stopped adding.
        reached: u64,
    },
    /// A source refused (`PE0244`): the map is built from the rest.
    #[non_exhaustive]
    SourceRefused {
        /// The source (`type recovery`, `imports`, …).
        source: &'static str,
    },
}

/// One item of the map.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DataItem {
    /// Where it starts, as an RVA.
    pub start: u32,
    /// One past its last byte, as an RVA.
    pub end: u32,
    /// Whether `end` is stated or a lower bound (a deviation from the
    /// signed-off facade, task K3b: an exported variable's size is in no
    /// artifact, so its item covers the bytes the export proves and says so).
    pub extent: ItemExtent,
    /// What it is.
    pub kind: ItemKind,
    /// Its name, only from an artifact; never invented.
    pub name: Option<ItemName>,
    /// How sure the kind is.
    pub tier: Tier,
    /// Why, in the order the claims were merged: at most
    /// [`MAX_DATA_PROOFS_PER_RULE`] of one rule.
    pub proofs: Vec<ProofStep>,
    /// The proofs past the first [`MAX_DATA_PROOFS_PER_RULE`] of one rule,
    /// counted per rule id ([`ProofStep::rule_id`]) in the order the rules
    /// first repeated (task K3h-g): a vtable a hundred functions store keeps
    /// eight `vptr.store` proofs and counts the other ninety-two here. Empty
    /// for most items.
    pub repeated_proofs: Vec<(&'static str, u64)>,
    /// The claims that lost to this item, and same-tier rivals (`PE0257`).
    pub contested: Vec<ContestedClaim>,
    /// The items inside it: sorted, disjoint, each inside this one.
    pub children: Vec<DataItem>,
    /// Where its bytes' value comes from.
    pub value: ValueOrigin,
    /// Its current value, from a dump (task K3g, VectRE sign-off item 4):
    /// `None` outside the dump door, and where the dump did not capture the
    /// item whole.
    pub current: Option<DumpValue>,
}

/// An item's current value in a dump (task K3g, VectRE sign-off item 4).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DumpValue {
    /// The item's first bytes as the dump holds them, at most
    /// [`MAX_DATA_ITEM_VALUE_BYTES`].
    pub bytes: Vec<u8>,
    /// The item is longer than `bytes`: the rest is in the dump at
    /// `start + bytes.len()`.
    pub truncated: bool,
    /// The item's value as one little-endian word, when the item is exactly
    /// a pointer wide.
    pub word: Option<u64>,
    /// The census object `word` points into, when a census was given and
    /// the item is a pointer ([`ItemKind::Pointer`], an import slot, a
    /// pointer-wide header global, or an unknown item the code accesses at
    /// exactly a pointer's width).
    pub points_into: Option<ObjectEdge>,
}

/// An edge from a pointer value into a K2 object: the object
/// [`Census::object_at`] answers for the value (VectRE sign-off item 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ObjectEdge {
    /// The object's start ([`ReportedObject::start`](crate::objects::ReportedObject)).
    pub start: u64,
    /// Its world: the width (4 or 8) the census reports it at.
    pub width: u8,
}

impl DataItem {
    /// A vtable's address point, the RVA of its first slot and the value a
    /// vptr holds (task K3e-R1): past the RTTI meta word that is its first
    /// child, where it has one, else its start. `None` for any other kind.
    #[must_use]
    pub fn address_point(&self) -> Option<u32> {
        if !matches!(self.kind, ItemKind::VTable { .. }) {
            return None;
        }
        Some(match self.children.first() {
            Some(meta)
                if meta.start == self.start
                    && matches!(meta.kind, ItemKind::Pointer { .. })
                    && meta
                        .proofs
                        .iter()
                        .any(|p| matches!(p, ProofStep::RttiObject { .. })) =>
            {
                meta.end
            }
            _ => self.start,
        })
    }

    /// The C type of the item as text, where its kind states one: `Foo`,
    /// `Foo[4]`, `char[12]`, `void*`.
    #[must_use]
    pub fn type_text(&self) -> Option<Cow<'_, str>> {
        match &self.kind {
            ItemKind::Global { ty } => match ty {
                GlobalType::Class { class, .. } => Some(Cow::Borrowed(class.name.as_str())),
                GlobalType::ClassArray { class, count, .. } => {
                    Some(Cow::Owned(format!("{}[{count}]", class.name)))
                }
                GlobalType::FromMangledName { type_text } => Some(Cow::Borrowed(type_text)),
                GlobalType::Header(header) => Some(Cow::Borrowed(header.type_text())),
                GlobalType::OnexitTable => Some(Cow::Borrowed("_onexit_table_t")),
            },
            // The terminator is an element of the array.
            ItemKind::String { encoding, chars } => Some(Cow::Owned(match encoding {
                StringEncoding::Narrow => format!("char[{}]", u64::from(*chars) + 1),
                StringEncoding::Utf16 => format!("wchar_t[{}]", u64::from(*chars) + 1),
            })),
            ItemKind::ImportSlot { .. } | ItemKind::Pointer { .. } => Some(Cow::Borrowed("void*")),
            ItemKind::PointerTable { slots, .. } => Some(Cow::Owned(format!("void*[{slots}]"))),
            _ => None,
        }
    }
}

/// Whether an item's `end` is stated by its sources.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ItemExtent {
    /// A source states the end.
    Stated,
    /// No source states the end: the item is at least this long, and the
    /// bytes past it are another item (often [`ItemKind::Unknown`]).
    AtLeast,
}

/// An item's name and the artifact it came from.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ItemName {
    /// The name as the artifact spells it (`??_7Foo@@6B@`, `__imp_CreateFileW`).
    pub text: String,
    /// Which table it came from.
    pub source: NameSource,
}

/// A claim the arbiter did not make the item: a loser to a better tier
/// (`code` is `None`), or a same-tier rival (`PE0257`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ContestedClaim {
    /// Its range.
    pub start: u32,
    /// One past its end.
    pub end: u32,
    /// What it claimed.
    pub kind: ItemKind,
    /// Its name, if an artifact gave one.
    pub name: Option<ItemName>,
    /// Its tier.
    pub tier: Tier,
    /// Its proofs.
    pub proofs: Vec<ProofStep>,
    /// `PE0257` for a same-tier rival; `None` for a claim a better tier beat.
    pub code: Option<&'static str>,
}

/// What an item is.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ItemKind {
    /// A vtable, from its address point to its last slot; where its RTTI
    /// header names a complete object locator, from the meta word before
    /// the address point (task K3e-R1). The meta word, the pointer to the
    /// locator, is then the item's first child, a [`ItemKind::Pointer`]
    /// whose proof is the locator; [`DataItem::address_point`] gives where
    /// the slots start, which is what a vptr holds.
    #[non_exhaustive]
    VTable {
        /// The class its header names, when one does.
        class: Option<ClassRef>,
    },
    /// An RTTI object, of type recovery's own kind (`rtti::RttiObject::kind`
    /// at the same address; one vocabulary since task R38 fix round 1, which
    /// removed `data_map::RttiObject`, the same nine kinds by hand).
    Rtti(RttiKind),
    /// A table of pointers.
    #[non_exhaustive]
    PointerTable {
        /// Its shape.
        shape: PointerTableShape,
        /// How many slots.
        slots: u32,
    },
    /// A CRT table, its brackets included.
    CrtTable(CrtTableKind),
    /// One import address table slot.
    #[non_exhaustive]
    ImportSlot {
        /// The library, as the descriptor spells it.
        dll: String,
        /// What it imports.
        import: ImportName,
        /// A delay-load slot.
        delay: bool,
    },
    /// A string the code or a relocated pointer references at its first
    /// byte (task K3f): `[start, end)` holds its characters and its
    /// terminator, whose position a `data.string-terminator` proof states.
    #[non_exhaustive]
    String {
        /// Its encoding.
        encoding: StringEncoding,
        /// Its length in characters, the terminator excluded.
        chars: u32,
    },
    /// A relocated word no other item holds.
    #[non_exhaustive]
    Pointer {
        /// What it points at.
        target: PointerTarget,
    },
    /// A typed global.
    #[non_exhaustive]
    Global {
        /// Its type.
        ty: GlobalType,
    },
    /// A structure the headers state.
    Structure(HeaderStructure),
    /// Bytes no claim covers, or a range of contested claims (`PE0257`).
    #[non_exhaustive]
    Unknown {
        /// What is known of their width.
        width: Width,
    },
}

impl ItemKind {
    /// A stable one-word name of the kind (`vtable`, `rtti`, `import-slot`, …).
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            ItemKind::VTable { .. } => "vtable",
            ItemKind::Rtti(_) => "rtti",
            ItemKind::PointerTable { .. } => "pointer-table",
            ItemKind::CrtTable(_) => "crt-table",
            ItemKind::ImportSlot { .. } => "import-slot",
            ItemKind::String { .. } => "string",
            ItemKind::Pointer { .. } => "pointer",
            ItemKind::Global { .. } => "global",
            ItemKind::Structure(_) => "structure",
            ItemKind::Unknown { .. } => "unknown",
        }
    }
}

/// A class an item names.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ClassRef {
    /// Its display name (`ns::Foo`).
    pub name: String,
    /// Its id in the [`TypeInfo`] the caller handed in; `None` when rdex
    /// recovered the types itself.
    pub id: Option<ClassId>,
    /// Its content key, where an artifact gives one (the RTTI decorated name).
    pub key: Option<ClassKey>,
}

/// The shape of a pointer table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PointerTableShape {
    /// A `switch` jump table, decoded from its dispatch.
    JumpTable,
    /// The TLS callback array the TLS directory names.
    TlsCallbacks,
    /// A run of function entries no header claims.
    FnSlice,
    /// An Itanium VTT.
    Vtt,
    /// A Rust trait-object vtable.
    RustVTable,
    /// A run of code pointers the scan cannot call a table of functions.
    Unknown,
    /// The SafeSEH handler table the load config states (`SEHandlerTable`,
    /// `SEHandlerCount`; x86): each slot is a 4-byte **RVA** of an
    /// exception handler, not a VA, so no relocation covers it.
    SafeSehHandlers,
}

/// Which CRT table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CrtTableKind {
    /// `__xi`: C initializers.
    CInit,
    /// `__xc`: C++ dynamic initializers.
    CxxInit,
    /// `__xp`: pre-terminators.
    PreTerminators,
    /// `__xt`: terminators.
    Terminators,
    /// `__xl`: TLS callbacks.
    TlsCallbacks,
    /// `__xd`: dynamic TLS initializers.
    TlsDynamicInit,
    /// A table whose kind no source states.
    Unclassified,
}

impl CrtTableKind {
    /// The table's letter in `__x?_a` (`c`, `i`, `p`, `t`, `l`, `d`), or
    /// `None` for [`Unclassified`](Self::Unclassified).
    #[must_use]
    pub fn letter(self) -> Option<char> {
        match self {
            CrtTableKind::CInit => Some('i'),
            CrtTableKind::CxxInit => Some('c'),
            CrtTableKind::PreTerminators => Some('p'),
            CrtTableKind::Terminators => Some('t'),
            CrtTableKind::TlsCallbacks => Some('l'),
            CrtTableKind::TlsDynamicInit => Some('d'),
            CrtTableKind::Unclassified => None,
        }
    }
}

/// A string's encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum StringEncoding {
    /// Bytes.
    Narrow,
    /// UTF-16 code units.
    Utf16,
}

/// What a relocated word points at, as an RVA of the image or a VA outside it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PointerTarget {
    /// A function's first byte, by the function map's evidence.
    FunctionEntry(u32),
    /// Other bytes of an executable section.
    Code(u32),
    /// An import address table slot.
    ImportSlot(u32),
    /// Other bytes of the image.
    Data(u32),
    /// An address outside the image.
    Outside(u64),
}

/// The type of a global.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum GlobalType {
    /// An object of a class (task K3e).
    #[non_exhaustive]
    Class {
        /// The class.
        class: ClassRef,
        /// Exact, or at least.
        exactness: ClassExactness,
    },
    /// An array of objects of a class (task K3e).
    #[non_exhaustive]
    ClassArray {
        /// The element's class.
        class: ClassRef,
        /// The elements.
        count: u32,
        /// Bytes per element.
        stride: u32,
    },
    /// The type a data export's mangled name states.
    #[non_exhaustive]
    FromMangledName {
        /// The type as the demangler prints it.
        type_text: String,
    },
    /// A global the headers name.
    Header(HeaderGlobal),
    /// A module-local onexit table (task K3g).
    OnexitTable,
}

/// A global the PE headers name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HeaderGlobal {
    /// The load config's `SecurityCookie`: `__security_cookie`.
    SecurityCookie,
    /// The TLS directory's `AddressOfIndex`: `_tls_index`.
    TlsIndex,
    /// The load config's `GuardCFCheckFunctionPointer` slot:
    /// `__guard_check_icall_fptr`.
    GuardCheckIcall,
}

impl HeaderGlobal {
    /// The C type of the global.
    #[must_use]
    pub fn type_text(self) -> &'static str {
        match self {
            HeaderGlobal::SecurityCookie => "uintptr_t",
            HeaderGlobal::TlsIndex => "unsigned long",
            HeaderGlobal::GuardCheckIcall => "void*",
        }
    }
}

/// A structure the headers state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HeaderStructure {
    /// The export directory.
    ExportDirectory,
    /// The import descriptors.
    ImportDirectory,
    /// The import address table (data directory 12); its slots are children.
    ImportAddressTable,
    /// The delay-load descriptors.
    DelayImportDirectory,
    /// The resource directory.
    ResourceDirectory,
    /// The exception directory (`.pdata`).
    ExceptionDirectory,
    /// The base relocations.
    BaseRelocations,
    /// The debug directory's entries.
    DebugDirectory,
    /// One debug entry's payload, by `IMAGE_DEBUG_TYPE_*`.
    #[non_exhaustive]
    DebugPayload {
        /// The entry's `Type`.
        kind: u32,
    },
    /// The TLS directory.
    TlsDirectory,
    /// The load configuration structure.
    LoadConfig,
    /// A Guard table (the item's name says which). The SafeSEH table is a
    /// [`PointerTableShape::SafeSehHandlers`] pointer table.
    GuardTable,
    /// The CLR header.
    ClrHeader,
}

/// What is known of an unknown item's width (task K3f: from the access
/// sizes of the instructions that name its bytes through a fixed operand).
///
/// A summary, never the access sites (VectRE sign-off item 6). Accesses
/// whose extents overlap are one item: its width is the one its first byte
/// is accessed at most often, and `mixed` says the item's bytes were
/// accessed at more than one width; it is never split for that (sign-off
/// item 7). Such an item's children are its accessed offsets, each from its
/// offset to the next, with its own summary width and `mixed` flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Width {
    /// Accessed by the code (task K3f). Bytes accessed in a section's zero
    /// fill say this too; their [`ValueOrigin`] is
    /// [`ZeroFill`](ValueOrigin::ZeroFill).
    #[non_exhaustive]
    Accessed {
        /// The summary width: the width the item's first byte is accessed
        /// at most often, the wider on a tie.
        bytes: u8,
        /// Accessed at more than one width.
        mixed: bool,
        /// How many accesses were counted (saturating).
        accesses: u32,
    },
    /// No access seen.
    NotAccessed,
    /// The section's zero fill, not accessed: bytes the file does not hold
    /// (`.bss`, or a section past its file data).
    ZeroFill,
}

/// Where an item's value comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ValueOrigin {
    /// The image file's bytes.
    File,
    /// The section's zero fill.
    ZeroFill,
    /// A dump's bytes, equal to the file's (task K3g). Bytes of a section's
    /// zero fill the dump holds as zeros are this too: their file value is
    /// zero.
    DumpEqualsFile,
    /// A dump's bytes, different from the file's (task K3g).
    DumpDiffers,
    /// The dump did not capture some of its bytes, and no file stands in
    /// for them: a writable section, or a module whose file this machine
    /// does not have (task K3g, `PE0261`).
    NotCaptured,
    /// The bytes of the memory the map was read from, not told apart from a
    /// file's: the memory door; the dump door for a module whose file this
    /// machine does not have, and for the items past
    /// [`MAX_DATA_DUMP_COMPARE_BYTES`] (a deviation from the signed-off
    /// facade's list).
    Memory,
}

// ===========================================================================
// CRT tables and atexit
// ===========================================================================

/// The CRT tables: found, searched for and not found, and not looked for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CrtTables {
    /// The tables found.
    pub found: Vec<CrtTable>,
    /// The tables searched for and not found, with what was tried.
    pub not_found: Vec<CrtSearch>,
    /// The kinds not looked for by this build: none since task K3c, which
    /// looks for every kind (a kind no source reaches is in `not_found`).
    pub not_searched: Vec<CrtTableKind>,
    /// The image's own CRT functions an emulation certificate identified
    /// (task K3d): a static CRT's `_initterm` and `_initterm_e`, the
    /// `__dyn_tls_init` TLS callback, the local `atexit` wrapper. Empty when
    /// [`DataMapOptions::emulation_certificates`] is off.
    pub wrappers: Vec<CrtWrapper>,
}

/// A function of the image an emulation certificate identified as a CRT
/// function (task K3d, design D2's T2): run in a sandbox on sentinels, it
/// did what that CRT function does. A behavioural witness on the inputs it
/// was run on, so `Inferred`; its proof is a `crt.emulation-certificate`
/// step.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CrtWrapper {
    /// The function's RVA.
    pub function: u32,
    /// What it behaves as.
    pub role: CrtWrapperRole,
    /// How sure.
    pub tier: Tier,
    /// Why.
    pub proofs: Vec<ProofStep>,
}

/// What a certified CRT function behaves as.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CrtWrapperRole {
    /// `_initterm(first, last)`: calls every non-null slot of
    /// `[first, last)` in order, whatever each returns.
    Initterm,
    /// `_initterm_e(first, last)`: the same walk, stopping on a non-zero
    /// return, which it returns.
    InittermE,
    /// `__dyn_tls_init`: a TLS callback that, on a thread attach, calls
    /// every slot of the `__xd` table in order.
    DynTlsInit,
    /// The `atexit` wrapper: hands the function it is given to a CRT
    /// `atexit`-family import (`_crt_atexit`, `_register_onexit_function`,
    /// …). Which table it registers in is task K3e's and K3g's.
    Atexit,
    /// The vector constructor iterator (`eh vector constructor iterator'`,
    /// `__ehvec_ctor`): handed an array, an element size and count and a
    /// constructor, it calls the constructor once per element, in order,
    /// with `this` the element (task K3e: the initializer of a class array
    /// calls it).
    VectorConstructorIterator,
}

/// One CRT table.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CrtTable {
    /// Which.
    pub kind: CrtTableKind,
    /// The RVA of its start bracket (`__x?_a`).
    pub start: u32,
    /// The RVA of its end bracket (`__x?_z`): what `_initterm(a, z)` stops at.
    pub end: u32,
    /// The slots between the brackets.
    pub entries: Vec<CrtEntry>,
    /// How sure.
    pub tier: Tier,
    /// Why.
    pub proofs: Vec<ProofStep>,
}

/// One slot of a CRT table.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CrtEntry {
    /// The slot's RVA.
    pub slot: u32,
    /// The function it names, as an RVA; `None` for a null slot.
    pub target: Option<u32>,
    /// The globals it constructs (task K3e).
    pub constructs: Vec<GlobalConstruction>,
    /// The functions it registers with `atexit` (task K3e), as RVAs.
    pub registers: Vec<u32>,
}

/// A table searched for and not found.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CrtSearch {
    /// Which.
    pub kind: CrtTableKind,
    /// Each method tried, and why it failed.
    pub reasons: Vec<String>,
}

/// A global an initializer constructs (task K3e).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct GlobalConstruction {
    /// The global's RVA.
    pub global: u32,
    /// Its class.
    pub class: ClassRef,
    /// Exact, or at least.
    pub exactness: ClassExactness,
    /// How sure.
    pub tier: Tier,
    /// Why.
    pub proofs: Vec<ProofStep>,
}

/// One `atexit` registration (tasks K3e, K3g).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AtexitRegistration {
    /// The registered function's RVA.
    pub function: u32,
    /// Where the registration was seen.
    pub source: AtexitSource,
    /// The global it destroys, when known.
    pub destroys: Option<u32>,
    /// How sure.
    pub tier: Tier,
    /// Why.
    pub proofs: Vec<ProofStep>,
}

/// Where an `atexit` registration was seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AtexitSource {
    /// A call in an initializer, at that initializer's RVA.
    #[non_exhaustive]
    Static {
        /// The initializer.
        initializer: u32,
    },
    /// A DLL's module-local onexit table, read from a dump and decoded
    /// (task K3g).
    #[non_exhaustive]
    DumpTable {
        /// The entry's index in the table's array. The array is the CRT's
        /// heap block, outside the image, so it has no RVA.
        slot: u32,
        /// The table's RVA (`module_local_atexit_table`).
        table: u32,
    },
}
