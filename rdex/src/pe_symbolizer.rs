//! Turning a guest address into `module!function+0x…`.
//!
//! [`PeSymbolizer`] resolves lazily: it takes the module ranges up front and
//! analyzes a module's symbols only when an address lands inside it, because a
//! Windows process has hundreds of modules and a trace touches a handful.
//!
//! # Three sources, one order
//!
//! 1. **A PDB**, when the module's `RSDS` record names one this host has
//!    (`pdb-symbols` feature): procedure records with their extents, public
//!    and data symbols. A PDB name always wins.
//! 2. **The module's own tables**, assembled by
//!    [`FunctionMap`] (wave 6 task 11):
//!    function extents from `.pdata`, starts from the entry point, the TLS
//!    callbacks, the Guard CF and SafeSEH tables, the scope and C++ EH
//!    funclets, the exports, the import thunks and the RTTI vtables — with
//!    `sub_<VA>` for a function no table names — and data symbols (vtables,
//!    RTTI objects, IAT slots, the Guard tables, the TLS and load-config
//!    structures). This is what answers for the owner's usual case, a
//!    sample or a release build with no PDB: an address a few instructions
//!    into a function now resolves to the function, with its offset. When a
//!    PDB is loaded but has no procedure record for the function (a public
//!    PDB's static function), the map's extent is used and the PDB's public
//!    name at the function's start, if there is one, still wins.
//! 3. **The import directory**: the value each IAT slot of the module holds
//!    — an address in *another* module — named by the import, for when that
//!    other module's own tables say nothing.
//!
//! [`SymbolInfo::source`](crate::symbolizer::SymbolInfo::source) says which
//! answered, so a consumer never mistakes an assembled name for a recorded
//! one; an address no source claims resolves to the module and an offset
//! from its base ([`SymbolSource::Module`]).
//!
//! # One reader per table
//!
//! The module is read out of guest memory once, as a
//! [`PeImage`] ([`PeImage::from_mapped_memory`]),
//! and every table is read through the crate's one reader for it, with that
//! reader's ceilings and refusals — `pe_exports` for the export directory
//! (the ordinal `Base` held to `u16`, `MAX_EXPORT_ENTRIES`), `pe_imports`
//! for the import directory (`MAX_IMPORT_DESCRIPTORS`, `MAX_IAT_SLOTS`).
//! Until wave 6 task 11 this module walked both directories itself, with
//! no ceiling on either and a `u32` add of `Base` to the index that a
//! debug build panicked on and a release build wrapped to `#0` (GW-1,
//! PS-1). A module whose pages cannot be loaded as an image (headers the
//! dump did not capture, a managed image) still has its exports read,
//! from memory, by the same export reader.
//!
//! # What the first touch of a module costs
//!
//! Reading the module as an image copies its `SizeOfImage` bytes out of
//! guest memory and the loader maps them once more — at most twice
//! [`crate::limits::MAX_IMAGE_SIZE`] per module touched, held for the
//! symbolizer's life with the map built from it (fix round 1, M8). Type
//! recovery runs once over it for the vtable-slot names; its refusal is a
//! named `PE0091` on the map, never a silent loss of those names.

use std::collections::HashMap;
#[cfg(feature = "pdb-symbols")]
use std::path::{Path, PathBuf};

#[cfg(feature = "pdb-symbols")]
use crate::disk_image::{openable_recorded_path, usable_file_name};
use crate::function_map::{
    FunctionMap, FunctionMapOptions, IndexedHit, NameSource, import_spelling,
};
use crate::pe_debug::{DebugPayload, PeDebugError, read_pe_debug_directory_from_memory_typed};
use crate::pe_exports::{PeExport, PeExportTarget, read_pe_exports, read_pe_exports_from_memory};
use crate::pe_image::PeImage;
use crate::pe_imports::read_pe_imports;
use crate::process_trait::ProcessTrait;
use crate::symbolizer::{ResolvedSymbol, SymbolInfo, SymbolSource, Symbolizer};
#[cfg(feature = "pdb-symbols")]
use anyhow::{Result, anyhow};
#[cfg(feature = "pdb-symbols")]
use pdb::FallibleIterator;
use remu64::memory::MemoryTrait;

#[derive(Debug, Clone)]
struct ModuleRange {
    start: u64,
    end: u64,
    name: String,
    base_address: u64,
    analyzed: bool,
    symbol: SymbolInfo,
    /// The image's path when the process source knows it (wave 6 task 6):
    /// where a PDB whose RSDS record carries a bare file name — every
    /// Rust binary's, `cargo test`'s own included — is looked for.
    path: Option<String>,
}

/// The `RSDS` record's type lives in [`crate::pe_debug`] since hardening
/// wave 5 task 7, where the debug directory reader is; it is re-exported
/// here because this is where callers found it before.
pub use crate::pe_debug::PdbInfo;

#[derive(Debug, Clone)]
struct SymbolRange {
    start: u64,
    end: u64,
    symbol: SymbolInfo,
}

// Hash bucket approach for fast range lookups
// Bucket size: 4KB (page size) for good cache locality and reasonable bucket fill
const BUCKET_SIZE: u64 = 4096;

#[derive(Debug, Default)]
struct RangeBuckets {
    buckets: HashMap<u64, Vec<SymbolRange>>,
}

impl RangeBuckets {
    /// Only the PDB path adds ranges here: a PDB procedure record states
    /// its own extent. The function map's extents (from `.pdata`) are held
    /// by the map itself, per module, and consulted after these.
    #[cfg(feature = "pdb-symbols")]
    fn add_range(&mut self, range: SymbolRange) {
        // Add this range to all buckets it overlaps
        let start_bucket = range.start / BUCKET_SIZE;
        let end_bucket = if range.end > range.start {
            (range.end - 1) / BUCKET_SIZE
        } else {
            start_bucket
        };

        for bucket_id in start_bucket..=end_bucket {
            self.buckets
                .entry(bucket_id)
                .or_default()
                .push(range.clone());
        }
    }

    fn find_symbol_with_offset(&self, address: u64) -> Option<ResolvedSymbol<'_>> {
        let bucket_id = address / BUCKET_SIZE;

        if let Some(ranges) = self.buckets.get(&bucket_id) {
            for range in ranges {
                if address >= range.start && address < range.end {
                    return Some(ResolvedSymbol {
                        symbol: &range.symbol,
                        offset: address - range.start,
                    });
                }
            }
        }

        None
    }
}

/// A module's function map with the [`SymbolInfo`] of every function and
/// data symbol built once, so an answer can borrow it.
#[derive(Debug)]
struct ModuleMap {
    map: FunctionMap,
    functions: Vec<SymbolInfo>,
    data: Vec<SymbolInfo>,
    /// For every chained fragment placed **below** its primary, by the
    /// fragment's begin RVA: the symbol an address in it answers —
    /// `<primary's name>$chunk_<fragment VA>`, so that no two addresses
    /// answer the same name and offset (see [`ResolvedSymbol::offset`]).
    /// Built once the PDB (if any) is read, so the primary's name is the
    /// one that wins. The `int3` filler between a `.pdata` entry's
    /// `BeginAddress` and the start the map moved it to (wave 6 task PAD)
    /// is here too, keyed by `BeginAddress`: `<primary's name>$filler_<VA>`,
    /// so an address in the padding never answers the function's entry.
    chunks: HashMap<u32, SymbolInfo>,
}

/// A symbolizer that resolves symbols from PE files loaded in a minidump
pub struct PeSymbolizer {
    module_ranges: Vec<ModuleRange>, // sorted by start address for binary search
    /// PDB publics and data symbols, by address.
    pdb_points: SymbolCache,
    /// The import directory's IAT values, and a module's exports when its
    /// function map could not be built; by address.
    points: SymbolCache,
    pdb_info_cache: HashMap<u64, Option<PdbInfo>>, // base_address -> PdbInfo
    procedure_buckets: RangeBuckets,               // PDB procedure ranges
    forwarders: ForwarderCache,                    // Exports that live in another module
    /// Each analysed module's function map, by base.
    maps: HashMap<u64, ModuleMap>,
    /// Why a module's function map could not be built, by base.
    map_errors: HashMap<u64, String>,
    /// Why a module's `RSDS` record could not be read, by base: the debug
    /// directory's refusal, or its CodeView payload's (task R30.2).
    debug_refusals: HashMap<u64, PeDebugError>,
    /// Whether a PE32 module's map runs x86 discovery: `true` unless
    /// [`without_x86_discovery`](PeSymbolizer::without_x86_discovery) was
    /// asked (task X86-REVIEWFIX, adversarial review Medium 1).
    x86_discovery: bool,
}

type SymbolCache = HashMap<u64, SymbolInfo>;

/// `(module base, export name)` to the `"MODULE.Symbol"` string the export
/// table carries for a forwarded export.
///
/// Keyed by base as well as by name because two loaded modules may forward the
/// same name to different places, and a bare name would let the second parse
/// silently answer for the first.
type ForwarderCache = HashMap<(u64, String), String>;

impl Symbolizer for PeSymbolizer {
    fn resolve_address(
        &mut self,
        memory: &dyn MemoryTrait,
        address: u64,
    ) -> Option<ResolvedSymbol<'_>> {
        let module_idx = self.module_index(address);

        if let Some(idx) = module_idx
            && !self.module_ranges[idx].analyzed
        {
            let module = self.module_ranges[idx].clone();
            self.analyze_module(
                &module.name,
                module.path.as_deref(),
                module.base_address,
                memory,
            );
            self.module_ranges[idx].analyzed = true;
        }

        if let Some(resolved) = self.lookup(address, module_idx) {
            return Some(resolved);
        }

        // Fallback to module + offset if we found a module
        let module = &self.module_ranges[module_idx?];
        Some(ResolvedSymbol {
            symbol: &module.symbol,
            offset: address - module.base_address,
        })
    }
}

impl PeSymbolizer {
    /// Build a symbolizer over `process`'s module list.
    ///
    /// Only the module *ranges* are read here, sorted by start address; the
    /// per-module analysis is deferred until an address actually falls
    /// inside one, because a Windows process has well over a hundred
    /// modules and a trace usually touches two.
    ///
    /// Takes `process` by value: the module list is copied out and the process
    /// is not retained, so a symbolizer can outlive the loader it was built
    /// from.
    pub fn new<P: ProcessTrait>(process: P) -> Self {
        let mut module_ranges: Vec<ModuleRange> = process
            .list_modules()
            .into_iter()
            .map(|module| {
                let filename = module
                    .name
                    .rfind(['/', '\\'])
                    .map(|pos| &module.name[pos + 1..])
                    .unwrap_or(&module.name)
                    .to_string();

                ModuleRange {
                    start: module.base_address,
                    end: module.base_address.saturating_add(module.size),
                    name: filename.clone(),
                    base_address: module.base_address,
                    analyzed: false,
                    symbol: SymbolInfo::new(None, filename, SymbolSource::Module),
                    path: module.path.clone(),
                }
            })
            .collect();

        // Sort by start address for binary search
        module_ranges.sort_by_key(|range| range.start);

        Self {
            module_ranges,
            pdb_points: HashMap::new(),
            points: HashMap::new(),
            pdb_info_cache: HashMap::new(),
            procedure_buckets: RangeBuckets::default(),
            forwarders: HashMap::new(),
            maps: HashMap::new(),
            map_errors: HashMap::new(),
            debug_refusals: HashMap::new(),
            x86_discovery: true,
        }
    }

    /// Build each module's function map without x86 discovery
    /// ([`FunctionMapOptions::without_x86_discovery`]): a PE32 module's map
    /// is then the one that option builds, at FACTS 29's time and memory; a
    /// PE32+ module's is unchanged. Discovery is on by default, as in
    /// [`FunctionMap::of_with_type_recovery`]. It applies to every module:
    /// asked after a resolution, it forgets what was analysed, and the next
    /// resolution in each module analyses it again under the opt-out, so no
    /// map built with discovery is served (review D).
    #[must_use]
    pub fn without_x86_discovery(mut self) -> Self {
        if self.x86_discovery {
            self.x86_discovery = false;
            self.forget_analysis();
        }
        self
    }

    /// Back to the state [`new`](Self::new) left: every module unanalysed
    /// and nothing derived from one kept. Destructured, so a new field is
    /// placed here or argued.
    fn forget_analysis(&mut self) {
        let Self {
            module_ranges,
            pdb_points,
            points,
            pdb_info_cache,
            procedure_buckets,
            forwarders,
            maps,
            map_errors,
            debug_refusals,
            // The setting, not analysis.
            x86_discovery: _,
        } = self;
        for range in module_ranges.iter_mut() {
            range.analyzed = false;
        }
        pdb_points.clear();
        points.clear();
        pdb_info_cache.clear();
        *procedure_buckets = RangeBuckets::default();
        forwarders.clear();
        maps.clear();
        map_errors.clear();
        debug_refusals.clear();
    }

    /// Whether a PE32 module's map runs x86 discovery: `true` unless
    /// [`without_x86_discovery`](Self::without_x86_discovery) was asked.
    #[must_use]
    pub fn x86_discovery(&self) -> bool {
        self.x86_discovery
    }

    /// The index of the module whose range holds `address`.
    fn module_index(&self, address: u64) -> Option<usize> {
        self.module_ranges
            .binary_search_by(|range| {
                if address < range.start {
                    std::cmp::Ordering::Greater
                } else if address >= range.end {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .ok()
    }

    /// Where a forwarded export of the module based at `base_address` really
    /// lives, as the `"MODULE.Symbol"` string its export table carries — or
    /// `"MODULE.#ordinal"`, which the format also allows.
    ///
    /// A forwarded export has no code in its own module at all: its slot in
    /// `AddressOfFunctions` holds an RVA *inside the export directory*, and
    /// what is there is that string. Most of `kernel32`'s export table is this
    /// shape. Resolving it is the loader's job, and this is the only thing the
    /// export table can tell a caller that wants to do it.
    ///
    /// `None` for an export that is not forwarded, for a module that has not
    /// been analysed yet, and for a name the module does not export.
    /// Analysis is lazy — it happens on the first
    /// [`resolve_address`](Symbolizer::resolve_address) that lands in the
    /// module — so a caller that has not resolved anything yet gets `None`
    /// rather than an answer.
    pub fn forwarder(&self, base_address: u64, name: &str) -> Option<&str> {
        self.forwarders
            .get(&(base_address, name.to_string()))
            .map(String::as_str)
    }

    /// The function map of the module based at `base_address`, once an
    /// address in it has been resolved — `None` before that, and when the
    /// map could not be built ([`map_error`](Self::map_error) says why).
    pub fn function_map(&self, base_address: u64) -> Option<&FunctionMap> {
        self.maps.get(&base_address).map(|m| &m.map)
    }

    /// Why the module based at `base_address` has no function map: its
    /// pages could not be loaded as an image (headers the dump did not
    /// capture, a managed image, a relocation it cannot undo). `None` when
    /// it has one or has not been analysed.
    pub fn map_error(&self, base_address: u64) -> Option<&str> {
        self.map_errors.get(&base_address).map(String::as_str)
    }

    /// Why the module based at `base_address` has no [`PdbInfo`] although
    /// it may carry one (task R30.2): the debug directory's refusal (a
    /// directory-level [`PeDebugError`] — its headers, its size, its entry
    /// count, its range, an entry's own bytes), or, when the directory was
    /// read and no `CODEVIEW` entry decoded to an `RSDS` record, the
    /// refusal of the first `CODEVIEW` payload that could not be read
    /// ([`DebugPayload::NotRead`]). `None` when the module has a
    /// [`PdbInfo`], when it plainly carries no `RSDS` record, and when it
    /// has not been analysed. Until R30.2 such a refusal was read as "no
    /// PDB" and said nowhere.
    pub fn debug_directory_refusal(&self, base_address: u64) -> Option<&PeDebugError> {
        self.debug_refusals.get(&base_address)
    }

    /// Look `address` up in what has **already** been analyzed, without
    /// touching guest memory.
    ///
    /// The difference from
    /// [`resolve_address`](crate::symbolizer::Symbolizer::resolve_address) is
    /// that this cannot analyze a module on demand — it needs no `&mut self`
    /// and no memory to read — so it answers `None` for an address in a
    /// module nothing has visited yet. Use it when the caller only wants an
    /// answer that is free, and the trait method when the answer matters.
    ///
    /// The order is the module doc's: a PDB procedure, a PDB symbol at
    /// exactly this address, the module's function map (a PDB name at the
    /// function's start still wins over the map's), an import's IAT value.
    /// No module fallback: `None` when none of them claims the address.
    pub fn resolve_symbol_with_offset(&self, address: u64) -> Option<ResolvedSymbol<'_>> {
        self.lookup(address, self.module_index(address))
    }

    fn lookup(&self, address: u64, module_idx: Option<usize>) -> Option<ResolvedSymbol<'_>> {
        if let Some(symbol) = self.procedure_buckets.find_symbol_with_offset(address) {
            return Some(symbol);
        }
        if let Some(symbol) = self.pdb_points.get(&address) {
            return Some(ResolvedSymbol { symbol, offset: 0 });
        }
        if let Some(idx) = module_idx {
            let base = self.module_ranges[idx].base_address;
            if let Some(module) = self.maps.get(&base)
                && let Some(rva) = address
                    .checked_sub(base)
                    .and_then(|rva| u32::try_from(rva).ok())
                && let Some(hit) = module.map.lookup_indexed(rva)
            {
                // `start` names the symbol (a PDB public there still wins);
                // `from` is what the offset is measured from — the start,
                // or a chained fragment's own begin when the fragment lies
                // below its primary (fix round 1, I1: `address - start`
                // underflowed there). Both RVAs are below `SizeOfImage`,
                // and `rva` is `address - base`, so the adds and the
                // subtraction are checked rather than assumed.
                let (start, from, own) = match hit {
                    IndexedHit::Function { index, from } => (
                        module.map.functions()[index].start,
                        from,
                        &module.functions[index],
                    ),
                    IndexedHit::Data(index) => {
                        let start = module.map.data()[index].start;
                        (start, start, &module.data[index])
                    }
                };
                let named_at = base.checked_add(u64::from(start));
                let symbol = match module.chunks.get(&from) {
                    // A fragment below its primary: its own symbol, whose
                    // offset is from the fragment's begin.
                    Some(chunk) if from != start => chunk,
                    _ => named_at
                        .and_then(|va| self.pdb_points.get(&va))
                        .unwrap_or(own),
                };
                if let Some(offset) = rva.checked_sub(from) {
                    return Some(ResolvedSymbol {
                        symbol,
                        offset: u64::from(offset),
                    });
                }
            }
        }
        self.points
            .get(&address)
            .map(|symbol| ResolvedSymbol { symbol, offset: 0 })
    }

    /// The [`PdbInfo`] found in the module at `base_address`, if that module
    /// has been analyzed and carried an `RSDS` record.
    ///
    /// Two different `None`s, collapsed: the module has not been analyzed
    /// yet, and the module was analyzed and had no debug directory. The
    /// cache distinguishes them internally (`Option<Option<_>>`); callers so
    /// far have not needed to.
    pub fn get_pdb_info(&self, base_address: u64) -> Option<&PdbInfo> {
        self.pdb_info_cache.get(&base_address)?.as_ref()
    }

    /// Read everything the module at `base_address` says about itself —
    /// see the module doc. Nothing here fails the resolution: what cannot
    /// be read is left out (and, for the function map, said by
    /// [`map_error`](Self::map_error) or the map's own diagnostics).
    #[cfg_attr(not(feature = "pdb-symbols"), allow(unused_variables))]
    fn analyze_module(
        &mut self,
        module_name: &str,
        module_path: Option<&str>,
        base_address: u64,
        memory: &dyn MemoryTrait,
    ) {
        match PeImage::from_mapped_memory(memory, base_address) {
            Ok(image) => self.analyze_image(module_name, &image),
            Err(error) => {
                self.map_errors.insert(base_address, format!("{error:#}"));
                // The exports alone, through the same reader over memory.
                if let Ok(exports) = read_pe_exports_from_memory(memory, base_address) {
                    self.record_exports(module_name, base_address, &exports, true);
                }
            }
        }

        // The debug directory (data directory entry 6), through the public
        // reader (task R30.2): the first `RSDS` record is the PDB key. An
        // unrelated entry whose payload cannot be read (over the cap, a page
        // the dump did not capture) is that entry's `NotRead` and denies
        // nothing; a refusal that does deny the key is kept and named by
        // `debug_directory_refusal`, never read as "no PDB".
        let pdb_info = match read_pe_debug_directory_from_memory_typed(memory, base_address) {
            Ok(entries) => {
                let pdb_info = entries.iter().find_map(|entry| match &entry.payload {
                    DebugPayload::CodeView(info) => Some(info.clone()),
                    _ => None,
                });
                if pdb_info.is_none()
                    && let Some(refusal) =
                        entries
                            .into_iter()
                            .find_map(|entry| match (entry.kind, entry.payload) {
                                (
                                    crate::pe_debug::IMAGE_DEBUG_TYPE_CODEVIEW,
                                    DebugPayload::NotRead { refusal, .. },
                                ) => Some(refusal),
                                _ => None,
                            })
                {
                    self.debug_refusals.insert(base_address, refusal);
                }
                pdb_info
            }
            Err(refusal) => {
                self.debug_refusals.insert(base_address, refusal);
                None
            }
        };

        // Without the `pdb-symbols` feature this module still resolves from
        // its own tables; what is lost is reading a `.pdb` beside the binary.
        // The debug directory is still parsed either way, so `PdbInfo` — the
        // GUID, age and filename a caller needs to *fetch* a PDB — is
        // available regardless, and only the reading of one is gated.
        #[cfg(feature = "pdb-symbols")]
        if let Some(ref pdb_info) = pdb_info {
            let _ = load_pdb_symbols(
                &mut self.pdb_points,
                &mut self.procedure_buckets,
                module_name,
                module_path,
                pdb_info,
                base_address,
            );
        }

        self.pdb_info_cache.insert(base_address, pdb_info);
        self.name_chunks_below(base_address);
    }

    /// The symbols of the chained fragments placed below their primary in
    /// the module at `base` — after the PDB, so a PDB name at the primary's
    /// start is the one the chunk carries.
    fn name_chunks_below(&mut self, base: u64) {
        let Some(module) = self.maps.get(&base) else {
            return;
        };
        let mut chunks = HashMap::new();
        for (index, function) in module.map.functions().iter().enumerate() {
            for fragment in function
                .fragments
                .iter()
                .filter(|f| f.start < function.start)
            {
                let primary = base
                    .checked_add(u64::from(function.start))
                    .and_then(|va| self.pdb_points.get(&va))
                    .unwrap_or(&module.functions[index]);
                let chunk_va = base.saturating_add(u64::from(fragment.start));
                let name = primary
                    .name
                    .as_ref()
                    .map(|name| format!("{name}$chunk_{chunk_va:X}"));
                chunks.insert(
                    fragment.start,
                    SymbolInfo::new(name, primary.module.clone(), primary.source),
                );
            }
            // Task PAD fix round 1, I2: the filler a moved start stepped
            // over is inside the extent but is not the entry. Measured from
            // the extent's begin under its own name, as a chunk below the
            // start is, so `name + offset` is the padding's address and
            // never the function's first instruction.
            if let Some(extent) = function
                .extent
                .as_ref()
                .filter(|extent| extent.start < function.start)
            {
                let primary = base
                    .checked_add(u64::from(function.start))
                    .and_then(|va| self.pdb_points.get(&va))
                    .unwrap_or(&module.functions[index]);
                let filler_va = base.saturating_add(u64::from(extent.start));
                let name = primary
                    .name
                    .as_ref()
                    .map(|name| format!("{name}$filler_{filler_va:X}"));
                chunks.insert(
                    extent.start,
                    SymbolInfo::new(name, primary.module.clone(), primary.source),
                );
            }
        }
        if let Some(module) = self.maps.get_mut(&base) {
            module.chunks = chunks;
        }
    }

    /// The function map, the forwarders and the IAT values of `image`.
    fn analyze_image(&mut self, module_name: &str, image: &PeImage) {
        let base = image.base();
        let map = if self.x86_discovery {
            FunctionMap::of_with_type_recovery(image)
        } else {
            crate::cancel::uncancelled(FunctionMap::of_with_type_recovery_with(
                image,
                &FunctionMapOptions::new().without_x86_discovery(),
            ))
        };
        let functions = map
            .functions()
            .iter()
            .map(|function| {
                let mut names = function.names_at(base).into_iter();
                SymbolInfo::new(
                    names.next(),
                    module_name.to_string(),
                    SymbolSource::Image(function.source),
                )
                .with_aliases(names.collect())
            })
            .collect();
        let data = map
            .data()
            .iter()
            .map(|symbol| {
                SymbolInfo::new(
                    Some(symbol.name.clone()),
                    module_name.to_string(),
                    SymbolSource::Image(symbol.source),
                )
            })
            .collect();
        self.maps.insert(
            base,
            ModuleMap {
                map,
                functions,
                data,
                chunks: HashMap::new(),
            },
        );

        // Forwarders, through the one export reader (the map read the
        // addresses; a refusal is in its diagnostics).
        if let Ok(exports) = read_pe_exports(image) {
            self.record_exports(module_name, base, &exports, false);
        }

        // Each IAT slot's value — an address in another module — named by
        // the import, through the one import reader. An image read back from
        // memory is read as memory, so a descriptor whose names the loader
        // overwrote is left out here; the module's map (`function_map`,
        // built above through `read_pe_imports_with_diagnostics`) carries
        // the `PE0120` entry that says which (R2 fix round 1).
        if let Ok(imports) = read_pe_imports(image) {
            let width = if image.is_64_bit() { 8 } else { 4 };
            for import in imports {
                let at = import.iat_rva as usize;
                let mut word = [0u8; 8];
                if !image.image().copy_into(at, &mut word[..width]) {
                    continue;
                }
                let value = u64::from_le_bytes(word);
                if value == 0 {
                    continue;
                }
                let name = import_spelling(&import.library, &import.name);
                self.points.insert(
                    value,
                    SymbolInfo::new(
                        Some(name),
                        import.library.clone(),
                        SymbolSource::Image(NameSource::ImportDirectory),
                    ),
                );
            }
        }
    }

    /// Record `exports`' forwarders — and, when `as_points`, every export
    /// that names an address, as a point symbol (the fallback when the
    /// module has no function map).
    fn record_exports(
        &mut self,
        module_name: &str,
        base: u64,
        exports: &[PeExport],
        as_points: bool,
    ) {
        for export in exports {
            // Every name of the slot is a key, the aliases too (task R25.3):
            // a forwarder looked up by any of them answers its target.
            let keys: Vec<String> = if export.name.is_some() {
                export.names().map(str::to_string).collect()
            } else {
                vec![format!("#{}", export.ordinal)]
            };
            let forward = match &export.target {
                PeExportTarget::ForwardByName { library, name } => {
                    Some(format!("{library}.{name}"))
                }
                PeExportTarget::ForwardByOrdinal { library, ordinal } => {
                    Some(format!("{library}.#{ordinal}"))
                }
                PeExportTarget::Address { .. } => None,
            };
            if let Some(forward) = forward {
                for key in keys {
                    self.forwarders
                        .entry((base, key))
                        .or_insert_with(|| forward.clone());
                }
            }
            // A point is named by the primary name: an address has one name
            // here, and the aliases stay reachable by name above.
            if let PeExportTarget::Address { rva } = &export.target
                && as_points
                && *rva != 0
            {
                let name = export
                    .name
                    .clone()
                    .unwrap_or_else(|| format!("#{}", export.ordinal));
                self.points
                    .entry(base.saturating_add(u64::from(*rva)))
                    .or_insert_with(|| {
                        SymbolInfo::new(
                            Some(name),
                            module_name.to_string(),
                            SymbolSource::Image(NameSource::ExportTable),
                        )
                    });
            }
        }
    }
}

// Validate the same open handle that supplies the symbols. A stale or
// unreadable build-machine path must not shadow a matching adjacent PDB.
#[cfg(feature = "pdb-symbols")]
fn open_matching_pdb(path: &Path, expected: &PdbInfo) -> Option<pdb::PDB<'static, std::fs::File>> {
    if !path.is_file() {
        return None;
    }
    let file = std::fs::File::open(path).ok()?;
    let mut pdb = pdb::PDB::open(file).ok()?;
    let info = pdb.pdb_information().ok()?;
    let guid = info.guid.to_bytes_le();
    let information_age = info.age;
    let linker_age = pdb.debug_information().ok()?.age();
    expected
        .matches_pdb_identity(guid, information_age, linker_age)
        .then_some(pdb)
}

/// Where the PDB may be: the RSDS path as written; its file name beside the
/// module (an RSDS record that carries a bare name — rustc's, so every `cargo
/// test` binary's — resolves there; wave 6 task 6); the file name in the
/// current directory.
///
/// Both paths were written by whoever made the file. One that could leave this
/// machine (a network share, a device) is not a candidate.
#[cfg(feature = "pdb-symbols")]
fn pdb_candidates(rsds: &str, module_path: Option<&str>) -> Result<Vec<PathBuf>> {
    let file_name = Path::new(rsds)
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| usable_file_name(name))
        .ok_or_else(|| anyhow!("Invalid PDB filename"))?;
    let mut candidates = Vec::new();
    candidates.extend(openable_recorded_path(rsds).map(PathBuf::from));
    if let Some(Ok(module)) = module_path.map(openable_recorded_path)
        && let Some(directory) = Path::new(&module).parent()
    {
        candidates.push(directory.join(file_name));
    }
    candidates.push(Path::new(".").join(file_name));
    Ok(candidates)
}

#[cfg(all(test, windows, feature = "pdb-symbols"))]
#[test]
fn a_pdb_path_that_leaves_this_machine_is_not_a_candidate() {
    let local = PathBuf::from(r".\x.pdb");
    for hostile in [
        r"\\attacker\share\x.pdb",
        "//attacker/share/x.pdb",
        "//?/C:/../UNC/attacker/share/x.pdb",
        r"\\.\pipe\x.pdb",
    ] {
        let beside = hostile.replace("x.pdb", "x.dll");
        assert_eq!(
            pdb_candidates(hostile, Some(&beside)).unwrap(),
            std::slice::from_ref(&local),
            "{hostile}"
        );
    }
    assert_eq!(
        pdb_candidates(r"D:\build\x.pdb", Some(r"C:\app\x.dll")).unwrap(),
        [
            PathBuf::from(r"D:\build\x.pdb"),
            PathBuf::from(r"C:\app\x.pdb"),
            local.clone()
        ]
    );
    assert_eq!(pdb_candidates("x.pdb", None).unwrap(), [local]);
    assert!(pdb_candidates("x.pdb:stream", None).is_err());
}

#[cfg(feature = "pdb-symbols")]
fn load_pdb_symbols(
    cache: &mut SymbolCache,
    procedure_buckets: &mut RangeBuckets,
    module_name: &str,
    module_path: Option<&str>,
    expected: &PdbInfo,
    base_address: u64,
) -> Result<()> {
    let Some(mut pdb) = pdb_candidates(&expected.filename, module_path)?
        .into_iter()
        .find_map(|path| open_matching_pdb(&path, expected))
    else {
        return Ok(());
    };

    // Get address map for RVA translation
    let address_map = pdb.address_map()?;

    // Load global symbols
    if let Ok(symbol_table) = pdb.global_symbols() {
        load_symbols_from_iter(
            cache,
            procedure_buckets,
            module_name,
            symbol_table.iter(),
            base_address,
            &address_map,
        )?;
    }

    // Load module-specific symbols
    if let Ok(dbi) = pdb.debug_information()
        && let Ok(mut modules) = dbi.modules()
    {
        while let Some(module) = modules.next()? {
            if let Some(info) = pdb.module_info(&module)?
                && let Ok(symbols) = info.symbols()
            {
                load_symbols_from_iter(
                    cache,
                    procedure_buckets,
                    module_name,
                    symbols,
                    base_address,
                    &address_map,
                )?;
            }
        }
    }

    Ok(())
}

#[cfg(feature = "pdb-symbols")]
fn load_symbols_from_iter(
    cache: &mut SymbolCache,
    procedure_buckets: &mut RangeBuckets,
    module_name: &str,
    mut symbols: pdb::SymbolIter<'_>,
    base_address: u64,
    address_map: &pdb::AddressMap,
) -> Result<()> {
    let pdb_symbol = |name: &pdb::RawString<'_>| {
        SymbolInfo::new(
            Some(name.to_string().into_owned()),
            module_name.to_string(),
            SymbolSource::Pdb,
        )
    };
    while let Some(symbol) = symbols.next()? {
        if let Ok(symbol_data) = symbol.parse() {
            match symbol_data {
                pdb::SymbolData::Public(data) => {
                    if let Some(rva) = data.offset.to_rva(address_map) {
                        let address = base_address.saturating_add(u64::from(rva.0));
                        cache.insert(address, pdb_symbol(&data.name));
                    }
                }
                pdb::SymbolData::Procedure(data) => {
                    if let Some(rva) = data.offset.to_rva(address_map) {
                        let start_address = base_address.saturating_add(u64::from(rva.0));
                        let end_address = start_address.saturating_add(u64::from(data.len));

                        // Add to range buckets for fast interval lookup
                        procedure_buckets.add_range(SymbolRange {
                            start: start_address,
                            end: end_address,
                            symbol: pdb_symbol(&data.name),
                        });
                    }
                }
                pdb::SymbolData::Data(data) => {
                    if let Some(rva) = data.offset.to_rva(address_map) {
                        let address = base_address.saturating_add(u64::from(rva.0));
                        cache.insert(address, pdb_symbol(&data.name));
                    }
                }
                _ => {} // Ignore other symbol types for now
            }
        }
    }
    Ok(())
}

// Here rather than in `rtti`, which sits below the symbolizer (task
// ARCH-AUDIT-1).
impl crate::rtti::SymbolLookup for PeSymbolizer {
    /// A name the symbolizer *read* at exactly `va` — a PDB's, an export's,
    /// an import's. A name the function map assembled (`sub_<VA>`, the entry
    /// point's, a TLS callback's, a vtable slot's `Class::vftable[n]`) is
    /// not a symbol and is not handed to type recovery, which would
    /// otherwise name a vtable after the name it gave (wave 6 task 11).
    fn symbol_at(&self, va: u64) -> Option<String> {
        use crate::function_map::NameSource;
        use crate::symbolizer::SymbolSource;
        let hit = self.resolve_symbol_with_offset(va)?;
        if hit.offset != 0 {
            return None;
        }
        match hit.symbol.source {
            SymbolSource::Pdb
            | SymbolSource::Image(NameSource::ExportTable | NameSource::ImportDirectory) => {
                hit.symbol.name.clone()
            }
            _ => None,
        }
    }
}
