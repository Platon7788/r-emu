//! Turning a guest address into `module!function+0x…`.
//!
//! [`PeSymbolizer`] resolves lazily: it takes the module ranges up front and
//! analyzes a module's symbols only when an address lands inside it, because a
//! Windows process has hundreds of modules and a trace touches a handful.
//!
//! Two kinds of symbol, and the difference decides what an answer means.
//! Exports and imports are **point** symbols — an address and a name — so an
//! address a few instructions into a function matches none of them. Function
//! *extents* come only from a PDB, which is why
//! [`ResolvedSymbol::offset`](crate::symbolizer::ResolvedSymbol) is measured
//! from the module base rather than from a function whenever no name was
//! found. Built without the `pdb-symbols` feature the range side stays empty
//! and every answer is module+offset; `RangeBuckets::add_range` below carries
//! the argument for why that is a fact about PDBs rather than an accident of
//! the feature split.

use std::collections::HashMap;
#[cfg(feature = "pdb-symbols")]
use std::path::Path;

use crate::pe_debug::read_codeview_from_memory;
use crate::pe_image::{MappedHeaders, directory_slot, mapped_headers};
use crate::process_trait::ProcessTrait;
use crate::symbolizer::{ResolvedSymbol, SymbolInfo, Symbolizer};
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
    /// Only the PDB path adds ranges, which is a fact about what this
    /// symbolizer can do without a `.pdb` rather than an accident of the
    /// feature split: exports and imports are *point* symbols, and a procedure's
    /// extent — where a function ends — is something only the PDB carries.
    /// Built without `pdb-symbols`, `find_symbol_with_offset` therefore finds
    /// nothing and `resolve_address` falls back to module+offset.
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

/// A symbolizer that resolves symbols from PE files loaded in a minidump
pub struct PeSymbolizer {
    module_ranges: Vec<ModuleRange>, // sorted by start address for binary search
    symbol_cache: SymbolCache,       // Point symbols (exports, imports, data)
    pdb_info_cache: HashMap<u64, Option<PdbInfo>>, // base_address -> PdbInfo
    procedure_buckets: RangeBuckets, // Function/procedure ranges
    forwarders: ForwarderCache,      // Exports that live in another module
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
        // Use binary search to find the module containing this address
        let module_idx = self.module_ranges.binary_search_by(|range| {
            if address < range.start {
                std::cmp::Ordering::Greater
            } else if address >= range.end {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        });

        if let Ok(idx) = module_idx {
            let module = &mut self.module_ranges[idx];

            if !module.analyzed {
                let _res = analyze_module(
                    &mut self.symbol_cache,
                    &mut self.pdb_info_cache,
                    &mut self.procedure_buckets,
                    &mut self.forwarders,
                    &module.name,
                    module.path.as_deref(),
                    module.base_address,
                    memory,
                );
            }
            module.analyzed = true;
        }

        // Try to resolve with exact symbol first
        if let Some(resolved) = self.resolve_symbol_with_offset(address) {
            return Some(resolved);
        }

        // Fallback to module + offset if we found a module
        if let Ok(idx) = module_idx {
            let module = &self.module_ranges[idx];
            let offset = address - module.base_address;

            return Some(ResolvedSymbol {
                symbol: &module.symbol,
                offset,
            });
        }

        None
    }
}

fn read_cstring(memory: &dyn MemoryTrait, mut address: u64) -> Result<String> {
    let mut result = Vec::new();
    loop {
        let mut byte = 0;
        memory.read(address, std::slice::from_mut(&mut byte))?;
        if byte == 0 {
            break;
        }
        result.push(byte);
        address += 1;
        if result.len() > 1024 {
            return Err(anyhow!("String too long"));
        }
    }
    Ok(String::from_utf8_lossy(&result).to_string())
}

impl PeSymbolizer {
    /// Build a symbolizer over `process`'s module list.
    ///
    /// Only the module *ranges* are read here, sorted by start address; the
    /// per-module export and PDB analysis is deferred until an address
    /// actually falls inside one, because a Windows process has well over a
    /// hundred modules and a trace usually touches two.
    ///
    /// Takes `process` by value: the module list is copied out and the process
    /// is not retained, so a symbolizer can outlive the loader it was built
    /// from.
    pub fn new<P: ProcessTrait>(process: P) -> Self {
        // Pre-populate module ranges cache sorted by start address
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
                    end: module.base_address + module.size,
                    name: filename.clone(),
                    base_address: module.base_address,
                    analyzed: false,
                    symbol: SymbolInfo {
                        name: None,
                        module: filename,
                    },
                    path: module.path.clone(),
                }
            })
            .collect();

        // Sort by start address for binary search
        module_ranges.sort_by_key(|range| range.start);

        Self {
            module_ranges,
            symbol_cache: HashMap::new(),
            pdb_info_cache: HashMap::new(),
            procedure_buckets: RangeBuckets::default(),
            forwarders: HashMap::new(),
        }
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

    /// Look `address` up in what has **already** been analyzed, without
    /// touching guest memory.
    ///
    /// The difference from
    /// [`resolve_address`](crate::symbolizer::Symbolizer::resolve_address) is
    /// that this cannot analyze a module on demand — it needs no `&mut self`
    /// and no memory to read exports from — so it answers `None` for an
    /// address in a module nothing has visited yet. Use it when the caller
    /// only wants an answer that is free, and the trait method when the
    /// answer matters.
    ///
    /// Range symbols are tried before point symbols, so a hit inside a
    /// PDB-known function beats an export that happens to start elsewhere.
    pub fn resolve_symbol_with_offset(&self, address: u64) -> Option<ResolvedSymbol<'_>> {
        if let Some(symbol) = self.procedure_buckets.find_symbol_with_offset(address) {
            Some(symbol)
        } else {
            self.symbol_cache
                .get(&address)
                .map(|symbol| ResolvedSymbol { symbol, offset: 0 })
        }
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
}

#[allow(clippy::too_many_arguments)]
/// `procedure_buckets` is written only by the PDB path, so without
/// `pdb-symbols` it is threaded through and never filled. The parameter stays
/// in the signature rather than being gated away, because the caller holds one
/// either way and a feature that changes a function's arity makes every call
/// site carry the split too.
#[cfg_attr(not(feature = "pdb-symbols"), allow(unused_variables))]
fn analyze_module(
    cache: &mut SymbolCache,
    pdb_cache: &mut HashMap<u64, Option<PdbInfo>>,
    procedure_buckets: &mut RangeBuckets,
    forwarders: &mut ForwarderCache,
    module_name: &str,
    module_path: Option<&str>,
    base_address: u64,
    memory: &dyn MemoryTrait,
) -> Result<()> {
    // The headers: the crate's one PE header walk over guest memory
    // (`pe_image::mapped_headers`, hardening wave 5 task 7 — this used to be
    // a third copy of it). This symbolizer reads 64-bit images only: its
    // import walk reads 8-byte thunks.
    let headers = mapped_headers(memory, base_address)?;
    if !headers.is_64_bit {
        return Err(anyhow!("Not PE_64BIT"));
    }

    // Parse import table
    if let Some((import_dir, _)) = get_data_directory(memory, base_address, &headers, 1)? {
        parse_import_table(
            cache,
            memory,
            base_address + import_dir as u64,
            base_address,
        )?;
    }

    // Parse export table
    if let Some((export_dir, export_size)) = get_data_directory(memory, base_address, &headers, 0)?
    {
        parse_export_table(
            cache,
            forwarders,
            memory,
            export_dir,
            export_size,
            base_address,
            module_name,
        )?;
    }

    // The debug directory (data directory entry 6), through the one reader
    // the crate has for it, asked for CodeView only: the first `RSDS` record
    // is the PDB key, and an unrelated entry the public reader would refuse
    // the directory over (a payload over the cap, a page the dump did not
    // capture) is never read here.
    let pdb_info = read_codeview_from_memory(memory, base_address)?;

    // Attempt to load symbols from PDB file if available.
    //
    // Without the `pdb-symbols` feature this module still resolves exports and
    // imports; what is lost is reading a `.pdb` beside the binary. The debug
    // directory is still parsed either way, so `PdbInfo` — the GUID, age and
    // filename a caller needs to *fetch* a PDB — is available regardless, and
    // only the reading of one is gated.
    #[cfg(feature = "pdb-symbols")]
    if let Some(ref pdb_info) = pdb_info {
        let _ = load_pdb_symbols(
            cache,
            procedure_buckets,
            module_name,
            module_path,
            &pdb_info.filename,
            base_address,
        );
    }

    pdb_cache.insert(base_address, pdb_info);

    Ok(())
}

/// Data directory `index` as `(virtual_address, size)`, or `None` when the
/// image has no such directory — a slot the header does not declare, or one
/// with a zero half.
///
/// The size is returned as well as the address because the export directory's
/// *extent* is load-bearing: an `AddressOfFunctions` entry pointing inside
/// `[virtual_address, virtual_address + size)` is a forwarder string rather
/// than code, and that range is the only way to tell. This used to discard the
/// size, which is why every forwarded export was recorded as a function at the
/// address of its own name string — see
/// `rdex/tests/pe_symbolizer_host_oracle.rs`.
fn get_data_directory(
    memory: &dyn MemoryTrait,
    base_address: u64,
    headers: &MappedHeaders,
    index: usize,
) -> Result<Option<(u32, u32)>> {
    Ok(directory_slot(memory, base_address, headers, index)?
        .filter(|&(virtual_address, size)| virtual_address != 0 && size != 0))
}

fn parse_import_table(
    cache: &mut SymbolCache,
    memory: &dyn MemoryTrait,
    import_table_address: u64,
    base_address: u64,
) -> Result<()> {
    let mut offset = 0;
    loop {
        let descriptor_address = import_table_address + offset;

        let import_lookup_table = memory.read_u32(descriptor_address)?;
        let time_date_stamp = memory.read_u32(descriptor_address + 4)?;
        let forwarder_chain = memory.read_u32(descriptor_address + 8)?;
        let name_rva = memory.read_u32(descriptor_address + 12)?;
        let import_address_table = memory.read_u32(descriptor_address + 16)?;

        if import_lookup_table == 0
            && time_date_stamp == 0
            && forwarder_chain == 0
            && name_rva == 0
            && import_address_table == 0
        {
            break;
        }

        if name_rva != 0 {
            let dll_name = read_cstring(memory, base_address + name_rva as u64)?;

            let lookup_table_address = base_address + import_lookup_table as u64;
            let iat_address = base_address + import_address_table as u64;

            parse_import_address_table(
                cache,
                memory,
                lookup_table_address,
                iat_address,
                base_address,
                &dll_name,
            )?;
        }

        offset += 20;
    }
    Ok(())
}

fn parse_import_address_table(
    cache: &mut SymbolCache,
    memory: &dyn MemoryTrait,
    lookup_table_address: u64,
    iat_address: u64,
    base_address: u64,
    dll_name: &str,
) -> Result<()> {
    let mut offset = 0;
    loop {
        let lookup_entry = memory.read_u64(lookup_table_address + offset)?;
        if lookup_entry == 0 {
            break;
        }

        let symbol_name = if (lookup_entry & 0x8000000000000000) != 0 {
            let ordinal = lookup_entry & 0xFFFF;
            format!("#{}", ordinal)
        } else {
            let name_table_rva = lookup_entry & 0x7FFFFFFF;
            let hint_name_address = base_address + name_table_rva;
            read_cstring(memory, hint_name_address + 2)?
        };

        let iat_entry_address = iat_address + offset;
        let function_address = memory.read_u64(iat_entry_address)?;
        let symbol = SymbolInfo {
            name: Some(symbol_name),
            module: dll_name.to_string(),
        };
        cache.insert(function_address, symbol);

        offset += 8;
    }
    Ok(())
}

/// Read the export directory into `cache` (address to name) and `forwarders`
/// (name to `"MODULE.Symbol"`).
///
/// # The three parallel arrays
///
/// `AddressOfNames` is sorted by string and `AddressOfNameOrdinals` runs
/// parallel to it, holding the index into `AddressOfFunctions` for each name.
/// `AddressOfFunctions` is indexed by *ordinal minus `Base`*, never by name
/// position. Indexing it by name position is right for entry zero and wrong
/// afterwards, which is exactly the mistake a one-export fixture cannot see;
/// `rdex/tests/pe_symbolizer_host_oracle.rs` compares thousands of real
/// exports against this host's own `GetProcAddress` instead.
///
/// # Forwarders
///
/// A function RVA inside the export directory itself is not code. It is the
/// string `"NTDLL.RtlAllocateHeap"`, and the loader resolves the export in
/// that other module. Most of `kernel32`'s export table is this shape. Such an
/// entry is recorded in `forwarders` and **not** in `cache`: putting it in
/// `cache` would name a run of ASCII as a function, which is wrong in the way
/// that looks right — the name is real, the address is real, and nothing ever
/// executes there.
fn parse_export_table(
    cache: &mut SymbolCache,
    forwarders: &mut ForwarderCache,
    memory: &dyn MemoryTrait,
    export_directory_rva: u32,
    export_directory_size: u32,
    base_address: u64,
    module_name: &str,
) -> Result<()> {
    let export_table_address = base_address + export_directory_rva as u64;
    let forwarded =
        export_directory_rva as u64..export_directory_rva as u64 + export_directory_size as u64;

    let base_ordinal = memory.read_u32(export_table_address + 16)?;
    let number_of_functions = memory.read_u32(export_table_address + 20)?;
    let number_of_names = memory.read_u32(export_table_address + 24)?;
    let address_of_functions_rva = memory.read_u32(export_table_address + 28)?;
    let address_of_names_rva = memory.read_u32(export_table_address + 32)?;
    let address_of_name_ordinals_rva = memory.read_u32(export_table_address + 36)?;

    let functions_table = base_address + address_of_functions_rva as u64;
    let names_table = base_address + address_of_names_rva as u64;
    let ordinals_table = base_address + address_of_name_ordinals_rva as u64;

    for i in 0..number_of_names {
        let name_rva_address = names_table + (i * 4) as u64;
        let name_rva = memory.read_u32(name_rva_address)?;
        let function_name = read_cstring(memory, base_address + name_rva as u64)?;

        let ordinal_address = ordinals_table + (i * 2) as u64;
        let ordinal_index = memory.read_u16(ordinal_address)? as u32;

        if ordinal_index < number_of_functions {
            let function_address_rva_address = functions_table + (ordinal_index * 4) as u64;
            let function_rva = memory.read_u32(function_address_rva_address)?;

            if function_rva != 0 {
                let function_address = base_address + function_rva as u64;

                if forwarded.contains(&(function_rva as u64)) {
                    forwarders.insert(
                        (base_address, function_name),
                        read_cstring(memory, function_address)?,
                    );
                } else {
                    cache.insert(
                        function_address,
                        SymbolInfo {
                            name: Some(function_name),
                            module: module_name.to_string(),
                        },
                    );
                }
            }
        }
    }

    for ordinal_index in 0..number_of_functions {
        let function_address_rva_address = functions_table + (ordinal_index * 4) as u64;
        let function_rva = memory.read_u32(function_address_rva_address)?;

        if function_rva != 0 {
            let function_address = base_address + function_rva as u64;
            let ordinal = base_ordinal + ordinal_index;

            if forwarded.contains(&(function_rva as u64)) {
                // A forwarded export that also has a name is already recorded
                // under it; this records the one that has only an ordinal, so
                // `#123` is still resolvable to the module it really lives in.
                forwarders
                    .entry((base_address, format!("#{}", ordinal)))
                    .or_insert(read_cstring(memory, function_address)?);
                continue;
            }

            cache.entry(function_address).or_insert_with(|| SymbolInfo {
                name: Some(format!("#{}", ordinal)),
                module: module_name.to_string(),
            });
        }
    }

    Ok(())
}

#[cfg(feature = "pdb-symbols")]
fn load_pdb_symbols(
    cache: &mut SymbolCache,
    procedure_buckets: &mut RangeBuckets,
    module_name: &str,
    module_path: Option<&str>,
    pdb_filename: &str,
    base_address: u64,
) -> Result<()> {
    // Where the PDB may be: the RSDS path as written; its file name beside
    // the module (an RSDS record that carries a bare name — rustc's, so
    // every `cargo test` binary's — resolves there; wave 6 task 6); the
    // file name in the current directory.
    let rsds = Path::new(pdb_filename);
    let file_name = rsds
        .file_name()
        .ok_or_else(|| anyhow!("Invalid PDB filename"))?;
    let mut candidates = vec![rsds.to_path_buf()];
    if let Some(directory) = module_path.and_then(|p| Path::new(p).parent()) {
        candidates.push(directory.join(file_name));
    }
    candidates.push(Path::new(".").join(file_name));
    let Some(pdb_path) = candidates.into_iter().find(|p| p.is_file()) else {
        return Ok(());
    };

    let file = std::fs::File::open(&pdb_path)?;
    let mut pdb = pdb::PDB::open(file)?;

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
    while let Some(symbol) = symbols.next()? {
        if let Ok(symbol_data) = symbol.parse() {
            match symbol_data {
                pdb::SymbolData::Public(data) => {
                    if let Some(rva) = data.offset.to_rva(address_map) {
                        let address = base_address + rva.0 as u64;
                        let symbol_info = SymbolInfo {
                            name: Some(data.name.to_string().into_owned()),
                            module: module_name.to_string(),
                        };
                        cache.insert(address, symbol_info);
                    }
                }
                pdb::SymbolData::Procedure(data) => {
                    if let Some(rva) = data.offset.to_rva(address_map) {
                        let start_address = base_address + rva.0 as u64;
                        let end_address = start_address + data.len as u64;
                        let symbol_info = SymbolInfo {
                            name: Some(data.name.to_string().into_owned()),
                            module: module_name.to_string(),
                        };

                        // Add to range buckets for fast interval lookup
                        let symbol_range = SymbolRange {
                            start: start_address,
                            end: end_address,
                            symbol: symbol_info,
                        };
                        procedure_buckets.add_range(symbol_range);
                    }
                }
                pdb::SymbolData::Data(data) => {
                    if let Some(rva) = data.offset.to_rva(address_map) {
                        let address = base_address + rva.0 as u64;
                        let symbol_info = SymbolInfo {
                            name: Some(data.name.to_string().into_owned()),
                            module: module_name.to_string(),
                        };
                        cache.insert(address, symbol_info);
                    }
                }
                _ => {} // Ignore other symbol types for now
            }
        }
    }
    Ok(())
}
