//! The symbol map without a PDB (wave 6 task 11): fixtures.

mod pe_fixture;

use pe_fixture::*;
use rdex::pe_symbolizer::PeSymbolizer;
use rdex::process_trait::VmMemory;
use rdex::symbolizer::Symbolizer;
use rdex::{ModuleInfo, PeImage, ProcessArchitecture, ProcessTrait};
use remu64::memory::OwnedMemory;

// ===========================================================================
// A process of one module, mapped by this crate's own loader
// ===========================================================================

/// A process holding exactly the one image [`symbolize`] maps.
struct OneModule {
    base: u64,
    size: u64,
    is_64_bit: bool,
}

impl ProcessTrait for OneModule {
    fn get_module_by_name(&self, _name: &str) -> Option<ModuleInfo> {
        None
    }
    fn get_module_base_address(&self, _name: &str) -> Option<u64> {
        None
    }
    fn list_modules(&self) -> Vec<ModuleInfo> {
        vec![ModuleInfo {
            name: "fixture.dll".to_string(),
            base_address: self.base,
            size: self.size,
            path: None,
        }]
    }
    fn find_module_for_address(&self, _address: u64) -> Option<rdex::ModuleHit> {
        None
    }
    fn create_memory(&self) -> anyhow::Result<VmMemory> {
        Ok(std::sync::Arc::new(OwnedMemory::new()))
    }
    fn get_teb_address(&self) -> anyhow::Result<u64> {
        Ok(0)
    }
    fn get_architecture(&self) -> ProcessArchitecture {
        if self.is_64_bit {
            ProcessArchitecture::X64
        } else {
            ProcessArchitecture::X86
        }
    }
}

/// `file` loaded by `PeImage`, mapped into guest memory at its base, and a
/// symbolizer over the one-module process that holds it.
fn symbolize(file: &[u8]) -> (OwnedMemory, PeSymbolizer, u64) {
    let image = PeImage::load(file).expect("the fixture loads");
    let mut memory = OwnedMemory::new();
    image.map_into(&mut memory).expect("the fixture maps");
    let symbolizer = PeSymbolizer::new(OneModule {
        base: image.base(),
        size: image.size_of_image(),
        is_64_bit: image.is_64_bit(),
    });
    (memory, symbolizer, image.base())
}

/// What the symbolizer names at `address`, if anything.
fn name_at(symbolizer: &mut PeSymbolizer, memory: &OwnedMemory, address: u64) -> Option<String> {
    symbolizer
        .resolve_address(memory, address)
        .and_then(|resolved| resolved.symbol.name.clone())
}

/// A `.text` of `ret`s, so any RVA in it is code.
fn text() -> Section {
    Section::text(vec![0xC3; 0x100])
}

// ===========================================================================
// GW-1 / PS-1: the symbolizer reads exports and imports through the bounded
// readers (`pe_exports`, `pe_imports`) — one reader, one set of refusals
// ===========================================================================

/// PS-1: `Base = 0xFFFFFFFF` with two functions. The symbolizer's own
/// export walk added `Base + index` in `u32`: a debug build panicked on the
/// second function (`attempt to add with overflow`) and a release build
/// recorded it as `#0`, an ordinal `GetProcAddress` never answers on this
/// host (0, 1 and 0xFFFF all NULL — grok-t9-facts §3). `pe_exports`
/// refuses such a directory by name; the symbolizer now reads through it.
#[test]
fn a_wrapped_ordinal_base_is_never_recorded_as_an_ordinal() {
    let (data, directory) = raw_export_section(RDATA_RVA, 0xFFFF_FFFF, &[0x1000, 0x1010], 0, "");
    let file = Fixture::x64()
        .section(text())
        .section(Section::rdata(data))
        .directory(DIRECTORY_EXPORT, directory.0, directory.1)
        .build();
    let (memory, mut symbolizer, base) = symbolize(&file);
    for rva in [0x1000u64, 0x1010] {
        let name = name_at(&mut symbolizer, &memory, base + rva);
        assert!(
            !name.as_deref().is_some_and(|n| n.starts_with('#')),
            "RVA {rva:#x} was named {name:?}: an ordinal from a Base the loader cannot look up (Base 0xFFFFFFFF + index wraps in u32)"
        );
    }
}

/// GW-1: a name table one entry past `MAX_EXPORT_ENTRIES`. The symbolizer's
/// own walk read all 1,000,001 names and answered; `pe_exports` refuses the
/// directory naming the ceiling, and the symbolizer now names nothing from
/// it.
#[test]
fn a_name_table_past_max_export_entries_names_nothing() {
    let names = rdex::MAX_EXPORT_ENTRIES + 1;
    let (data, directory) = raw_export_section(RDATA_RVA, 1, &[0x1000], names, "big");
    let size = (RDATA_RVA + data.len() as u32).next_multiple_of(0x1000);
    let file = Fixture::x64()
        .size_of_image(size)
        .section(text())
        .section(Section::rdata(data))
        .directory(DIRECTORY_EXPORT, directory.0, directory.1)
        .build();
    let (memory, mut symbolizer, base) = symbolize(&file);
    let name = name_at(&mut symbolizer, &memory, base + 0x1000);
    assert_ne!(
        name.as_deref(),
        Some("big"),
        "a name table of {names} entries, one past MAX_EXPORT_ENTRIES, was read to the end and its name handed out"
    );
}

/// GW-1: an import directory one descriptor past `MAX_IMPORT_DESCRIPTORS`.
/// The symbolizer's own walk followed every descriptor and recorded every
/// IAT value under its import's name; `pe_imports` refuses the directory
/// naming the ceiling, and the symbolizer records nothing from it.
#[test]
fn an_import_directory_past_max_import_descriptors_names_nothing() {
    let descriptors = rdex::limits::MAX_IMPORT_DESCRIPTORS as u32 + 1;
    let value = |d: u32, _k: u32| 0x7000_0000_0000u64 + u64::from(d) * 16;
    let (data, _) = bulk_import_section(RDATA_RVA, descriptors, 1, 8, value);
    let size = (RDATA_RVA + data.len() as u32).next_multiple_of(0x1000);
    let blob = ImportBlob {
        rva: RDATA_RVA,
        directory_rva: RDATA_RVA,
        directory_size: 20 * (descriptors + 1),
        libraries: descriptors as usize,
        bytes: data,
        slots: Vec::new(),
        iat_rva: 0,
        iat_size: 0,
    };
    let file = Fixture::x64()
        .size_of_image(size)
        .section(text())
        .imports(&blob)
        .build();
    let (memory, mut symbolizer, base) = symbolize(&file);
    // Analyse the module, then ask for the last descriptor's IAT value.
    let _ = name_at(&mut symbolizer, &memory, base + 0x1000);
    let last = value(descriptors - 1, 0);
    let name = name_at(&mut symbolizer, &memory, last);
    assert_eq!(
        name,
        None,
        "descriptor {} of {descriptors} (one past MAX_IMPORT_DESCRIPTORS) was followed and its IAT value named",
        descriptors - 1
    );
}

// ===========================================================================
// Steps 1 and 2: `.pdata` + seeds, and names — an x64 image whose every
// table is known from this source
// ===========================================================================

use rdex::function_map::{DataKind, Evidence, HeaderName, Hit, Name, NameSource};
use rdex::pe_imports::ImportName;
use rdex::pe_seeds::EntryKind;
use rdex::symbolizer::SymbolSource;
use rdex::{Function, FunctionMap};

/// `.text` of the x64 fixture: `F_A` 0x1000..0x1020 (`.pdata`, unexported,
/// its `UNWIND_INFO` naming the handler at 0x10C0), `F_B` 0x1040..0x1060
/// (`.pdata`, exported `Exported_B`, and the entry point), a fragment of
/// `F_A` at 0x1080..0x1090 (`UNW_FLAG_CHAININFO`), `Leaf_C` at 0x10A0 (an
/// export with no `.pdata`), an import thunk at 0x10C0 (`jmp
/// [__imp_GetTickCount]`), and an ordinal-only export at 0x10E0.
const F_A: u32 = 0x1000;
const F_B: u32 = 0x1040;
const FRAGMENT: u32 = 0x1080;
const LEAF_C: u32 = 0x10A0;
const THUNK: u32 = 0x10C0;
const BY_ORDINAL: u32 = 0x10E0;
const G_COUNTER: u32 = 0x3800;

struct X64Fixture {
    file: Vec<u8>,
    iat_slot: u32,
}

fn x64_fixture() -> X64Fixture {
    // `.rdata`: the import directory, then the three UNWIND_INFOs.
    let imports = build_import_blob(
        RDATA_RVA,
        8,
        &[Library::new(
            "KERNEL32.dll",
            &[Wanted::Name("GetTickCount")],
        )],
    );
    let iat_slot = imports.slot_of("GetTickCount");
    let mut rdata = imports.bytes.clone();
    rdata.resize(rdata.len().next_multiple_of(16), 0);
    let unwind_a = RDATA_RVA + rdata.len() as u32;
    // Version 1, UNW_FLAG_EHANDLER; no codes; the handler RVA.
    rdata.extend_from_slice(&[0x01 | (1 << 3), 0, 0, 0]);
    rdata.extend_from_slice(&THUNK.to_le_bytes());
    rdata.extend_from_slice(&[0; 8]);
    let unwind_b = RDATA_RVA + rdata.len() as u32;
    rdata.extend_from_slice(&[0x01, 0, 0, 0]);
    let unwind_fragment = RDATA_RVA + rdata.len() as u32;
    // Version 1, UNW_FLAG_CHAININFO; no codes; the primary's entry.
    rdata.extend_from_slice(&[0x01 | (4 << 3), 0, 0, 0]);
    for word in [F_A, F_A + 0x20, unwind_a] {
        rdata.extend_from_slice(&word.to_le_bytes());
    }

    // `.text`: `int3` everywhere, the thunk at THUNK.
    let mut text = vec![0xCC; 0x200];
    let disp = (i64::from(iat_slot) - (i64::from(THUNK) + 6)) as i32;
    let at = (THUNK - TEXT_RVA) as usize;
    text[at..at + 2].copy_from_slice(&[0xFF, 0x25]);
    text[at + 2..at + 6].copy_from_slice(&disp.to_le_bytes());

    // `.data`: the export directory, then `g_counter`.
    let exports = build_export_blob(
        DATA_RVA,
        "fixture.dll",
        5,
        &[
            (Some("Exported_B"), Exported::Rva(F_B)),
            (Some("Leaf_C"), Exported::Rva(LEAF_C)),
            (None, Exported::Rva(BY_ORDINAL)),
            (Some("g_counter"), Exported::Rva(G_COUNTER)),
        ],
    );
    let mut data = exports.bytes.clone();
    data.resize((G_COUNTER - DATA_RVA) as usize + 8, 0);

    let pdata = build_exception_blob(&[
        (F_A, F_A + 0x20, unwind_a),
        (F_B, F_B + 0x20, unwind_b),
        (FRAGMENT, FRAGMENT + 0x10, unwind_fragment),
    ]);
    let mut fixture = Fixture::x64()
        .section(Section::text(text))
        .section(Section::rdata(rdata))
        .section(Section::data(data))
        .exception_directory(PDATA_RVA, &pdata)
        .directory(
            DIRECTORY_IMPORT,
            imports.directory_rva,
            imports.directory_size,
        )
        .directory(
            DIRECTORY_EXPORT,
            exports.directory_rva,
            exports.directory_size,
        );
    fixture.entry_point = F_B;
    X64Fixture {
        file: fixture.build(),
        iat_slot,
    }
}

fn function(map: &FunctionMap, start: u32) -> &Function {
    map.function_starting_at(start)
        .unwrap_or_else(|| panic!("no function starts at {start:#x}: {:#?}", map.functions()))
}

#[test]
fn pdata_gives_extents_and_joins_a_chained_fragment_to_its_primary() {
    let fixture = x64_fixture();
    let image = PeImage::load(&fixture.file).unwrap();
    let map = FunctionMap::of(&image, None);
    let starts: Vec<u32> = map.functions().iter().map(|f| f.start).collect();
    assert_eq!(
        starts,
        [F_A, F_B, LEAF_C, THUNK, BY_ORDINAL],
        "the fragment at {FRAGMENT:#x} is a chunk of F_A, not a function; {map:#?}"
    );
    let a = function(&map, F_A);
    assert_eq!(a.extent, Some(F_A..F_A + 0x20));
    assert_eq!(
        a.fragments,
        vec![FRAGMENT..FRAGMENT + 0x10],
        "the chained fragment is joined to the primary its UNWIND_INFO names"
    );
    assert!(a.evidence.contains(&Evidence::Fragment {
        begin: FRAGMENT,
        end: FRAGMENT + 0x10
    }));
    assert_eq!(function(&map, F_B).extent, Some(F_B..F_B + 0x20));
    assert_eq!(
        function(&map, LEAF_C).extent,
        None,
        "an export with no .pdata has no measured extent, and none is guessed"
    );

    // lookup: inside an extent, inside a fragment, in a gap, past a leaf's start.
    let start_of = |rva: u32| match map.lookup(rva) {
        Some(Hit::Function(f)) => Some(f.start),
        _ => None,
    };
    assert_eq!(start_of(F_A + 0x10), Some(F_A));
    assert_eq!(
        start_of(FRAGMENT + 5),
        Some(F_A),
        "an address in the fragment is F_A's"
    );
    assert_eq!(
        start_of(F_A + 0x30),
        None,
        "the gap between two extents is no function's"
    );
    assert_eq!(start_of(LEAF_C), Some(LEAF_C));
    assert_eq!(
        start_of(LEAF_C + 1),
        None,
        "one byte past a start with no extent is not guessed to be its"
    );
    assert_eq!(
        map.diagnostics().by_code("PE0093").len(),
        1,
        "{}",
        map.diagnostics()
    );
}

#[test]
fn every_name_carries_its_source_and_a_recorded_name_outranks_a_derived_one() {
    let fixture = x64_fixture();
    let image = PeImage::load(&fixture.file).unwrap();
    let map = FunctionMap::of(&image, None);
    let base = image.base();

    let a = function(&map, F_A);
    assert_eq!((&a.name, a.source), (&Name::Synthetic, NameSource::Address));
    assert_eq!(map.name_of(a), format!("sub_{:X}", base + u64::from(F_A)));

    // F_B is the entry point *and* exported: the export's name wins.
    let b = function(&map, F_B);
    assert!(b.evidence.contains(&Evidence::Seed(EntryKind::EntryPoint)));
    assert_eq!(
        (&b.name, b.source),
        (
            &Name::Exported("Exported_B".to_string()),
            NameSource::ExportTable
        ),
        "a name the export table records outranks the header's `start` and the address"
    );

    let thunk = function(&map, THUNK);
    assert_eq!(
        (&thunk.name, thunk.source),
        (
            &Name::ImportThunk {
                library: "KERNEL32.dll".to_string(),
                name: ImportName::Named("GetTickCount".to_string()),
            },
            NameSource::ImportDirectory
        )
    );
    assert!(thunk.evidence.contains(&Evidence::ExceptionHandler));
    assert!(thunk.evidence.contains(&Evidence::ImportThunk {
        iat_rva: fixture.iat_slot
    }));
    assert_eq!(map.name_of(thunk), "GetTickCount");

    let by_ordinal = function(&map, BY_ORDINAL);
    assert_eq!(by_ordinal.name, Name::ExportedOrdinal(7));
    assert_eq!(map.name_of(by_ordinal), "#7");

    // An entry point nothing exports is `start` (an EXE) from the header.
    let mut exe = Fixture::x64().section(text());
    exe.entry_point = 0x1010;
    let image = PeImage::load(&exe.build()).unwrap();
    let map = FunctionMap::of(&image, None);
    let entry = function(&map, 0x1010);
    assert_eq!(
        (&entry.name, entry.source),
        (
            &Name::HeaderDerived(HeaderName::Start),
            NameSource::EntryPoint
        )
    );
    assert_eq!(map.name_of(entry), "start");
}

#[test]
fn data_symbols_are_named_where_they_sit_and_lookup_says_they_are_data() {
    let fixture = x64_fixture();
    let image = PeImage::load(&fixture.file).unwrap();
    let map = FunctionMap::of(&image, None);
    let data = |rva: u32| match map.lookup(rva) {
        Some(Hit::Data(symbol)) => Some((symbol.name.clone(), symbol.kind, symbol.source)),
        _ => None,
    };
    assert_eq!(
        data(fixture.iat_slot + 3),
        Some((
            "__imp_GetTickCount".to_string(),
            DataKind::IatSlot,
            NameSource::ImportDirectory
        ))
    );
    assert_eq!(
        data(G_COUNTER),
        Some((
            "g_counter".to_string(),
            DataKind::ExportedData,
            NameSource::ExportTable
        )),
        "an export that names data is a data symbol, not a function"
    );
    assert_eq!(
        data(G_COUNTER + 1),
        None,
        "an exported variable's size is stated nowhere"
    );
    assert_eq!(
        data(DATA_RVA + 4).map(|d| d.1),
        Some(DataKind::ExportDirectory)
    );
}

// ===========================================================================
// Step 3: the x86 path — no `.pdata`, so no extent
// ===========================================================================

#[test]
fn a_pe32_image_has_starts_from_safeseh_and_exports_and_no_extent_at_all() {
    // `.text` 0x1000; the load config at 0x2000 with a SafeSEH table of one
    // handler at 0x1030; exports at 0x3000.
    let handler = 0x1030u32;
    let table_rva = DATA_RVA + 0x800;
    let config = build_load_config_blob(
        false,
        &LoadConfig {
            size: LOAD_CONFIG_32_THROUGH_GUARD_FLAGS,
            security_cookie: 0,
            se_handler_table: (PREFERRED_BASE_32 + u64::from(table_rva), 1),
            guard_cf_check_function_pointer: 0,
            guard_cf_function_table: (0, 0),
            guard_flags: 0,
        },
    );
    let exports = build_export_blob(
        DATA_RVA,
        "x86.dll",
        1,
        &[(Some("Exported32"), Exported::Rva(0x1000))],
    );
    let mut data = exports.bytes.clone();
    data.resize((table_rva - DATA_RVA) as usize, 0);
    data.extend_from_slice(&handler.to_le_bytes());
    let mut fixture = Fixture::x86()
        .section(text())
        .load_config(&config)
        .section(Section::data(data))
        .directory(
            DIRECTORY_EXPORT,
            exports.directory_rva,
            exports.directory_size,
        );
    fixture.entry_point = 0x1060;
    let image = PeImage::load(&fixture.build()).unwrap();
    let map = FunctionMap::of(&image, None);

    let starts: Vec<u32> = map.functions().iter().map(|f| f.start).collect();
    assert_eq!(starts, [0x1000, handler, 0x1060]);
    assert!(
        map.functions().iter().all(|f| f.extent.is_none()),
        "a PE32 image has no .pdata: every extent is None, never an estimate"
    );
    assert!(
        function(&map, handler)
            .evidence
            .contains(&Evidence::Seed(EntryKind::SeHandler))
    );
    assert_eq!(
        map.lookup(0x1001),
        None,
        "an interior address is not guessed"
    );
    let summary = map.diagnostics().by_code("PE0093")[0].message.clone();
    assert!(summary.contains("no `.pdata`"), "{summary}");
    let names: Vec<&str> = map.data().iter().map(|d| d.name.as_str()).collect();
    assert!(names.contains(&"_load_config_used"), "{names:?}");
    assert!(names.contains(&"__safe_se_handler_table"), "{names:?}");
}

// ===========================================================================
// Degraded, never all-or-nothing
// ===========================================================================

#[test]
fn a_refused_table_is_named_and_the_map_is_built_from_the_rest() {
    // The Base-wrap export directory beside a `.pdata`: the exports are
    // refused by name (`PE0091`), the extents are still there.
    let (data, directory) = raw_export_section(DATA_RVA, 0xFFFF_FFFF, &[0x1000, 0x1010], 0, "");
    let rdata = vec![0x01, 0, 0, 0];
    let pdata = build_exception_blob(&[(0x1000, 0x1020, RDATA_RVA)]);
    let file = Fixture::x64()
        .section(text())
        .section(Section::rdata(rdata))
        .section(Section::data(data))
        .exception_directory(PDATA_RVA, &pdata)
        .directory(DIRECTORY_EXPORT, directory.0, directory.1)
        .build();
    let image = PeImage::load(&file).unwrap();
    let map = FunctionMap::of(&image, None);
    let refused = map.diagnostics().by_code("PE0091");
    assert_eq!(refused.len(), 1, "{}", map.diagnostics());
    assert!(
        refused[0].message.contains("export directory") && refused[0].message.contains("16-bit"),
        "{}",
        refused[0]
    );
    assert_eq!(function(&map, 0x1000).extent, Some(0x1000..0x1020));
    assert!(
        map.functions()
            .iter()
            .all(|f| !matches!(f.name, Name::Exported(_) | Name::ExportedOrdinal(_))),
        "nothing is named from a refused export directory"
    );
}

// ===========================================================================
// Step 5: the symbolizer seam
// ===========================================================================

#[test]
fn the_symbolizer_answers_inside_a_function_from_the_map_and_says_so() {
    let fixture = x64_fixture();
    let (memory, mut symbolizer, base) = symbolize(&fixture.file);
    let mut resolved = |rva: u32| {
        symbolizer
            .resolve_address(&memory, base + u64::from(rva))
            .map(|r| (r.symbol.name.clone(), r.offset, r.symbol.source))
    };
    assert_eq!(
        resolved(F_B + 5),
        Some((
            Some("Exported_B".to_string()),
            5,
            SymbolSource::Image(NameSource::ExportTable)
        ))
    );
    assert_eq!(
        resolved(FRAGMENT + 2),
        Some((
            Some(format!("sub_{:X}", base + u64::from(F_A))),
            u64::from(FRAGMENT + 2 - F_A),
            SymbolSource::Image(NameSource::Address)
        )),
        "an address in a chained fragment is its primary's, measured from the primary's start"
    );
    assert_eq!(
        resolved(LEAF_C + 1),
        Some((None, u64::from(LEAF_C + 1), SymbolSource::Module)),
        "no extent covers a leaf's interior: the module and an offset from its base"
    );
    assert!(symbolizer.function_map(base).is_some());
    assert_eq!(symbolizer.map_error(base), None);
}

// ===========================================================================
// Fix round 1
// ===========================================================================

/// I1: `.pdata` allows a `UNW_FLAG_CHAININFO` fragment **below** its
/// primary (`chain_parent` does not require the order). The fragment
/// 0x1000..0x1010 chains to the primary 0x1040..0x1060; an address in the
/// fragment is the primary's function, and the offset is measured from the
/// fragment's own begin. `pe_symbolizer.rs` subtracted the primary's start
/// from the address: a debug panic ("attempt to subtract with overflow"),
/// a wrapped offset near 2^64 in release.
#[test]
fn a_fragment_below_its_primary_answers_the_primarys_chunk_with_an_offset_from_the_fragment() {
    let mut rdata = vec![0u8; 0x40];
    // Primary UNWIND_INFO at RDATA_RVA: version 1, no flags, no codes.
    rdata[0] = 0x01;
    // The fragment's UNWIND_INFO at RDATA_RVA + 0x10: CHAININFO, the
    // primary's entry copied after it.
    rdata[0x10] = 0x01 | (4 << 3);
    for (i, word) in [0x1040u32, 0x1060, RDATA_RVA].iter().enumerate() {
        let at = 0x14 + 4 * i;
        rdata[at..at + 4].copy_from_slice(&word.to_le_bytes());
    }
    let pdata = build_exception_blob(&[
        (0x1000, 0x1010, RDATA_RVA + 0x10),
        (0x1040, 0x1060, RDATA_RVA),
    ]);
    let file = Fixture::x64()
        .section(text())
        .section(Section::rdata(rdata))
        .exception_directory(PDATA_RVA, &pdata)
        .build();
    let (memory, mut symbolizer, base) = symbolize(&file);
    let mut resolved = |rva: u64| {
        symbolizer
            .resolve_address(&memory, base + rva)
            .map(|r| (r.symbol.name.clone(), r.offset))
    };
    let chunk = resolved(0x1005);
    assert_eq!(
        chunk,
        Some((
            Some(format!("sub_{:X}$chunk_{:X}", base + 0x1040, base + 0x1000)),
            5
        )),
        "an address in a fragment placed below its primary is the primary's function's chunk, measured from the fragment's begin"
    );
    // Fix round 2 (re-review m1): the primary's own `+5` is another answer —
    // no two addresses share a name and an offset.
    let own = resolved(0x1045);
    assert_eq!(own, Some((Some(format!("sub_{:X}", base + 0x1040)), 5)));
    assert_ne!(
        chunk, own,
        "0x1005 and 0x1045 answer the same name and offset"
    );
}

/// I2: resolving the starts against `.pdata` is `O(n log n)`. `n` chained
/// fragments of one primary and `n` ordinal-only exports outside every
/// range: every export is a start with no extent, checked against every
/// fragment — a scan per start (quadratic) until fix round 1, a binary
/// search now. Held by count ([`FunctionMap::build_work`]), not by clock.
#[test]
fn resolving_the_starts_is_n_log_n_in_the_fragments_and_the_starts() {
    let work_at = |n: u32| -> u64 {
        // The primary 0x1000..0x1010 and its info; n fragments of 0x10 bytes
        // from 0x2000, all sharing one chained info; n exports from
        // 0x2000 + 0x10·n + 0x100, each one byte long, in no range.
        let text_len = 0x1000 + 0x20 * n + 0x200;
        let text = Section::text(vec![0xC3; text_len as usize]);
        let info_rva = TEXT_RVA + text_len.next_multiple_of(0x1000);
        let mut rdata = vec![0u8; 0x40];
        rdata[0] = 0x01;
        rdata[0x10] = 0x01 | (4 << 3);
        for (i, word) in [0x1000u32, 0x1010, info_rva].iter().enumerate() {
            let at = 0x14 + 4 * i;
            rdata[at..at + 4].copy_from_slice(&word.to_le_bytes());
        }
        let mut entries = vec![(0x1000u32, 0x1010u32, info_rva)];
        for k in 0..n {
            let begin = 0x2000 + 0x10 * k;
            entries.push((begin, begin + 0x10, info_rva + 0x10));
        }
        let pdata = build_exception_blob(&entries);
        let pdata_rva = info_rva + 0x1000;
        let export_rva = (pdata_rva + pdata.len() as u32).next_multiple_of(0x1000);
        let first_export = 0x2000 + 0x10 * n + 0x100;
        let exports: Vec<(Option<&'static str>, Exported)> = (0..n)
            .map(|k| (None, Exported::Rva(first_export + k)))
            .collect();
        let blob = build_export_blob(export_rva, "work.dll", 1, &exports);
        let size = (export_rva + blob.bytes.len() as u32).next_multiple_of(0x1000);
        let file = Fixture::x64()
            .size_of_image(size)
            .section(text)
            .section(Section::new(
                ".rdata",
                info_rva,
                IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
                rdata,
            ))
            .exception_directory(pdata_rva, &pdata)
            .exports(&blob)
            .build();
        let image = PeImage::load(&file).unwrap();
        let map = FunctionMap::of(&image, None);
        assert_eq!(
            map.function_starting_at(0x1000).unwrap().fragments.len(),
            n as usize
        );
        assert_eq!(map.functions().len(), 1 + n as usize);
        map.build_work()
    };
    // Count, deterministic: 8× the fragments and starts. Every comparison
    // the searches make is counted inside them (fix round 2), so the count
    // is also a floor — a search replaced by an uncounted scan drops it
    // below n·log2(n)/2 — and the clock is the second instrument: a ratio
    // of two builds in this one process (the host's speed divides out).
    let (small, large) = (4096u32, 32768u32);
    let timed = |n: u32| {
        let mut best = std::time::Duration::MAX;
        let mut work = 0;
        for _ in 0..3 {
            let started = std::time::Instant::now();
            work = work_at(n);
            best = best.min(started.elapsed());
        }
        (work, best)
    };
    let ((w_small, t_small), (w_large, t_large)) = (timed(small), timed(large));
    let bound = |n: u32| 16 * u64::from(n) * u64::from(n.ilog2() + 1);
    let floor = |n: u32| u64::from(n) * u64::from(n.ilog2()) / 2;
    let clock = t_large.as_secs_f64() / t_small.as_secs_f64().max(1e-6);
    eprintln!(
        "build work: {w_small} at n = {small} ({t_small:?}), {w_large} at n = {large} ({t_large:?}); count ratio {:.2}, clock ratio {clock:.2}",
        w_large as f64 / w_small.max(1) as f64
    );
    assert!(
        w_large <= bound(large),
        "{w_large} steps at n = {large}: above 16·n·log2(n) = {}; the start resolution is not n log n",
        bound(large)
    );
    assert!(
        w_large >= floor(large),
        "{w_large} counted comparisons at n = {large}, below n·log2(n)/2 = {}: the starts were not resolved by the counted searches",
        floor(large)
    );
    assert!(
        w_large < 16 * w_small,
        "8× the fragments and starts took {:.1}× the counted steps ({w_small} → {w_large}); linear is about 9×, quadratic 64×",
        w_large as f64 / w_small.max(1) as f64
    );
    assert!(
        clock < 32.0,
        "8× the fragments and starts took {clock:.1}× the time ({t_small:?} → {t_large:?}) in this one process; n log n is about 9–10×, quadratic 64×"
    );
}

/// I4: type recovery reads the import directory through `read_pe_imports`
/// and its refusal is named. A directory one descriptor past
/// `MAX_IMPORT_DESCRIPTORS` was walked by type recovery's own reader up to
/// 4,096 descriptors and cut there in silence.
#[test]
fn type_recovery_names_an_import_directory_the_import_reader_refuses() {
    let descriptors = rdex::limits::MAX_IMPORT_DESCRIPTORS as u32 + 1;
    let (data, _) = bulk_import_section(RDATA_RVA, descriptors, 1, 8, |_, _| 0);
    let size = (RDATA_RVA + data.len() as u32).next_multiple_of(0x1000);
    let file = Fixture::x64()
        .size_of_image(size)
        .section(text())
        .section(Section::rdata(data))
        .directory(DIRECTORY_IMPORT, RDATA_RVA, 20 * (descriptors + 1))
        .build();
    let image = PeImage::load(&file).unwrap();
    let types = rdex::recover_types(&image, None).expect("type recovery itself is not refused");
    let named = types
        .diagnostics
        .iter()
        .find(|entry| entry.message.contains("MAX_IMPORT_DESCRIPTORS"));
    assert!(
        named.is_some(),
        "type recovery walked an import directory read_pe_imports refuses and said nothing:\n{}",
        types.diagnostics
    );
}

/// The controller's addition: every name at an address is kept, and the
/// primary among several exports is the one with the highest ordinal (the
/// rule the reference PDBs agree with most, measured in the module doc).
#[test]
fn every_export_name_at_an_address_is_kept_and_the_highest_ordinal_is_primary() {
    let exports = build_export_blob(
        DATA_RVA,
        "alias.dll",
        10,
        &[
            (Some("lstrlenA"), Exported::Rva(0x1000)),
            (Some("lstrlen"), Exported::Rva(0x1000)),
            (Some("ZwClose"), Exported::Rva(0x1010)),
            (Some("NtClose"), Exported::Rva(0x1010)),
        ],
    );
    let mut fixture = Fixture::x64()
        .section(text())
        .section(Section::data(exports.bytes.clone()))
        .directory(
            DIRECTORY_EXPORT,
            exports.directory_rva,
            exports.directory_size,
        );
    fixture.entry_point = 0x1010;
    fixture.file_characteristics = 0x2000;
    let file = fixture.build();
    let image = PeImage::load(&file).unwrap();
    let map = FunctionMap::of(&image, None);
    let names = |start: u32| function(&map, start).names_at(image.base());
    // Ordinals 10, 11 at 0x1000; 12, 13 at 0x1010.
    assert_eq!(names(0x1000), ["lstrlen", "lstrlenA"]);
    assert_eq!(names(0x1010), ["NtClose", "ZwClose", "DllEntryPoint"]);
    let entry = function(&map, 0x1010);
    assert_eq!(entry.source, NameSource::ExportTable);
    assert_eq!(
        entry.aliases[1],
        (
            Name::HeaderDerived(HeaderName::DllEntryPoint),
            NameSource::EntryPoint
        )
    );
    // The symbolizer carries them.
    let (memory, mut symbolizer, base) = symbolize(&file);
    let resolved = symbolizer.resolve_address(&memory, base + 0x1000).unwrap();
    assert_eq!(resolved.symbol.name.as_deref(), Some("lstrlen"));
    assert_eq!(resolved.symbol.aliases, ["lstrlenA"]);
}

/// M1: `TlsCallback_n` names the n-th callback of the array; M3: an
/// ordinal import thunk is `LIBRARY#n` in the map and in the symbolizer's
/// IAT-value symbols alike.
#[test]
fn tls_callbacks_are_named_by_their_index_and_an_ordinal_import_is_spelled_once() {
    let base = PREFERRED_BASE_64;
    // The TLS directory at DATA_RVA, the callback array at DATA_RVA + 0x40.
    let mut tls = vec![0u8; 0x100];
    let put = |bytes: &mut Vec<u8>, at: usize, value: u64| {
        bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
    };
    put(&mut tls, 0, base + u64::from(DATA_RVA) + 0x80);
    put(&mut tls, 8, base + u64::from(DATA_RVA) + 0x84);
    put(&mut tls, 16, base + u64::from(DATA_RVA) + 0x88);
    put(&mut tls, 24, base + u64::from(DATA_RVA) + 0x40);
    put(&mut tls, 0x40, base + 0x1020);
    put(&mut tls, 0x48, base + 0x1030);
    let file = Fixture::x64()
        .section(text())
        .section(Section::data(tls))
        .directory(9, DATA_RVA, 40)
        .build();
    let image = PeImage::load(&file).unwrap();
    let mut named = tls_names(&image);
    named.sort();
    assert_eq!(named, ["TlsCallback_0", "TlsCallback_1"]);
    let map = FunctionMap::of(&image, None);
    assert_eq!(map.name_of(function(&map, 0x1020)), "TlsCallback_0");
    assert_eq!(map.name_of(function(&map, 0x1030)), "TlsCallback_1");
    assert_eq!(
        rdex::function_map::import_spelling("WS2_32.dll", &ImportName::Ordinal(115)),
        "WS2_32.dll#115"
    );
}

fn tls_names(image: &PeImage) -> Vec<String> {
    let map = FunctionMap::of(image, None);
    map.functions()
        .iter()
        .filter(|f| matches!(f.name, Name::TlsCallback { .. }))
        .map(|f| map.name_of(f))
        .collect()
}

/// M1: type recovery is handed only names the symbolizer *read* — a
/// `sub_`, the entry point's `start`, never an assembled name.
#[test]
fn type_recovery_is_handed_only_names_that_were_read() {
    use rdex::rtti::SymbolLookup;
    let fixture = x64_fixture();
    let (memory, mut symbolizer, base) = symbolize(&fixture.file);
    let _ = symbolizer.resolve_address(&memory, base + u64::from(F_A));
    assert_eq!(
        symbolizer.symbol_at(base + u64::from(F_B)).as_deref(),
        Some("Exported_B")
    );
    assert_eq!(
        symbolizer.symbol_at(base + u64::from(F_A)),
        None,
        "sub_… is the address, not a symbol"
    );
}

/// M7: a hostile export-directory size that covers the image does not
/// swallow the data symbols inside it — the one with the greatest start
/// wins — and a lookup is one search.
#[test]
fn an_export_directory_covering_the_image_does_not_swallow_the_data_inside_it() {
    let exports = build_export_blob(
        RDATA_RVA,
        "big.dll",
        1,
        &[(Some("f"), Exported::Rva(0x1000))],
    );
    let imports = build_import_blob(
        RDATA_RVA + 0x400,
        8,
        &[Library::new(
            "KERNEL32.dll",
            &[Wanted::Name("GetTickCount")],
        )],
    );
    let mut rdata = exports.bytes.clone();
    rdata.resize(0x400, 0);
    rdata.extend_from_slice(&imports.bytes);
    let file = Fixture::x64()
        .section(text())
        .section(Section::rdata(rdata))
        .directory(
            DIRECTORY_IMPORT,
            imports.directory_rva,
            imports.directory_size,
        )
        // The export directory declared from the first page to the end.
        .directory(DIRECTORY_EXPORT, RDATA_RVA, SIZE_OF_IMAGE - RDATA_RVA)
        .build();
    let image = PeImage::load(&file).unwrap();
    let map = FunctionMap::of(&image, None);
    let slot = imports.slot_of("GetTickCount");
    match map.lookup(slot) {
        Some(Hit::Data(symbol)) => assert_eq!(symbol.name, "__imp_GetTickCount"),
        other => panic!("{other:?}"),
    }
    match map.lookup(RDATA_RVA + 0x300) {
        Some(Hit::Data(symbol)) => assert_eq!(symbol.kind, DataKind::ExportDirectory),
        other => panic!("{other:?}"),
    }
}

// ===========================================================================
// Fix round 2
// ===========================================================================

/// Fix round 2 (I5 on the public path): type recovery really refused, and
/// the refusal named on the map `FunctionMap::of_with_type_recovery` — the
/// entry `PeSymbolizer` calls — builds. `MAX_RTTI_VTABLES` + 1 Rust
/// trait-object vtables `[null, 8, 8, method]` (an image that names no
/// producer is judged by shape): type recovery refuses the image whole
/// (`TooManyVTables`), and swallowing that on the public path would drop
/// every vtable name in silence.
#[test]
fn a_type_recovery_refused_on_the_public_path_is_named_on_the_map() {
    let vtables = rdex::limits::MAX_RTTI_VTABLES as u64 + 1;
    let code = PREFERRED_BASE_64 + u64::from(TEXT_RVA);
    let mut rdata = Vec::with_capacity((vtables * 40) as usize);
    for _ in 0..vtables {
        for word in [0u64, 8, 8, code, 1] {
            rdata.extend_from_slice(&word.to_le_bytes());
        }
    }
    let size = (RDATA_RVA + rdata.len() as u32).next_multiple_of(0x1000);
    let file = Fixture::x64()
        .size_of_image(size)
        .section(text())
        .section(Section::rdata(rdata))
        .build();
    let image = PeImage::load(&file).unwrap();
    let map = FunctionMap::of_with_type_recovery(&image);
    let refused: Vec<String> = map
        .diagnostics()
        .by_code("PE0091")
        .iter()
        .map(|entry| entry.message.clone())
        .collect();
    assert!(
        refused
            .iter()
            .any(|m| m.contains("type recovery was refused") && m.contains("MAX_RTTI_VTABLES")),
        "type recovery refused {vtables} vtables and the map built on the public path does not say so: {refused:?}"
    );
}
