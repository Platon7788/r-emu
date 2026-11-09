//! The symbol map without a PDB (wave 6 task 11): fixtures.

mod pe_fixture;

/// The calling thread's CPU clock (task GATEFLAKE-A).
mod thread_clock;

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

    // `.text`: `int3` everywhere, a `ret` at each `.pdata` primary, the thunk
    // at THUNK. The `ret`s are not decoration: a `.pdata` entry that is
    // filler from end to end holds no code and is not listed (wave 6 task
    // PAD), so a primary of pure `int3` would not be a function.
    let mut text = vec![0xCC; 0x200];
    for rva in [F_A, F_B] {
        text[(rva - TEXT_RVA) as usize] = 0xC3;
    }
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
    assert!(
        thunk
            .evidence
            .contains(&Evidence::Seed(EntryKind::ExceptionHandler))
    );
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
    //
    // The clock is this thread's cycle clock, not the wall clock (task
    // GATEFLAKE-A). The host's *speed* divided out of a wall-clock ratio;
    // its *descheduling* did not: one preemption of a 10 ms build on a busy
    // host is a scheduler quantum, and three of them in the large builds
    // came near the factor below. Blind spot, stated: `FunctionMap::of`
    // runs the RTTI scan, which fans out over rayon under `parallel`, and
    // a worker's cycles are not this thread's. That reads low, never high;
    // the counted ratio above it is the instrument that does not care.
    let (small, large) = (4096u32, 32768u32);
    let timed = |n: u32| {
        let mut best = u64::MAX;
        let mut work = 0;
        for _ in 0..3 {
            let clock = thread_clock::Stopwatch::start();
            work = work_at(n);
            best = best.min(clock.cycles());
        }
        (work, best)
    };
    let ((w_small, t_small), (w_large, t_large)) = (timed(small), timed(large));
    let bound = |n: u32| 16 * u64::from(n) * u64::from(n.ilog2() + 1);
    let floor = |n: u32| u64::from(n) * u64::from(n.ilog2()) / 2;
    let clock = t_large as f64 / t_small.max(1) as f64;
    eprintln!(
        "build work: {w_small} at n = {small} ({t_small} cycles), {w_large} at n = {large} ({t_large} cycles); count ratio {:.2}, clock ratio {clock:.2}",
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
        "8× the fragments and starts took {clock:.1}× this thread's cycles ({t_small} → {t_large}); n log n is about 9–10×, quadratic 64×"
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

// ===========================================================================
// Wave 6 task 11b: discovery — the call walk, delay-load stubs, relocated
// pointers, x86 candidates (fix round 1: every rule held to a fixture that
// goes red without it)
// ===========================================================================

/// `rel32` of a 5-byte `call`/`jmp` at `at` to `target`.
fn rel32(at: u32, target: u32) -> [u8; 4] {
    (i64::from(target) - i64::from(at + 5)).to_le_bytes()[..4]
        .try_into()
        .unwrap()
}

/// `E8`/`E9` + rel32 at `at` in `code` (`code[0]` is `TEXT_RVA`).
fn branch(code: &mut [u8], opcode: u8, at: u32, target: u32) {
    let o = (at - TEXT_RVA) as usize;
    code[o] = opcode;
    code[o + 1..o + 5].copy_from_slice(&rel32(at, target));
}

// `.text` (0x1000): two `.pdata` functions and a fragment, then leaves.
const CALLER: u32 = 0x1000; // .pdata 0x1000..0x1030
const FRAGMENT_OF_CALLER: u32 = 0x1030; // chained fragment 0x1030..0x1038
const OTHER: u32 = 0x1040; // .pdata 0x1040..0x1080
const OTHER_MIDDLE: u32 = 0x1050;
const CALLED: u32 = 0x1100;
const BRANCH_CALLED: u32 = 0x1140;
const TAIL: u32 = 0x1180;
const UNREACHED: u32 = 0x11C0;
const POINTED: u32 = 0x1200;
const UNLISTED: u32 = 0x1210;
const CHECK_FN: u32 = 0x1220;
const WRITABLE_NAMED: u32 = 0x1230;
const DATA_IN_CODE: u32 = 0x1280;
const IAT_NAMED: u32 = 0x12C0;
const STUB: u32 = 0x1300;
const TAIL_MERGE: u32 = 0x1340;
const FIDS_IN_TEXT: u32 = 0x1380;
// `SCPCFG` (0x2000): code, VirtualSize 0x40, an offset table at its base.
const SCP_RVA: u32 = 0x2000;
const SCP_SIZE: u32 = 0x40;
// `.rdata` (0x3000), read-only: the relocated slots, the check slot, the
// load config, the UNWIND_INFOs.
const RDATA: u32 = 0x3000;
const CHECK_SLOT: u32 = RDATA + 0x100;
const LOAD_CONFIG_AT: u32 = RDATA + 0x200;
const UNWIND: u32 = RDATA + 0x300;
const UNWIND_CHAINED: u32 = RDATA + 0x310;
const DISCOVERY_PDATA: u32 = 0x5000;
// `.data` (0x6000), writable: one relocated slot the process may rewrite.
const WDATA: u32 = 0x6000;
// `.didat` (0x7000): one delay-loaded import.
const DIDAT: u32 = 0x7000;

/// The read-only relocated slots, in order at `RDATA`.
const RDATA_POINTERS: [u32; 10] = [
    POINTED,
    SCP_RVA,
    SCP_RVA + SCP_SIZE,
    CALLER + 8,
    DATA_IN_CODE,
    SCP_RVA + 0x10,
    RDATA + 0x200,
    IAT_NAMED,
    UNLISTED,
    FRAGMENT_OF_CALLER,
];
/// The pointer to the Guard CF table the map names as a data symbol.
const FIDS_POINTER_AT: u32 = RDATA + 0x60;

/// The discovery fixture, with a Guard CF table (`POINTED`, `CALLER`,
/// `OTHER`, `SCP_RVA + 0x10` listed) when `cfg`.
fn discovery_fixture(cfg: bool) -> Vec<u8> {
    let mut code = vec![0xCCu8; 0x400];
    branch(&mut code, 0xE8, 0x1000, CALLED);
    branch(&mut code, 0xE8, 0x1005, 0x100A); // call $+5: not a function
    code[0x0A] = 0x74; // je +5 -> 0x1011
    code[0x0B] = 0x05;
    branch(&mut code, 0xE9, 0x100C, TAIL);
    branch(&mut code, 0xE8, 0x1011, BRANCH_CALLED);
    branch(&mut code, 0xE8, 0x1016, OTHER_MIDDLE); // into another function
    branch(&mut code, 0xE8, 0x101B, 0x1028); // into its own extent: a retpoline
    code[0x20] = 0xC3;
    branch(&mut code, 0xE8, 0x1021, UNREACHED); // data after the ret
    code[0x28] = 0xC3;
    code[0x30] = 0xC3; // the fragment
    code[0x40..0x80].fill(0x90);
    code[0x7F] = 0xC3;
    for at in [
        CALLED,
        BRANCH_CALLED,
        TAIL,
        UNREACHED,
        POINTED,
        UNLISTED,
        CHECK_FN,
        WRITABLE_NAMED,
        IAT_NAMED,
        TAIL_MERGE,
    ] {
        code[(at - TEXT_RVA) as usize] = 0xC3;
    }
    // The delay-load import and two stubs naming its slot: one between
    // functions, one inside `OTHER`'s extent (the M4 guard).
    let delay = build_delay_import_blob(
        DIDAT,
        8,
        &[Library::new("late.dll", &[Wanted::Name("Late")])],
    );
    let slot = delay.slot_of("Late");
    for stub in [STUB, OTHER + 0x20] {
        let o = (stub - TEXT_RVA) as usize;
        code[o..o + 3].copy_from_slice(&[0x48, 0x8D, 0x05]);
        let disp = (i64::from(slot) - i64::from(stub + 7)) as i32;
        code[o + 3..o + 7].copy_from_slice(&disp.to_le_bytes());
        code[o + 7] = 0xE9;
        let jump = (i64::from(TAIL_MERGE) - i64::from(stub + 12)) as i32;
        code[o + 8..o + 12].copy_from_slice(&jump.to_le_bytes());
    }
    // The Guard CF function table, in `.text` (a data symbol there).
    let listed = [CALLER, OTHER, POINTED, SCP_RVA + 0x10];
    for (i, rva) in listed.iter().enumerate() {
        let o = (FIDS_IN_TEXT - TEXT_RVA) as usize + i * 4;
        code[o..o + 4].copy_from_slice(&rva.to_le_bytes());
    }
    let mut scp = vec![0xC3u8; SCP_SIZE as usize];
    scp[..8].copy_from_slice(&[0x40, 0, 0, 0, 0x80, 0, 0, 0]);

    let base = PREFERRED_BASE_64;
    let va = |rva: u32| base + u64::from(rva);
    let mut rdata = vec![0u8; 0x400];
    let mut rdata_sites: Vec<(u16, u16)> = Vec::new();
    for (i, rva) in RDATA_POINTERS.iter().enumerate() {
        rdata[i * 8..i * 8 + 8].copy_from_slice(&va(*rva).to_le_bytes());
        rdata_sites.push((10, (i * 8) as u16));
    }
    let fids = (FIDS_POINTER_AT - RDATA) as usize;
    rdata[fids..fids + 8].copy_from_slice(&va(FIDS_IN_TEXT).to_le_bytes());
    rdata_sites.push((10, fids as u16));
    // The check slot: the file names a local function; the loader of a CFG
    // process writes ntdll's validator there.
    let check = (CHECK_SLOT - RDATA) as usize;
    rdata[check..check + 8].copy_from_slice(&va(CHECK_FN).to_le_bytes());
    rdata_sites.push((10, check as u16));
    let config = build_load_config_blob(
        true,
        &LoadConfig {
            size: LOAD_CONFIG_64_THROUGH_GUARD_FLAGS,
            security_cookie: 0,
            se_handler_table: (0, 0),
            guard_cf_check_function_pointer: va(CHECK_SLOT),
            guard_cf_function_table: if cfg {
                (va(FIDS_IN_TEXT), listed.len() as u64)
            } else {
                (0, 0)
            },
            guard_flags: if cfg { 0x500 } else { 0 },
        },
    );
    let lc = (LOAD_CONFIG_AT - RDATA) as usize;
    rdata[lc..lc + config.len()].copy_from_slice(&config);
    // UNWIND_INFO v1 with no codes; the fragment's chains to CALLER.
    let unwind = (UNWIND - RDATA) as usize;
    rdata[unwind..unwind + 4].copy_from_slice(&[1, 0, 0, 0]);
    let chained = (UNWIND_CHAINED - RDATA) as usize;
    rdata[chained..chained + 4].copy_from_slice(&[1 | (4 << 3), 0, 0, 0]);
    for (i, word) in [CALLER, CALLER + 0x30, UNWIND].iter().enumerate() {
        rdata[chained + 4 + i * 4..chained + 8 + i * 4].copy_from_slice(&word.to_le_bytes());
    }
    let mut wdata = vec![0u8; 0x100];
    wdata[..8].copy_from_slice(&va(WRITABLE_NAMED).to_le_bytes());
    let wdata_sites: [(u16, u16); 1] = [(10, 0)];

    let mut scp_section = Section::new(
        "SCPCFG",
        SCP_RVA,
        IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
        scp,
    );
    scp_section.virtual_size = SCP_SIZE;
    let blocks: [RawBlock<'_>; 2] = [
        (RDATA, 8 + 2 * rdata_sites.len() as u32, &rdata_sites),
        (WDATA, 8 + 2 * wdata_sites.len() as u32, &wdata_sites),
    ];
    Fixture::x64()
        .size_of_image(0x8000)
        .section(Section::text(code))
        .section(scp_section)
        .section(Section::new(
            ".rdata",
            RDATA,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            rdata,
        ))
        .section(Section::new(
            ".data",
            WDATA,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            wdata,
        ))
        .delay_imports(&delay)
        .reloc_blocks_raw(&blocks, &[])
        .exception_directory(
            DISCOVERY_PDATA,
            &build_exception_blob(&[
                (CALLER, CALLER + 0x30, UNWIND),
                (FRAGMENT_OF_CALLER, FRAGMENT_OF_CALLER + 8, UNWIND_CHAINED),
                (OTHER, OTHER + 0x40, UNWIND),
            ]),
        )
        .directory(DIRECTORY_LOAD_CONFIG, LOAD_CONFIG_AT, config.len() as u32)
        .directory(7, DATA_IN_CODE, 0x20)
        .directory(DIRECTORY_IAT, RDATA + 0x38, 8)
        .build()
}

fn candidate_starts(map: &FunctionMap) -> Vec<u32> {
    map.candidates().iter().map(|c| c.start).collect()
}

#[test]
fn a_direct_call_is_a_start_only_where_no_pdata_range_says_otherwise() {
    let image = PeImage::load(&discovery_fixture(true)).expect("loads");
    let map = FunctionMap::of(&image, None);
    assert_eq!(
        function(&map, CALLED).evidence,
        vec![Evidence::DirectCall { site: 0x1000 }]
    );
    assert_eq!(
        function(&map, BRANCH_CALLED).evidence,
        vec![Evidence::DirectCall { site: 0x1011 }],
        "the walk follows a conditional branch inside the extent"
    );
    for (rva, why) in [
        (TAIL, "a tail jump's target is not a start"),
        (0x100A, "a call to the next instruction pushes an address"),
        (
            UNREACHED,
            "bytes after the ret are not reached by the function's flow",
        ),
        (
            OTHER_MIDDLE,
            "a call into another function's .pdata range is not a start (review C1)",
        ),
        (
            0x1028,
            "a call into the caller's own extent — a retpoline, an RSB-fill chain — is not a start (review C1)",
        ),
    ] {
        assert!(map.function_starting_at(rva).is_none(), "{rva:#x}: {why}");
        assert!(!candidate_starts(&map).contains(&rva), "{rva:#x}: {why}");
    }
    let summary = &map.diagnostics().by_code("PE0114")[0].message;
    assert!(
        summary.contains("2 call target(s) strictly inside a .pdata range rejected"),
        "{summary}"
    );
}

#[test]
fn a_delay_load_stub_is_a_start_only_outside_every_pdata_range() {
    let image = PeImage::load(&discovery_fixture(true)).expect("loads");
    let map = FunctionMap::of(&image, None);
    assert!(
        matches!(
            function(&map, STUB).evidence[..],
            [Evidence::DelayLoadStub { .. }]
        ),
        "{:?}",
        function(&map, STUB).evidence
    );
    assert!(
        map.function_starting_at(OTHER + 0x20).is_none(),
        "the stub bytes inside OTHER's extent are not a start (review M4)"
    );
}

#[test]
fn on_a_cfg_image_a_relocated_pointer_is_a_start_only_when_the_guard_table_lists_it() {
    let image = PeImage::load(&discovery_fixture(true)).expect("loads");
    let map = FunctionMap::of(&image, None);
    assert!(
        function(&map, POINTED)
            .evidence
            .contains(&Evidence::RelocatedPointer { site: RDATA }),
        "{:?}",
        function(&map, POINTED).evidence
    );
    assert!(
        function(&map, SCP_RVA + 0x10)
            .evidence
            .contains(&Evidence::RelocatedPointer { site: RDATA + 0x28 })
    );
    assert!(
        map.function_starting_at(UNLISTED).is_none(),
        "a pointer the Guard CF table does not list is not a start on a CFG image (review C2)"
    );
    assert!(
        map.candidates().iter().any(|c| c.start == UNLISTED
            && c.evidence == vec![Evidence::RelocatedPointer { site: RDATA + 0x40 }]),
        "it is a candidate, with its evidence: {:?}",
        map.candidates()
    );
    assert_eq!(
        map.candidates()
            .iter()
            .find(|c| c.start == UNLISTED)
            .unwrap()
            .reason,
        rdex::function_map::CandidateReason::NotInGuardTable
    );
    rejected_pointers_are_neither(&map, true);
}

#[test]
fn on_an_image_without_cfg_a_relocated_pointer_is_a_candidate_never_a_start() {
    let image = PeImage::load(&discovery_fixture(false)).expect("loads");
    let map = FunctionMap::of(&image, None);
    for rva in [POINTED, UNLISTED, SCP_RVA + 0x10] {
        assert!(
            map.function_starting_at(rva).is_none(),
            "{rva:#x}: no rule proves a relocated pointer a function on an image without a Guard CF table (review C2)"
        );
        assert!(candidate_starts(&map).contains(&rva), "{rva:#x}");
        assert_eq!(
            map.candidates()
                .iter()
                .find(|c| c.start == rva)
                .unwrap()
                .reason,
            rdex::function_map::CandidateReason::Unproven
        );
    }
    rejected_pointers_are_neither(&map, false);
}

/// What the structural rules reject is neither a start nor a candidate, on
/// either fixture, and the summary counts each rule.
fn rejected_pointers_are_neither(map: &FunctionMap, cfg: bool) {
    let candidates = candidate_starts(map);
    if cfg {
        let rva = FIDS_IN_TEXT;
        assert!(
            map.function_starting_at(rva).is_none() && !candidates.contains(&rva),
            "{rva:#x}: inside a data symbol the map names (the Guard CF table, in .text — review M1)"
        );
    }
    for (rva, why) in [
        (
            SCP_RVA,
            "the first half of a [section start, section end) pair",
        ),
        (
            SCP_RVA + SCP_SIZE,
            "past the section's VirtualSize, in the page the loader rounds up",
        ),
        (CALLER + 8, "strictly inside a .pdata extent"),
        (DATA_IN_CODE, "inside a data directory"),
        (
            IAT_NAMED,
            "named only by an IAT slot, which the loader rewrites",
        ),
        (
            CHECK_FN,
            "named only by the Guard CF check slot, which a CFG process's loader rewrites (review C3)",
        ),
        (
            WRITABLE_NAMED,
            "named only by a slot in a writable section (review I1)",
        ),
    ] {
        assert!(map.function_starting_at(rva).is_none(), "{rva:#x}: {why}");
        assert!(!candidates.contains(&rva), "{rva:#x}: {why}");
    }
    assert!(
        !function(map, CALLER)
            .evidence
            .iter()
            .any(|e| matches!(e, Evidence::RelocatedPointer { .. })),
        "a pointer to a chained fragment's first byte is not evidence for its primary (review M3): {:?}",
        function(map, CALLER).evidence
    );
    let summary = &map.diagnostics().by_code("PE0114")[0].message;
    for rule in [
        "the target is at or past its section's VirtualSize",
        "the target is the first byte of a section and the next relocated slot is that section's end",
        if cfg {
            "2 — the target lies inside a data directory or a data symbol"
        } else {
            "1 — the target lies inside a data directory or a data symbol"
        },
        "2 — the target lies strictly inside a range .pdata gives a function",
        "2 — the slot is one the loader rewrites",
        "1 — the slot lies in a writable section",
    ] {
        assert!(summary.contains(rule), "{rule}: {summary}");
    }
}

#[test]
fn x86_without_relocations_keeps_proposals_with_reasons() {
    let mut code = vec![0xCCu8; 0x300];
    branch(&mut code, 0xE8, 0x1000, 0x1100);
    branch(&mut code, 0xE9, 0x1005, 0x1180); // tail: walked, never offered
    code[0x100] = 0xE8; // 0x1100: a call into the entry's first instruction
    code[0x101..0x105].copy_from_slice(&rel32(0x1100, 0x1001));
    code[0x105] = 0xC3;
    branch(&mut code, 0xE8, 0x1180, 0x1200);
    code[0x185] = 0xC3;
    code[0x200] = 0xC3;
    let mut fixture = Fixture::x86().section(Section::text(code));
    fixture.entry_point = 0x1000;
    let image = PeImage::load(&fixture.build()).expect("loads");
    let map = FunctionMap::of(&image, None);
    let starts: Vec<u32> = map.functions().iter().map(|f| f.start).collect();
    assert_eq!(starts, [0x1000], "only the entry point is a start");
    let candidates: Vec<(u32, Vec<Evidence>)> = map
        .candidates()
        .iter()
        .map(|c| (c.start, c.evidence.clone()))
        .collect();
    assert_eq!(
        candidates,
        vec![
            (0x1001, vec![Evidence::DirectCall { site: 0x1100 }]),
            (0x1100, vec![Evidence::DirectCall { site: 0x1000 }]),
            (0x1200, vec![Evidence::DirectCall { site: 0x1180 }]),
        ]
    );
    use rdex::function_map::CandidateReason;
    assert_eq!(
        map.candidates()[0].reason,
        CandidateReason::Overlap {
            instruction: 0x1000
        }
    );
    assert_eq!(map.candidates()[1].reason, CandidateReason::NoRelocations);
    assert_eq!(map.candidates()[2].reason, CandidateReason::NoRelocations);
    assert_eq!(map.diagnostics().by_code("PE0376").len(), 1);
}

/// Task X86-RECALL C1 (V1): `without_x86_discovery` builds the same
/// functions and candidates as FACTS 29's x86 map (the sets on real images:
/// `x86_optout_sets.rs`). The fixture and the expectations are FACTS 29's own test
/// (`x86_call_targets_are_candidates_never_starts`, at 2b477cdd), word for
/// word; the reason is the one a FACTS 29 candidate deserializes with.
#[test]
fn without_x86_discovery_the_x86_map_is_facts_29s() {
    use rdex::function_map::{CandidateReason, FunctionMapOptions};
    let mut code = vec![0xCCu8; 0x300];
    branch(&mut code, 0xE8, 0x1000, 0x1100);
    branch(&mut code, 0xE9, 0x1005, 0x1180); // tail: walked, never offered
    code[0x100] = 0xE8; // 0x1100: a call into the entry's first instruction
    code[0x101..0x105].copy_from_slice(&rel32(0x1100, 0x1001));
    code[0x105] = 0xC3;
    branch(&mut code, 0xE8, 0x1180, 0x1200);
    code[0x185] = 0xC3;
    code[0x200] = 0xC3;
    let mut fixture = Fixture::x86().section(Section::text(code));
    fixture.entry_point = 0x1000;
    let image = PeImage::load(&fixture.build()).expect("loads");
    let options = FunctionMapOptions::new()
        .without_x86_discovery()
        .with_x86_discovery_trace();
    assert!(!options.x86_discovery() && FunctionMapOptions::new().x86_discovery());
    let map = FunctionMap::of_with(&image, None, &options).expect("no probe");
    let starts: Vec<u32> = map.functions().iter().map(|f| f.start).collect();
    assert_eq!(starts, [0x1000], "only the entry point is a start");
    let candidates: Vec<(u32, Vec<Evidence>)> = map
        .candidates()
        .iter()
        .map(|c| (c.start, c.evidence.clone()))
        .collect();
    assert_eq!(
        candidates,
        vec![
            (0x1100, vec![Evidence::DirectCall { site: 0x1000 }]),
            (0x1200, vec![Evidence::DirectCall { site: 0x1180 }]),
        ],
        "the tail target is walked but not offered; a call into a walked body is dropped"
    );
    assert!(
        map.candidates()
            .iter()
            .all(|c| c.reason == CandidateReason::Unproven)
    );
    for code in [
        "PE0370", "PE0371", "PE0372", "PE0373", "PE0374", "PE0375", "PE0376",
    ] {
        assert!(map.diagnostics().by_code(code).is_empty(), "{code}");
    }
    assert!(
        map.diagnostics().entries.iter().any(|d| d.message.contains(
            "2 unproven x86 call-target candidate(s) from the straight-line descent over 1 start(s)"
        )),
        "{}",
        map.diagnostics()
    );
    assert!(map.x86_discovery_trace().is_none());
    // The door without options discovers.
    assert_ne!(FunctionMap::of(&image, None), map);
}

// ===========================================================================
// Wave 6 task PAD, fix round 1: a `.pdata` begin in the filler, as the
// symbolizer and the other tables see it
// ===========================================================================

/// The entry `.pdata` names at 0x101c..0x1030: four `int3` to the 16-byte
/// boundary, then `ret` at 0x1020 — Chromium x64's shape (`0x090a99bc` →
/// `0x090a99c0`). The map's start is 0x1020 and the extent stays
/// 0x101c..0x1030.
const PAD_BEGIN: u32 = 0x101c;
const PAD_START: u32 = 0x1020;

/// An image with that one entry, and — when `export_old_begin` — an export
/// `Filler_Head` at the table's own `BeginAddress`, 0x101c; when
/// `entry_at_old_begin`, `AddressOfEntryPoint` is 0x101c too.
fn filler_fixture_with(export_old_begin: bool, entry_at_old_begin: bool) -> Vec<u8> {
    let mut code = vec![0xCCu8; 0x100];
    code[(PAD_START - TEXT_RVA) as usize] = 0xC3;
    let mut rdata = vec![0u8; 0x10];
    rdata[0] = 0x01;
    let pdata = build_exception_blob(&[(PAD_BEGIN, 0x1030, RDATA_RVA)]);
    let mut fixture = Fixture::x64()
        .section(Section::text(code))
        .section(Section::rdata(rdata))
        .exception_directory(PDATA_RVA, &pdata);
    if export_old_begin {
        let exports = build_export_blob(
            DATA_RVA,
            "filler.dll",
            1,
            &[(Some("Filler_Head"), Exported::Rva(PAD_BEGIN))],
        );
        fixture = fixture
            .section(Section::data(exports.bytes.clone()))
            .directory(
                DIRECTORY_EXPORT,
                exports.directory_rva,
                exports.directory_size,
            );
    }
    if entry_at_old_begin {
        fixture.entry_point = PAD_BEGIN;
    }
    fixture.build()
}

fn filler_fixture(export_old_begin: bool) -> Vec<u8> {
    filler_fixture_with(export_old_begin, false)
}

/// Fix round 1, I2: an address in the filler the start moved over is inside
/// the function's extent, but it is not the function's entry. Before the
/// fix, 0x101c (an `int3`) and 0x1020 (the first instruction) both answered
/// `sub_…1020+0x0` — a crash at the padding read as a crash at the entry.
/// The filler answers `<function>$filler_<extent VA>`, measured from the
/// extent's begin, the shape a chained fragment below its primary already
/// has.
#[test]
fn an_address_in_the_filler_before_a_moved_start_does_not_answer_the_entry() {
    let file = filler_fixture(false);
    let (memory, mut symbolizer, base) = symbolize(&file);
    let mut resolved = |rva: u32| {
        symbolizer
            .resolve_address(&memory, base + u64::from(rva))
            .map(|r| (r.symbol.name.clone(), r.offset))
    };
    let entry = resolved(PAD_START);
    let function = format!("sub_{:X}", base + u64::from(PAD_START));
    assert_eq!(entry, Some((Some(function.clone()), 0)));
    let filler = resolved(PAD_BEGIN);
    assert_ne!(
        filler, entry,
        "the int3 at {PAD_BEGIN:#x} answers what the first instruction at {PAD_START:#x} answers"
    );
    assert_eq!(
        filler,
        Some((
            Some(format!(
                "{function}$filler_{:X}",
                base + u64::from(PAD_BEGIN)
            )),
            0
        )),
        "the filler is named as the filler of the function whose extent holds it"
    );
    assert_eq!(
        resolved(PAD_BEGIN + 2),
        Some((
            Some(format!(
                "{function}$filler_{:X}",
                base + u64::from(PAD_BEGIN)
            )),
            2
        ))
    );
    assert_eq!(resolved(PAD_START + 1), Some((Some(function), 1)));
}

/// Fix round 1, I3: a table that names the `.pdata` entry's own
/// `BeginAddress` — here an export — names the function the entry is, not a
/// second function at the filler. Before the fix, 0x101c was listed as a
/// function of its own, with no extent and no note.
#[test]
fn a_table_naming_the_old_begin_joins_the_moved_function() {
    let file = filler_fixture(true);
    let image = PeImage::load(&file).unwrap();
    let map = FunctionMap::of(&image, None);
    let starts: Vec<u32> = map.functions().iter().map(|f| f.start).collect();
    assert_eq!(
        starts,
        [PAD_START],
        "the export at the old begin {PAD_BEGIN:#x} is not a function of its own: {}",
        map.diagnostics()
    );
    let moved = function(&map, PAD_START);
    assert!(
        moved
            .evidence
            .iter()
            .any(|e| matches!(e, Evidence::Seed(EntryKind::Export { .. }))),
        "the export's evidence joins the function .pdata puts there: {:?}",
        moved.evidence
    );
    let note = map.diagnostics().by_code("PE0116");
    assert!(
        note.iter().any(|e| e.message.contains("0x101c")
            && e.message.contains("0x1020")
            && e.message.contains("export")),
        "PE0116 says a table named the old begin and where it was joined: {}",
        map.diagnostics()
    );
}

/// Fix round 2, item 3: a name a table gives the old `BeginAddress` is a
/// name of the moved function, ranked as it would be at the start — an
/// export's name, the strongest a table gives. Before, the export's
/// evidence joined the function but its name was lost: the symbolizer
/// answered `sub_…1020`.
#[test]
fn an_export_at_the_old_begin_names_the_moved_function() {
    let file = filler_fixture(true);
    let image = PeImage::load(&file).unwrap();
    let map = FunctionMap::of(&image, None);
    assert_eq!(
        function(&map, PAD_START).name,
        Name::Exported("Filler_Head".to_string()),
        "{}",
        map.diagnostics()
    );
    let (memory, mut symbolizer, base) = symbolize(&file);
    let resolved = symbolizer
        .resolve_address(&memory, base + u64::from(PAD_START))
        .map(|r| (r.symbol.name.clone(), r.offset));
    assert_eq!(
        resolved,
        Some((Some("Filler_Head".to_string()), 0)),
        "the symbolizer resolves the moved function by the export's name"
    );
}

/// Fix round 2, item 2: PE0116 says what happened to the function's name.
/// With the entry point at the old begin, its evidence joins the moved
/// function and names it (`DllEntryPoint`/`start`); the note said "the
/// function keeps its own name", which was false.
#[test]
fn the_note_on_a_table_at_the_old_begin_says_what_the_function_is_named() {
    let file = filler_fixture_with(false, true);
    let image = PeImage::load(&file).unwrap();
    let map = FunctionMap::of(&image, None);
    let moved = function(&map, PAD_START);
    let name = map.name_of(moved);
    assert_ne!(
        moved.name,
        Name::Synthetic,
        "the entry point names the moved function"
    );
    let note = map.diagnostics().by_code("PE0116");
    let joined = note
        .iter()
        .find(|e| e.message.contains("0x101c") && e.message.contains("entry point"))
        .unwrap_or_else(|| panic!("a note names the hit: {}", map.diagnostics()));
    assert!(
        joined
            .message
            .contains(&format!("0x1020 (now named {name})"))
            && !joined.message.contains("keeps its own name"),
        "the note says the function is now named {name}: {}",
        joined.message
    );
}

// ===========================================================================
// Task R7: the map as an analysis input — its fingerprint, recorded, and `==`
// as "the same facts"
// ===========================================================================

/// The fingerprints of two fixture maps, hex: the x64 fixture above
/// (`.pdata` extents and a fragment, exports named and by ordinal, an import
/// thunk, the entry point, a data export) and the discovery fixture with its
/// Guard CF table (direct calls, relocated pointers, candidates). A platform,
/// a Rust version or a hash library that moved either is red here by name.
/// Re-take them only with a new `DOMAIN` in `function_map/fingerprint.rs`:
/// consumers store fingerprints.
const X64_FIXTURE_FINGERPRINT: &str =
    "aa2e5b879b74c41a68d35857b4f3421a331cc153176381a123dddf7a3954ce1b";
const DISCOVERY_FIXTURE_FINGERPRINT: &str =
    "cfe5a98d11dee027466f6482a1c1ec51c40b029219626a0278e6a8631ddf80ef";

#[test]
fn the_fingerprints_of_the_fixture_maps_are_recorded() {
    for (what, file, recorded) in [
        ("x64 fixture", x64_fixture().file, X64_FIXTURE_FINGERPRINT),
        (
            "discovery fixture",
            discovery_fixture(true),
            DISCOVERY_FIXTURE_FINGERPRINT,
        ),
    ] {
        let image = PeImage::load(&file).unwrap();
        let map = FunctionMap::of(&image, None);
        assert_eq!(
            map.fingerprint().to_string(),
            recorded,
            "the {what}'s map has another fingerprint than the one recorded: the facts of the fixture changed (then re-take it, with a new DOMAIN if the encoding moved), or the encoding, SHA-256 or the platform did; {map:#?}"
        );
    }
}

/// The same image read from a file and from guest memory is the same facts:
/// `of_mapped_memory` prepends the loader's notes about the mapped headers to
/// the diagnostics, which are carried beside the facts and not compared.
/// Whether the two reads' diagnostics differ is pinned per fixture (review
/// M5): the x64 fixture's mapped headers draw no note, so its leg is plain
/// equality; the discovery fixture's do, so its leg is `==` over different
/// diagnostics, and that leg is the one this test exists for.
#[test]
fn a_map_read_from_memory_is_the_map_of_the_file_whatever_its_diagnostics() {
    for (what, file, diagnostics_differ) in [
        ("x64 fixture", x64_fixture().file, false),
        ("discovery fixture", discovery_fixture(true), true),
    ] {
        let image = PeImage::load(&file).unwrap();
        let mut memory = OwnedMemory::new();
        image.map_into(&mut memory).expect("the fixture maps");
        let filed = FunctionMap::of(&image, None);
        let mapped = FunctionMap::of_mapped_memory(&memory, image.base(), None).unwrap();
        assert_eq!(
            filed.diagnostics() != mapped.diagnostics(),
            diagnostics_differ,
            "{what}: whether the file read and the memory read carry different diagnostics changed; file: {}; memory: {}",
            filed.diagnostics(),
            mapped.diagnostics()
        );
        assert_eq!(filed.functions(), mapped.functions());
        assert_eq!(filed.fingerprint(), mapped.fingerprint());
        assert_eq!(filed, mapped);
        let mut hashes = std::collections::HashSet::new();
        hashes.insert(std::sync::Arc::new(filed));
        assert!(
            hashes.contains(&std::sync::Arc::new(mapped)),
            "Hash agrees with =="
        );
    }
}

/// Task R7 fix round 1 (review M1, M2): a map read back through `serde` is
/// the map that was written — the same facts, the same fingerprint, and the
/// same answer to every lookup — and the blob carries neither the fingerprint
/// nor the lookup indexes, which the read rebuilds from the facts. Runs in the
/// gate's `clippy-no-pdb` step, the one shape with `serde` on.
#[cfg(feature = "serde")]
#[test]
fn a_map_read_back_through_serde_is_the_map_that_was_written() {
    for file in [x64_fixture().file, discovery_fixture(true)] {
        let image = PeImage::load(&file).unwrap();
        let map = FunctionMap::of(&image, None);
        let json = serde_json::to_value(&map).expect("serialises");
        let object = json.as_object().expect("a map is an object");
        for absent in ["fingerprint", "ranges", "data_segments"] {
            assert!(!object.contains_key(absent), "{absent} is not serialised");
        }
        let back: FunctionMap = serde_json::from_value(json).expect("deserialises");
        assert_eq!(back.fingerprint(), map.fingerprint());
        assert_eq!(back, map);
        assert_same_lookups(&map, &back, image.size_of_image());
    }
}

/// Every lookup `map` answers for an RVA below `size`, `other` answers the
/// same.
#[cfg(feature = "serde")]
fn assert_same_lookups(map: &FunctionMap, other: &FunctionMap, size: u64) {
    let size = u32::try_from(size).expect("a fixture is small");
    for rva in 0..size {
        assert_eq!(map.lookup(rva), other.lookup(rva), "lookup at {rva:#x}");
        assert_eq!(
            map.function_containing(rva),
            other.function_containing(rva),
            "function_containing at {rva:#x}"
        );
        assert_eq!(map.data_at(rva), other.data_at(rva), "data_at at {rva:#x}");
    }
}

/// Review M2: a blob whose lookup indexes were edited (or written by an
/// older rdex, which serialised them) is read with indexes rebuilt from its
/// facts, so it is `==` the original and answers every lookup the same.
#[cfg(feature = "serde")]
#[test]
fn indexes_in_a_serialised_map_are_never_believed() {
    let file = x64_fixture().file;
    let image = PeImage::load(&file).unwrap();
    let map = FunctionMap::of(&image, None);
    assert!(
        map.lookup(F_A).is_some() && map.data_at(G_COUNTER).is_some(),
        "the fixture answers a function and a data lookup, so a wrong index would show"
    );
    let mut json = serde_json::to_value(&map).expect("serialises");
    let object = json.as_object_mut().expect("an object");
    // Every range claims the whole image for function 0, and every data
    // segment the whole image for symbol 0.
    object.insert("ranges".to_string(), serde_json::json!([[0, u32::MAX, 0]]));
    object.insert(
        "data_segments".to_string(),
        serde_json::json!([[0, u32::MAX, 0]]),
    );
    let tampered: FunctionMap = serde_json::from_value(json).expect("deserialises");
    assert_eq!(tampered, map);
    assert_same_lookups(&map, &tampered, image.size_of_image());
}

// ===========================================================================
// x86 discovery's serde legs, here because the gate runs this target with
// `serde` on (moved from the lib's unit tests, which it runs without)
// ===========================================================================

#[cfg(feature = "serde")]
#[test]
fn old_shape_map_defaults_candidates_to_unproven() {
    use rdex::function_map::{CandidateReason, FunctionMap};
    // Literal old wire shape: neither a CandidateReason nor a fingerprint.
    let old = r#"{"base":268435456,"is_64_bit":false,"functions":[],
        "candidates":[{"start":4608,"evidence":[{"DirectCall":{"site":4096}}]}],
        "data":[],"work":0,"diagnostics":{"entries":[]},"managed":null}"#;
    let map: FunctionMap = serde_json::from_str(old).expect("pre-reason map loads");
    assert_eq!(map.candidates()[0].reason, CandidateReason::Unproven);
    assert_eq!(map.candidates()[0].start, 0x1200);
    assert_eq!(
        map,
        serde_json::from_str::<FunctionMap>(&serde_json::to_string(&map).unwrap()).unwrap()
    );
}

#[cfg(feature = "serde")]
#[test]
fn build_trace_is_not_a_serialized_or_fingerprinted_fact() {
    use rdex::function_map::FunctionMap;
    let mut fixture = Fixture::x86().section(Section::text(vec![0xC3; 0x10]));
    fixture.entry_point = 0x1000;
    let image = PeImage::load(&fixture.build()).expect("loads");
    // Review L-f: the trace is built only on request.
    assert!(
        FunctionMap::of(&image, None)
            .x86_discovery_trace()
            .is_none()
    );
    let options = rdex::function_map::FunctionMapOptions::new().with_x86_discovery_trace();
    let map = FunctionMap::of_with(&image, None, &options).expect("no probe");
    assert!(map.x86_discovery_trace().is_some());
    assert_eq!(map, FunctionMap::of(&image, None));
    let restored: FunctionMap =
        serde_json::from_str(&serde_json::to_string(&map).unwrap()).unwrap();
    assert!(restored.x86_discovery_trace().is_none());
    assert_eq!(map, restored);
    assert_eq!(map.fingerprint(), restored.fingerprint());
}

// ===========================================================================
// Task X86-REVIEWFIX (adversarial review Low 3): a refused Guard CF table
// refuses x86 discovery, as the decision laboratory refuses the image
// ===========================================================================

/// A PE32 image whose entry calls a function nothing else names (0x1100),
/// with one HIGHLOW site (a `mov eax, imm32` at 0x1005 naming 0x1200), and a
/// load config whose Guard CF function table is `guard_cf_function_table`.
fn guard_cf_image(guard_cf_function_table: (u64, u64)) -> PeImage {
    let mut code = vec![0xCC; 0x300];
    code[0..5].copy_from_slice(&[0xE8, 0xFB, 0x00, 0x00, 0x00]);
    code[5] = 0xB8;
    code[6..10].copy_from_slice(&((PREFERRED_BASE_32 as u32) + 0x1200).to_le_bytes());
    code[10] = 0xC3;
    code[0x100] = 0xC3;
    code[0x200] = 0xC3;
    let config = build_load_config_blob(
        false,
        &LoadConfig {
            size: LOAD_CONFIG_32_THROUGH_GUARD_FLAGS,
            security_cookie: 0,
            se_handler_table: (0, 0),
            guard_cf_check_function_pointer: 0,
            guard_cf_function_table,
            guard_flags: 0,
        },
    );
    let mut fixture = Fixture::x86()
        .section(Section::text(code))
        .load_config(&config)
        .reloc_block(0x1000, &[(3, 0x006)]);
    fixture.entry_point = 0x1000;
    PeImage::load(&fixture.build()).expect("the fixture loads")
}

#[test]
fn a_refused_guard_cf_table_refuses_x86_discovery() {
    use rdex::function_map::FunctionMapOptions;
    // The control: no Guard CF table, so discovery runs and the call
    // target is a start.
    let plain = FunctionMap::of(&guard_cf_image((0, 0)), None);
    assert!(
        plain.functions().iter().any(|f| f.start == 0x1100),
        "with a readable load config discovery publishes the call target"
    );
    // The table runs past the image: its reader refuses it.
    let image = guard_cf_image((PREFERRED_BASE_32 + 0x10_0000, 4));
    let map = FunctionMap::of(&image, None);
    let without = FunctionMap::of_with(
        &image,
        None,
        &FunctionMapOptions::new().without_x86_discovery(),
    )
    .expect("no probe");
    assert!(
        map.diagnostics()
            .by_code("PE0091")
            .iter()
            .any(|d| d.subject.contains("GuardCFFunctionTable")
                || d.message.contains("GuardCFFunctionTable")),
        "{:?}",
        map.diagnostics()
    );
    assert!(
        map.diagnostics().by_code("PE0370").iter().any(|d| d
            .message
            .starts_with("x86 discovery was not run: the Guard CF function table was refused")),
        "{:?}",
        map.diagnostics()
    );
    assert!(!map.functions().iter().any(|f| f.start == 0x1100));
    assert_eq!(map.fingerprint(), without.fingerprint());
    assert_eq!(map.candidates(), without.candidates());
    // Discovery did not run, so a traced build keeps no trace (found by the
    // x86_discovery fuzz corpus: a trace without its bounds).
    let traced = FunctionMap::of_with(
        &image,
        None,
        &FunctionMapOptions::new().with_x86_discovery_trace(),
    )
    .expect("no probe");
    assert!(traced.x86_discovery_trace().is_none());
    assert_eq!(traced.fingerprint(), map.fingerprint());
}

// ===========================================================================
// Function::tier names every kind (adversarial review Low 4)
// ===========================================================================

/// The variants of the `enum` whose declaration line is `header` in `src`:
/// the identifiers that open an item at the enum's own brace depth.
fn enum_variants(src: &str, header: &str) -> Vec<String> {
    let start = src.find(header).unwrap_or_else(|| panic!("no `{header}`"));
    let body = &src[start + header.len()..];
    let mut variants = Vec::new();
    let mut depth = 1usize;
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") {
            continue;
        }
        if depth == 1 && !trimmed.starts_with('#') {
            let name: String = trimmed
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if name.starts_with(|c: char| c.is_ascii_uppercase()) {
                variants.push(name);
            }
        }
        for c in trimmed.chars() {
            match c {
                '{' | '(' => depth += 1,
                '}' | ')' => depth -= 1,
                _ => {}
            }
        }
        if depth == 0 {
            return variants;
        }
    }
    panic!("`{header}` is not closed")
}

/// The body of the function whose signature starts with `signature`.
fn fn_body<'a>(src: &'a str, signature: &str) -> &'a str {
    let start = src
        .find(signature)
        .unwrap_or_else(|| panic!("no `{signature}`"));
    let open = start + src[start..].find('{').expect("a body");
    let mut depth = 0usize;
    for (at, c) in src[open..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return &src[open..=open + at];
                }
            }
            _ => {}
        }
    }
    panic!("`{signature}` is not closed")
}

/// What keeps `body` from naming every one of `kinds` (`(path, variants)`)
/// in exactly one arm, with no wildcard arm a new kind could fall into:
/// empty when each is named once and nothing else is matched.
fn tier_naming_problems(body: &str, kinds: &[(&str, Vec<String>)]) -> Vec<String> {
    let mut problems = Vec::new();
    for (path, variants) in kinds {
        for variant in variants {
            let named = format!("{path}::{variant}");
            let times = body
                .match_indices(&named)
                .filter(|(at, _)| {
                    !body[at + named.len()..]
                        .starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
                })
                .count();
            if times != 1 {
                problems.push(format!("{named} is named {times} times, not once"));
            }
        }
    }
    for line in body.lines() {
        let pattern = line.trim().trim_start_matches('|').trim();
        let Some((head, _)) = pattern.split_once("=>") else {
            continue;
        };
        let head = head.trim();
        let bare = !head.is_empty()
            && head
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
        if bare || head.split('|').any(|alt| alt.trim() == "_") {
            problems.push(format!("a wildcard arm: `{}`", line.trim()));
        }
    }
    problems
}

/// `Function::tier`'s match names every `Evidence` and `EntryKind` variant
/// declared in the sources, each in exactly one arm, and has no wildcard:
/// a kind added later cannot take a tier it was never given. Which kind is
/// which tier is pinned by the crate's own tests (`function_map::x86::tests`);
/// what this checks is that the table is explicit, with the kinds read from
/// their declarations rather than typed again here.
#[test]
fn the_tier_names_every_evidence_and_seed_kind_with_no_wildcard() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let read = |file: &str| {
        std::fs::read_to_string(root.join(file)).unwrap_or_else(|e| panic!("{file}: {e}"))
    };
    let map_src = read("src/function_map.rs");
    let seeds_src = read("src/pe_seeds.rs");
    let kinds = [
        ("Evidence", enum_variants(&map_src, "pub enum Evidence {")),
        (
            "EntryKind",
            enum_variants(&seeds_src, "pub enum EntryKind {"),
        ),
    ];
    // The declarations are read, not empty: 11 evidence kinds and 13 seed
    // kinds when this test was written.
    assert!(kinds[0].1.len() >= 11, "{:?}", kinds[0].1);
    assert!(kinds[1].1.len() >= 13, "{:?}", kinds[1].1);
    let body = fn_body(&map_src, "pub fn tier(&self)");
    let problems = tier_naming_problems(body, &kinds);
    assert!(
        problems.is_empty(),
        "Function::tier must name every kind once, with no wildcard: {problems:#?}"
    );

    // The checker itself, on the real body with one change each: a
    // wildcard arm, a binding arm, a kind left out, a kind named twice.
    let anchor = "| Evidence::DelayLoadStub { .. } => false,";
    assert!(body.contains(anchor), "the tier body moved: {body}");
    let wildcard = body.replace(anchor, &format!("{anchor}\n            _ => false,"));
    assert_eq!(
        tier_naming_problems(&wildcard, &kinds),
        ["a wildcard arm: `_ => false,`"]
    );
    let binding = body.replace(anchor, &format!("{anchor}\n            other => false,"));
    assert_eq!(
        tier_naming_problems(&binding, &kinds),
        ["a wildcard arm: `other => false,`"]
    );
    let left_out = body.replace("| EntryKind::ScopeHandler", "");
    assert_ne!(left_out, body);
    assert_eq!(
        tier_naming_problems(&left_out, &kinds),
        ["EntryKind::ScopeHandler is named 0 times, not once"]
    );
    let twice = body.replace(
        "| Evidence::ImportThunk { .. }",
        "| Evidence::ImportThunk { .. }\n            | Evidence::Pdata { .. }",
    );
    assert_ne!(twice, body);
    assert_eq!(
        tier_naming_problems(&twice, &kinds),
        ["Evidence::Pdata is named 2 times, not once"]
    );
}

// ===========================================================================
// Task X86-DUMP-BOUNDS fix 3, fallback A+: the caller's x86 work scale
// ===========================================================================

/// A PE32 file whose entry calls `targets` starts into one long block, each
/// walked to its end: more instruction visits than the default allows from
/// 200 starts, for 196 KB of code.
fn shared_block_file(targets: u32) -> Vec<u8> {
    let block = 0x2_0000u32;
    let mut code = vec![0xCC; 0x3_0000];
    for n in 0..targets {
        let at = 0x1000 + 5 * n;
        let index = (at - 0x1000) as usize;
        code[index] = 0xE8;
        code[index + 1..index + 5].copy_from_slice(&(block + 16 * n - at - 5).to_le_bytes());
    }
    code[(5 * targets) as usize] = 0xC3;
    code[(block - 0x1000) as usize..(block - 0x1000 + 0x1_0000) as usize].fill(0x90);
    code[(block - 0x1000 + 0x1_0000) as usize] = 0xC3;
    // One block: page 0x3_0000, its 12 bytes, a HIGHLOW at 0x3_0000 and the
    // padding entry. The fixture's fixed `.reloc` RVA lies inside this code.
    let relocations = [0, 0, 3, 0, 12, 0, 0, 0, 0, 0x30, 0, 0];
    let mut fixture = Fixture::x86()
        .section(Section::text(code))
        .section(Section::new(
            ".reloc",
            0x3_2000,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            relocations.to_vec(),
        ))
        .directory(DIRECTORY_BASERELOC, 0x3_2000, 12)
        .size_of_image(0x3_3000);
    fixture.entry_point = 0x1000;
    fixture.build()
}

#[test]
fn the_x86_work_scale_is_held_to_its_range_and_off_by_default() {
    use rdex::function_map::FunctionMapOptions;
    use rdex::limits::MAX_X86_WORK_SCALE;
    assert_eq!(FunctionMapOptions::new().x86_work_scale(), 1);
    for (asked, taken) in [
        (0, 1),
        (1, 1),
        (4, 4),
        (MAX_X86_WORK_SCALE, MAX_X86_WORK_SCALE),
        (MAX_X86_WORK_SCALE + 1, MAX_X86_WORK_SCALE),
        (u32::MAX, MAX_X86_WORK_SCALE),
    ] {
        let options = FunctionMapOptions::new().with_x86_work_scale(asked);
        assert_eq!(options.x86_work_scale(), taken, "asked {asked}");
    }
    assert!(format!("{:?}", FunctionMapOptions::new()).contains("x86_work_scale: 1"));
}

/// Through the public door: a scale of one is no scale, row for row and
/// diagnostic for diagnostic; a scaled run goes further than the default's
/// cut, and says at what scale it ran; and the memory rows did not move.
#[test]
fn a_scaled_x86_map_goes_further_and_a_scale_of_one_is_the_default() {
    use rdex::function_map::{CandidateReason, FunctionMap, FunctionMapOptions};
    let file = shared_block_file(200);
    let build = |options: FunctionMapOptions| {
        FunctionMap::of_file_with(&file, &options.with_x86_discovery_trace()).expect("no probe")
    };
    let rows = |map: &FunctionMap| {
        let trace = map.x86_discovery_trace().expect("asked for");
        trace
            .bounds
            .iter()
            .map(|(&name, row)| (name, row.used, row.limit, row.bound))
            .collect::<Vec<_>>()
    };
    let plain = build(FunctionMapOptions::new());
    let one = build(FunctionMapOptions::new().with_x86_work_scale(1));
    assert_eq!(plain.fingerprint(), one.fingerprint());
    assert_eq!(rows(&plain), rows(&one));
    assert_eq!(
        format!("{:?}", plain.diagnostics()),
        format!("{:?}", one.diagnostics())
    );
    let trace = plain.x86_discovery_trace().unwrap();
    assert_eq!(trace.work_scale, 1);
    let visits = &trace.bounds["instruction_visits"];
    assert!(visits.bound, "the fixture is cut at the default");
    assert!(!plain.diagnostics().by_code("PE0115").is_empty());

    let scaled = build(FunctionMapOptions::new().with_x86_work_scale(8));
    let wide = scaled.x86_discovery_trace().unwrap();
    assert_eq!(wide.work_scale, 8);
    let further = &wide.bounds["instruction_visits"];
    assert_eq!(further.limit, 8 * visits.limit);
    assert!(!further.bound && further.used > visits.limit, "{further:?}");
    let not_judged = |map: &FunctionMap| {
        map.candidates()
            .iter()
            .filter(|c| matches!(c.reason, CandidateReason::NotJudged))
            .count()
    };
    assert!(not_judged(&plain) > 0 && not_judged(&scaled) == 0);
    assert!(scaled.diagnostics().by_code("PE0115").is_empty());
    assert!(
        scaled.diagnostics().by_code("PE0370")[0]
            .message
            .contains("caller work scale=8")
    );
    for name in [
        "retained_bytes",
        "unbacked_decode_entries",
        "unbacked_decode_pages",
        "decode_bytes",
        "walk_bytes",
        "candidates_including_roots",
        "jump_entries_per_table",
        "promotion_rounds",
    ] {
        assert_eq!(wide.bounds[name].limit, trace.bounds[name].limit, "{name}");
    }
    // Asked of a build that does not run discovery, it changes nothing.
    let off = FunctionMapOptions::new()
        .without_x86_discovery()
        .with_x86_work_scale(2);
    assert!(
        FunctionMap::of_file_with(&file, &off)
            .expect("no probe")
            .x86_discovery_trace()
            .is_none()
    );
}
