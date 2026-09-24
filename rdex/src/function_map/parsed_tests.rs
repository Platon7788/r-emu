//! Task FACADE2: the function map built over a [`ParsedImage`] — each
//! directory read once per context and never when handed in (B1), and the
//! handler names a delay-load IAT slot gives (B2).

use super::*;
use crate::parsed_image::pe_fixture::*;
use crate::parsed_image::reads;
use crate::pe_exception::read_pe_exception_directory_typed;
use crate::pe_exports::read_pe_exports_typed;
use crate::pe_imports::{read_pe_delay_imports_typed, read_pe_imports_with_notes_typed};
use crate::pe_seeds::{cxx_seeds_from_parsed, scope_seeds_from_parsed};
use crate::pointer_tables::pointer_tables_from_parsed;

/// The first function's `__except` filter: its handler is an import thunk.
const IMPORT_FILTER: u32 = TEXT_RVA + 0x100;
/// The second function's `__except` filter: its handler is a thunk through a
/// **delay-load** IAT slot.
const DELAY_FILTER: u32 = TEXT_RVA + 0x140;
/// The thunk `jmp [__imp___C_specific_handler]` through the import slot.
const IMPORT_THUNK: u32 = TEXT_RVA + 0x200;
/// The thunk `jmp [delay slot]` through the delay-load IAT slot.
const DELAY_THUNK: u32 = TEXT_RVA + 0x210;
/// Where the delay-load directory is laid out: past the fixture's usual
/// sections, so `SizeOfImage` is raised to hold it.
const DIDAT_RVA: u32 = 0x5000;

/// `FF 25 disp32` at `at` (an RVA in `.text`) through the slot at `slot`.
fn put_thunk(code: &mut [u8], at: u32, slot: u32) {
    let disp = i64::from(slot) - i64::from(at + 6);
    let o = (at - TEXT_RVA) as usize;
    code[o..o + 2].copy_from_slice(&[0xFF, 0x25]);
    code[o + 2..o + 6].copy_from_slice(&(disp as i32).to_le_bytes());
}

/// An `UNWIND_INFO` (version 1, `EHANDLER | UHANDLER`, no codes) naming
/// `handler`, followed by a one-record `SCOPE_TABLE_AMD64`.
fn unwind_info(handler: u32, record: [u32; 4]) -> Vec<u8> {
    let mut info = vec![(3 << 3) | 1, 0, 0, 0];
    info.extend_from_slice(&handler.to_le_bytes());
    info.extend_from_slice(&1u32.to_le_bytes());
    for field in record {
        info.extend_from_slice(&field.to_le_bytes());
    }
    info
}

/// An x64 image with every directory the map reads over a [`ParsedImage`]:
/// `.pdata`, exports, imports and delay-load imports. Two functions have a
/// handler:
///
/// * `TEXT..TEXT+0x30` names an import thunk (`ntdll!__C_specific_handler`),
///   and its one scope record passes the structural test, so its filter is a
///   start with or without the name;
/// * `TEXT+0x40..TEXT+0x70` names a thunk through a **delay-load** IAT slot
///   (`vcruntime140!__C_specific_handler`), and its one scope record's
///   `JumpTarget` lies outside the function, so the structural test refuses
///   it: its filter at [`DELAY_FILTER`] is a start **only** when the handler
///   is named — through the delay-load slot (task FACADE2 B2).
pub(super) fn fixture_image() -> Vec<u8> {
    let imports = build_import_blob(
        RDATA_RVA,
        8,
        &[Library::new(
            "ntdll.dll",
            &[Wanted::Name("__C_specific_handler")],
        )],
    );
    let delay = build_delay_import_blob(
        DIDAT_RVA,
        8,
        &[Library::new(
            "vcruntime140.dll",
            &[Wanted::Name("__C_specific_handler")],
        )],
    );
    let mut code = vec![0xC3u8; 0x300];
    put_thunk(
        &mut code,
        IMPORT_THUNK,
        imports.slot_of("__C_specific_handler"),
    );
    put_thunk(
        &mut code,
        DELAY_THUNK,
        delay.slot_of("__C_specific_handler"),
    );
    let exports = build_export_blob(
        DATA_RVA,
        "fixture.dll",
        1,
        &[(Some("Exported"), Exported::Rva(TEXT_RVA + 0x80))],
    );
    let mut data = exports.bytes.clone();
    data.resize(0x400, 0);
    let first_info = DATA_RVA + 0x200;
    let second_info = DATA_RVA + 0x300;
    for (at, info) in [
        (
            first_info,
            unwind_info(
                IMPORT_THUNK,
                [TEXT_RVA, TEXT_RVA + 0x10, IMPORT_FILTER, TEXT_RVA + 0x08],
            ),
        ),
        (
            second_info,
            unwind_info(
                DELAY_THUNK,
                [
                    TEXT_RVA + 0x40,
                    TEXT_RVA + 0x50,
                    DELAY_FILTER,
                    TEXT_RVA + 0x2F0,
                ],
            ),
        ),
    ] {
        let o = (at - DATA_RVA) as usize;
        data[o..o + info.len()].copy_from_slice(&info);
    }
    Fixture::x64()
        .size_of_image(0x6000)
        .section(Section::text(code))
        .imports(&imports)
        .section(Section::data(data))
        .directory(
            DIRECTORY_EXPORT,
            exports.directory_rva,
            exports.directory_size,
        )
        .exception_directory(
            PDATA_RVA,
            &build_exception_blob(&[
                (TEXT_RVA, TEXT_RVA + 0x30, first_info),
                (TEXT_RVA + 0x40, TEXT_RVA + 0x70, second_info),
            ]),
        )
        .delay_imports(&delay)
        .build()
}

/// Two maps are one: `==`, the same fingerprint, the same diagnostics.
fn assert_same(label: &str, old: &FunctionMap, new: &FunctionMap) {
    assert!(old == new, "{label}: the maps are not ==");
    assert_eq!(old.fingerprint(), new.fingerprint(), "{label}: fingerprint");
    assert_eq!(old.diagnostics(), new.diagnostics(), "{label}: diagnostics");
}

/// The count leg of B1 over `image`: `FunctionMap::of` reads each directory
/// once — `.pdata` too, which the builder read itself and then `cxx_seeds`
/// read again before FACADE2 — a context shared with R1's three readers
/// still reads each once, and one with every directory handed in reads
/// none. `(exception directory, exports, imports, delay imports)`.
fn count_reads(image: &PeImage) {
    reads::take_all();
    let old = FunctionMap::of(image, None);
    assert_eq!(
        reads::take_all(),
        (1, 1, 1, 1),
        "FunctionMap::of: each directory once (.pdata was read twice before FACADE2: the builder, then cxx_seeds)"
    );

    let parsed = ParsedImage::new(image);
    let new = FunctionMap::of_parsed(&parsed, None);
    assert_eq!(
        reads::take_all(),
        (1, 1, 1, 1),
        "of_parsed over a fresh context: each directory once"
    );
    assert_same("of_parsed over a fresh context", &old, &new);

    // VectRE's order: the seeds, the pointer tables, then the map, one context.
    let names = |_: u64| None::<String>;
    let shared = ParsedImage::new(image);
    let _ = scope_seeds_from_parsed(&shared, &names);
    let _ = cxx_seeds_from_parsed(&shared, &names);
    let _ = pointer_tables_from_parsed(&shared, None, &[]);
    let map = FunctionMap::of_parsed(&shared, None);
    assert_eq!(
        reads::take_all(),
        (1, 1, 1, 1),
        "one context shared by the three R1 readers and the map: each directory once"
    );
    assert_same("of_parsed over a shared context", &old, &map);

    let functions = read_pe_exception_directory_typed(image).expect("pdata");
    let exports = read_pe_exports_typed(image).expect("exports");
    let (imports, notes) = read_pe_imports_with_notes_typed(image).expect("imports");
    let delay = read_pe_delay_imports_typed(image).expect("delay imports");
    reads::take_all();
    let handed = ParsedImage::new(image)
        .with_exception_directory(&functions[..])
        .with_exports(&exports[..])
        .with_imports(&imports[..], &notes[..])
        .with_delay_imports(&delay[..]);
    assert!(handed.discarded().is_empty(), "{:?}", handed.discarded());
    let map = FunctionMap::of_parsed(&handed, None);
    assert_eq!(
        reads::take_all(),
        (0, 0, 0, 0),
        "every directory handed in: none read inside rdex"
    );
    assert_same("of_parsed over a handed-in context", &old, &map);
}

/// B1's count leg on a crate-built image, every host.
#[test]
fn the_map_over_a_parsed_image_reads_each_directory_once_and_nothing_handed_in() {
    let file = fixture_image();
    let image = PeImage::load(&file).expect("the fixture loads");
    assert_eq!(
        read_pe_exception_directory_typed(&image).map(|t| t.len()),
        Ok(2)
    );
    assert_eq!(read_pe_delay_imports_typed(&image).map(|d| d.len()), Ok(1));
    count_reads(&image);
}

/// The same leg on a shipped image.
#[test]
#[cfg(all(windows, target_arch = "x86_64"))]
fn the_map_over_a_parsed_image_reads_each_directory_once_on_kernelbase() {
    let path = r"C:\Windows\System32\kernelbase.dll";
    let file = std::fs::read(path).unwrap_or_else(|error| panic!("{path}: {error}"));
    let image = PeImage::load(&file).expect("kernelbase.dll loads");
    count_reads(&image);
}

/// A refused exception directory handed in is the refusal the map names, as
/// if it had read it: the same `PE0091` sentence.
#[test]
fn a_refusal_handed_in_is_the_refusal_the_map_names() {
    let file = fixture_image();
    let image = PeImage::load(&file).expect("the fixture loads");
    let refusal = crate::pe_exception::PeExceptionError::NotSorted {
        rva: PDATA_RVA,
        first_unsorted: 1,
        begin: 1,
        previous_begin: 2,
    };
    let parsed = ParsedImage::new(&image).with_exception_directory_result(Err(&refusal));
    let map = FunctionMap::of_parsed(&parsed, None);
    let named = map
        .diagnostics()
        .iter()
        .find(|e| e.subject == "exception directory")
        .unwrap_or_else(|| panic!("no refusal named: {:?}", map.diagnostics()));
    assert!(
        named
            .message
            .ends_with(&format!("{:#}", anyhow::Error::from(refusal.clone()))),
        "{}",
        named.message
    );
    assert!(
        map.functions().iter().all(|f| !f
            .evidence
            .iter()
            .any(|e| matches!(e, Evidence::Pdata { .. }))),
        "a refused .pdata gives no Pdata evidence"
    );
}

/// Whether `map` lists a function starting at `rva` with a scope-filter
/// seed among its evidence.
fn is_scope_filter(map: &FunctionMap, rva: u32) -> bool {
    map.function_starting_at(rva).is_some_and(|f| {
        f.evidence
            .iter()
            .any(|e| matches!(e, Evidence::Seed(EntryKind::ScopeFilter)))
    })
}

/// Task FACADE2 B2 (R7's gap 5): a handler reached through a thunk on a
/// **delay-load** IAT slot is named by that slot's import, so its scope
/// table is read by name. The fixture's second function names
/// `vcruntime140!__C_specific_handler` that way, and its one record fails
/// the structural test (its `JumpTarget` is outside the function), so its
/// filter is a start only through the name. The first function's handler is
/// an ordinary import thunk and its record passes the structure: its filter
/// is a start either way (the fixture's control). With the delay-load
/// directory handed in empty, the second filter is gone — the delay-load
/// slot is what names it.
#[test]
fn a_handler_named_through_a_delay_load_slot_has_its_scope_table_read() {
    let file = fixture_image();
    let image = PeImage::load(&file).expect("the fixture loads");
    let map = FunctionMap::of(&image, None);
    assert!(
        is_scope_filter(&map, IMPORT_FILTER),
        "control: the import-named handler's filter at {IMPORT_FILTER:#x} is a start: {:#?}",
        map.functions()
    );
    assert!(
        is_scope_filter(&map, DELAY_FILTER),
        "the handler named through the delay-load IAT slot: its scope table is read by name, so the filter at {DELAY_FILTER:#x} is a start: {:#?}\n{}",
        map.functions(),
        map.diagnostics()
    );

    let without = FunctionMap::of_parsed(
        &ParsedImage::new(&image).with_delay_imports(Vec::new()),
        None,
    );
    assert!(
        is_scope_filter(&without, IMPORT_FILTER),
        "control, without the delay-load directory"
    );
    assert!(
        !is_scope_filter(&without, DELAY_FILTER),
        "without the delay-load slot's name the structural test decides, and it refuses the record"
    );
}

/// Fix round 1, M1: on a slot RVA listed in both the import table and the
/// delay-load table (hostile input only), the **import-table** name names
/// the handler — the first listing wins. The tables are handed in, so the
/// same slot can be put in both: the fixture's delay-load handler slot is
/// also listed as an import, once under a name that is not a handler's
/// (`GetTickCount`: the structure then decides, and refuses the record) and
/// once as `__C_specific_handler` with the delay-load table naming it
/// `GetTickCount`. Either way the import-table listing decides.
#[test]
fn on_a_slot_both_tables_list_the_import_table_name_wins() {
    let file = fixture_image();
    let image = PeImage::load(&file).expect("the fixture loads");
    let (imports, notes) = read_pe_imports_with_notes_typed(&image).expect("imports");
    let delay = read_pe_delay_imports_typed(&image).expect("delay imports");
    let slot = delay[0].iat_rva;
    let listed = |name: &str| PeImport {
        library: "hostile.dll".to_string(),
        name: ImportName::Named(name.to_string()),
        iat_rva: slot,
    };
    let renamed = |name: &str| {
        let mut table = delay.clone();
        table[0].name = ImportName::Named(name.to_string());
        table
    };
    let build = |imports: Vec<PeImport>, delay: Vec<PeImport>| {
        FunctionMap::of_parsed(
            &ParsedImage::new(&image)
                .with_imports(imports, &notes[..])
                .with_delay_imports(delay),
            None,
        )
    };

    // The import table says `GetTickCount`, the delay-load table
    // `__C_specific_handler`: the import's name, which is no handler's, so
    // the structure decides and the filter is not a start.
    let mut with_other = imports.clone();
    with_other.push(listed("GetTickCount"));
    let map = build(with_other, delay.clone());
    assert!(
        !is_scope_filter(&map, DELAY_FILTER),
        "the import table names slot {slot:#x} GetTickCount and must win over the delay-load table's __C_specific_handler"
    );

    // The other way round: the import table says `__C_specific_handler`.
    let mut with_handler = imports.clone();
    with_handler.push(listed("__C_specific_handler"));
    let map = build(with_handler, renamed("GetTickCount"));
    assert!(
        is_scope_filter(&map, DELAY_FILTER),
        "the import table names slot {slot:#x} __C_specific_handler and must win over the delay-load table's GetTickCount"
    );
}

/// Fix round 1, M1 and M5: `first_listing_per_slot` keeps the first listing
/// of each slot, borrows when there is nothing to change; and a PE32 image's
/// map never reads the delay-load directory.
#[test]
fn the_first_listing_of_a_slot_is_kept() {
    let at = |library: &str, iat_rva: u32| PeImport {
        library: library.to_string(),
        name: ImportName::Ordinal(1),
        iat_rva,
    };
    let imports = vec![at("a", 8), at("b", 16), at("c", 8)];
    let delay = vec![at("d", 16), at("e", 24)];
    let kept: Vec<String> = first_listing_per_slot(&imports, &delay)
        .iter()
        .map(|i| i.library.clone())
        .collect();
    assert_eq!(kept, ["a", "b", "e"]);
    let plain = vec![at("a", 8), at("b", 16)];
    assert!(matches!(
        first_listing_per_slot(&plain, &[]),
        std::borrow::Cow::Borrowed(_)
    ));
}

/// Fix round 1, M5: the map of a PE32 image does not read the delay-load
/// directory (it has no use for it: no `.pdata` to name handlers for, and
/// the stubs are an x64 rule), as before FACADE2.
#[test]
fn a_pe32_map_does_not_read_the_delay_load_directory() {
    let delay = build_delay_import_blob(
        DIDAT_RVA,
        4,
        &[Library::new(
            "vcruntime140.dll",
            &[Wanted::Name("Anything")],
        )],
    );
    let file = Fixture::x86()
        .size_of_image(0x6000)
        .section(Section::text(vec![0xC3; 0x10]))
        .delay_imports(&delay)
        .build();
    let image = PeImage::load(&file).expect("the PE32 fixture loads");
    assert_eq!(read_pe_delay_imports_typed(&image).map(|d| d.len()), Ok(1));
    reads::take_all();
    let _ = FunctionMap::of(&image, None);
    let (_, _, _, delay_reads) = reads::take_all();
    assert_eq!(delay_reads, 0, "a PE32 map read the delay-load directory");
}
