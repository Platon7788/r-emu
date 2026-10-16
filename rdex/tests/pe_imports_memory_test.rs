//! The import and delay-load readers over a module **mapped in guest
//! memory** (task R2, VectRE request R2), on fixtures: the same answer as
//! the file readers wherever memory can give it, a note where it cannot,
//! and a refusal by name for everything else. The host half — the same
//! comparison over the modules of a real dump — is
//! `pe_imports_memory_host_oracle.rs`.

mod pe_fixture;

use pe_fixture::*;
use rdex::pe_imports::{ImportName, ImportNote, PeImportsError};
use rdex::process_trait::ModuleInfo;
use rdex::{
    PeImage, read_pe_delay_imports, read_pe_delay_imports_from_memory,
    read_pe_delay_imports_from_memory_typed, read_pe_delay_imports_typed,
    read_pe_exports_from_memory, read_pe_imports, read_pe_imports_from_memory,
    read_pe_imports_from_memory_typed, read_pe_imports_from_memory_with_notes,
    read_pe_imports_from_memory_with_notes_typed, read_pe_imports_typed,
    rebuild_imports_from_memory,
};
use remu64::Permission;
use remu64::memory::{MemoryTrait, OwnedMemory};

type Memory = OwnedMemory<{ remu64::DEFAULT_PAGE_SIZE }>;

/// The fixtures carry no relocations, so they are mapped where they ask.
const BASE_64: u64 = PREFERRED_BASE_64;
const BASE_32: u64 = PREFERRED_BASE_32;
const EXPORTER_BASE: u64 = 0x0002_0000_0000;

fn three_kinds() -> Vec<Library> {
    vec![
        Library::new(
            "KERNEL32.dll",
            &[
                Wanted::Name("GetCurrentThreadId"),
                Wanted::Name("SomeApiNobodyHasWritten"),
            ],
        ),
        Library::new("WS2_32.dll", &[Wanted::Ordinal(115)]),
        Library::new(
            "api-ms-win-core-heap-l1-1-0.dll",
            &[Wanted::Name("HeapAlloc")],
        ),
    ]
}

/// An image with an ordinary import directory of [`three_kinds`] and a
/// delay-load directory of the same, at `width`.
fn image_with_both(width: u32) -> (Vec<u8>, ImportBlob, ImportBlob) {
    let regular = build_import_blob(RDATA_RVA, width, &three_kinds());
    let delay = build_delay_import_blob(DATA_RVA, width, &three_kinds());
    let fixture = if width == 8 {
        Fixture::x64()
    } else {
        Fixture::x86()
    };
    let file = fixture
        .section(Section::text(vec![0xC3; 0x10]))
        .imports(&regular)
        .delay_imports(&delay)
        .build();
    (file, regular, delay)
}

fn map(memory: &mut Memory, file: &[u8], base: u64) -> PeImage {
    let image = PeImage::load_at(file, base).expect("the fixture loads");
    image.map_into(memory).expect("the fixture maps");
    image
}

fn base_for(width: u32) -> u64 {
    if width == 8 { BASE_64 } else { BASE_32 }
}

fn write_slot(memory: &mut Memory, at: u64, value: u64, width: u32) {
    memory
        .write_code(at, &value.to_le_bytes()[..width as usize])
        .unwrap();
}

// ===========================================================================
// The same answer as the file
// ===========================================================================

/// At both widths, mapped and not yet bound: every import and every
/// delay-load import the file reader gives, in the same order, with the
/// same slots — the API-set contract spelled as the image spells it.
#[test]
fn memory_reads_the_imports_the_file_reads_at_both_widths() {
    for width in [4u32, 8] {
        let (file, regular, delay) = image_with_both(width);
        let mut memory = Memory::new();
        let base = base_for(width);
        let image = map(&mut memory, &file, base);

        let from_file = read_pe_imports(&image).unwrap();
        let (from_memory, notes) = read_pe_imports_from_memory_with_notes(&memory, base).unwrap();
        assert_eq!(from_memory, from_file, "width {width}: imports");
        assert!(notes.is_empty(), "width {width}: {notes:?}");
        assert_eq!(from_memory.len(), regular.slots.len());
        assert!(
            from_memory
                .iter()
                .any(|import| import.library == "api-ms-win-core-heap-l1-1-0.dll"
                    && import.name == ImportName::Named("HeapAlloc".to_string())),
            "the contract is reported as declared, not resolved: {from_memory:?}"
        );
        assert_eq!(
            read_pe_imports_from_memory(&memory, base).unwrap(),
            from_memory,
            "width {width}: the plain door is the notes door without the notes"
        );

        let delay_file = read_pe_delay_imports(&image).unwrap();
        let delay_memory = read_pe_delay_imports_from_memory(&memory, base).unwrap();
        assert_eq!(
            delay_memory, delay_file,
            "width {width}: delay-load imports"
        );
        assert_eq!(delay_memory.len(), delay.slots.len());
    }
}

/// The loader's bind, and the delay helper's snap, overwrite the IATs; the
/// names come from the lookup tables and do not move.
#[test]
fn a_bound_iat_and_a_snapped_delay_iat_do_not_change_the_names() {
    for width in [4u32, 8] {
        let (file, regular, delay) = image_with_both(width);
        let mut memory = Memory::new();
        let base = base_for(width);
        let image = map(&mut memory, &file, base);
        let bound = if width == 8 {
            0x7ffa_1234_0000u64
        } else {
            0x7712_0000
        };
        for (index, (_, _, slot)) in regular.slots.iter().chain(&delay.slots).enumerate() {
            write_slot(
                &mut memory,
                base + u64::from(*slot),
                bound + 0x10 * index as u64,
                width,
            );
        }
        assert_eq!(
            read_pe_imports_from_memory(&memory, base).unwrap(),
            read_pe_imports(&image).unwrap(),
            "width {width}"
        );
        assert_eq!(
            read_pe_delay_imports_from_memory(&memory, base).unwrap(),
            read_pe_delay_imports(&image).unwrap(),
            "width {width}"
        );
    }
}

/// A module with no import and no delay-load directory reads as nothing,
/// from memory as from the file.
#[test]
fn a_module_with_no_import_directory_reads_as_no_imports() {
    let file = Fixture::x64()
        .section(Section::text(vec![0xC3; 0x10]))
        .build();
    let mut memory = Memory::new();
    map(&mut memory, &file, BASE_64);
    let (imports, notes) = read_pe_imports_from_memory_with_notes(&memory, BASE_64).unwrap();
    assert!(imports.is_empty() && notes.is_empty());
    assert!(
        read_pe_delay_imports_from_memory(&memory, BASE_64)
            .unwrap()
            .is_empty()
    );
}

// ===========================================================================
// A descriptor with no lookup table: noted in memory, never guessed
// ===========================================================================

/// The exporter the note's range is resolved against: `Alpha` and `Gamma`.
fn exporter() -> (Vec<u8>, u32, u32) {
    let blob = build_export_blob(
        DATA_RVA,
        "exporter.dll",
        1,
        &[
            (Some("Alpha"), Exported::Rva(0x1000)),
            (Some("Gamma"), Exported::Rva(0x1010)),
        ],
    );
    let file = Fixture::x64()
        .image_base(EXPORTER_BASE)
        .section(Section::text(vec![0xC3; 0x40]))
        .exports(&blob)
        .build();
    (file, 0x1000, 0x1010)
}

/// Descriptor 1 of the importer has `OriginalFirstThunk == 0`. The file
/// reader reads its names out of `FirstThunk`; memory, after the loader
/// bound it, cannot, and says so with a note whose range the rebuild
/// resolves by address to the very exports the file named.
#[test]
fn a_descriptor_without_a_lookup_table_is_noted_in_memory_and_its_range_rebuilds() {
    let libraries = [
        Library::new("KERNEL32.dll", &[Wanted::Name("GetCurrentThreadId")]),
        Library::new(
            "exporter.dll",
            &[Wanted::Name("Alpha"), Wanted::Name("Gamma")],
        ),
    ];
    let mut blob = build_import_blob(RDATA_RVA, 8, &libraries);
    // Null the second descriptor's OriginalFirstThunk only.
    blob.bytes[20..24].copy_from_slice(&0u32.to_le_bytes());
    let file = Fixture::x64()
        .image_base(BASE_64)
        .section(Section::text(vec![0xC3; 0x10]))
        .imports(&blob)
        .build();
    let (exporter_file, alpha, gamma) = exporter();

    let mut memory = Memory::new();
    let image = map(&mut memory, &file, BASE_64);
    let exporter_image = map(&mut memory, &exporter_file, EXPORTER_BASE);

    let from_file = read_pe_imports(&image).unwrap();
    assert_eq!(
        from_file.len(),
        3,
        "the file names all three: {from_file:?}"
    );

    // Not yet bound: FirstThunk still holds hint/name RVAs — and memory
    // still does not read names out of it. The rule is the backing's, not
    // a guess at whether this slot looks bound.
    let (unbound, unbound_notes) =
        read_pe_imports_from_memory_with_notes(&memory, BASE_64).unwrap();
    assert_eq!(unbound, from_file[..1].to_vec());
    assert_eq!(unbound_notes.len(), 1);

    // The loader's bind.
    let alpha_slot = blob.slot_of("Alpha");
    let gamma_slot = blob.slot_of("Gamma");
    write_slot(
        &mut memory,
        BASE_64 + u64::from(alpha_slot),
        EXPORTER_BASE + u64::from(alpha),
        8,
    );
    write_slot(
        &mut memory,
        BASE_64 + u64::from(gamma_slot),
        EXPORTER_BASE + u64::from(gamma),
        8,
    );

    let (imports, notes) = read_pe_imports_from_memory_with_notes_typed(&memory, BASE_64).unwrap();
    assert_eq!(
        imports,
        from_file[..1].to_vec(),
        "only the descriptor with a lookup table is listed"
    );
    assert_eq!(
        read_pe_imports_from_memory_typed(&memory, BASE_64).unwrap(),
        imports,
        "the plain door drops the note, as the export reader's does"
    );
    let [note] = notes.as_slice() else {
        panic!("one note, not {notes:?}");
    };
    assert_eq!(
        note,
        &ImportNote::NoNameTable {
            library: "exporter.dll".to_string(),
            descriptor: 1,
            first_thunk: alpha_slot,
            slots: 2,
            slot_width: 8,
        }
    );
    assert_eq!(note.iat_range(), Some((alpha_slot, 16)));
    let sentence = note.to_string();
    assert!(
        sentence.contains("exporter.dll")
            && sentence.contains("rebuild_imports_from_memory")
            && sentence.contains(&format!("{alpha_slot:#x}")),
        "{sentence}"
    );

    // The composition the note names: the range, resolved by address.
    let modules = [
        ModuleInfo {
            name: "exporter.dll".to_string(),
            base_address: EXPORTER_BASE,
            size: exporter_image.size_of_image(),
            path: None,
        },
        ModuleInfo {
            name: "importer.dll".to_string(),
            base_address: BASE_64,
            size: image.size_of_image(),
            path: None,
        },
    ];
    let exports_of = |base: u64| read_pe_exports_from_memory(&memory, base).ok();
    let (rebuilt, unresolved) = rebuild_imports_from_memory(
        &memory,
        BASE_64,
        note.iat_range().unwrap(),
        &modules,
        &exports_of,
    )
    .unwrap();
    assert!(unresolved.is_empty(), "{unresolved:?}");
    assert_eq!(
        rebuilt,
        from_file[1..].to_vec(),
        "the rebuild by address names what the file declared"
    );
}

// ===========================================================================
// Refusals, by name, in both backings
// ===========================================================================

/// A page the memory does not hold is an `Unreadable` naming the read and
/// the module — never zeros, never an empty list.
#[test]
fn a_page_the_memory_does_not_hold_is_refused_naming_the_read() {
    let (file, _, _) = image_with_both(8);
    let mut memory = Memory::new();
    map(&mut memory, &file, BASE_64);
    memory
        .unmap(BASE_64 + u64::from(RDATA_RVA), 0x1000)
        .unwrap();
    memory.unmap(BASE_64 + u64::from(DATA_RVA), 0x1000).unwrap();
    for (door, error) in [
        (
            "imports",
            read_pe_imports_from_memory_typed(&memory, BASE_64).unwrap_err(),
        ),
        (
            "delay-load",
            read_pe_delay_imports_from_memory_typed(&memory, BASE_64).unwrap_err(),
        ),
    ] {
        let PeImportsError::Unreadable {
            image, what, rva, ..
        } = &error
        else {
            panic!("{door}: {error:?}");
        };
        assert_eq!(
            image,
            &format!("the module mapped at {BASE_64:#x}"),
            "{door}"
        );
        assert!(what.contains("descriptor 0"), "{door}: {what}");
        assert!(*rva >= RDATA_RVA, "{door}: {rva:#x}");
        assert!(error.to_string().starts_with("reading "), "{error}");
    }
}

/// Headers that are not a PE's are refused with `mapped_headers`' sentence.
#[test]
fn memory_that_is_not_a_pe_is_refused_by_the_header_walk() {
    let mut memory = Memory::new();
    memory.map(BASE_64, 0x1000, Permission::READ).unwrap();
    for error in [
        read_pe_imports_from_memory_typed(&memory, BASE_64).unwrap_err(),
        read_pe_delay_imports_from_memory_typed(&memory, BASE_64).unwrap_err(),
    ] {
        assert!(
            matches!(&error, PeImportsError::Headers { reason } if reason.contains("MZ")),
            "{error:?}"
        );
    }
}

/// A library name one byte past `MAX_IMPORT_NAME_LENGTH` is refused in both
/// backings; one at the ceiling is read. The same bound for the same reason
/// as the export readers'.
#[test]
fn a_name_past_max_import_name_length_is_refused_in_both_backings() {
    let cap = rdex::limits::MAX_IMPORT_NAME_LENGTH;
    for (length, refused) in [(cap, false), (cap + 1, true)] {
        let name: &'static str = Box::leak("L".repeat(length).into_boxed_str());
        let blob = build_import_blob(RDATA_RVA, 8, &[Library::new(name, &[Wanted::Ordinal(1)])]);
        let size = (RDATA_RVA + blob.bytes.len() as u32).next_multiple_of(0x1000);
        let file = Fixture::x64()
            .size_of_image(size)
            .section(Section::text(vec![0xC3; 0x10]))
            .imports(&blob)
            .build();
        let mut memory = Memory::new();
        let image = map(&mut memory, &file, BASE_64);
        let from_file = read_pe_imports_typed(&image);
        let from_memory = read_pe_imports_from_memory_typed(&memory, BASE_64);
        if refused {
            for error in [from_file.unwrap_err(), from_memory.unwrap_err()] {
                assert!(
                    matches!(error, PeImportsError::NameTooLong { cap: c, .. } if c == cap),
                    "{error:?}"
                );
                assert!(error.to_string().contains("MAX_IMPORT_NAME_LENGTH"));
            }
        } else {
            assert_eq!(from_file.unwrap()[0].library.len(), cap);
            assert_eq!(from_memory.unwrap()[0].library.len(), cap);
        }
    }
}

/// A VA-based delay-load descriptor is refused by name in both backings.
#[test]
fn a_va_based_delay_load_descriptor_is_refused_in_both_backings() {
    let mut delay = build_delay_import_blob(DATA_RVA, 8, &three_kinds());
    delay.bytes[0..4].copy_from_slice(&0u32.to_le_bytes());
    let file = Fixture::x64()
        .section(Section::text(vec![0xC3; 0x10]))
        .delay_imports(&delay)
        .build();
    let mut memory = Memory::new();
    let image = map(&mut memory, &file, BASE_64);
    for error in [
        read_pe_delay_imports_typed(&image).unwrap_err(),
        read_pe_delay_imports_from_memory_typed(&memory, BASE_64).unwrap_err(),
    ] {
        assert!(
            matches!(
                error,
                PeImportsError::DelayNotRvaBased { attributes: 0, .. }
            ),
            "{error:?}"
        );
    }
}

/// A 64-bit lookup-table entry without the ordinal flag whose value does
/// not fit 32 bits names no hint/name entry. `object` masked it to 31 bits
/// and read whatever was there; the core refuses it naming the value.
#[test]
fn a_named_thunk_wider_than_an_rva_is_refused_in_both_backings() {
    let mut blob = build_import_blob(
        RDATA_RVA,
        8,
        &[Library::new(
            "KERNEL32.dll",
            &[Wanted::Name("GetCurrentThreadId")],
        )],
    );
    let lookup = (blob.lookup_table_rva() - blob.rva) as usize;
    let wide = 0x0000_0001_0000_2000u64;
    blob.bytes[lookup..lookup + 8].copy_from_slice(&wide.to_le_bytes());
    let file = Fixture::x64()
        .section(Section::text(vec![0xC3; 0x10]))
        .imports(&blob)
        .build();
    let mut memory = Memory::new();
    let image = map(&mut memory, &file, BASE_64);
    for error in [
        read_pe_imports_typed(&image).unwrap_err(),
        read_pe_imports_from_memory_typed(&memory, BASE_64).unwrap_err(),
    ] {
        assert!(
            matches!(error, PeImportsError::ThunkNotAnRva { value, .. } if value == wide),
            "{error:?}"
        );
    }
}

/// A descriptor chain that reaches `SizeOfImage` without its terminator is
/// refused as that, in both backings.
#[test]
fn a_descriptor_chain_without_a_terminator_is_refused_in_both_backings() {
    // One descriptor, then non-zero bytes to the end of the image: the
    // directory points at the last 20 bytes, whose descriptor names a
    // library and a FirstThunk but has no null one after it.
    let mut data = vec![0u8; 0x1000];
    let last = 0x1000 - 20;
    let rva = RDATA_RVA + last as u32;
    data[last + 12..last + 16].copy_from_slice(&(RDATA_RVA + 0x10).to_le_bytes());
    data[last + 16..last + 20].copy_from_slice(&(RDATA_RVA + 0x20).to_le_bytes());
    data[0x10..0x14].copy_from_slice(b"a.dl");
    let file = Fixture::x64()
        .size_of_image(RDATA_RVA + 0x1000)
        .section(Section::text(vec![0xC3; 0x10]))
        .section(Section::rdata(data))
        .directory(DIRECTORY_IMPORT, rva, 20)
        .build();
    let mut memory = Memory::new();
    let image = map(&mut memory, &file, BASE_64);
    for error in [
        read_pe_imports_typed(&image).unwrap_err(),
        read_pe_imports_from_memory_typed(&memory, BASE_64).unwrap_err(),
    ] {
        assert!(
            matches!(&error, PeImportsError::ChainUnterminated { which, .. } if which == "import"),
            "{error:?}"
        );
    }
}

/// `MAX_IAT_SLOTS` holds in memory too, over the slots of a descriptor
/// memory can only count: one past the ceiling is refused by name.
#[test]
fn slots_counted_but_not_named_are_held_to_max_iat_slots() {
    let slots = rdex::limits::MAX_IAT_SLOTS;
    let mut blob = build_import_blob(
        RDATA_RVA,
        8,
        &[Library::new("big.dll", &[Wanted::Ordinal(1)])],
    );
    blob.bytes[0..4].copy_from_slice(&0u32.to_le_bytes());
    // FirstThunk moved to a table past the fixture's sections.
    let table_rva = 0x10_0000u32;
    blob.bytes[16..20].copy_from_slice(&table_rva.to_le_bytes());
    let table_bytes = (u64::from(slots) + 2) * 8;
    let size = (u64::from(table_rva) + table_bytes).next_multiple_of(0x1000) as u32;
    let file = Fixture::x64()
        .size_of_image(size)
        .section(Section::text(vec![0xC3; 0x10]))
        .imports(&blob)
        .build();
    let mut memory = Memory::new();
    map(&mut memory, &file, BASE_64);
    let table = BASE_64 + u64::from(table_rva);
    let length = (size - table_rva) as usize;
    if !memory.is_mapped(table) {
        memory.map(table, length, Permission::READ).unwrap();
    }
    for count in [slots, slots + 1] {
        let mut bytes = vec![0u8; length];
        for slot in bytes.as_chunks_mut::<8>().0.iter_mut().take(count as usize) {
            slot.copy_from_slice(&0x7ffa_0000_1000u64.to_le_bytes());
        }
        memory.write_code(table, &bytes).unwrap();
        let outcome = read_pe_imports_from_memory_with_notes_typed(&memory, BASE_64);
        if count == slots {
            let (imports, notes) = outcome.unwrap();
            assert!(imports.is_empty());
            assert_eq!(notes[0].iat_range(), Some((table_rva, slots * 8)));
        } else {
            let error = outcome.unwrap_err();
            assert!(
                matches!(error, PeImportsError::TooManySlots { .. }),
                "{error:?}"
            );
            assert!(error.to_string().contains("MAX_IAT_SLOTS"));
        }
    }
}

// ===========================================================================
// Fix round 1, I1: an image read back out of memory is memory
// ===========================================================================

/// An image mapped at `base` whose one descriptor has no lookup table and
/// whose `FirstThunk` the "loader" bound to `bound`, read back through
/// `PeImage::from_mapped_memory` — what the symbolizer, the function map and
/// type recovery hand `read_pe_imports`.
fn bound_without_lookup_table(width: u32, bound: u64) -> (PeImage, ImportBlob, Memory) {
    let libraries = [
        Library::new("KERNEL32.dll", &[Wanted::Name("GetCurrentThreadId")]),
        Library::new("exporter.dll", &[Wanted::Name("Alpha")]),
    ];
    let mut blob = build_import_blob(RDATA_RVA, width, &libraries);
    blob.bytes[20..24].copy_from_slice(&0u32.to_le_bytes());
    let fixture = if width == 8 {
        Fixture::x64()
    } else {
        Fixture::x86()
    };
    let file = fixture
        .section(Section::text(vec![0xC3; 0x10]))
        .imports(&blob)
        .build();
    let base = base_for(width);
    let mut memory = Memory::new();
    map(&mut memory, &file, base);
    write_slot(
        &mut memory,
        base + u64::from(blob.slot_of("Alpha")),
        bound,
        width,
    );
    let image = PeImage::from_mapped_memory(&memory, base).expect("the module reads back");
    (image, blob, memory)
}

/// PE32 with a bound address at or above 2^31 (a large-address-aware
/// process under WOW64) and PE32+: `read_pe_imports` over the image read
/// back from memory names the descriptor with a lookup table and nothing
/// out of the bound `FirstThunk` — never `Ordinal(low 16 bits)`, never a
/// refusal of the whole directory.
#[test]
fn an_image_read_back_from_memory_does_not_name_a_bound_first_thunk() {
    for (width, bound) in [(4u32, 0x8012_3450u64), (8, 0x7ffa_1234_5678)] {
        let (mapped, blob, memory) = bound_without_lookup_table(width, bound);
        // The same bytes tagged the way a consumer tags its own dump copy
        // (R2 re-review, N4): the `Dump` branch, not only `Mapped`.
        let dump = mapped.clone().with_source(rdex::ImageSource::Dump);
        assert_eq!(dump.source(), rdex::ImageSource::Dump);
        let from_dump =
            read_pe_imports(&dump).unwrap_or_else(|error| panic!("width {width}: {error:#}"));
        let (_, dump_notes) = rdex::read_pe_imports_with_notes(&dump).unwrap();
        assert_eq!(dump_notes.len(), 1, "width {width}: {dump_notes:?}");
        let imports =
            read_pe_imports(&mapped).unwrap_or_else(|error| panic!("width {width}: {error:#}"));
        assert_eq!(imports, from_dump, "width {width}: Mapped and Dump alike");
        assert_eq!(
            imports,
            read_pe_imports_from_memory(&memory, base_for(width)).unwrap(),
            "width {width}: the image read back from memory is read as memory"
        );
        assert_eq!(imports.len(), 1, "width {width}: {imports:?}");
        assert_eq!(
            imports[0].name,
            ImportName::Named("GetCurrentThreadId".to_string())
        );
        assert!(
            imports
                .iter()
                .all(|import| import.iat_rva != blob.slot_of("Alpha")),
            "width {width}: the bound slot was named: {imports:?}"
        );
    }
}

/// The same image, through the doors that say what was not named: a note
/// from `read_pe_imports_with_notes`, a `Degraded` `PE0120` from
/// `read_pe_imports_with_diagnostics`, and the function map built over the
/// module carries it — the symbolizer's view of a module is that map.
#[test]
fn an_image_read_back_from_memory_says_which_descriptor_it_could_not_name() {
    for (width, bound) in [(4u32, 0x8012_3450u64), (8, 0x7ffa_1234_5678)] {
        let (image, blob, memory) = bound_without_lookup_table(width, bound);
        let (_, notes) = rdex::read_pe_imports_with_notes(&image).unwrap();
        assert_eq!(
            notes,
            vec![ImportNote::NoNameTable {
                library: "exporter.dll".to_string(),
                descriptor: 1,
                first_thunk: blob.slot_of("Alpha"),
                slots: 1,
                slot_width: width,
            }],
            "width {width}"
        );
        let (_, found) = rdex::read_pe_imports_with_diagnostics(&image).unwrap();
        let unnamed = found.by_code("PE0120");
        assert_eq!(unnamed.len(), 1, "width {width}: {found}");
        assert!(unnamed[0].message.contains("exporter.dll"), "{found}");
        let map = rdex::function_map::FunctionMap::of_mapped_memory(&memory, base_for(width), None)
            .unwrap();
        assert_eq!(
            map.diagnostics().by_code("PE0120").len(),
            1,
            "width {width}: {}",
            map.diagnostics()
        );
    }
}

/// Task FACADE2 B1 (R1 review F3's follow-up): the function map built over a
/// `ParsedImage` whose imports were **handed in** keeps the unnamed
/// descriptor's `PE0120`, as long as the notes were handed in with them —
/// for an image read back from memory (`Mapped`) and for a consumer's dump
/// copy (`Dump`), at both widths. The map is the one `FunctionMap::of`
/// builds: `==`, the same fingerprint, and the same diagnostics, the note
/// included.
#[test]
fn a_mapped_image_s_import_notes_survive_a_handed_in_import_table() {
    use rdex::facts::{FunctionMap, ParsedImage};
    for (width, bound) in [(4u32, 0x8012_3450u64), (8, 0x7ffa_1234_5678)] {
        let (mapped, _, _) = bound_without_lookup_table(width, bound);
        let dump = mapped.clone().with_source(rdex::ImageSource::Dump);
        for (source, image) in [("Mapped", &mapped), ("Dump", &dump)] {
            let label = format!("width {width}, {source}");
            let old = FunctionMap::of(image, None);
            assert_eq!(
                old.diagnostics().by_code("PE0120").len(),
                1,
                "{label}: {}",
                old.diagnostics()
            );
            let (imports, notes) = rdex::read_pe_imports_with_notes_typed(image).unwrap();
            assert_eq!(
                notes.len(),
                1,
                "{label}: the image has its unnamed descriptor"
            );
            let handed = ParsedImage::new(image).with_imports(&imports[..], &notes[..]);
            let map = FunctionMap::of_parsed(&handed, None);
            assert!(map == old, "{label}: the maps are not ==");
            assert_eq!(map.fingerprint(), old.fingerprint(), "{label}");
            assert_eq!(
                map.diagnostics(),
                old.diagnostics(),
                "{label}: the handed-in import table lost what the map says about it"
            );
        }
    }
}

// ===========================================================================
// Fix round 1, I2 and M4: the refusals the file readers gained
// ===========================================================================

/// A hint/name entry whose name is empty: the old `object` reader answered
/// `Named("")`; the core refuses it naming the entry.
#[test]
fn an_empty_import_name_is_refused_in_both_backings() {
    let mut blob = build_import_blob(
        RDATA_RVA,
        8,
        &[Library::new(
            "KERNEL32.dll",
            &[Wanted::Name("GetCurrentThreadId")],
        )],
    );
    let lookup = (blob.lookup_table_rva() - blob.rva) as usize;
    let hint_name = u64::from_le_bytes(blob.bytes[lookup..lookup + 8].try_into().unwrap());
    let name_at = (hint_name as u32 - blob.rva + 2) as usize;
    blob.bytes[name_at] = 0;
    let file = Fixture::x64()
        .section(Section::text(vec![0xC3; 0x10]))
        .imports(&blob)
        .build();
    let mut memory = Memory::new();
    let image = map(&mut memory, &file, BASE_64);
    for error in [
        read_pe_imports_typed(&image).unwrap_err(),
        read_pe_imports_from_memory_typed(&memory, BASE_64).unwrap_err(),
    ] {
        assert!(
            matches!(error, PeImportsError::EmptyImportName { .. }),
            "{error:?}"
        );
    }
}

/// A file whose descriptor says it was bound (`TimeDateStamp != 0`) and has
/// no lookup table holds addresses in `FirstThunk`: refused by that name,
/// not as whatever an address reads as.
#[test]
fn a_bound_file_descriptor_without_a_lookup_table_is_refused_as_bound() {
    let mut blob = build_import_blob(
        RDATA_RVA,
        8,
        &[Library::new(
            "KERNEL32.dll",
            &[Wanted::Name("GetCurrentThreadId")],
        )],
    )
    .without_lookup_tables();
    blob.bytes[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
    let file = Fixture::x64()
        .section(Section::text(vec![0xC3; 0x10]))
        .imports(&blob)
        .build();
    let image = PeImage::load(&file).unwrap();
    let error = read_pe_imports_typed(&image).unwrap_err();
    assert!(
        matches!(
            &error,
            PeImportsError::BoundWithoutLookupTable {
                time_date_stamp: u32::MAX,
                descriptor: 0,
                ..
            }
        ),
        "{error:?}"
    );
    assert!(error.to_string().contains("bound"), "{error}");
}

// ===========================================================================
// Fix round 1, M3: reads from a zeroed tail are named
// ===========================================================================

/// The file cut `keep` bytes into its last section (header index 1).
fn cut_last_section(mut file: Vec<u8>, keep: usize) -> Vec<u8> {
    let section_table = 0x40 + 4 + 20 + 112 + 8 * 16;
    let header = section_table + 40;
    let raw = u32::from_le_bytes(file[header + 20..header + 24].try_into().unwrap()) as usize;
    let raw_size = u32::from_le_bytes(file[header + 16..header + 20].try_into().unwrap()) as usize;
    assert_eq!(raw + raw_size, file.len(), "the section is last");
    file.truncate(raw + keep);
    file
}

#[test]
fn import_tables_read_from_a_zeroed_tail_are_named_pe0016() {
    let libraries = three_kinds();
    let regular = build_import_blob(RDATA_RVA, 8, &libraries);
    let file = Fixture::x64()
        .section(Section::text(vec![0xC3; 0x10]))
        .imports(&regular)
        .build();
    // Keep the descriptors; the lookup tables and strings read as zeros.
    let keep = 20 * (libraries.len() + 1);
    let (image, _) = PeImage::load_lenient(&cut_last_section(file, keep)).unwrap();
    assert_eq!(image.truncated_ranges().len(), 1);
    let (_, found) = rdex::read_pe_imports_with_diagnostics(&image).unwrap();
    let tainted = found.by_code("PE0016");
    assert!(!tainted.is_empty(), "{found}");
    assert!(
        tainted
            .iter()
            .all(|entry| entry.subject == "section .rdata"),
        "{found}"
    );
    assert!(
        tainted
            .iter()
            .any(|entry| entry.message.contains("the thunk table of")),
        "{found}"
    );
    // Task FACADE2 (its own probe): the function map carries these entries
    // — it read them through `read_pe_imports_with_diagnostics` before, and
    // through the `ParsedImage` it builds over now, which keeps them for a
    // context that reads the imports itself. Dropping them there went
    // unseen by every test until this assertion.
    let map = rdex::facts::FunctionMap::of(&image, None);
    let carried: Vec<_> = map.diagnostics().by_code("PE0016");
    let imported: Vec<_> = tainted.clone();
    assert!(
        imported.iter().all(|entry| carried.contains(entry)),
        "the map lost the import walk's PE0016 entries: {}",
        map.diagnostics()
    );

    let delay = build_delay_import_blob(DATA_RVA, 8, &libraries);
    let file = Fixture::x64()
        .section(Section::text(vec![0xC3; 0x10]))
        .delay_imports(&delay)
        .build();
    let keep = 32 * (libraries.len() + 1);
    let (image, _) = PeImage::load_lenient(&cut_last_section(file, keep)).unwrap();
    let (_, found) = rdex::read_pe_delay_imports_with_diagnostics(&image).unwrap();
    let tainted = found.by_code("PE0016");
    assert!(
        tainted
            .iter()
            .any(|entry| entry.message.contains("the delay-load name table of")),
        "{found}"
    );
    // E4 (task ARCH-AUDIT-3b): the memory door has no PE0016 channel and
    // drops the walk's zero-filled reads. Nothing is lost by that: mapped
    // into a memory, the zeroed tail is pages the memory holds as zeros —
    // no memory can say "the file ended here" — so the walk over it reads
    // the same answer and records no zero-filled read to drop.
    let mut memory = OwnedMemory::new();
    image.map_into(&mut memory).unwrap();
    assert_eq!(
        rdex::read_pe_delay_imports_from_memory(&memory, image.base()).unwrap(),
        rdex::read_pe_delay_imports(&image).unwrap()
    );
}

/// Task ARCH-AUDIT-3c (E3, the empty DLL name): a descriptor whose name RVA
/// is zero names no library. The walk read the DOS header there as the name
/// (`MZ…`); 3c refused the whole directory; since task R38.2 each walk does
/// what the host does with it (`import_terminator_host_oracle.rs`): the
/// import chain ends there, a delay-load descriptor is left out, and each is
/// named `Degraded` — in both backings. A name RVA that points at an empty
/// string is still read as `""` — both walks agreed on that, and a lenient
/// load reads a library name in a zeroed tail so (see `library_name` in
/// `pe_imports.rs`).
#[test]
fn a_descriptor_naming_no_library_ends_the_import_chain_and_is_left_out_of_the_delay_one() {
    for (directory, name_field) in [("import", 12usize), ("delay-load", 4)] {
        for empty_string in [false, true] {
            let mut regular = build_import_blob(RDATA_RVA, 8, &three_kinds());
            let mut delay = build_delay_import_blob(DATA_RVA, 8, &three_kinds());
            let blob = if directory == "import" {
                &mut regular
            } else {
                &mut delay
            };
            let field = (blob.directory_rva - blob.rva) as usize + name_field;
            let name_rva = u32::from_le_bytes(blob.bytes[field..field + 4].try_into().unwrap());
            if empty_string {
                blob.bytes[(name_rva - blob.rva) as usize] = 0;
            } else {
                blob.bytes[field..field + 4].copy_from_slice(&0u32.to_le_bytes());
            }
            let file = Fixture::x64()
                .section(Section::text(vec![0xC3; 0x10]))
                .imports(&regular)
                .delay_imports(&delay)
                .build();
            let mut memory = Memory::new();
            let image = map(&mut memory, &file, BASE_64);
            let answers = if directory == "import" {
                [
                    read_pe_imports_typed(&image),
                    read_pe_imports_from_memory_typed(&memory, BASE_64),
                ]
            } else {
                [
                    read_pe_delay_imports_typed(&image),
                    read_pe_delay_imports_from_memory_typed(&memory, BASE_64),
                ]
            };
            for answer in answers {
                let imports = answer.expect("neither shape refuses the directory any more");
                if empty_string {
                    assert_eq!(imports[0].library, "", "{directory}");
                    continue;
                }
                // Task R38.2, the host's rule (import_terminator_host_oracle.rs):
                // the import chain ends at the descriptor, so nothing is
                // listed; the delay-load descriptor is left out and the two
                // after it are read.
                let libraries: Vec<&str> = imports.iter().map(|i| i.library.as_str()).collect();
                if directory == "import" {
                    assert!(libraries.is_empty(), "{libraries:?}");
                } else {
                    assert_eq!(libraries, ["WS2_32.dll", "api-ms-win-core-heap-l1-1-0.dll"]);
                }
            }
            if empty_string {
                continue;
            }
            // And each door that says what it left out names descriptor 0.
            if directory == "import" {
                for (imports, notes) in [
                    rdex::read_pe_imports_with_notes_typed(&image).unwrap(),
                    read_pe_imports_from_memory_with_notes_typed(&memory, BASE_64).unwrap(),
                ] {
                    assert!(imports.is_empty());
                    assert!(
                        matches!(
                            notes.as_slice(),
                            [ImportNote::ChainEnded {
                                descriptor: 0,
                                library: None,
                                name_rva: 0,
                                ..
                            }]
                        ),
                        "{notes:?}"
                    );
                }
            } else {
                for (_, found) in [
                    rdex::read_pe_delay_imports_with_diagnostics(&image).unwrap(),
                    rdex::read_pe_delay_imports_from_memory_with_diagnostics(&memory, BASE_64)
                        .unwrap(),
                ] {
                    let entries: Vec<(&str, &str)> =
                        found.iter().map(|e| (e.code, e.subject.as_str())).collect();
                    assert_eq!(entries, [("PE0122", "delay-load descriptor 0")]);
                }
            }
        }
    }
}
