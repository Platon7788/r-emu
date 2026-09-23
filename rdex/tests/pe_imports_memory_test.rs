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
