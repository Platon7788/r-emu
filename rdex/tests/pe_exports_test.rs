//! Reading a PE's export directory from a hand-built image whose every entry
//! is known before the file exists.
//!
//! `read_pe_exports` is walked on `kernel32.dll` in its own unit tests, and
//! that proves it reads a real linker's layout. What a real image cannot prove
//! is the *negative* cases — an export that must NOT be a forwarder, an
//! ordinal-only export, an image with no directory at all — because a shipped
//! DLL has whatever the linker gave it and the test can only look for what is
//! there. The fixture puts each shape at a fixed RVA and the assertion names
//! the exact value.

mod pe_fixture;

use pe_fixture::*;
use rdex::{
    LoadNote, MAX_EXPORT_ENTRIES, MAX_EXPORT_NAME_LENGTH, PeExportTarget, PeImage, read_pe_exports,
    read_pe_exports_from_memory, read_pe_exports_from_memory_with_notes,
    read_pe_exports_with_notes,
};
use remu64::Permission;
use remu64::memory::{MemoryTrait as _, OwnedMemory};

/// One of each: a named local export, an ordinal-only local export, a
/// by-name forwarder and a by-ordinal forwarder.
fn four_kinds() -> Vec<(Option<&'static str>, Exported)> {
    vec![
        (Some("Alpha"), Exported::Rva(TEXT_RVA)),
        (None, Exported::Rva(TEXT_RVA + 0x10)),
        (Some("Beta"), Exported::Forward("OTHER.dll.RealBeta")),
        (Some("Gamma"), Exported::Forward("OTHER.dll.#7")),
    ]
}

fn image_exporting(entries: &[(Option<&'static str>, Exported)]) -> Vec<u8> {
    let blob = build_export_blob(RDATA_RVA, "fixture.dll", 3, entries);
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    Fixture::x64()
        .section(Section::text(code.finish()))
        .exports(&blob)
        .build()
}

#[test]
fn every_export_is_read_with_its_ordinal_its_name_and_its_target() {
    let file = image_exporting(&four_kinds());
    let image = PeImage::load(&file).unwrap();
    let exports = read_pe_exports(&image).unwrap();

    let summary: Vec<(u16, Option<&str>, PeExportTarget)> = exports
        .iter()
        .map(|export| {
            (
                export.ordinal,
                export.name.as_deref(),
                export.target.clone(),
            )
        })
        .collect();
    assert_eq!(
        summary,
        vec![
            (3, Some("Alpha"), PeExportTarget::Address { rva: TEXT_RVA }),
            (
                4,
                None,
                PeExportTarget::Address {
                    rva: TEXT_RVA + 0x10
                }
            ),
            (
                5,
                Some("Beta"),
                PeExportTarget::ForwardByName {
                    library: "OTHER.dll".into(),
                    name: "RealBeta".into(),
                }
            ),
            (
                6,
                Some("Gamma"),
                PeExportTarget::ForwardByOrdinal {
                    library: "OTHER.dll".into(),
                    ordinal: 7,
                }
            ),
        ]
    );
    assert_eq!(
        exports
            .iter()
            .map(|export| export.is_forward())
            .collect::<Vec<_>>(),
        vec![false, false, true, true]
    );
}

/// The pin for the bug this file was written around.
///
/// `object` tells a forwarder from a local export by one rule: an
/// address-table entry that falls *inside* the slice it was handed is a
/// forwarder string. The slice therefore has to be exactly the directory,
/// `[rva, rva + size)`. The first draft handed it the rest of the image, so
/// every export at an RVA above the directory — code in a section the linker
/// placed after `.rdata`, or any exported data symbol — was reported as a
/// forwarder whose "library" was whatever bytes sat at that RVA. `kernel32`
/// never showed it because its `.text` sits below `.rdata`.
#[test]
fn an_export_above_the_directory_is_an_address_not_a_forwarder() {
    // The export directory is at RDATA_RVA; the target is a page above it.
    let file = {
        let blob = build_export_blob(
            RDATA_RVA,
            "fixture.dll",
            1,
            &[(Some("Global"), Exported::Rva(DATA_RVA))],
        );
        let mut code = Asm::at(TEXT_RVA);
        code.zero_eax().ret();
        Fixture::x64()
            .section(Section::text(code.finish()))
            .exports(&blob)
            .section(Section::data(vec![0x11; 16]))
            .build()
    };
    let image = PeImage::load(&file).unwrap();
    let exports = read_pe_exports(&image).unwrap();
    assert_eq!(exports.len(), 1);
    assert_eq!(exports[0].name.as_deref(), Some("Global"));
    assert_eq!(
        exports[0].target,
        PeExportTarget::Address { rva: DATA_RVA },
        "an RVA outside the export directory is a local export, wherever it sits relative to it"
    );
}

#[test]
fn an_image_with_no_export_directory_reads_as_no_exports() {
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    let file = Fixture::x64().section(Section::text(code.finish())).build();
    let image = PeImage::load(&file).unwrap();
    assert_eq!(read_pe_exports(&image).unwrap(), Vec::new());
}

/// A PE32 image's export directory is the same layout — every field is a
/// 32-bit RVA at both widths — so the reader must not branch on the width.
#[test]
fn a_pe32_image_reads_the_same_exports() {
    let blob = build_export_blob(RDATA_RVA, "fixture.dll", 3, &four_kinds());
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    let file = Fixture::x86()
        .section(Section::text(code.finish()))
        .exports(&blob)
        .build();
    let image = PeImage::load(&file).unwrap();
    let exports = read_pe_exports(&image).unwrap();
    assert_eq!(
        exports
            .iter()
            .map(|export| (export.ordinal, export.name.as_deref()))
            .collect::<Vec<_>>(),
        vec![
            (3, Some("Alpha")),
            (4, None),
            (5, Some("Beta")),
            (6, Some("Gamma"))
        ]
    );
}

// ===========================================================================
// read_pe_exports_from_memory (hardening wave 5, task 7 — VectRE item 1)
// ===========================================================================

/// The image as a guest would hold it, in one writable mapping so a test
/// can corrupt one field of the export directory after the fact.
fn mapped_writable(image: &PeImage) -> OwnedMemory {
    let mut memory = OwnedMemory::new();
    memory
        .map(
            image.base(),
            image.image().len(),
            Permission::READ | Permission::WRITE,
        )
        .unwrap();
    memory
        .write(image.base(), &image.image().to_flat())
        .unwrap();
    memory
}

/// The memory reader on the mapped image is the file reader on the file,
/// entry for entry, at both widths and for all four kinds of export.
#[test]
fn the_memory_reader_reads_the_mapped_fixture_as_the_file_reader_does() {
    for image in [
        PeImage::load(&image_exporting(&four_kinds())).unwrap(),
        PeImage::load(&{
            let blob = build_export_blob(RDATA_RVA, "fixture.dll", 3, &four_kinds());
            let mut code = Asm::at(TEXT_RVA);
            code.zero_eax().ret();
            Fixture::x86()
                .section(Section::text(code.finish()))
                .exports(&blob)
                .build()
        })
        .unwrap(),
    ] {
        let mut memory = OwnedMemory::new();
        image.map_into(&mut memory).unwrap();
        let from_memory = read_pe_exports_from_memory(&memory, image.base()).unwrap();
        assert_eq!(from_memory, read_pe_exports(&image).unwrap());
        assert_eq!(from_memory.len(), 4);
        assert_eq!(
            from_memory[3].target,
            PeExportTarget::ForwardByOrdinal {
                library: "OTHER.dll".into(),
                ordinal: 7,
            }
        );
    }
}

#[test]
fn an_image_with_no_export_directory_reads_as_no_exports_from_memory_too() {
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    let file = Fixture::x64().section(Section::text(code.finish())).build();
    let image = PeImage::load(&file).unwrap();
    let mut memory = OwnedMemory::new();
    image.map_into(&mut memory).unwrap();
    assert_eq!(
        read_pe_exports_from_memory(&memory, image.base()).unwrap(),
        Vec::new()
    );
}

/// The ordinal table is sixteen bits wide. Read as thirty-two, every name
/// after the first pairs with the wrong slot — and with two names the
/// second's index reads as `index1 | index2 << 16`, past the table.
#[test]
fn the_ordinal_table_is_read_as_sixteen_bit_entries() {
    let file = image_exporting(&[
        (Some("Alpha"), Exported::Rva(TEXT_RVA)),
        (Some("Beta"), Exported::Rva(TEXT_RVA + 0x10)),
        (Some("Gamma"), Exported::Rva(TEXT_RVA + 0x20)),
    ]);
    let image = PeImage::load(&file).unwrap();
    let mut memory = OwnedMemory::new();
    image.map_into(&mut memory).unwrap();
    let exports = read_pe_exports_from_memory(&memory, image.base()).unwrap();
    assert_eq!(
        exports
            .iter()
            .map(|export| (export.name.as_deref(), export.target.clone()))
            .collect::<Vec<_>>(),
        vec![
            (Some("Alpha"), PeExportTarget::Address { rva: TEXT_RVA }),
            (
                Some("Beta"),
                PeExportTarget::Address {
                    rva: TEXT_RVA + 0x10
                }
            ),
            (
                Some("Gamma"),
                PeExportTarget::Address {
                    rva: TEXT_RVA + 0x20
                }
            ),
        ]
    );
}

/// The three ceilings, each named in the refusal: `NumberOfNames` and
/// `NumberOfFunctions` above [`MAX_EXPORT_ENTRIES`] (the second is refused
/// by the 16-bit ordinal rule first, which is `object`'s rule and named as
/// such), and a name longer than [`MAX_EXPORT_NAME_LENGTH`].
#[test]
fn the_ceilings_are_refused_by_name() {
    let file = image_exporting(&four_kinds());
    let image = PeImage::load(&file).unwrap();
    let base = image.base();
    let directory = base + u64::from(RDATA_RVA);

    let mut memory = mapped_writable(&image);
    memory
        .write(directory + 24, &(MAX_EXPORT_ENTRIES + 1).to_le_bytes())
        .unwrap();
    let error = read_pe_exports_from_memory(&memory, base)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("NumberOfNames = 1000001") && error.contains("MAX_EXPORT_ENTRIES"),
        "{error}"
    );

    let mut memory = mapped_writable(&image);
    memory
        .write(directory + 20, &(MAX_EXPORT_ENTRIES + 1).to_le_bytes())
        .unwrap();
    let error = read_pe_exports_from_memory(&memory, base)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("NumberOfFunctions = 1000001") && error.contains("16 bits"),
        "{error}"
    );

    // The base's second-largest legitimate table: 65,534 slots at Base 3
    // reach ordinal 65,536, one past u16.
    let mut memory = mapped_writable(&image);
    memory
        .write(directory + 20, &65_534u32.to_le_bytes())
        .unwrap();
    let error = read_pe_exports_from_memory(&memory, base)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("NumberOfFunctions = 65534") && error.contains("Base 3"),
        "{error}"
    );
}

/// A name that does not end within [`MAX_EXPORT_NAME_LENGTH`] bytes is
/// refused naming the ceiling and the RVA, rather than read to the end of
/// the image.
#[test]
fn a_name_that_never_ends_is_refused_at_the_ceiling() {
    let blob = build_export_blob(
        RDATA_RVA,
        "fixture.dll",
        1,
        &[(Some("Alpha"), Exported::Rva(TEXT_RVA))],
    );
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    let file = Fixture::x64()
        .section(Section::text(code.finish()))
        .exports(&blob)
        .section(Section::data(vec![b'A'; MAX_EXPORT_NAME_LENGTH + 64]))
        .build();
    let image = PeImage::load(&file).unwrap();
    let base = image.base();
    let mut memory = mapped_writable(&image);
    // Name pointer 0 sits after the 40-byte directory and the one-slot
    // address table.
    let name_pointer = base + u64::from(RDATA_RVA) + 40 + 4;
    memory.write(name_pointer, &DATA_RVA.to_le_bytes()).unwrap();
    let error = read_pe_exports_from_memory(&memory, base)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("MAX_EXPORT_NAME_LENGTH") && error.contains(&format!("RVA {DATA_RVA:#x}")),
        "{error}"
    );
}

/// A table outside `SizeOfImage` is refused before it is read, naming the
/// range; a name pointer past the image is refused too.
#[test]
fn a_table_or_a_name_past_the_image_is_refused_naming_the_numbers() {
    let file = image_exporting(&four_kinds());
    let image = PeImage::load(&file).unwrap();
    let base = image.base();
    let directory = base + u64::from(RDATA_RVA);

    let mut memory = mapped_writable(&image);
    memory
        .write(directory + 28, &(SIZE_OF_IMAGE - 8).to_le_bytes())
        .unwrap();
    let error = read_pe_exports_from_memory(&memory, base)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("export address table")
            && error.contains(&format!("SizeOfImage {SIZE_OF_IMAGE:#x}")),
        "{error}"
    );

    let mut memory = mapped_writable(&image);
    let name_pointer = base + u64::from(RDATA_RVA) + 40 + 4 * 4;
    memory
        .write(name_pointer, &(SIZE_OF_IMAGE - 1).to_le_bytes())
        .unwrap();
    // The image's last byte is zero fill; make it a letter so the string has
    // to continue past the image to find its NUL.
    memory
        .write(base + u64::from(SIZE_OF_IMAGE) - 1, b"x")
        .unwrap();
    // Fix round 1, L4: the host answers every other name and faults on
    // this one (measured, `name_without_nul`), which is PE1007's verdict —
    // so the name is dropped with PE1013, not the directory refused.
    let (exports, notes) = read_pe_exports_from_memory_with_notes(&memory, base).unwrap();
    assert_eq!(exports.len(), 4);
    assert_eq!(exports[0].name, None, "the unterminated name is dropped");
    assert_eq!(exports[2].name.as_deref(), Some("Beta"));
    assert_eq!(
        notes,
        vec![LoadNote::ExportNameUnterminated {
            ordinal: 3,
            rva: SIZE_OF_IMAGE - 1,
        }]
    );

    // The forwarder string has no such leniency: the directory's declared
    // extent is stretched to the image's end so that ordinal 3's entry,
    // pointed at the last byte, is a forwarder — and one that runs past the
    // image is still a refusal naming it.
    let mut memory = mapped_writable(&image);
    let mut e_lfanew = [0u8; 4];
    memory.read(base + 0x3c, &mut e_lfanew).unwrap();
    let export_slot = base + u64::from(u32::from_le_bytes(e_lfanew)) + 24 + 112;
    memory
        .write(export_slot + 4, &(SIZE_OF_IMAGE - RDATA_RVA).to_le_bytes())
        .unwrap();
    memory
        .write(directory + 40, &(SIZE_OF_IMAGE - 1).to_le_bytes())
        .unwrap();
    memory
        .write(base + u64::from(SIZE_OF_IMAGE) - 1, b"x")
        .unwrap();
    let error = read_pe_exports_from_memory(&memory, base)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("the forwarder string of export ordinal 3")
            && error.contains("without a terminating NUL"),
        "{error}"
    );
}

/// A name whose ordinal-table index is past the address table names no
/// slot: the name is dropped with `PE1010` naming the index and the table
/// size, as `GetProcAddress` answers `NULL` for it (measured in
/// `loader_parity_oracle.rs`). `object` refuses the whole directory for
/// it, which is the rule this reader no longer has.
#[test]
fn a_name_indexing_past_the_address_table_is_dropped_with_a_note() {
    let file = image_exporting(&four_kinds());
    let image = PeImage::load(&file).unwrap();
    let base = image.base();
    // Ordinal table: after the directory (40), four address slots (16) and
    // three name pointers (12).
    let ordinal_table = base + u64::from(RDATA_RVA) + 40 + 16 + 12;
    let mut memory = mapped_writable(&image);
    memory.write(ordinal_table, &9u16.to_le_bytes()).unwrap();
    let (exports, notes) = read_pe_exports_from_memory_with_notes(&memory, base).unwrap();
    assert_eq!(exports.len(), 4);
    assert_eq!(
        exports[0].name, None,
        "`Alpha` named slot 9 and there is none"
    );
    assert_eq!(exports[2].name.as_deref(), Some("Beta"));
    assert_eq!(
        notes,
        vec![LoadNote::ExportNameIndexPastTable {
            name_index: 0,
            address_index: 9,
            number_of_functions: 4,
        }]
    );
    assert!(notes[0].to_string().contains("slot 9 of 4"), "{}", notes[0]);
}

// ===========================================================================
// The loader's rule (hardening wave 5, task 8)
// ===========================================================================

/// The file reader is the same core as the memory reader, and on a
/// well-formed fixture both agree with `object`'s `ExportTable` — kept
/// here as a cross-check only, since it left `rdex/src` (its rule is
/// stricter than the loader's).
#[test]
fn on_a_well_formed_fixture_both_readers_agree_with_object() {
    use object::read::pe::{ExportTable, ExportTarget};
    for is_64_bit in [true, false] {
        let blob = build_export_blob(RDATA_RVA, "fixture.dll", 3, &four_kinds());
        let mut code = Asm::at(TEXT_RVA);
        code.zero_eax().ret();
        let fixture = if is_64_bit {
            Fixture::x64()
        } else {
            Fixture::x86()
        };
        let file = fixture
            .section(Section::text(code.finish()))
            .exports(&blob)
            .build();
        let image = PeImage::load(&file).unwrap();
        let (ours, notes) = read_pe_exports_with_notes(&image).unwrap();
        assert!(
            notes.is_empty(),
            "a linker-shaped directory takes no leniency: {notes:?}"
        );
        let start = blob.directory_rva as usize;
        let end = start + blob.directory_size as usize;
        let directory = image.image().get(start..end).unwrap();
        let table = ExportTable::parse(&directory, blob.directory_rva).unwrap();
        let theirs = table.exports().unwrap();
        assert_eq!(ours.len(), theirs.len());
        for (mine, its) in ours.iter().zip(&theirs) {
            assert_eq!(mine.ordinal, its.ordinal.0);
            assert_eq!(
                mine.name.as_deref().map(str::as_bytes),
                its.name,
                "ordinal {}",
                mine.ordinal
            );
            match (&mine.target, &its.target) {
                (PeExportTarget::Address { rva }, ExportTarget::Address(theirs)) => {
                    assert_eq!(rva, theirs)
                }
                (
                    PeExportTarget::ForwardByName { library, name },
                    ExportTarget::ForwardByName(lib, n),
                ) => {
                    assert_eq!(library.as_bytes(), *lib);
                    assert_eq!(name.as_bytes(), *n);
                }
                (
                    PeExportTarget::ForwardByOrdinal { library, ordinal },
                    ExportTarget::ForwardByOrdinal(lib, o),
                ) => {
                    assert_eq!(library.as_bytes(), *lib);
                    assert_eq!(*ordinal, o.0);
                }
                (ours, theirs) => panic!(
                    "ordinal {}: ours {ours:?}, object's {theirs:?}",
                    mine.ordinal
                ),
            }
        }
    }
}

/// `Engine.dll`'s shape in miniature: the three tables a page below the
/// directory, `Name == 0`, the directory's declared size the structure
/// alone. `object` refuses it ("Invalid PE export address table"); the
/// loader answers every ordinal and name (measured), and so does this
/// reader, naming both leniencies.
#[test]
fn tables_below_the_directory_and_no_name_are_read_by_rva_and_named() {
    let layout = ExportLayout {
        directory_rva: DATA_RVA,
        directory_size: Some(40),
        module_name: None,
        ordinal_base: 1,
        functions_rva: RDATA_RVA,
        names_rva: RDATA_RVA + 0x10,
        name_ordinals_rva: RDATA_RVA + 0x20,
        strings_rva: RDATA_RVA + 0x40,
    };
    let pieces = export_directory_with(
        &layout,
        &[
            (Some("Alpha"), Exported::Rva(TEXT_RVA)),
            (Some("Beta"), Exported::Rva(TEXT_RVA + 0x10)),
            (None, Exported::Rva(TEXT_RVA + 0x20)),
        ],
    );
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    let file = Fixture::x86()
        .section(Section::text(code.finish()))
        .section(Section::rdata(pieces.section_data(RDATA_RVA, 0x1000)))
        .section(Section::data(pieces.section_data(DATA_RVA, 0x1000)))
        .directory(
            DIRECTORY_EXPORT,
            pieces.directory_rva,
            pieces.directory_size,
        )
        .build();
    let image = PeImage::load(&file).unwrap();
    let (exports, notes) = read_pe_exports_with_notes(&image).unwrap();
    assert_eq!(
        exports
            .iter()
            .map(|e| (e.ordinal, e.name.as_deref(), e.target.clone()))
            .collect::<Vec<_>>(),
        vec![
            (1, Some("Alpha"), PeExportTarget::Address { rva: TEXT_RVA }),
            (
                2,
                Some("Beta"),
                PeExportTarget::Address {
                    rva: TEXT_RVA + 0x10
                }
            ),
            (
                3,
                None,
                PeExportTarget::Address {
                    rva: TEXT_RVA + 0x20
                }
            ),
        ]
    );
    let codes: Vec<&str> = notes.iter().map(LoadNote::code).collect();
    assert_eq!(codes, vec!["PE1005", "PE1004", "PE1004", "PE1004"]);
    assert_eq!(
        notes[1].to_string(),
        format!(
            "PE1004: export address table (AddressOfFunctions) at RVA {RDATA_RVA:#x} lies outside the export directory {DATA_RVA:#x}+0x28; read by RVA as the loader does"
        )
    );
    // The memory reader is the same core: same list, same notes.
    let mut memory = OwnedMemory::new();
    image.map_into(&mut memory).unwrap();
    let from_memory = read_pe_exports_from_memory_with_notes(&memory, image.base()).unwrap();
    assert_eq!(from_memory, (exports, notes));
    // And `object` refuses it, which is the rule this file exists to not have.
    use object::read::pe::ExportTable;
    let start = DATA_RVA as usize;
    let error = ExportTable::parse(&image.image().get(start..start + 40).unwrap()[..], DATA_RVA)
        .err()
        .map(|e| e.to_string());
    assert_eq!(error.as_deref(), Some("Invalid PE export address table"));
}

/// The entry-, name- and order-level leniencies, each with its code, on the
/// same shapes the host measured in `loader_parity_oracle.rs`.
#[test]
fn an_entry_past_the_image_a_name_past_it_and_an_unsorted_table_are_named_not_refused() {
    let entries = [
        (Some("Alpha"), Exported::Rva(TEXT_RVA)),
        (Some("Beta"), Exported::Rva(TEXT_RVA + 0x10)),
        (None, Exported::Rva(TEXT_RVA + 0x20)),
    ];
    let layout = ExportLayout {
        directory_rva: RDATA_RVA,
        directory_size: None,
        module_name: Some("fixture.dll"),
        ordinal_base: 1,
        functions_rva: RDATA_RVA + 40,
        names_rva: RDATA_RVA + 40 + 12,
        name_ordinals_rva: RDATA_RVA + 40 + 12 + 8,
        strings_rva: RDATA_RVA + 0x80,
    };
    let build = |pieces: &ExportPieces| {
        let mut code = Asm::at(TEXT_RVA);
        code.zero_eax().ret();
        let file = Fixture::x64()
            .section(Section::text(code.finish()))
            .section(Section::rdata(pieces.section_data(RDATA_RVA, 0x1000)))
            .directory(
                DIRECTORY_EXPORT,
                pieces.directory_rva,
                pieces.directory_size,
            )
            .build();
        let image = PeImage::load(&file).unwrap();
        read_pe_exports_with_notes(&image).unwrap()
    };

    // PE1006: ordinal 3 points 0x10 past SizeOfImage; listed, noted.
    let mut pieces = export_directory_with(&layout, &entries);
    pieces.put_u32(pieces.functions_rva + 8, SIZE_OF_IMAGE + 0x10);
    let (exports, notes) = build(&pieces);
    assert_eq!(
        exports[2].target,
        PeExportTarget::Address {
            rva: SIZE_OF_IMAGE + 0x10
        }
    );
    assert_eq!(
        notes,
        vec![LoadNote::ExportEntryOutsideImage {
            ordinal: 3,
            rva: SIZE_OF_IMAGE + 0x10
        }]
    );

    // PE1007: Beta's name pointer leaves the image; the slot keeps ordinal 2.
    let mut pieces = export_directory_with(&layout, &entries);
    pieces.put_u32(pieces.names_rva + 4, SIZE_OF_IMAGE + 0x40);
    let (exports, notes) = build(&pieces);
    assert_eq!(exports[1].name, None);
    assert_eq!(exports[1].ordinal, 2);
    assert_eq!(exports[0].name.as_deref(), Some("Alpha"));
    assert_eq!(
        notes,
        vec![LoadNote::ExportNameOutsideImage {
            ordinal: 2,
            rva: SIZE_OF_IMAGE + 0x40
        }]
    );

    // PE1008: Zeta before Alpha.
    let pieces = export_directory_with(
        &layout,
        &[
            (Some("Zeta"), Exported::Rva(TEXT_RVA)),
            (Some("Alpha"), Exported::Rva(TEXT_RVA + 0x10)),
            (None, Exported::Rva(TEXT_RVA + 0x20)),
        ],
    );
    let (exports, notes) = build(&pieces);
    assert_eq!(exports[0].name.as_deref(), Some("Zeta"));
    assert_eq!(exports[1].name.as_deref(), Some("Alpha"));
    assert_eq!(
        notes,
        vec![LoadNote::ExportNamesNotSorted {
            first_unsorted_index: 1
        }]
    );
}

/// The forwarder rule is exactly the directory's extent, `[rva, rva + size)`:
/// an entry at `rva + size` is an address, the byte before it a forwarder.
/// Rule-3 injection (c) widens the range by a page and this goes red.
#[test]
fn the_forwarder_range_is_the_directorys_declared_extent_exactly() {
    let blob = build_export_blob(
        RDATA_RVA,
        "fixture.dll",
        1,
        &[
            (Some("Edge"), Exported::Rva(0)),
            (Some("Fwd"), Exported::Forward("X.dll.Y")),
        ],
    );
    let end = blob.directory_rva + blob.directory_size;
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    // Ordinal 1's entry is rewritten to `end`, the first RVA past the
    // directory; `end` holds zero fill, which as a forwarder string would
    // be refused for having no `.`, and as an address is simply listed.
    let mut bytes = blob.bytes.clone();
    bytes.resize(bytes.len() + 0x10, 0);
    bytes[40..44].copy_from_slice(&end.to_le_bytes());
    let file = Fixture::x64()
        .section(Section::text(code.finish()))
        .section(Section::new(
            ".edata",
            blob.rva,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            bytes,
        ))
        .directory(DIRECTORY_EXPORT, blob.directory_rva, blob.directory_size)
        .build();
    let image = PeImage::load(&file).unwrap();
    let exports = read_pe_exports(&image).unwrap();
    assert_eq!(exports[0].target, PeExportTarget::Address { rva: end });
    assert!(exports[1].is_forward());
}

// ---------------------------------------------------------------------------
// Mutation survivors of the 2026-09-19 run (rdex/tests/mutants.recorded),
// each killed by name.
// ---------------------------------------------------------------------------

/// Every refusal says whose directory it is reading: `of this image` from
/// the file reader, `of the module mapped at <base>` from the memory reader.
/// A message that named neither would read the same for a file on disk and
/// for a module in a dump, and the reader of the message has two of each.
#[test]
fn every_refusal_names_which_image_it_was_reading() {
    let blob = build_export_blob(RDATA_RVA, "fixture.dll", 3, &four_kinds());
    let mut file = image_exporting(&four_kinds());
    let at = file
        .windows(blob.bytes.len())
        .position(|window| window == blob.bytes)
        .expect("the export blob is in the file once");
    let directory = at + (blob.directory_rva - blob.rva) as usize;
    file[directory + 24..directory + 28].copy_from_slice(&(MAX_EXPORT_ENTRIES + 1).to_le_bytes());
    let image = PeImage::load(&file).unwrap();
    let error = read_pe_exports(&image).unwrap_err().to_string();
    assert!(
        error.contains("the export directory of this image declares NumberOfNames = 1000001"),
        "{error}"
    );

    let image = PeImage::load(&image_exporting(&four_kinds())).unwrap();
    let base = image.base();
    let mut memory = mapped_writable(&image);
    memory
        .write(
            base + u64::from(RDATA_RVA) + 24,
            &(MAX_EXPORT_ENTRIES + 1).to_le_bytes(),
        )
        .unwrap();
    let error = read_pe_exports_from_memory(&memory, base)
        .unwrap_err()
        .to_string();
    let expected = format!(
        "the export directory of the module mapped at {base:#x} declares NumberOfNames = 1000001"
    );
    assert!(error.contains(&expected), "{error}");
}

/// A directory slot with a zero RVA *or* a zero size is "no directory": the
/// loader's `RtlImageDirectoryEntryToData` answers NULL for either, and
/// `clmods.dll` in the corpus is the real file with both zero. The memory
/// reader answers an empty list for each half-zero slot, not an error.
#[test]
fn a_half_zero_export_slot_is_no_directory_in_memory() {
    let image = PeImage::load(&image_exporting(&four_kinds())).unwrap();
    let base = image.base();
    let mut e_lfanew = [0u8; 4];
    let memory = mapped_writable(&image);
    memory.read(base + 0x3c, &mut e_lfanew).unwrap();
    // PE32+: the data directories start 112 bytes into the optional header.
    let export_slot = base + u64::from(u32::from_le_bytes(e_lfanew)) + 24 + 112;
    let mut slot = [0u8; 8];
    memory.read(export_slot, &mut slot).unwrap();
    assert_eq!(
        u32::from_le_bytes(slot[0..4].try_into().unwrap()),
        RDATA_RVA,
        "the fixture's export slot is where PE32+ puts it"
    );

    for (rva, size) in [(RDATA_RVA, 0u32), (0u32, 0x100u32)] {
        let mut memory = mapped_writable(&image);
        memory.write(export_slot, &rva.to_le_bytes()).unwrap();
        memory.write(export_slot + 4, &size.to_le_bytes()).unwrap();
        let (exports, notes) = read_pe_exports_from_memory_with_notes(&memory, base)
            .unwrap_or_else(|error| panic!("slot ({rva:#x}, {size:#x}): {error:#}"));
        assert!(
            exports.is_empty(),
            "slot ({rva:#x}, {size:#x}): {exports:?}"
        );
        assert!(notes.is_empty(), "slot ({rva:#x}, {size:#x}): {notes:?}");
    }
}

/// The bound is `end > SizeOfImage`, not `>=`: a table whose last byte is
/// the last byte of the image is inside it, and the loader reads it. The
/// address table is moved to end exactly at `SizeOfImage`; one byte later
/// it is refused.
#[test]
fn a_table_ending_on_the_last_byte_of_the_image_is_inside_it() {
    let image = PeImage::load(&image_exporting(&four_kinds())).unwrap();
    let base = image.base();
    let size_of_image = u32::try_from(image.size_of_image()).unwrap();
    let directory = base + u64::from(RDATA_RVA);
    let count = 4u32;

    let mut memory = mapped_writable(&image);
    memory
        .write(directory + 28, &(size_of_image - 4 * count).to_le_bytes())
        .unwrap();
    let exports = read_pe_exports_from_memory(&memory, base).unwrap();
    assert_eq!(exports.len(), 4);
    assert!(
        exports
            .iter()
            .all(|export| export.target == PeExportTarget::Address { rva: 0 }),
        "the image's last sixteen bytes are zero fill: {exports:?}"
    );

    let mut memory = mapped_writable(&image);
    memory
        .write(
            directory + 28,
            &(size_of_image - 4 * count + 1).to_le_bytes(),
        )
        .unwrap();
    let error = read_pe_exports_from_memory(&memory, base)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("the export address table")
            && error.contains(&format!("past the image's SizeOfImage {size_of_image:#x}")),
        "{error}"
    );
}

/// `NumberOfFunctions` may reach exactly `65536 - Base`: the last ordinal is
/// then 65535, which is a u16. With Base 65532 the fixture's four slots are
/// ordinals 65532..=65535 and are read; a fifth would not fit.
#[test]
fn the_last_ordinal_may_be_exactly_u16_max() {
    let image = PeImage::load(&image_exporting(&four_kinds())).unwrap();
    let base = image.base();
    let directory = base + u64::from(RDATA_RVA);

    let mut memory = mapped_writable(&image);
    memory
        .write(directory + 16, &65_532u32.to_le_bytes())
        .unwrap();
    let exports = read_pe_exports_from_memory(&memory, base).unwrap();
    assert_eq!(
        exports.iter().map(|e| e.ordinal).collect::<Vec<_>>(),
        vec![65_532, 65_533, 65_534, 65_535]
    );
    assert_eq!(exports[0].name.as_deref(), Some("Alpha"));

    let mut memory = mapped_writable(&image);
    memory
        .write(directory + 16, &65_533u32.to_le_bytes())
        .unwrap();
    let error = read_pe_exports_from_memory(&memory, base)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("NumberOfFunctions = 4 with ordinal Base 65533"),
        "{error}"
    );
}

/// A forwarder with nothing after its last `.` names no symbol, and is
/// refused saying so rather than read as a by-name forward to `""`.
#[test]
fn a_forwarder_naming_no_symbol_is_refused() {
    let file = image_exporting(&[(Some("Alpha"), Exported::Forward("OTHER.dll."))]);
    let image = PeImage::load(&file).unwrap();
    let error = read_pe_exports(&image).unwrap_err().to_string();
    assert!(
        error.contains("forwards to `OTHER.dll.`, which names no symbol after the `.`"),
        "{error}"
    );
}

/// The directory itself is read as exactly `IMAGE_EXPORT_DIRECTORY` — forty
/// bytes — so a directory on the last forty bytes of the image is read. A
/// reader that took more than it needs would refuse a directory the loader
/// accepts (the second mutation run's one new survivor: `/ 4` to `* 4` on
/// the word count, which read 640 bytes and was inside every fixture).
#[test]
fn a_directory_on_the_last_forty_bytes_of_the_image_is_read() {
    let image = PeImage::load(&image_exporting(&four_kinds())).unwrap();
    let base = image.base();
    let size_of_image = u32::try_from(image.size_of_image()).unwrap();
    let mut memory = mapped_writable(&image);
    let mut e_lfanew = [0u8; 4];
    memory.read(base + 0x3c, &mut e_lfanew).unwrap();
    let export_slot = base + u64::from(u32::from_le_bytes(e_lfanew)) + 24 + 112;
    // Copy the forty directory bytes to the end of the image and point the
    // slot there; the tables stay where they are (PE1004 names that).
    let mut directory = [0u8; 40];
    memory
        .read(base + u64::from(RDATA_RVA), &mut directory)
        .unwrap();
    let at_end = size_of_image - 40;
    memory.write(base + u64::from(at_end), &directory).unwrap();
    memory.write(export_slot, &at_end.to_le_bytes()).unwrap();
    memory.write(export_slot + 4, &40u32.to_le_bytes()).unwrap();
    let (exports, notes) = read_pe_exports_from_memory_with_notes(&memory, base).unwrap();
    assert_eq!(exports.len(), 4);
    assert_eq!(exports[0].name.as_deref(), Some("Alpha"));
    assert!(
        notes.iter().all(|note| note.code() == "PE1004"),
        "the tables are now outside the directory, nothing else: {notes:?}"
    );
}

/// Fix round 1, L3: `AddressOfFunctions == 0` with `NumberOfFunctions > 0`
/// is not an empty list — the loader reads the table at RVA 0, over the
/// DOS header (measured, `functions_rva_zero`: ordinal 1 answers
/// `base + 0x5a4d`, the `MZ\0\0` bytes). The list is read there and named
/// `PE1012`; with `NumberOfFunctions == 0` it stays an empty, unnoted list.
#[test]
fn an_address_table_at_rva_zero_is_read_over_the_dos_header_and_named() {
    let image = PeImage::load(&image_exporting(&four_kinds())).unwrap();
    let base = image.base();
    let directory = base + u64::from(RDATA_RVA);
    let mut memory = mapped_writable(&image);
    memory.write(directory + 28, &0u32.to_le_bytes()).unwrap();
    let (exports, notes) = read_pe_exports_from_memory_with_notes(&memory, base).unwrap();
    assert_eq!(exports.len(), 4);
    assert_eq!(exports[0].target, PeExportTarget::Address { rva: 0x5a4d });
    assert_eq!(exports[0].name.as_deref(), Some("Alpha"));
    assert!(
        notes.contains(&LoadNote::ExportAddressTableAtRvaZero {
            number_of_functions: 4
        }),
        "{notes:?}"
    );
    assert!(
        notes.iter().any(|n| n.code() == "PE1006"),
        "0x5a4d is past the image: {notes:?}"
    );

    let mut memory = mapped_writable(&image);
    memory.write(directory + 20, &0u32.to_le_bytes()).unwrap();
    memory.write(directory + 28, &0u32.to_le_bytes()).unwrap();
    let (exports, notes) = read_pe_exports_from_memory_with_notes(&memory, base).unwrap();
    assert!(exports.is_empty());
    assert!(
        !notes.iter().any(|n| n.code() == "PE1012"),
        "no table was declared, so none was read at zero: {notes:?}"
    );
}

/// Two slots exported under one name, adjacent in the name table, are a
/// sorted table: `LdrpNameToOrdinal`'s binary search finds either, and
/// `PE1008` is for a table where a name sorts *below* the one before it.
/// (A mutation-run survivor: `<` against `<=` on the comparison.)
#[test]
fn equal_adjacent_names_are_not_an_unsorted_table() {
    let file = image_exporting(&[
        (Some("Alpha"), Exported::Rva(TEXT_RVA)),
        (Some("Alpha"), Exported::Rva(TEXT_RVA + 0x10)),
        (Some("Beta"), Exported::Rva(TEXT_RVA + 0x20)),
    ]);
    let image = PeImage::load(&file).unwrap();
    let (exports, notes) = read_pe_exports_with_notes(&image).unwrap();
    assert_eq!(exports.len(), 3);
    assert_eq!(exports[0].name.as_deref(), Some("Alpha"));
    assert_eq!(exports[1].name.as_deref(), Some("Alpha"));
    assert!(notes.is_empty(), "{notes:?}");
}

/// O2 (task ARCH-AUDIT-3b): an image read back out of a memory that does
/// not hold a page past its last section, inside `SizeOfImage`, holds no
/// bytes there — the page is `Absent`, as any other page the memory did not
/// hold. A directory placed there is refused `Unreadable` by the file door
/// over the image read back, as the memory door refuses it; until then the
/// image answered the page `Unmapped` and the walk read it as zeros (no
/// exports, no imports). No linker puts a directory there; the rule is
/// what an uncaptured page is, wherever it lies.
#[test]
fn a_directory_past_the_last_section_of_an_image_read_back_is_refused_as_the_memory_refuses_it() {
    use rdex::pe_exports::{
        PeExportsError, read_pe_exports_from_memory_typed, read_pe_exports_typed,
    };
    use rdex::pe_imports::{
        PeImportsError, read_pe_imports_from_memory_typed, read_pe_imports_typed,
    };
    let tail = SIZE_OF_IMAGE;
    let file = Fixture::x64()
        .section(Section::text(vec![0xC3; 0x10]))
        .size_of_image(tail + 0x1000)
        .directory(DIRECTORY_EXPORT, tail, 40)
        .directory(DIRECTORY_IMPORT, tail + 0x100, 20)
        .build();
    let image = PeImage::load(&file).expect("the fixture loads");
    let base = image.base();
    let mut memory = OwnedMemory::new();
    image.map_into(&mut memory).expect("maps");
    let back = PeImage::from_mapped_memory(&memory, base).expect("reads back");

    let from_memory = read_pe_exports_from_memory_typed(&memory, base);
    assert!(
        matches!(from_memory, Err(PeExportsError::Unreadable { .. })),
        "{from_memory:?}"
    );
    let from_back = read_pe_exports_typed(&back);
    assert!(
        matches!(&from_back, Err(PeExportsError::Unreadable { rva, .. }) if *rva == tail),
        "the export directory past the last section of the image read back: {from_back:?}"
    );

    let from_memory = read_pe_imports_from_memory_typed(&memory, base);
    assert!(
        matches!(from_memory, Err(PeImportsError::Unreadable { .. })),
        "{from_memory:?}"
    );
    let from_back = read_pe_imports_typed(&back);
    assert!(
        matches!(&from_back, Err(PeImportsError::Unreadable { rva, .. }) if *rva == tail + 0x100),
        "the import directory past the last section of the image read back: {from_back:?}"
    );
}
