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
    MAX_EXPORT_ENTRIES, MAX_EXPORT_NAME_LENGTH, PeExportTarget, PeImage, read_pe_exports,
    read_pe_exports_from_memory,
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
    memory.write(image.base(), image.image()).unwrap();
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
    let error = read_pe_exports_from_memory(&memory, base)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("export name 0") && error.contains("without a terminating NUL"),
        "{error}"
    );
}

/// A name whose ordinal-table index is past the address table is refused
/// naming the name and the table size, as `object` refuses it on the file.
#[test]
fn a_name_indexing_past_the_address_table_is_refused() {
    let file = image_exporting(&four_kinds());
    let image = PeImage::load(&file).unwrap();
    let base = image.base();
    // Ordinal table: after the directory (40), four address slots (16) and
    // three name pointers (12).
    let ordinal_table = base + u64::from(RDATA_RVA) + 40 + 16 + 12;
    let mut memory = mapped_writable(&image);
    memory.write(ordinal_table, &9u16.to_le_bytes()).unwrap();
    let error = read_pe_exports_from_memory(&memory, base)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("`Alpha`") && error.contains("index 9") && error.contains("4 entries"),
        "{error}"
    );
}
