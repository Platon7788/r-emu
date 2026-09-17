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
use rdex::{PeExportTarget, PeImage, read_pe_exports};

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
