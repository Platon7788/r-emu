//! Typed refusals and lenient loading — wave 6 task 1, VectRE items 3, 4
//! and 28: `PeImage::load_with` / `load_lenient` / `LoadOptions`,
//! `PeLoadError`, `Diagnostics`, and the exports and exception readers'
//! error enums, on fixtures built one fault at a time.
//!
//! Every message a consumer or a sibling test matches on by substring is
//! pinned here too ([`the_substrings_the_consumer_and_this_crate_match_on_are_kept`]):
//! VectRE's `vect-image/src/pe.rs` matches `base relocation table is
//! malformed` (grep 2026-09-19), and the enums' `Display` reproduce the old
//! `anyhow` sentences so those matches keep working until the consumer moves
//! to the types.
//!
//! The host's half — that a well-formed file loads identically under `load`
//! and `load_lenient`, and what the host's own mapping does with the files
//! the lenient policies are for — is `pe_image_host_oracle.rs`
//! (`RDEX_REQUIRE_PE_LOAD_ORACLE`).

mod host_files;
mod pe_fixture;

use pe_fixture::{
    Asm, DATA_RVA, DIRECTORY_BASERELOC, DIRECTORY_IAT, Exported, Fixture, PREFERRED_BASE_64,
    RDATA_RVA, Section, TEXT_RVA, build_export_blob,
};
use rdex::diagnostics::{self, Diagnostics, Severity};
use rdex::pe_exception::{PeExceptionError, read_pe_exception_directory_typed};
use rdex::pe_exports::{PeExportsError, read_pe_exports, read_pe_exports_typed};
use rdex::pe_image::{
    DirectoryPolicy, DynamicRelocsPolicy, LoadOptions, PeLoadError, TruncatedFilePolicy,
};
use rdex::{PeImage, read_pe_exception_directory};

const DIRECTORY_COM_DESCRIPTOR: usize = 14;

/// The x64 shape of each shared fixture (`pe_fixture::lenient_*`); the
/// oracles run both widths.
fn base_fixture() -> Fixture {
    pe_fixture::lenient_base(true)
}
fn broken_chain() -> Vec<u8> {
    pe_fixture::lenient_broken_chain(true)
}
fn reloc_slot_past_image() -> Vec<u8> {
    pe_fixture::lenient_reloc_slot_past_image(true)
}
fn iat_past_image() -> Vec<u8> {
    pe_fixture::lenient_iat_past_image(true)
}
fn truncated_file() -> Vec<u8> {
    pe_fixture::lenient_truncated_file(true)
}

/// `.text` and a load config in `.rdata` (the builder puts it at
/// [`pe_fixture::LOAD_CONFIG_RVA`], which is `.rdata`'s page).
fn load_config_fixture(blob: &[u8]) -> Vec<u8> {
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    Fixture::x64()
        .host_loadable()
        .section(Section::text(code.finish()))
        .load_config(blob)
        .build()
}

fn strict(file: &[u8]) -> Result<(PeImage, Diagnostics), PeLoadError> {
    PeImage::load_with(file, LoadOptions::strict())
}

// ---------------------------------------------------------------------------
// (a) relocations
// ---------------------------------------------------------------------------

/// At the preferred base the table is not read — by `load`, by
/// `load_lenient`, by the Windows loader (`PE1003`) — so the broken chain
/// is not found and `relocations()` is empty under both.
#[test]
fn a_broken_relocation_chain_loads_at_the_preferred_base_under_both_policies() {
    let file = broken_chain();
    let (strict, strict_diagnostics) = strict(&file).expect("not read at the preferred base");
    let (lenient, lenient_diagnostics) = PeImage::load_lenient(&file).expect("same");
    assert_eq!(strict.image(), lenient.image(), "the same bytes");
    assert!(strict.relocations().is_empty());
    assert!(lenient.relocations().is_empty());
    for (label, image, diagnostics) in [
        ("load", &strict, &strict_diagnostics),
        ("load_lenient", &lenient, &lenient_diagnostics),
    ] {
        assert_eq!(
            image.diagnostics(),
            diagnostics,
            "{label}: the tuple's copy is the image's"
        );
        assert!(diagnostics.degraded().is_empty(), "{label}: {diagnostics}");
        assert!(diagnostics.refused().is_empty(), "{label}: {diagnostics}");
        assert_eq!(
            diagnostics.by_code("PE1003").len(),
            1,
            "{label}: {diagnostics}"
        );
        assert_eq!(
            diagnostics.by_code("PE1003")[0].subject,
            "relocations",
            "{label}"
        );
        assert_eq!(
            image
                .load_notes()
                .iter()
                .map(|note| note.code())
                .collect::<Vec<_>>(),
            diagnostics
                .notes()
                .iter()
                .filter(|entry| entry.code.starts_with("PE1"))
                .map(|entry| entry.code)
                .collect::<Vec<_>>(),
            "{label}: load_notes() is the PE1xxx view of diagnostics()"
        );
        assert_eq!(image.load_notes()[0].code(), "PE1003");
    }
}

/// Away from the preferred base the chain is walked and the bad block is
/// found — typed, with the block index, and with the sentence the consumer
/// matches on. Lenient is no different: relocations were *needed*.
#[test]
fn a_broken_relocation_chain_is_a_typed_refusal_on_a_rebase_under_both_policies() {
    let file = broken_chain();
    let other = PREFERRED_BASE_64 + 0x10_0000;
    let error = PeImage::load_at(&file, other).expect_err("the block points past the image");
    let typed = error
        .downcast_ref::<PeLoadError>()
        .expect("the anyhow error is a PeLoadError underneath");
    assert!(
        matches!(
            typed,
            PeLoadError::MalformedRelocations {
                block_index: 0,
                reason
            } if reason.contains("targets RVA 0x9000") && reason.contains("outside this image's 0x5000 bytes")
        ),
        "{typed:?}"
    );
    assert_eq!(typed.code(), "PE0001");
    assert_eq!(typed.subject(), "relocations");
    let text = format!("{error:#}");
    assert!(
        text.contains("base relocation table is malformed"),
        "VectRE matches on this substring (vect-image/src/pe.rs, 2026-09-19): {text}"
    );
    assert!(text.contains("at block 0:"), "{text}");
    assert_eq!(
        text,
        typed.to_string(),
        "the anyhow door prints the enum's sentence"
    );

    let lenient = PeImage::load_with(&file, LoadOptions::lenient().base(other).relocate(true))
        .expect_err("lenient at another base still needs the relocations");
    assert!(
        matches!(
            lenient,
            PeLoadError::MalformedRelocations { block_index: 0, .. }
        ),
        "{lenient:?}"
    );
    // The builder is order-independent (fix round 1, L4): `relocate(true)`
    // before or after `base(..)` is the same request.
    let lenient = PeImage::load_with(&file, LoadOptions::lenient().relocate(true).base(other))
        .expect_err("same in the other order");
    assert!(
        matches!(
            lenient,
            PeLoadError::MalformedRelocations { block_index: 0, .. }
        ),
        "{lenient:?}"
    );

    // `relocate: false` with another base is refused by name, never mapped
    // unrelocated — `lenient()` alone has `relocate: false`, and `base()`
    // does not flip it.
    let refused = PeImage::load_with(&file, LoadOptions::lenient().base(other))
        .expect_err("relocate: false means the preferred base");
    assert!(
        matches!(
            refused,
            PeLoadError::NotRelocatable {
                preferred_base: PREFERRED_BASE_64,
                requested_base,
                reason
            } if requested_base == other && reason.contains("relocate is false")
        ),
        "{refused:?}"
    );
    assert_eq!(refused.code(), "PE0009");
    let refused = PeImage::load_with(&file, LoadOptions::lenient().relocate(false).base(other))
        .expect_err("and in the other order");
    assert!(
        matches!(refused, PeLoadError::NotRelocatable { .. }),
        "{refused:?}"
    );
    assert_eq!(
        LoadOptions::lenient().base(other).relocate(true),
        LoadOptions::lenient().relocate(true).base(other)
    );
    assert!(
        !LoadOptions::lenient().base(other).relocate,
        "base() leaves relocate alone"
    );
}

/// The slot itself past the image is a directory fault, not a relocation
/// fault: strict refuses it up front (`PE0002`, index 5), lenient drops it
/// whole — so there is no directory, no `PE1003`, and no rebase.
#[test]
fn a_relocation_directory_slot_past_the_image_is_dropped_whole_under_lenient() {
    let file = reloc_slot_past_image();
    let error = strict(&file).expect_err("a slot past the image");
    assert!(
        matches!(
            error,
            PeLoadError::DirectoryPastImage {
                index: 5,
                rva: 0x9000,
                size: 0x20,
                size_of_image: 0x5000
            }
        ),
        "{error:?}"
    );
    assert_eq!(error.subject(), "directory 5 (BASERELOC)");
    assert!(error.to_string().contains("outside this image"), "{error}");

    let (image, diagnostics) = PeImage::load_lenient(&file).expect("dropped, not refused");
    assert_eq!(image.data_directory(DIRECTORY_BASERELOC), None);
    assert_eq!(image.data_directory_rva(DIRECTORY_BASERELOC), None);
    assert!(!image.is_relocatable());
    assert!(image.relocations().is_empty());
    let degraded = diagnostics.degraded();
    assert_eq!(degraded.len(), 1, "{diagnostics}");
    assert_eq!(degraded[0].code, diagnostics::DIRECTORY_PAST_IMAGE);
    assert_eq!(degraded[0].subject, "directory 5 (BASERELOC)");
    assert!(
        diagnostics.by_code("PE1003").is_empty(),
        "no directory, so nothing was not-read: {diagnostics}"
    );
    assert!(image.load_notes().is_empty());
    assert_eq!(
        diagnostics.to_string(),
        "degraded PE0002: data directory 5 (BASERELOC) starts at RVA 0x9000, outside this image's SizeOfImage 0x5000"
    );

    let moved = PeImage::load_with(
        &file,
        LoadOptions::lenient()
            .base(PREFERRED_BASE_64 + 0x1000)
            .relocate(true),
    )
    .expect_err("with the slot dropped there are no relocations to move by");
    assert!(
        matches!(
            moved,
            PeLoadError::NotRelocatable { reason, .. } if reason.contains("no base relocation directory")
        ),
        "{moved:?}"
    );
}

// ---------------------------------------------------------------------------
// (b) a directory past the image
// ---------------------------------------------------------------------------

/// Strict: `DirectoryPastImage { index: 12 }`. Lenient: loaded,
/// `data_directory(12) == None`, one `Degraded` entry — and the directory
/// that was *partly* inside the image is not clipped to the part that was.
#[test]
fn an_iat_past_the_image_is_refused_strictly_and_dropped_whole_leniently() {
    let file = iat_past_image();
    let error = strict(&file).expect_err("the IAT ends past the image");
    assert!(
        matches!(
            error,
            PeLoadError::DirectoryPastImage {
                index: 12,
                rva: 0x4ff0,
                size: 0x40,
                size_of_image: 0x5000
            }
        ),
        "{error:?}"
    );
    assert_eq!(error.code(), "PE0002");
    assert_eq!(
        error.to_string(),
        "data directory 12 (IAT) at 0x4ff0+0x40 lies past SizeOfImage 0x5000 (it runs from 0x4ff0 to 0x5030). A directory that does not fit in the image it describes cannot be trusted"
    );
    let via_anyhow = PeImage::load(&file).unwrap_err();
    assert!(
        via_anyhow.downcast_ref::<PeLoadError>() == Some(&error),
        "{via_anyhow:#}"
    );

    let (image, diagnostics) = PeImage::load_lenient(&file).expect("dropped, not refused");
    assert_eq!(
        image.data_directory(DIRECTORY_IAT),
        None,
        "dropped whole — never (0x4ff0, 0x10)"
    );
    assert_eq!(image.data_directory_rva(DIRECTORY_IAT), None);
    assert_eq!(
        image.data_directory(DIRECTORY_BASERELOC),
        Some((pe_fixture::RELOC_RVA, 10)),
        "the directories inside the image are untouched"
    );
    let degraded = diagnostics.degraded();
    assert_eq!(degraded.len(), 1, "{diagnostics}");
    assert_eq!(degraded[0].severity, Severity::Degraded);
    assert_eq!(degraded[0].code, "PE0002");
    assert_eq!(degraded[0].subject, "directory 12 (IAT)");
    assert_eq!(degraded[0].message, error.to_string());
    assert_eq!(
        degraded[0].to_string(),
        format!("PE0002: {}", error),
        "a Refusal prints its code first"
    );
    assert_eq!(diagnostics.worst(), Some(Severity::Degraded));
    // `PE1003` is still there: the image has a relocation directory. The
    // directories are checked before the relocation step, so it is second.
    assert_eq!(diagnostics.by_code("PE1003").len(), 1);
    assert_eq!(diagnostics.len(), 2, "{diagnostics}");
    assert_eq!(
        diagnostics.to_string().lines().last().unwrap(),
        "note PE1003: the relocation table was not read: the image is mapped at its preferred base; the loader does not read it either, and a malformed table is found on the first rebase"
    );
    // The default policy is the strict one: reaching for the options and
    // setting nothing gives the loader the caller already had.
    assert_eq!(LoadOptions::default(), LoadOptions::strict());
    assert!(
        PeImage::load_with(&file, LoadOptions::default()).is_err(),
        "LoadOptions::default() refuses what load() refuses"
    );
    // And the one policy on its own does what the whole lenient set did
    // for this directory.
    let (_, only_directories) = PeImage::load_with(
        &file,
        LoadOptions::strict().directories(DirectoryPolicy::Lenient),
    )
    .expect("the directory policy alone");
    assert_eq!(only_directories.by_code("PE0002").len(), 1);
}

/// A zero RVA with a size is the other malformed slot: refused strictly
/// (`PE0012`), dropped and named leniently.
#[test]
fn a_directory_with_a_size_and_no_rva_is_dropped_and_named() {
    let file = base_fixture().directory(9, 0, 0x28).build();
    let error = strict(&file).expect_err("a size with no RVA");
    assert!(
        matches!(
            error,
            PeLoadError::DirectoryZeroRva {
                index: 9,
                size: 0x28
            }
        ),
        "{error:?}"
    );
    assert!(error.to_string().contains("zero RVA"), "{error}");
    let (image, diagnostics) = PeImage::load_lenient(&file).unwrap();
    assert_eq!(image.data_directory(9), None);
    assert_eq!(diagnostics.degraded().len(), 1);
    assert_eq!(diagnostics.degraded()[0].code, "PE0012");
    assert_eq!(diagnostics.degraded()[0].subject, "directory 9 (TLS)");
}

// ---------------------------------------------------------------------------
// (c) what is never lenient
// ---------------------------------------------------------------------------

/// A section past the image is address space, not a directory: refused by
/// name under both policies.
#[test]
fn a_section_past_the_image_is_refused_under_both_policies() {
    let file = base_fixture()
        .section(Section::new(
            ".vmp0",
            0x6000,
            pe_fixture::IMAGE_SCN_MEM_READ,
            vec![0x11; 0x20],
        ))
        .build();
    for (label, result) in [
        ("load", strict(&file)),
        ("load_lenient", PeImage::load_lenient(&file)),
    ] {
        let error = result.expect_err(label);
        assert!(
            matches!(
                &error,
                PeLoadError::SectionPastImage {
                    name,
                    rva: 0x6000,
                    size: 0x1000,
                    size_of_image: 0x5000
                } if name == ".vmp0"
            ),
            "{label}: {error:?}"
        );
        assert_eq!(error.code(), "PE0003", "{label}");
        assert_eq!(error.subject(), "section .vmp0", "{label}");
        assert!(
            error.to_string().contains(
                "section `.vmp0` runs from 0x6000 to 0x7000, past the SizeOfImage of 0x5000"
            ),
            "{label}: {error}"
        );
    }
}

/// A .NET image is refused by name under both policies — item 8 gives it a
/// reader, not a load.
#[test]
fn a_managed_image_is_refused_under_both_policies() {
    let file = base_fixture()
        .directory(DIRECTORY_COM_DESCRIPTOR, RDATA_RVA, 0x48)
        .build();
    for (label, result) in [
        ("load", strict(&file)),
        ("load_lenient", PeImage::load_lenient(&file)),
    ] {
        let error = result.expect_err(label);
        assert!(
            matches!(error, PeLoadError::ManagedImage { metadata_rva } if metadata_rva == RDATA_RVA),
            "{label}: {error:?}"
        );
        assert_eq!(error.code(), "PE0006");
        assert!(
            error.to_string().contains(".NET/CLI image"),
            "{label}: the corpus oracles tally this by substring: {error}"
        );
    }
}

/// Overlapping sections, a machine with no emulator, an absurd
/// `SizeOfImage`: each its own variant, each refused leniently too.
#[test]
fn the_other_refusals_are_typed_and_not_lenient() {
    let mut overlapping = base_fixture()
        .section(Section::new(
            ".more",
            DATA_RVA,
            pe_fixture::IMAGE_SCN_MEM_READ,
            vec![0x22; 0x20],
        ))
        .build();
    // `.more` at .data's RVA: the builder placed both; strict and lenient
    // refuse naming both.
    let error = PeImage::load_lenient(&overlapping).expect_err("overlap");
    assert!(
        matches!(
            &error,
            PeLoadError::SectionsOverlap { first, second, .. }
                if (first == ".data" && second == ".more") || (first == ".more" && second == ".data")
        ),
        "{error:?}"
    );
    assert!(
        error.to_string().contains("overlap")
            && error.to_string().contains(".data")
            && error.to_string().contains(".more"),
        "{error}"
    );
    assert_eq!(error.code(), "PE0004");
    // Turn it into an unsupported machine instead.
    let coff = 0x40 + 4;
    overlapping[coff..coff + 2].copy_from_slice(&0xaa64u16.to_le_bytes());
    let error = PeImage::load_lenient(&overlapping).expect_err("ARM64");
    assert!(
        matches!(error, PeLoadError::UnsupportedMachine { machine: 0xaa64 }),
        "{error:?}"
    );
    assert!(error.to_string().contains("0xaa64"), "{error}");
    assert_eq!(error.code(), "PE0010");

    let too_large = base_fixture().size_of_image(0xffff_f000).build();
    let error = PeImage::load_lenient(&too_large).expect_err("above the cap");
    assert!(
        matches!(
            error,
            PeLoadError::ImageTooLarge {
                size_of_image: 0xffff_f000,
                cap
            } if cap == rdex::limits::MAX_IMAGE_SIZE
        ),
        "{error:?}"
    );
    assert!(error.to_string().contains("MAX_IMAGE_SIZE"), "{error}");
    assert_eq!(error.code(), "PE0005");

    let error = PeImage::load_lenient(b"MZ this is not a PE").expect_err("not a PE");
    assert!(matches!(error, PeLoadError::NotPe { .. }), "{error:?}");
    assert!(error.to_string().contains("not a PE image"), "{error}");
    assert_eq!(error.code(), "PE0007");

    // Every code a refusal can carry is a registry line.
    for code in [
        "PE0001", "PE0002", "PE0003", "PE0004", "PE0005", "PE0006", "PE0007", "PE0008", "PE0009",
        "PE0010", "PE0011", "PE0012", "PE0013", "PE0015",
    ] {
        assert!(
            diagnostics::REGISTRY.iter().any(|entry| entry.code == code),
            "{code} is not in the registry"
        );
    }
}

/// `SectionAlignment` below a page is this loader's limitation on a file
/// Windows runs raw-mapped — its own variant and code (`PE0015`), not the
/// header-corruption class (fix round 1, M3); `SizeOfHeaders` past the file
/// is corruption (`PE0013`, `HeaderGeometry`).
#[test]
fn a_sub_page_section_alignment_is_a_limitation_and_a_lying_header_is_geometry() {
    let mut file = base_fixture().build();
    let optional = 0x40 + 4 + 20;
    file[optional + 32..optional + 36].copy_from_slice(&0x200u32.to_le_bytes());
    for (label, result) in [
        ("load", strict(&file)),
        ("load_lenient", PeImage::load_lenient(&file)),
    ] {
        let error = result.expect_err(label);
        assert_eq!(
            error,
            PeLoadError::SectionAlignmentBelowPage { alignment: 0x200 },
            "{label}"
        );
        assert_eq!(error.code(), "PE0015");
        assert_eq!(error.subject(), "SectionAlignment");
        assert!(
            error.to_string().contains("SectionAlignment = 0x200"),
            "{error}"
        );
    }
    let mut file = base_fixture().build();
    file[optional + 60..optional + 64].copy_from_slice(&0x9_0000u32.to_le_bytes());
    let error = PeImage::load_lenient(&file).expect_err("SizeOfHeaders past the image");
    assert!(
        matches!(&error, PeLoadError::HeaderGeometry { reason } if reason.contains("SizeOfHeaders = 0x90000")),
        "{error:?}"
    );
    assert_eq!(error.code(), "PE0013");
}

/// An import directory whose `Size` would run past the image is kept under
/// `Lenient` — Windows and `read_pe_imports` walk it by RVA to the null
/// descriptor and never read the size — and the size is a `Note`
/// (`PE0017`); strict `load` still refuses it (fix round 1, M2).
#[test]
fn an_import_directory_with_a_garbled_size_still_reads_its_imports_leniently() {
    let file = pe_fixture::lenient_import_size_garbled(true);
    let error = strict(&file).expect_err("strict refuses the size");
    assert!(
        matches!(
            error,
            PeLoadError::DirectoryPastImage {
                index: 1,
                size: 0xffff,
                ..
            }
        ),
        "{error:?}"
    );
    let (image, diagnostics) = PeImage::load_lenient(&file).expect("kept");
    assert_eq!(image.data_directory_rva(1), Some(RDATA_RVA));
    assert_eq!(image.data_directory(1), Some((RDATA_RVA, 0xffff)));
    assert!(diagnostics.degraded().is_empty(), "{diagnostics}");
    let notes = diagnostics.by_code("PE0017");
    assert_eq!(notes.len(), 1, "{diagnostics}");
    assert_eq!(notes[0].severity, Severity::Note);
    assert_eq!(notes[0].subject, "directory 1 (IMPORT)");
    assert!(notes[0].message.contains("size 0xffff"), "{}", notes[0]);
    let imports = rdex::read_pe_imports(&image).expect("the descriptors are inside the image");
    assert_eq!(imports.len(), 1, "{imports:?}");
    assert_eq!(imports[0].library.to_ascii_lowercase(), "kernel32.dll");
    // The IAT slot (12), a size-driven directory, is still dropped whole.
    let file = iat_past_image();
    let (image, _) = PeImage::load_lenient(&file).unwrap();
    assert_eq!(image.data_directory(12), None);
}

// ---------------------------------------------------------------------------
// (d) a truncated file
// ---------------------------------------------------------------------------

/// Strict refuses (`PE0008`) naming the section and the missing count;
/// `MapWhatIsThere` maps the sixteen bytes the file holds, zeros the rest,
/// and records the same numbers as a `Degraded` entry.
#[test]
fn a_file_that_ends_inside_a_section_is_refused_or_mapped_short_and_named() {
    let file = truncated_file();
    let error = strict(&file).expect_err("the file ends inside .reloc");
    let PeLoadError::TruncatedFile {
        section,
        offset,
        declared,
        missing,
        file_len,
    } = &error
    else {
        panic!("{error:?}");
    };
    assert_eq!(section, ".reloc");
    assert_eq!(*declared, 0x200);
    assert_eq!(*missing, 0x1f0);
    assert_eq!(*file_len, file.len() as u64);
    assert_eq!(u64::from(*offset) + 0x10, file.len() as u64);
    assert!(
        error.to_string().contains("truncated") && error.to_string().contains("0x1f0"),
        "{error}"
    );
    assert_eq!(error.code(), "PE0008");
    assert_eq!(error.subject(), "section .reloc");

    let (image, diagnostics) = PeImage::load_lenient(&file).expect("mapped short");
    let reloc = image
        .sections()
        .iter()
        .find(|s| s.name == ".reloc")
        .unwrap();
    let mapped = &image
        .image()
        .get(reloc.rva as usize..reloc.rva as usize + 0x200)
        .unwrap()[..];
    assert_eq!(
        &mapped[..0x10],
        &file[*offset as usize..*offset as usize + 0x10]
    );
    assert!(
        mapped[0x10..].iter().all(|&b| b == 0),
        "zero past the file's end"
    );
    let degraded = diagnostics.degraded();
    assert_eq!(degraded.len(), 1, "{diagnostics}");
    assert_eq!(degraded[0].code, "PE0008");
    assert_eq!(degraded[0].subject, "section .reloc");
    assert!(
        degraded[0].message.starts_with(&error.to_string()),
        "the Degraded entry is the refusal's sentence plus the range: {}",
        degraded[0]
    );
    // The relocation block was read short too — its twelve bytes are the
    // first twelve of the section, so the block is intact and, at the
    // preferred base, not walked.
    assert_eq!(diagnostics.by_code("PE1003").len(), 1);

    // The policy on its own, on the strict set.
    let (_, only_truncation) = PeImage::load_with(
        &file,
        LoadOptions::strict().truncated_file(TruncatedFilePolicy::MapWhatIsThere),
    )
    .expect("the truncation policy alone");
    assert_eq!(only_truncation.by_code("PE0008").len(), 1);

    // The zeroed tail is a range a reader can ask for (fix round 1, L6),
    // and the entry names it.
    assert_eq!(image.truncated_ranges(), &[(reloc.rva + 0x10, 0x1f0)]);
    assert!(
        degraded[0].message.contains(&format!(
            "RVA {:#x}..{:#x} is zero",
            reloc.rva + 0x10,
            reloc.rva + 0x200
        )),
        "{}",
        degraded[0]
    );
    let (strict_image, _) = strict(&pe_fixture::lenient_broken_chain(true)).unwrap();
    assert!(strict_image.truncated_ranges().is_empty());
}

/// The other two truncation shapes (fix round 1, L7): the file ends on a
/// sector boundary inside the declared range, and inside the *last* sector
/// of the last section. Both are `TruncatedFile` strictly and mapped short
/// leniently; what the host does with each is pinned in the two oracles.
#[test]
fn the_other_two_truncation_shapes_are_named_with_their_own_numbers() {
    for (label, file, held) in [
        (
            "sector boundary",
            pe_fixture::lenient_truncated_sector_boundary(true),
            0x200u32,
        ),
        (
            "last sector",
            pe_fixture::lenient_truncated_last_sector(true),
            0x210u32,
        ),
    ] {
        let error = strict(&file).expect_err(label);
        assert!(
            matches!(
                &error,
                PeLoadError::TruncatedFile { section, declared: 0x400, missing, .. }
                    if section == ".reloc" && *missing == u64::from(0x400 - held)
            ),
            "{label}: {error:?}"
        );
        let (image, diagnostics) = PeImage::load_lenient(&file).expect(label);
        assert_eq!(
            image.truncated_ranges(),
            &[(pe_fixture::RELOC_RVA + held, 0x400 - held)],
            "{label}"
        );
        assert_eq!(
            diagnostics.by_code("PE0008").len(),
            1,
            "{label}: {diagnostics}"
        );
        let mapped = &image.image().to_flat()[pe_fixture::RELOC_RVA as usize..][..0x400];
        assert!(mapped[held as usize..].iter().all(|&b| b == 0), "{label}");
        assert_eq!(
            &mapped[..12],
            &file[file.len() - held as usize..][..12],
            "{label}: the block"
        );
    }
}

/// A reader over a `MapWhatIsThere` image whose table lies in the zeroed
/// tail gets a `Degraded` `PE0016` naming the table, the range and the
/// section (fix round 1, L6): the export directory itself is the last
/// section's first bytes and the file is cut before its name table.
#[test]
fn reading_exports_out_of_a_zeroed_tail_is_named_by_the_reader() {
    // `.edata` last, at DATA_RVA: directory (40 bytes), then the tables and
    // strings; cut the file 0x30 bytes in, so the name pointer table, the
    // ordinal table and every string read as zeros.
    let blob = build_export_blob(
        DATA_RVA,
        "fixture.dll",
        1,
        &[
            (Some("Alpha"), Exported::Rva(TEXT_RVA)),
            (Some("Beta"), Exported::Rva(TEXT_RVA + 0x10)),
        ],
    );
    let mut file = Fixture::x64()
        .section(Section::text(vec![0xc3]))
        .exports(&blob)
        .build();
    let section_table = 0x40 + 4 + 20 + 112 + 8 * 16;
    let header = section_table + 40;
    let edata_raw = u32::from_le_bytes(file[header + 20..header + 24].try_into().unwrap()) as usize;
    let edata_raw_size =
        u32::from_le_bytes(file[header + 16..header + 20].try_into().unwrap()) as usize;
    assert_eq!(edata_raw + edata_raw_size, file.len(), ".edata is last");
    file.truncate(edata_raw + 0x30);

    assert!(matches!(
        strict(&file),
        Err(PeLoadError::TruncatedFile { .. })
    ));
    let (image, diagnostics) = PeImage::load_lenient(&file).unwrap();
    assert_eq!(diagnostics.by_code("PE0008").len(), 1, "{diagnostics}");
    let ranges = image.truncated_ranges();
    assert_eq!(ranges.len(), 1);
    assert_eq!(ranges[0].0, DATA_RVA + 0x30);

    let (exports, read) =
        rdex::read_pe_exports_with_diagnostics(&image).expect("complete in shape");
    assert_eq!(exports.len(), 2, "{exports:?}");
    // Why the reader-level entry matters: the name pointer table read as
    // zeros, so slot 0's "name" is the string at RVA 0 — `MZ`, the DOS
    // header — exactly as the loader would answer it (PE1012's shape), and
    // nothing in the exports themselves says it came from a zeroed tail.
    assert_eq!(exports[0].name.as_deref(), Some("MZ"), "{exports:?}");
    let tainted = read.by_code("PE0016");
    assert!(
        tainted.len() >= 2,
        "the name pointer table and the ordinal table were both read from the tail: {read}"
    );
    assert!(
        tainted
            .iter()
            .all(|entry| entry.severity == Severity::Degraded)
    );
    assert!(
        tainted
            .iter()
            .all(|entry| entry.subject == "section .edata"),
        "{read}"
    );
    assert!(
        tainted
            .iter()
            .any(|entry| entry.message.contains("the export name pointer table")),
        "{read}"
    );
    assert!(
        tainted.iter().all(|entry| entry
            .message
            .contains(&format!("RVA {:#x}..", DATA_RVA + 0x30))),
        "{read}"
    );
    assert_eq!(read.worst(), Some(Severity::Degraded));
    // The plain doors are unchanged: the same exports, no `PE0016` channel.
    let (plain, notes) = rdex::read_pe_exports_with_notes(&image).unwrap();
    assert_eq!(plain, exports);
    assert!(notes.iter().all(|n| n.code().starts_with("PE1")));
    // And a read over an intact image records nothing.
    let intact = Fixture::x64()
        .section(Section::text(vec![0xc3]))
        .exports(&blob)
        .build();
    let (image, _) = PeImage::load_lenient(&intact).unwrap();
    let (_, read) = rdex::read_pe_exports_with_diagnostics(&image).unwrap();
    assert!(read.by_code("PE0016").is_empty(), "{read}");
}

// ---------------------------------------------------------------------------
// The DVRT note (D9)
// ---------------------------------------------------------------------------

/// A load config whose `Size` reaches `DynamicValueRelocTableSection` and
/// names one is a `Note` (`PE0014`) under the default policy, nothing under
/// `Ignore`; a `Size` that stops short of the fields is no note.
#[test]
fn a_dynamic_value_relocation_table_is_detected_and_named() {
    let mut blob = vec![0u8; 0x100];
    blob[..4].copy_from_slice(&0x100u32.to_le_bytes());
    blob[0xe0..0xe4].copy_from_slice(&0x123u32.to_le_bytes()); // DynamicValueRelocTableOffset
    blob[0xe4..0xe6].copy_from_slice(&3u16.to_le_bytes()); // DynamicValueRelocTableSection
    let file = load_config_fixture(&blob);
    let (_, diagnostics) = strict(&file).unwrap();
    let notes = diagnostics.by_code("PE0014");
    assert_eq!(notes.len(), 1, "{diagnostics}");
    assert_eq!(notes[0].severity, Severity::Note);
    assert_eq!(notes[0].subject, "directory 10 (LOAD_CONFIG)");
    assert!(
        notes[0].message.contains("offset 0x123 of section 3"),
        "{}",
        notes[0]
    );
    assert!(diagnostics.degraded().is_empty());

    let (_, ignored) = PeImage::load_with(
        &file,
        LoadOptions::strict().dynamic_relocs(DynamicRelocsPolicy::Ignore),
    )
    .unwrap();
    assert!(ignored.by_code("PE0014").is_empty(), "{ignored}");

    // `Size` stops before the fields: whatever the bytes there say, the
    // structure does not declare them.
    blob[..4].copy_from_slice(&0xc0u32.to_le_bytes());
    let file = load_config_fixture(&blob);
    let (_, diagnostics) = strict(&file).unwrap();
    assert!(diagnostics.by_code("PE0014").is_empty(), "{diagnostics}");
}

/// This host's `ntdll.dll` carries one (every Win10+ system DLL does — D9);
/// the note names its section and offset and degrades nothing.
#[test]
#[cfg(windows)]
fn ntdll_declares_a_dynamic_value_relocation_table() {
    let file = crate::host_files::read_or_panic(r"C:\Windows\System32\ntdll.dll");
    let (image, diagnostics) = PeImage::load_lenient(&file).expect("ntdll loads");
    let notes = diagnostics.by_code("PE0014");
    assert_eq!(notes.len(), 1, "{diagnostics}");
    assert!(notes[0].message.contains("of section"), "{}", notes[0]);
    assert!(diagnostics.degraded().is_empty(), "{diagnostics}");
    assert_eq!(image.diagnostics(), &diagnostics);
    eprintln!("ntdll.dll: {}", notes[0]);
}

// ---------------------------------------------------------------------------
// The readers' enums
// ---------------------------------------------------------------------------

/// Every refusal `walk_exports` makes has a variant; the `anyhow` door
/// prints the same sentence and downcasts to it.
#[test]
fn the_exports_reader_names_its_refusals_by_type() {
    type Case = (
        &'static str,
        Vec<(Option<&'static str>, Exported)>,
        fn(&PeExportsError) -> bool,
    );
    let cases: Vec<Case> = vec![
        (
            "no dot",
            vec![(Some("Alpha"), Exported::Forward("OTHERdll"))],
            |e| matches!(e, PeExportsError::ForwarderWithoutDot { ordinal: 1, forward, image } if forward == "OTHERdll" && image == "this image"),
        ),
        (
            "no symbol",
            vec![(Some("Alpha"), Exported::Forward("OTHER.dll."))],
            |e| matches!(e, PeExportsError::ForwarderWithoutSymbol { ordinal: 1, forward, .. } if forward == "OTHER.dll."),
        ),
        (
            "ordinal not u16",
            vec![(Some("Alpha"), Exported::Forward("OTHER.#70000"))],
            |e| matches!(e, PeExportsError::ForwarderOrdinalNotU16 { ordinal: 1, forward, .. } if forward == "OTHER.#70000"),
        ),
    ];
    for (label, entries, matches) in cases {
        let blob = build_export_blob(RDATA_RVA, "fixture.dll", 1, &entries);
        let file = Fixture::x64()
            .section(Section::text(vec![0xc3]))
            .exports(&blob)
            .build();
        let image = PeImage::load(&file).unwrap();
        let typed = read_pe_exports_typed(&image).expect_err(label);
        assert!(matches(&typed), "{label}: {typed:?}");
        let via_anyhow = read_pe_exports(&image).expect_err(label);
        assert_eq!(format!("{via_anyhow:#}"), typed.to_string(), "{label}");
        assert_eq!(
            via_anyhow.downcast_ref::<PeExportsError>(),
            Some(&typed),
            "{label}"
        );
    }
    // The ceiling by name, through the typed door.
    let blob = build_export_blob(
        RDATA_RVA,
        "fixture.dll",
        1,
        &[(Some("Alpha"), Exported::Rva(TEXT_RVA))],
    );
    let mut file = Fixture::x64()
        .section(Section::text(vec![0xc3]))
        .exports(&blob)
        .build();
    // NumberOfNames lives at +24 of the directory, which the blob put at
    // RDATA_RVA; the section's raw data is at the file offset the table
    // says.
    let section_table = 0x40 + 4 + 20 + 112 + 8 * 16;
    let rdata_raw = u32::from_le_bytes(
        file[section_table + 40 + 20..section_table + 40 + 24]
            .try_into()
            .unwrap(),
    ) as usize;
    file[rdata_raw + 24..rdata_raw + 28].copy_from_slice(&1_000_001u32.to_le_bytes());
    let image = PeImage::load(&file).unwrap();
    let typed = read_pe_exports_typed(&image).expect_err("above the ceiling");
    assert!(
        matches!(
            typed,
            PeExportsError::CountAboveCeiling {
                declared: 1_000_001,
                cap: 1_000_000,
                ..
            }
        ),
        "{typed:?}"
    );
    assert!(
        typed.to_string().contains("NumberOfNames = 1000001")
            && typed.to_string().contains("MAX_EXPORT_ENTRIES"),
        "{typed}"
    );
}

/// An unsorted `.pdata` is `NotSorted` with the **exact** first unsorted
/// index — entry 2 of three, so an index that is always 1 or always the
/// last is wrong.
#[test]
fn the_exception_reader_names_the_first_unsorted_entry_by_index() {
    let mut table = Vec::new();
    for (begin, end) in [(0x1000u32, 0x1010u32), (0x1020, 0x1030), (0x1018, 0x1040)] {
        table.extend_from_slice(&begin.to_le_bytes());
        table.extend_from_slice(&end.to_le_bytes());
        table.extend_from_slice(&0x2000u32.to_le_bytes());
    }
    let file = Fixture::x64()
        .section(Section::text(vec![0xc3; 0x40]))
        .exception_directory(pe_fixture::PDATA_RVA, &table)
        .build();
    let image = PeImage::load(&file).unwrap();
    let typed = read_pe_exception_directory_typed(&image).expect_err("unsorted");
    assert_eq!(
        typed,
        PeExceptionError::NotSorted {
            rva: pe_fixture::PDATA_RVA,
            first_unsorted: 2,
            begin: 0x1018,
            previous_begin: 0x1020,
        },
        "{typed:?}"
    );
    let text = typed.to_string();
    assert!(
        text.contains("not sorted by BeginAddress")
            && text.contains("entry 2 begins at RVA 0x1018, not after entry 1's 0x1020"),
        "{text}"
    );
    let via_anyhow = read_pe_exception_directory(&image).expect_err("unsorted");
    assert_eq!(format!("{via_anyhow:#}"), text);
    assert_eq!(via_anyhow.downcast_ref::<PeExceptionError>(), Some(&typed));

    // Not a whole number of entries.
    let file = Fixture::x64()
        .section(Section::text(vec![0xc3; 0x40]))
        .exception_directory(pe_fixture::PDATA_RVA, &table[..25])
        .build();
    let image = PeImage::load(&file).unwrap();
    let typed = read_pe_exception_directory_typed(&image).expect_err("25 bytes");
    assert_eq!(
        typed,
        PeExceptionError::NotWholeEntries {
            rva: pe_fixture::PDATA_RVA,
            size: 25,
            entry_size: 12,
        }
    );
    assert!(
        typed.to_string().contains("0x19")
            && typed
                .to_string()
                .contains("multiple of the 12-byte RUNTIME_FUNCTION"),
        "{typed}"
    );
}

// ---------------------------------------------------------------------------
// The substrings kept
// ---------------------------------------------------------------------------

/// The sentences a consumer or a sibling test matches on, through the
/// `anyhow` doors they call. Each substring here was found by grep on
/// 2026-09-19 (`D:\GitHub\Rust_Projects\VectRE`, `rdex/tests`, `rdex/src`)
/// before any wording changed; the enums' `Display` keep every one.
#[test]
fn the_substrings_the_consumer_and_this_crate_match_on_are_kept() {
    let rebase = PREFERRED_BASE_64 + 0x10_0000;
    let text = |result: anyhow::Result<PeImage>| format!("{:#}", result.unwrap_err());
    // VectRE, vect-image/src/pe.rs.
    assert!(
        text(PeImage::load_at(&broken_chain(), rebase))
            .contains("base relocation table is malformed")
    );
    // loader_parity_oracle.rs, pe_image_host_oracle.rs.
    assert!(
        text(PeImage::load(
            &base_fixture()
                .directory(DIRECTORY_COM_DESCRIPTOR, RDATA_RVA, 0x48)
                .build()
        ))
        .contains(".NET/CLI image")
    );
    // pe_image_test.rs.
    assert!(text(PeImage::load(&truncated_file())).contains("truncated"));
    assert!(text(PeImage::load(&iat_past_image())).contains("past SizeOfImage"));
    assert!(text(PeImage::load(&reloc_slot_past_image())).contains("outside this image"));
    let stripped = {
        let mut file = broken_chain();
        let coff = 0x40 + 4;
        let characteristics = u16::from_le_bytes([file[coff + 18], file[coff + 19]]) | 0x0001;
        file[coff + 18..coff + 20].copy_from_slice(&characteristics.to_le_bytes());
        file
    };
    assert!(text(PeImage::load_at(&stripped, rebase)).contains("RELOCS_STRIPPED"));
    let no_directory = base_fixture().build();
    let error = text(PeImage::load_at(&no_directory, rebase));
    assert!(
        error.contains("no base relocation directory") && error.contains("preferred base"),
        "{error}"
    );
}
