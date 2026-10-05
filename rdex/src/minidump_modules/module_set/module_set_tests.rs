//! Unit tests for the module set (task MODSRC) — one per provenance, one per
//! refusal, and the layout test against hand-built header pages.

use super::*;

/// A header page of a PE32+ image: `SizeOfHeaders` at `headers`, one section at
/// `VirtualAddress` `first_va`, and `gap_filler` written into
/// `[SizeOfHeaders, first_va)`.
fn header_page(headers: u32, first_va: u32, gap_filler: u8) -> Vec<u8> {
    let lfanew = 0x80usize;
    let mut page = vec![0u8; PAGE as usize];
    page[0..2].copy_from_slice(b"MZ");
    page[0x3c..0x40].copy_from_slice(&u32::try_from(lfanew).unwrap().to_le_bytes());
    page[lfanew..lfanew + 4].copy_from_slice(b"PE\0\0");
    // IMAGE_FILE_HEADER: Machine, NumberOfSections, ..., SizeOfOptionalHeader.
    page[lfanew + 6..lfanew + 8].copy_from_slice(&1u16.to_le_bytes());
    page[lfanew + 20..lfanew + 22].copy_from_slice(&0xf0u16.to_le_bytes());
    // The optional header begins at lfanew + 24; SizeOfHeaders is at +60 and
    // SizeOfImage at +56.
    page[lfanew + 24 + 56..lfanew + 24 + 60].copy_from_slice(&0x4000u32.to_le_bytes());
    page[lfanew + 24 + 60..lfanew + 24 + 64].copy_from_slice(&headers.to_le_bytes());
    // The section table follows SizeOfOptionalHeader bytes after the optional
    // header's start; VirtualAddress is at +12 of a section header.
    let table = lfanew + 24 + 0xf0;
    page[table + 12..table + 16].copy_from_slice(&first_va.to_le_bytes());
    if gap_filler != 0 {
        let from = usize::try_from(headers).unwrap();
        let to = usize::try_from(first_va).unwrap().min(page.len());
        for byte in &mut page[from..to] {
            *byte = gap_filler;
        }
    }
    page
}

#[test]
fn a_zero_gap_between_the_headers_and_the_first_section_is_a_mapped_image() {
    let page = header_page(0x400, 0x1000, 0);
    assert_eq!(layout_of_header_page(&page), HeaderLayout::Mapped);
}

#[test]
fn bytes_in_that_gap_are_a_pe_file_read_into_memory() {
    let page = header_page(0x400, 0x1000, 0x55);
    assert_eq!(layout_of_header_page(&page), HeaderLayout::FileLayout);
}

#[test]
fn a_header_with_no_gap_to_read_is_undecided_rather_than_guessed() {
    // SizeOfHeaders at or past the first section's VirtualAddress: there is
    // nothing between them, so the test has no evidence either way.
    let page = header_page(0x1000, 0x1000, 0);
    assert_eq!(layout_of_header_page(&page), HeaderLayout::Undecided);
    // And a page that is not a PE header at all.
    assert_eq!(
        layout_of_header_page(&[0u8; PAGE as usize]),
        HeaderLayout::Undecided
    );
}

#[test]
fn a_section_table_outside_the_header_page_is_undecided() {
    let mut page = header_page(0x400, 0x1000, 0);
    // Declare an optional header that puts the section table past the page.
    let lfanew = 0x80usize;
    page[lfanew + 20..lfanew + 22].copy_from_slice(&0xfff0u16.to_le_bytes());
    assert_eq!(layout_of_header_page(&page), HeaderLayout::Undecided);
}

#[test]
fn an_image_declaring_no_section_virtual_address_is_undecided() {
    let page = header_page(0x400, 0, 0);
    assert_eq!(layout_of_header_page(&page), HeaderLayout::Undecided);
}

#[test]
fn the_layout_why_text_says_what_the_gap_showed() {
    for layout in [
        HeaderLayout::Mapped,
        HeaderLayout::FileLayout,
        HeaderLayout::Undecided,
    ] {
        let why = layout.why();
        assert!(why.contains("SizeOfHeaders"), "{layout:?}: {why}");
        assert!(!why.contains("   "), "{layout:?}: baked-in indentation");
    }
}

#[test]
fn a_blank_recorded_name_is_no_name_rather_than_an_empty_one() {
    assert!(named("", ModuleNameSource::ModuleList).is_none());
    assert!(named("   ", ModuleNameSource::ModuleList).is_none());
    let name = named(
        "  C:\\Windows\\System32\\ntdll.dll  ",
        ModuleNameSource::ModuleList,
    )
    .expect("a path is a name");
    assert_eq!(name.text, "C:\\Windows\\System32\\ntdll.dll");
    assert_eq!(name.source, ModuleNameSource::ModuleList);
}

#[test]
fn a_module_with_no_name_is_labelled_by_its_address_and_says_so() {
    let module = SetModule {
        base: 0x7ff6_0000_0000,
        size: 0x1000,
        provenance: ModuleProvenance::HeaderSweep {
            section_count: 4,
            layout: HeaderLayout::Mapped,
        },
        name: None,
        bytes: ModuleBytes {
            captured: 0x1000,
            header: true,
        },
    };
    assert_eq!(module.label(), "0x7ff600000000");
    assert!(module.name.is_none(), "the label is not a name");
    assert!(module.contains(0x7ff6_0000_0000));
    assert!(module.contains(0x7ff6_0000_0fff));
    assert!(!module.contains(0x7ff6_0000_1000));
}

#[test]
fn a_module_at_the_top_of_the_address_space_does_not_wrap() {
    let module = SetModule {
        base: u64::MAX - 0xfff,
        size: 0x1000,
        provenance: ModuleProvenance::Listed,
        name: None,
        bytes: ModuleBytes {
            captured: 0,
            header: false,
        },
    };
    assert!(module.contains(u64::MAX));
    assert!(!module.contains(u64::MAX - 0x1000));
}

#[test]
fn the_captured_byte_count_sums_the_ranges_that_overlap_the_module() {
    // Disjoint, sorted ranges: the module spans the gap between two of them.
    let captured = [(0x1000u64, 0x2000u64), (0x3000, 0x3800), (0x9000, 0xa000)];
    let sum = |base: u64, size: u64| -> u64 {
        let end = u128::from(base) + u128::from(size);
        let begin = captured
            .partition_point(|&(start, _)| start <= base)
            .saturating_sub(1);
        let mut held = 0u64;
        for &(start, stop) in &captured[begin..] {
            if u128::from(start) >= end {
                break;
            }
            if u128::from(stop) <= u128::from(base) {
                continue;
            }
            held +=
                u64::try_from(u128::from(stop).min(end) - u128::from(start).max(u128::from(base)))
                    .unwrap();
        }
        held
    };
    assert_eq!(
        sum(0x1000, 0x3000),
        0x1000 + 0x800,
        "both ranges, not the gap"
    );
    assert_eq!(sum(0x1800, 0x1000), 0x800, "a partial overlap of the first");
    assert_eq!(sum(0x5000, 0x1000), 0, "a module the dump holds nothing of");
    assert_eq!(sum(0x9000, 0x1000), 0x1000, "the last range, whole");
}

#[test]
fn every_module_set_code_is_in_the_registry_at_the_severity_it_is_raised_at() {
    use crate::diagnostics::{Severity, known_code};
    for (code, severity) in [
        (MODULE_SET_UNNAMED, Severity::Degraded),
        (MODULE_SET_LOADER_LISTS_UNREADABLE, Severity::Degraded),
        (MODULE_SET_NO_MEMORY_INFO, Severity::Degraded),
        (MODULE_SET_WITHOUT_BYTES, Severity::Degraded),
        (MODULE_SET_DUPLICATE_BASE, Severity::Note),
        (MODULE_SET_NOT_A_MAPPED_IMAGE, Severity::Note),
        (MODULE_SET_LAYOUT_UNDECIDED, Severity::Degraded),
    ] {
        assert_eq!(
            known_code(code),
            Some(code),
            "{code} is not in the registry"
        );
        let entry = crate::diagnostics::REGISTRY
            .iter()
            .find(|entry| entry.code == code)
            .expect("the registry holds it");
        assert!(
            entry.severities.contains(&severity),
            "{code} ({}) does not list {severity:?}",
            entry.name
        );
    }
}

#[test]
fn an_empty_set_consulted_everything_and_a_degraded_one_names_what_it_missed() {
    let empty = ModuleSet::default();
    assert!(empty.is_complete());
    assert!(empty.unconsulted_sources().is_empty());
    assert!(empty.labelled().is_empty());
    assert!(empty.containing(0).is_none());
    assert!(empty.by_base(0).is_none());

    let mut set = ModuleSet::default();
    set.diagnostics.push(Refusal::degraded(
        "MemoryInfoListStream",
        "measured",
        MODULE_SET_NO_MEMORY_INFO,
    ));
    assert!(!set.is_complete());
    assert_eq!(set.unconsulted_sources(), vec![MODULE_SET_NO_MEMORY_INFO]);
}

#[test]
fn the_provenance_and_name_source_labels_are_one_word_each() {
    for provenance in [
        ModuleProvenance::Listed,
        ModuleProvenance::LoaderList {
            which: LdrList::InLoadOrder,
        },
        ModuleProvenance::MappedImageRegion { region: (0, 0) },
        ModuleProvenance::HeaderSweep {
            section_count: 0,
            layout: HeaderLayout::Mapped,
        },
    ] {
        let source = provenance.source();
        assert!(!source.is_empty() && !source.contains(' '), "{source:?}");
    }
    for source in [
        ModuleNameSource::ModuleList,
        ModuleNameSource::LdrFullDllName,
        ModuleNameSource::LdrBaseDllName,
        ModuleNameSource::ExportDirectory,
        ModuleNameSource::DebugDirectoryPdbPath,
    ] {
        let label = source.label();
        assert!(!label.is_empty() && !label.contains(' '), "{label:?}");
    }
}
