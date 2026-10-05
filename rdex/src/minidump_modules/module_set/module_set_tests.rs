//! Unit tests for the module set (task MODSRC) — one per provenance, one per
//! refusal, the layout test against hand-built header pages, and the two rules
//! of fix round 1: a claimed range never suppresses evidence of another image,
//! and the ceiling bounds the work rather than the answer.

use super::*;

thread_local! {
    /// The work [`super::step`] counts, per test thread.
    pub(super) static STEPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Run `work` with the step counter reset, and answer what it counted.
fn counting<T>(work: impl FnOnce() -> T) -> (T, u64) {
    STEPS.with(|steps| steps.set(0));
    let out = work();
    (out, STEPS.with(std::cell::Cell::get))
}

/// A module of the set, with `claimed` as its size and `header` / `allocation`
/// as whatever confirms it.
fn module(base: u64, claimed: u64, header: Option<u64>, allocation: Option<u64>) -> SetModule {
    SetModule {
        base,
        size: claimed,
        provenance: ModuleProvenance::Listed,
        name: None,
        extent: ModuleExtent {
            claimed,
            header,
            allocation,
        },
        bytes: ModuleBytes {
            captured: 0,
            header: false,
        },
    }
}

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
        extent: ModuleExtent {
            claimed: 0x1000,
            header: Some(0x1000),
            allocation: None,
        },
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
        extent: ModuleExtent {
            claimed: 0x1000,
            header: None,
            allocation: None,
        },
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
        (MODULE_SET_EXTENT_NOT_PROVEN, Severity::Degraded),
        (MODULE_SET_IMAGES_OVERLAP, Severity::Degraded),
        (MODULE_SET_CEILING, Severity::Refused),
        (MODULE_SET_INSIDE_CLAIMED_RANGE, Severity::Degraded),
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

// ===========================================================================
// Fix round 1, issue 1: a claimed range never suppresses evidence
// ===========================================================================

/// Proof needs **both** witnesses, and a missing one is not agreement — the
/// fail-open form the security review of `b6b12774` found.
#[test]
fn a_claim_one_witness_does_not_confirm_is_not_a_proven_extent() {
    // Neither witness: the header page is not in the dump and the dump names no
    // allocation.
    let bare = ModuleExtent {
        claimed: 0x1000_0000,
        header: None,
        allocation: None,
    };
    assert!(!bare.is_proven());
    assert!(
        !bare.is_contradicted(),
        "nothing contradicts it; nothing confirms it"
    );
    assert!(bare.why_unproven().unwrap().contains("do not confirm"));

    // **The fail-open case.** The header agrees and the dump names no allocation:
    // one source's two numbers, which is one witness. Not proven.
    let one_witness = ModuleExtent {
        claimed: 0x1000_0000,
        header: Some(0x1000_0000),
        allocation: None,
    };
    assert!(
        !one_witness.is_proven(),
        "a forged entry plus a forged header is not a proof"
    );
    assert!(!one_witness.is_contradicted());
    assert!(
        one_witness
            .why_unproven()
            .unwrap()
            .contains("names no MEM_IMAGE allocation at this base")
    );

    // The header disagrees — the over-claiming entry this rule exists for.
    let over = ModuleExtent {
        claimed: 0x1000_0000,
        header: Some(0x5000),
        allocation: Some(0x5000),
    };
    assert!(!over.is_proven());
    assert!(over.is_contradicted());
    assert!(over.why_unproven().unwrap().contains("disagrees"));

    // The header agrees and the memory manager does not reach that far.
    let past = ModuleExtent {
        claimed: 0x5000,
        header: Some(0x5000),
        allocation: Some(0x2000),
    };
    assert!(!past.is_proven());
    assert!(past.is_contradicted());
    assert!(past.why_unproven().unwrap().contains("reaches past"));

    // Proven: the header agrees, and the allocation reaches at least that far.
    for allocation in [0x5000, 0x8000] {
        let proven = ModuleExtent {
            claimed: 0x5000,
            header: Some(0x5000),
            allocation: Some(allocation),
        };
        assert!(proven.is_proven(), "{allocation:#x}");
        assert!(!proven.is_contradicted());
        assert!(proven.why_unproven().is_none());
    }
}

/// A `ModuleListStream` entry claiming a range that covers an injected image
/// does not suppress it: the claim is unproven, so it contributes nothing to
/// what the sweep may skip. And a dump with **no** memory-info list proves
/// nothing at all, so it suppresses nothing at all.
#[test]
fn an_over_claiming_module_entry_suppresses_nothing() {
    let injected = 0x1_0000_1000u64;
    let proven_spans = |modules: &[SetModule]| {
        Spans::new(
            modules
                .iter()
                .filter(|module| module.extent.is_proven())
                .map(|module| {
                    (
                        module.base,
                        u128::from(module.base) + u128::from(module.size),
                    )
                })
                .collect(),
        )
    };

    // A dump with a memory-info list. One over-claiming entry (its header says
    // 0x5000, the allocation says 0x5000, the claim says 0x1000_0000) and one
    // honest entry both witnesses confirm.
    let with_info = [
        module(0x1_0000_0000, 0x1000_0000, Some(0x5000), Some(0x5000)),
        module(0x2_0000_0000, 0x5000, Some(0x5000), Some(0x5000)),
    ];
    let proven = proven_spans(&with_info);
    assert!(
        !proven.contains(injected),
        "an injected image inside an over-claimed range must stay a candidate"
    );
    assert!(
        !proven.contains(0x1_0000_0000 + 0x100),
        "not even the over-claiming module's first page is a proven extent"
    );
    assert!(
        proven.contains(0x2_0000_0000 + 0x100),
        "an honest module both witnesses confirm is what the sweep may skip"
    );

    // The same dump written **without** a memory-info list: no allocation is
    // named anywhere, so the honest module is unproven too and the suppression
    // set is empty. A forged entry plus a forged header buys nothing.
    let without_info = [
        module(0x1_0000_0000, 0x1000_0000, Some(0x1000_0000), None),
        module(0x2_0000_0000, 0x5000, Some(0x5000), None),
    ];
    let proven = proven_spans(&without_info);
    assert!(
        !proven.contains(injected),
        "a claim the dump cannot confirm from outside its own source suppresses nothing"
    );
    assert!(
        !proven.contains(0x2_0000_0000 + 0x100),
        "with no memory-info list nothing is proven, so nothing is skipped"
    );
}

/// An `Ldr` entry inside an over-claimed listed range stays in the set: dedup is
/// on an equal base with a consistent extent, never on containment.
#[test]
fn an_ldr_entry_inside_another_claimed_range_is_a_separate_image() {
    let mut set = Building::new();
    let mut diagnostics = Diagnostics::new();
    // A listed entry claiming 0x1000_0000 bytes from 0x1_0000_0000.
    set.push(
        module(0x1_0000_0000, 0x1000_0000, Some(0x5000), None),
        &mut diagnostics,
    )
    .unwrap();

    // An Ldr entry at a base well inside that claimed range.
    assert!(
        !set.already_holds(0x1_0400_0000, 0x3000),
        "containment in a claimed range is not a reason to drop an image"
    );
    // The same base with the same claim is the same image.
    assert!(set.already_holds(0x1_0000_0000, 0x1000_0000));
    // The same base with a different claim is not: both are reported (PE0224).
    assert!(!set.already_holds(0x1_0000_0000, 0x3000));
    // A claim of zero names no extent, so it is consistent with whatever is held.
    assert!(set.already_holds(0x1_0000_0000, 0));
    assert!(!set.already_holds(0x9_0000_0000, 0));
}

/// Overlapping images are found, one pair per image, and an equal base is left
/// to `PE0224` rather than reported twice.
#[test]
fn overlapping_images_are_found_without_comparing_every_pair() {
    // Sorted by base, as the set is when this runs.
    let modules = [
        module(0x1000, 0x1000, Some(0x1000), None), // 0x1000..0x2000
        module(0x2000, 0x8000, Some(0x8000), None), // 0x2000..0xa000  the holder
        module(0x3000, 0x1000, Some(0x1000), None), // inside it
        module(0x9000, 0x1000, Some(0x1000), None), // inside it too
        module(0xb000, 0x1000, Some(0x1000), None), // clear of everything
    ];
    assert_eq!(overlapping_images(&modules), vec![(1, 2), (1, 3)]);

    // Two images at one base are PE0224's fact, not an overlap.
    let twice = [
        module(0x1000, 0x1000, Some(0x1000), None),
        module(0x1000, 0x2000, Some(0x2000), None),
    ];
    assert_eq!(overlapping_images(&twice), Vec::new());

    // Nothing overlapping, nothing reported.
    let clear = [
        module(0x1000, 0x1000, Some(0x1000), None),
        module(0x2000, 0x1000, Some(0x1000), None),
    ];
    assert_eq!(overlapping_images(&clear), Vec::new());
}

/// An image at the very top of the address space does not wrap the overlap scan.
#[test]
fn the_overlap_scan_does_not_wrap_at_the_top_of_the_address_space() {
    let modules = [
        module(u64::MAX - 0x1fff, 0x2000, Some(0x2000), None),
        module(u64::MAX - 0xfff, 0x1000, Some(0x1000), None),
    ];
    assert_eq!(overlapping_images(&modules), vec![(0, 1)]);
}

// ===========================================================================
// Fix round 1, issue 2: the ceiling bounds the work, and the passes are linear
// ===========================================================================

/// The dedup look-up and the overlap scan stay linear in the set on the hostile
/// shape — every image at a different base inside one enormous claimed range —
/// counted in units of work rather than timed, so the test says the same thing
/// on a loaded host.
#[test]
fn the_sets_passes_stay_linear_on_a_hostile_shape() {
    const N: u64 = 20_000;
    // `N` images, each inside the first one's claimed range.
    let mut modules = vec![module(0, N * 0x2000, Some(N * 0x2000), None)];
    for index in 1..N {
        modules.push(module(index * 0x2000, 0x1000, Some(0x1000), None));
    }

    // The dedup look-up: one step per ask, whatever the set holds.
    let mut set = Building::new();
    let mut diagnostics = Diagnostics::new();
    let (_, building) = counting(|| {
        for module in &modules {
            set.push(module.clone(), &mut diagnostics).unwrap();
        }
        for module in &modules {
            assert!(set.already_holds(module.base, module.size));
        }
    });
    assert!(
        building <= 4 * N,
        "building and re-asking a set of {N} images cost {building} steps, which is not linear"
    );

    // The overlap scan: one step per image, and N-1 overlaps found.
    let (overlaps, scan) = counting(|| overlapping_images(&modules));
    assert_eq!(overlaps.len(), (N - 1) as usize);
    assert!(
        scan <= 2 * N,
        "the overlap scan over {N} images cost {scan} steps, which is not linear"
    );

    // The other hostile shape: **every** image at one base, each with a claim of
    // its own. A dedup that scans the claims already held at a base is quadratic
    // here, and nothing about distinct bases would have shown it.
    let mut piled = Building::new();
    let mut piled_diagnostics = Diagnostics::new();
    let (_, pile) = counting(|| {
        for index in 0..N {
            piled
                .push(
                    module(0, index * 0x1000 + 0x1000, None, None),
                    &mut piled_diagnostics,
                )
                .unwrap();
        }
        for index in 0..N {
            assert!(piled.already_holds(0, index * 0x1000 + 0x1000));
        }
        // A claim nothing holds at that base, and the zero claim that matches any.
        assert!(!piled.already_holds(0, 7));
        assert!(piled.already_holds(0, 0));
    });
    assert!(
        pile <= 4 * N + 8,
        "building and re-asking {N} images at one base cost {pile} steps, which is not linear"
    );
}

/// The ceiling stops the set **before** it grows past it, and says so by name
/// and by code — a ceiling that refuses an answer already built bounds the
/// answer and not the work.
#[test]
fn the_ceiling_refuses_before_the_set_grows_past_it() {
    let mut set = Building::new();
    let mut diagnostics = Diagnostics::new();
    for index in 0..MAX_HIDDEN_MODULES {
        set.push(
            module(index as u64 * 0x1000, 0x1000, None, None),
            &mut diagnostics,
        )
        .expect("every image up to the ceiling is added");
    }
    assert_eq!(set.modules.len(), MAX_HIDDEN_MODULES);

    let refused = set
        .push(module(0xdead_0000, 0x1000, None, None), &mut diagnostics)
        .expect_err("the image past the ceiling is refused");
    assert_eq!(
        set.modules.len(),
        MAX_HIDDEN_MODULES,
        "the set must not grow past its ceiling before refusing"
    );
    let text = refused.to_string();
    assert!(text.contains("MAX_HIDDEN_MODULES"), "{text}");
    assert!(text.contains("0xdead0000"), "{text}");
    let entries = diagnostics.by_code(MODULE_SET_CEILING);
    assert_eq!(
        entries.len(),
        1,
        "the refusal is in the diagnostics by code"
    );
    assert_eq!(entries[0].severity, crate::diagnostics::Severity::Refused);
    assert_eq!(entries[0].subject, "0xdead0000");
}

/// `by_base` and `all_at_base` answer out of a sorted set by binary search, and
/// find both images at a repeated base.
#[test]
fn by_base_answers_a_sorted_set_and_finds_every_image_at_one_base() {
    let mut modules = vec![
        module(0x1000, 0x1000, None, None),
        module(0x2000, 0x1000, None, None),
        module(0x2000, 0x4000, None, None),
        module(0x9000, 0x1000, None, None),
    ];
    modules.sort_by(|a, b| a.base.cmp(&b.base).then_with(|| a.size.cmp(&b.size)));
    let set = ModuleSet {
        modules,
        diagnostics: Diagnostics::new(),
    };
    assert_eq!(set.by_base(0x1000).map(|m| m.size), Some(0x1000));
    assert_eq!(set.by_base(0x2000).map(|m| m.size), Some(0x1000));
    assert_eq!(set.all_at_base(0x2000).len(), 2);
    assert_eq!(set.all_at_base(0x1000).len(), 1);
    assert!(set.all_at_base(0x5000).is_empty());
    assert!(set.by_base(0x5000).is_none());
    // And `containing` answers out of the whole set, overlaps included.
    assert_eq!(set.containing(0x3000).map(|m| m.base), Some(0x2000));
    assert!(set.containing(0x8000).is_none());
}

/// An unproven extent and an overlap are both in `unconsulted_sources`, so a
/// consumer that asks "is this answer as good as this dump allows" is told no.
#[test]
fn an_unproven_extent_and_an_overlap_make_the_set_incomplete() {
    for code in [MODULE_SET_EXTENT_NOT_PROVEN, MODULE_SET_IMAGES_OVERLAP] {
        let mut set = ModuleSet::default();
        set.diagnostics
            .push(Refusal::degraded("0x1000", "measured", code));
        assert!(!set.is_complete(), "{code}");
        assert!(set.unconsulted_sources().contains(&code), "{code}");
    }
}

/// The undecidable candidate: a header inside another image's claimed range on a
/// dump with no memory-info list is a member of the set with its own provenance
/// and its own code, not a skipped address.
#[test]
fn a_header_inside_a_claimed_range_is_a_member_with_its_own_provenance() {
    let provenance = ModuleProvenance::InsideClaimedRange {
        inside: 0x1_0000_0000,
        section_count: 4,
        layout: HeaderLayout::Undecided,
    };
    assert_eq!(provenance.source(), "inside-a-claimed-range");
    let module = SetModule {
        base: 0x1_0000_1000,
        size: 0x2000,
        provenance,
        name: None,
        extent: ModuleExtent {
            claimed: 0x2000,
            header: Some(0x2000),
            allocation: None,
        },
        bytes: ModuleBytes {
            captured: 0x2000,
            header: true,
        },
    };
    assert_eq!(module.label(), "0x100001000");
    assert!(
        !module.extent.is_proven(),
        "its own extent has one witness too"
    );

    let mut set = ModuleSet::default();
    set.diagnostics.push(Refusal::degraded(
        "0x100001000",
        "measured",
        MODULE_SET_INSIDE_CLAIMED_RANGE,
    ));
    assert!(!set.is_complete());
    assert!(
        set.unconsulted_sources()
            .contains(&MODULE_SET_INSIDE_CLAIMED_RANGE)
    );
}

/// The claimed-range index answers which image covers an address by binary
/// search, and a module is never "inside its own claimed range".
#[test]
fn the_claimed_range_index_names_the_covering_image_and_not_the_image_itself() {
    // The shape `module_set_under` builds: sorted `(base, end, furthest claimant)`.
    let build = |ranges: &[(u64, u64)]| -> Vec<(u64, u128, u64)> {
        let mut sorted: Vec<(u64, u128)> = ranges
            .iter()
            .map(|&(base, size)| (base, u128::from(base) + u128::from(size)))
            .collect();
        sorted.sort_unstable();
        let mut reach = Vec::new();
        let mut furthest = (0u128, 0u64);
        for &(base, end) in &sorted {
            if end > furthest.0 {
                furthest = (end, base);
            }
            reach.push((base, furthest.0, furthest.1));
        }
        reach
    };
    let claims = build(&[(0x1000, 0x8000), (0x2000, 0x1000), (0x20000, 0x1000)]);
    let claiming_base = |address: u64| -> Option<u64> {
        let at = claims.partition_point(|&(base, _, _)| base <= address);
        let (_, reach, claimant) = *claims.get(at.checked_sub(1)?)?;
        (reach > u128::from(address) && claimant != address).then_some(claimant)
    };
    // Inside the big range, at a page that is not a claimed base.
    assert_eq!(claiming_base(0x5000), Some(0x1000));
    // A claimed base inside the big range: covered by the big one, and it is not
    // the big one itself.
    assert_eq!(claiming_base(0x2000), Some(0x1000));
    // The big range's own base is not inside its own range.
    assert_eq!(claiming_base(0x1000), None);
    // Clear of everything.
    assert_eq!(claiming_base(0x18000), None);
    assert_eq!(claiming_base(0x20000), None);
    assert_eq!(claiming_base(0), None);
}
