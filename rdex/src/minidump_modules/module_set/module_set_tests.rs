//! Unit tests for the module set (task MODSRC) — one per provenance, one per
//! refusal, the layout test against hand-built header pages, and the two rules
//! of fix round 1: a claimed range never suppresses evidence of another image,
//! and the ceiling bounds the work rather than the answer.

use super::*;

thread_local! {
    /// The work [`super::step`] counts, per test thread.
    pub(super) static STEPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// The work a test allows before [`count_step`] stops it — `u64::MAX`
    /// unless a test sets one ([`within`]).
    static BUDGET: std::cell::Cell<u64> = const { std::cell::Cell::new(u64::MAX) };
}

/// One unit of work, counted, and **refused past the test's budget**: a pass
/// that never ends fails its test by name instead of hanging it (a loop whose
/// cursor stops advancing is the shape this catches).
pub(super) fn count_step() {
    let steps = STEPS.with(|steps| {
        steps.set(steps.get() + 1);
        steps.get()
    });
    let budget = BUDGET.with(std::cell::Cell::get);
    assert!(
        steps <= budget,
        "the pass took more than its budget of {budget} steps"
    );
}

/// Run `work` with the step counter reset and at most `budget` steps allowed.
fn within<T>(budget: u64, work: impl FnOnce() -> T) -> T {
    STEPS.with(|steps| steps.set(0));
    BUDGET.with(|limit| limit.set(budget));
    let out = work();
    BUDGET.with(|limit| limit.set(u64::MAX));
    out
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
        header_verdict: HeaderVerdict::Undecided,
        name: None,
        other_names: Vec::new(),
        extent: ModuleExtent {
            claimed,
            header,
            allocation,
            typed: None,
        },
        bytes: ModuleCapture {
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
        header_verdict: HeaderVerdict::Executable,
        name: None,
        other_names: Vec::new(),
        extent: ModuleExtent {
            claimed: 0x1000,
            header: Some(0x1000),
            allocation: None,
            typed: None,
        },
        bytes: ModuleCapture {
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
        header_verdict: HeaderVerdict::Undecided,
        name: None,
        other_names: Vec::new(),
        extent: ModuleExtent {
            claimed: 0x1000,
            header: None,
            allocation: None,
            typed: None,
        },
        bytes: ModuleCapture {
            captured: 0,
            header: false,
        },
    };
    assert!(module.contains(u64::MAX));
    assert!(!module.contains(u64::MAX - 0x1000));
}

#[test]
fn the_captured_byte_count_sums_the_ranges_that_overlap_the_module() {
    // The module spans the gap between two of them. Given unsorted, with one
    // range repeated inside another and one touching its neighbour: merged.
    let captured = Captured::new(vec![
        (0x9000u64, 0xa000u64),
        (0x1000, 0x2000),
        (0x3000, 0x3800),
        (0x1400, 0x1800),
        (0x3800, 0x3800),
    ]);
    let header = tiny_header(0x1000);
    let memory = MinidumpMemory::from_sorted_regions(vec![remu64::memory::MemoryRegionRef {
        address: 0x9000,
        data: &header,
        permissions: remu64::memory::Permission::READ,
    }]);
    let held = |base: u64, size: u64| bytes_of(&captured, &memory, base, size);
    assert_eq!(
        held(0x1000, 0x800).captured,
        0x800,
        "a module ending inside a range: the range's tail is clipped off"
    );
    assert_eq!(
        held(0x1400, 0x800).captured,
        0x800,
        "and inside it at both ends"
    );
    assert_eq!(
        held(0x1000, 0x1000).captured,
        0x1000,
        "the repeat is counted once"
    );
    assert_eq!(
        held(0x1fff, 0x2).captured,
        1,
        "one byte of each side of a range end"
    );
    assert_eq!(held(0x2000, 0x1000).captured, 0, "the gap alone");
    assert_eq!(
        held(0x9800, 0x10_0000).captured,
        0x800,
        "a claim far past the last range"
    );
    assert_eq!(
        held(0, u64::MAX).captured,
        0x2800,
        "a claim over everything"
    );
    assert_eq!(
        held(0x1000, 0x3000).captured,
        0x1000 + 0x800,
        "both ranges, not the gap"
    );
    assert_eq!(
        held(0x1800, 0x1000).captured,
        0x800,
        "a partial overlap of the first"
    );
    assert_eq!(
        held(0x3400, 0x1000).captured,
        0x400,
        "the tail of the second"
    );
    assert_eq!(
        held(0x5000, 0x1000).captured,
        0,
        "a module the dump holds nothing of"
    );
    assert_eq!(
        held(0x9000, 0x1000).captured,
        0x1000,
        "the last range, whole"
    );
    // The header flag is the one header reader's answer.
    assert!(held(0x9000, 0x1000).header);
    assert!(
        !held(0x1000, 0x1000).header,
        "no bytes captured there in this memory"
    );
    assert!(!held(0x9000, 0x1000).is_empty() && held(0x5000, 0x1000).is_empty());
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

    // Rows that disagree leave the memory manager's answer unknown; notes do
    // not make a set incomplete.
    let mut set = ModuleSet::default();
    set.diagnostics
        .push(Refusal::note("0x1000", "names", MODULE_SET_NAMES_DISAGREE));
    set.diagnostics.push(Refusal::note(
        "64-bit PEB.Ldr",
        "unread",
        MODULE_SET_LOADER_WORLD_UNREAD,
    ));
    assert!(set.is_complete());
    set.diagnostics.push(Refusal::degraded(
        "MemoryInfoListStream",
        "rows",
        MEMORY_INFO_ROWS_DISAGREE,
    ));
    assert_eq!(set.unconsulted_sources(), vec![MEMORY_INFO_ROWS_DISAGREE]);
}

#[test]
fn the_provenance_and_name_source_labels_are_one_word_each() {
    let layout = HeaderLayout::Mapped;
    for (provenance, expected) in [
        (ModuleProvenance::Listed, "module-list"),
        (
            ModuleProvenance::LoaderList {
                which: LdrList::InLoadOrder,
            },
            "peb-ldr",
        ),
        (
            ModuleProvenance::MappedImageRegion { region: (0, 0) },
            "mem-image-region",
        ),
        (
            ModuleProvenance::HeaderSweep {
                section_count: 0,
                layout,
            },
            "header-sweep",
        ),
        (
            ModuleProvenance::InsideClaimedRange {
                inside: 0,
                section_count: 0,
                layout,
            },
            "inside-a-claimed-range",
        ),
    ] {
        assert_eq!(provenance.source(), expected);
    }
    for (source, expected) in [
        (ModuleNameSource::ModuleList, "module-list"),
        (ModuleNameSource::LdrFullDllName, "ldr-full-dll-name"),
        (ModuleNameSource::LdrBaseDllName, "ldr-base-dll-name"),
        (ModuleNameSource::ExportDirectory, "export-directory"),
        (
            ModuleNameSource::DebugDirectoryPdbPath,
            "debug-directory-pdb",
        ),
    ] {
        assert_eq!(source.label(), expected);
    }
}

/// The typed witness's upper bound: the owned rows may end anywhere in the
/// claim's last allocation granule — Windows 11's committed page past
/// `SizeOfImage` included — and not one page past that granule.
#[test]
fn a_typed_run_past_the_claims_last_granule_does_not_confirm_it() {
    let typed = |reach| TypedRun {
        reach,
        foreign: None,
    };
    // A claim ending mid-granule: up to the granule boundary, and no further.
    assert!(typed(0x3c000).confirms(0x3b000));
    assert!(typed(0x40000).confirms(0x3b000));
    assert!(!typed(0x41000).confirms(0x3b000));
    assert!(!typed(0x4b000).confirms(0x3b000));
    // A claim ending on a granule boundary: exactly there.
    assert!(typed(0x30000).confirms(0x30000));
    assert!(!typed(0x31000).confirms(0x30000));
    // A claim not on a page: held to its page-rounded end's granule.
    assert!(typed(0x10000).confirms(0x2800));
    assert!(!typed(0x11000).confirms(0x2800));
    // And the lower bound: a whole granule short of the claim's end is short.
    assert!(!typed(0x20000).confirms(0x30000));
    assert!(typed(0x21000).confirms(0x30000));
}

/// `why_unproven` names the witness that is actually at fault: an allocation
/// that reaches the claim is not the reason, so a missing header is.
#[test]
fn why_unproven_blames_the_allocation_only_when_it_falls_short() {
    for allocation in [0x5000u64, 0x6000] {
        let extent = ModuleExtent {
            claimed: 0x5000,
            header: None,
            allocation: Some(allocation),
            typed: None,
        };
        let why = extent.why_unproven().expect("no header: unproven");
        assert!(why.contains("is not in the dump"), "{why}");
        assert!(!extent.is_contradicted());
    }
    let short = ModuleExtent {
        claimed: 0x5000,
        header: None,
        allocation: Some(0x4fff),
        typed: None,
    };
    assert!(
        short
            .why_unproven()
            .expect("unproven")
            .contains("reaches past the MEM_IMAGE allocation")
    );
    assert!(short.is_contradicted());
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
        typed: None,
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
        typed: None,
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
            .contains("names no MEM_IMAGE allocation and types no MEM_IMAGE run")
    );

    // The header disagrees — the over-claiming entry this rule exists for.
    let over = ModuleExtent {
        claimed: 0x1000_0000,
        header: Some(0x5000),
        allocation: Some(0x5000),
        typed: None,
    };
    assert!(!over.is_proven());
    assert!(over.is_contradicted());
    assert!(over.why_unproven().unwrap().contains("disagrees"));

    // The header agrees and the memory manager does not reach that far.
    let past = ModuleExtent {
        claimed: 0x5000,
        header: Some(0x5000),
        allocation: Some(0x2000),
        typed: None,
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
            typed: None,
        };
        assert!(proven.is_proven(), "{allocation:#x}");
        assert!(!proven.is_contradicted());
        assert!(proven.why_unproven().is_none());
    }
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

    // The holder is the image that first reached the furthest end: a later image
    // ending at the same address does not take it over.
    let tied = [
        module(0x1000, 0x8000, Some(0x8000), None), // 0x1000..0x9000
        module(0x2000, 0x7000, Some(0x7000), None), // 0x2000..0x9000, inside it
        module(0x3000, 0x1000, Some(0x1000), None), // inside both
    ];
    assert_eq!(overlapping_images(&tied), vec![(0, 1), (0, 2)]);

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
    // And the meter counts: a bound held by a counter that never moves holds
    // nothing.
    assert!(
        building >= 2 * N,
        "{building} steps for {} pushes and asks: the counter is not counting",
        2 * N
    );

    // The overlap scan: one step per image, and N-1 overlaps found.
    let (overlaps, scan) = counting(|| overlapping_images(&modules));
    assert_eq!(overlaps.len(), (N - 1) as usize);
    assert!(
        scan <= 2 * N,
        "the overlap scan over {N} images cost {scan} steps, which is not linear"
    );

    // `bytes_of` (fix round M-FINAL, I-1): N images each claiming 4 GiB over N
    // one-page ranges was N * N; with the running totals it is two binary
    // searches per image.
    let ranges: Vec<(u64, u64)> = (0..N)
        .map(|index| (index * 0x2000, index * 0x2000 + 0x1000))
        .collect();
    let empty = MinidumpMemory::from_sorted_regions(Vec::new());
    let (held, bytes) = counting(|| {
        let captured = Captured::new(ranges.clone());
        (0..N)
            .map(|index| bytes_of(&captured, &empty, index * 0x2000, 0xFFFF_FFFF).captured)
            .max()
    });
    assert_eq!(
        held,
        Some(0x1000 * N),
        "the first image's claim holds every range"
    );
    assert!(
        bytes <= 48 * N,
        "the captured bytes of {N} images over {N} ranges cost {bytes} steps, which is not N log N"
    );
    assert!(bytes >= 2 * N, "{bytes} steps: the counter is not counting");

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

/// S5: each provenance carries a header verdict. A mapped-image region is the
/// memory manager's. A swept header is executable only when an executable row
/// names it. A listed or loader entry is the memory manager's only when its
/// allocation is read. A header inside a claim stays undecided.
#[test]
fn the_header_verdict_is_set_for_each_provenance() {
    let listed = ModuleProvenance::Listed;
    assert_eq!(
        header_verdict(&listed, false, true),
        HeaderVerdict::MemoryManager
    );
    assert_eq!(
        header_verdict(&listed, true, false),
        HeaderVerdict::Undecided
    );
    let loader = ModuleProvenance::LoaderList {
        which: LdrList::InLoadOrder,
    };
    assert_eq!(
        header_verdict(&loader, false, true),
        HeaderVerdict::MemoryManager
    );
    assert_eq!(
        header_verdict(&loader, false, false),
        HeaderVerdict::Undecided
    );
    let image = ModuleProvenance::MappedImageRegion { region: (1, 2) };
    assert_eq!(
        header_verdict(&image, false, false),
        HeaderVerdict::MemoryManager
    );
    let sweep = ModuleProvenance::HeaderSweep {
        section_count: 1,
        layout: HeaderLayout::Mapped,
    };
    assert_eq!(
        header_verdict(&sweep, true, false),
        HeaderVerdict::Executable
    );
    assert_eq!(
        header_verdict(&sweep, false, true),
        HeaderVerdict::Undecided
    );
    let inside = ModuleProvenance::InsideClaimedRange {
        inside: 1,
        section_count: 1,
        layout: HeaderLayout::FileLayout,
    };
    assert_eq!(
        header_verdict(&inside, true, true),
        HeaderVerdict::Undecided
    );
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
        header_verdict: HeaderVerdict::Undecided,
        name: None,
        other_names: Vec::new(),
        extent: ModuleExtent {
            claimed: 0x2000,
            header: Some(0x2000),
            allocation: None,
            typed: None,
        },
        bytes: ModuleCapture {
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

// ===========================================================================
// Fix round 3: the code itself, not copies of it
// ===========================================================================

/// The sweep's skip rule as it runs (`SweepSkip`): an over-claiming entry
/// suppresses nothing, an honest proven one suppresses what is inside it except
/// an allocation base of its own, and with no second witness nothing is skipped.
#[test]
fn the_sweep_skips_only_inside_a_proven_extent_and_never_an_allocation_base() {
    let injected = 0x1_0000_1000u64;
    let modules = [
        // Over-claims: its header and its allocation say 0x5000.
        module(0x1_0000_0000, 0x1000_0000, Some(0x5000), Some(0x5000)),
        // Honest: both witnesses confirm it.
        module(0x2_0000_0000, 0x5000, Some(0x5000), Some(0x5000)),
    ];
    let bases: std::collections::HashSet<u64> = modules.iter().map(|m| m.base).collect();
    let skip = SweepSkip::new(&modules, bases.clone(), std::collections::HashSet::new());
    assert!(skip.skips(0x1_0000_0000), "a known base is that image");
    assert!(
        !skip.skips(injected),
        "an injected image inside an over-claimed range stays a candidate"
    );
    assert!(
        skip.skips(0x2_0000_1000),
        "inside an honest, proven extent the sweep may skip"
    );
    assert!(!skip.skips(0x2_0000_5000), "past its end it may not");

    // An allocation base of its own inside a proven range is never skipped.
    let skip = SweepSkip::new(
        &modules,
        bases.clone(),
        std::collections::HashSet::from([0x2_0000_1000]),
    );
    assert!(!skip.skips(0x2_0000_1000));

    // No second witness anywhere: nothing is proven, nothing inside is skipped.
    let unwitnessed = [
        module(0x1_0000_0000, 0x1000_0000, Some(0x1000_0000), None),
        module(0x2_0000_0000, 0x5000, Some(0x5000), None),
    ];
    let skip = SweepSkip::new(&unwitnessed, bases, std::collections::HashSet::new());
    assert!(!skip.skips(injected));
    assert!(!skip.skips(0x2_0000_1000));
}

/// `ClaimIndex` names the image whose claimed range covers an address, and never
/// an image as inside its own range.
#[test]
fn the_claim_index_names_the_covering_image_and_not_the_image_itself() {
    let modules = [
        module(0x1000, 0x8000, None, None),
        module(0x2000, 0x1000, None, None),
        module(0x20000, 0x1000, None, None),
    ];
    let claims = ClaimIndex::new(&modules);
    assert_eq!(claims.claimant_of(0x5000), Some(0x1000));
    // The claim's last byte is inside it; its end is not.
    assert_eq!(claims.claimant_of(0x8fff), Some(0x1000));
    assert_eq!(claims.claimant_of(0x9000), None);
    assert_eq!(claims.claimant_of(0x2000), Some(0x1000));
    assert_eq!(claims.claimant_of(0x1000), None);
    assert_eq!(claims.claimant_of(0x18000), None);
    assert_eq!(claims.claimant_of(0x20000), None);
    assert_eq!(claims.claimant_of(0), None);
}

/// A memory-info row as the tests build them: committed, typed `kind`.
fn row(base: u64, size: u64, allocation_base: u64, kind: u32) -> InfoRow {
    InfoRow {
        base,
        allocation_base,
        size,
        state: MEM_COMMIT,
        protection: 0x20,
        kind,
        allocation_protection: 0,
    }
}

/// comctl32 in the owner's L2Reborn dump, as cdb printed it: four `MEM_IMAGE`
/// rows (header R, `.text` RX, data RW, resources R) — and this writer records
/// each row's own `BaseAddress` as its `AllocationBase`.
fn per_region_module(base: u64) -> Vec<InfoRow> {
    let sections = [
        (0, 0x1000),
        (0x1000, 0x76000),
        (0x77000, 0x3000),
        (0x7a000, 0x9000),
    ];
    sections
        .iter()
        .map(|&(offset, size)| row(base + offset, size, base + offset, MEM_IMAGE))
        .collect()
}

/// `(recorded, unrecorded)` image counts of a witness.
fn counts(witness: &AllocationWitness) -> (usize, usize) {
    (witness.recorded(), witness.unrecorded())
}

/// `rows` with every `AllocationBase` set to `base` — an image that records it.
fn recorded_at(base: u64, rows: Vec<InfoRow>) -> Vec<InfoRow> {
    rows.into_iter()
        .map(|mut r| {
            r.allocation_base = base;
            r
        })
        .collect()
}

/// The witness check, per image: rows naming their own base are the unrecorded
/// shape, rows naming the image's base are recorded, a neighbour's rows are the
/// neighbour's, and nothing to check is unverifiable.
#[test]
fn allocation_bases_are_checked_against_header_proven_images() {
    let base = 0x7266_0000u64;
    let images = [(base, 0x83000u64)];

    let unrecorded = AllocationWitness::of(&per_region_module(base), &images);
    assert_eq!(counts(&unrecorded), (0, 1));
    assert_eq!(
        (unrecorded.bad_rows, unrecorded.own_base),
        (3, 3),
        "three section rows name themselves; the header row's own base is the image's"
    );
    assert!(!unrecorded.dump_records() && !unrecorded.trusts(base));

    let recorded_rows = recorded_at(base, per_region_module(base));
    let recorded = AllocationWitness::of(&recorded_rows, &images);
    assert_eq!(counts(&recorded), (1, 0));
    assert_eq!((recorded.bad_rows, recorded.own_base), (0, 0));
    assert!(recorded.dump_records() && recorded.trusts(base));
    assert!(
        recorded.refusals("x").is_empty(),
        "a recording writer is not named"
    );

    // A row naming another base that is not its own `BaseAddress` counts as bad
    // and not as the own-base shape.
    let mut other = recorded_rows.clone();
    other[1].allocation_base = 0x1234_0000;
    let witness = AllocationWitness::of(&other, &images);
    assert_eq!((witness.bad_rows, witness.own_base), (1, 0));

    // A neighbour's rows are the neighbour's: the next image, at its own base —
    // the first image's end, exactly — naming its own allocation, does not make
    // the first one inconsistent.
    let mut two = recorded_rows.clone();
    two.push(row(base + 0x83000, 0x2000, base + 0x83000, MEM_IMAGE));
    let witness = AllocationWitness::of(&two, &[(base, 0x83000), (base + 0x83000, 0x2000)]);
    assert_eq!(counts(&witness), (2, 0));
    // And a row at the first image's end with no image there is no image's.
    let mut past = recorded_rows.clone();
    past.push(row(base + 0x83000, 0x1000, base + 0x83000, MEM_IMAGE));
    assert_eq!(counts(&AllocationWitness::of(&past, &images)), (1, 0));

    // Nothing to check against: one PE0231, said as unverifiable.
    for witness in [
        AllocationWitness::of(&recorded_rows, &[]),
        AllocationWitness::of(&[row(0x1000, 0x1000, 0x1000, 0x2_0000)], &images),
        AllocationWitness::of(&[row(base + 0x1000, 0x1000, 0x1, 0x2_0000)], &images),
        AllocationWitness::of(
            &[InfoRow {
                state: 0x2000,
                ..row(base, 0x1000, 0x1, MEM_IMAGE)
            }],
            &images,
        ),
    ] {
        assert_eq!(
            counts(&witness),
            (0, 0),
            "a private or reserved row is not checked"
        );
        assert!(!witness.dump_records(), "an unchecked witness is not one");
        let entries = witness.refusals("Then this.");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].code, "PE0231");
        assert!(entries[0].message.contains("could not be checked"));
        assert!(entries[0].message.ends_with("Then this."));
    }
}

/// The security review of `81442119`, finding 1: **one edited row downgrades
/// only the image it sits in**. The other images keep the allocation witness,
/// rows no judged image holds follow the writer, and the dump's inconsistency
/// with itself is named once (`PE0232`) with the image listed — beside the
/// `PE0231` summary.
#[test]
fn one_forged_row_downgrades_only_its_own_image_and_is_named_as_inconsistent() {
    let bases = [0x1000_0000u64, 0x2000_0000, 0x3000_0000];
    let images: Vec<(u64, u64)> = bases.iter().map(|&b| (b, 0x83000)).collect();
    let mut rows: Vec<InfoRow> = bases
        .iter()
        .flat_map(|&b| recorded_at(b, per_region_module(b)))
        .collect();
    // One row of the second image names another allocation.
    rows[5].allocation_base = 0x5555_0000;
    let witness = AllocationWitness::of(&rows, &images);
    assert_eq!(counts(&witness), (2, 1));
    assert!(
        witness.dump_records(),
        "most images record it: the writer does"
    );
    assert!(witness.trusts(bases[0]) && witness.trusts(bases[2]));
    assert!(
        !witness.trusts(bases[1]),
        "the edited image alone is downgraded"
    );
    assert!(
        witness.trusts(0x4000_0000),
        "an unjudged image follows the writer"
    );
    assert!(
        !witness.trusts_row(&rows[4]),
        "every row of the edited image"
    );
    assert!(witness.trusts_row(&rows[0]));
    assert!(
        witness.trusts_row(&row(0x4000_0000, 0x1000, 0x4000_0000, MEM_IMAGE)),
        "a row no judged image holds follows the writer"
    );

    let entries = witness.refusals("Then this.");
    let codes: Vec<&str> = entries.iter().map(|entry| entry.code).collect();
    assert_eq!(codes, ["PE0231", "PE0232"]);
    assert!(entries[0].message.contains("in 1 of the 3 images"));
    assert!(entries[0].message.contains("it is still read for the rest"));
    assert!(entries[0].message.ends_with("Then this."));
    assert!(entries[1].message.contains("for 2 of the 3 images"));
    assert!(
        entries[1].message.contains("and not for 1 (0x20000000)."),
        "{}",
        entries[1].message
    );
    for entry in &entries {
        assert_eq!(entry.severity, crate::diagnostics::Severity::Degraded);
    }
}

/// S3: the allocation witness is built from both WOW64 worlds' headers. The
/// presented world alone does not record `AllocationBase`; the other world
/// does. A row no judged image holds is trusted only once the other world's
/// headers are in the same set both doors pass.
#[test]
fn the_other_worlds_headers_are_in_the_witness_both_doors_build() {
    let presented = 0x1000_0000u64;
    let other = [0x2000_0000u64, 0x3000_0000];
    // Each section of the presented image names its own base: the writer did
    // not record AllocationBase there.
    let mut rows = vec![
        row(presented, 0x1000, presented, MEM_IMAGE),
        row(presented + 0x1000, 0x1000, presented + 0x1000, MEM_IMAGE),
    ];
    for &base in &other {
        rows.push(row(base, 0x1000, base, MEM_IMAGE));
    }
    // A row no image holds.
    let outside = row(0x4000_0000, 0x1000, 0x4000_0000, MEM_PRIVATE);
    rows.push(outside);
    let presented_only = [(presented, 0x2000u64)];
    let both = [
        (presented, 0x2000u64),
        (other[0], 0x1000),
        (other[1], 0x1000),
    ];
    let without = AllocationWitness::of(&rows, &presented_only);
    let with = AllocationWitness::of(&rows, &both);
    assert!(
        !without.trusts_row(&outside),
        "the presented world alone does not record the field"
    );
    assert!(
        with.trusts_row(&outside),
        "both worlds: most judged images record it, so an outside row is trusted"
    );
    assert_eq!(with.trusts_row(&outside), with.dump_records());
}

/// A writer that is consistently wrong (the owner's) records the field for no
/// image: `PE0231` once, **no** `PE0232`, and nothing unjudged is trusted. A tie
/// is not "most".
#[test]
fn a_consistently_unrecording_writer_is_not_inconsistent() {
    let bases = [0x1000_0000u64, 0x2000_0000, 0x3000_0000];
    let images: Vec<(u64, u64)> = bases.iter().map(|&b| (b, 0x83000)).collect();
    let rows: Vec<InfoRow> = bases.iter().flat_map(|&b| per_region_module(b)).collect();
    let witness = AllocationWitness::of(&rows, &images);
    assert_eq!(counts(&witness), (0, 3));
    assert!(!witness.trusts(0x4000_0000));
    assert!(!witness.trusts_row(&row(0x4000_0000, 0x1000, 0x4000_0000, MEM_IMAGE)));
    let entries = witness.refusals("Then this.");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].code, "PE0231");
    assert!(
        entries[0]
            .message
            .contains("because most images do not record it either")
    );
    assert!(entries[0].message.contains("in 3 of the 3 images"));
    assert!(
        entries[0]
            .message
            .contains("9 MEM_IMAGE rows name an AllocationBase other than the image's own base (9 of them their own BaseAddress)")
    );

    // One image recording it and one not: a tie, so the writer does not.
    let mut tie: Vec<InfoRow> = recorded_at(bases[0], per_region_module(bases[0]));
    tie.extend(per_region_module(bases[1]));
    let witness = AllocationWitness::of(&tie, &images[..2]);
    assert_eq!(counts(&witness), (1, 1));
    assert!(!witness.dump_records());
    assert!(
        witness.trusts(bases[0]),
        "its own verdict still holds for it"
    );
    assert_eq!(witness.refusals("x").len(), 1);
    // One more recording image makes it most.
    tie.extend(recorded_at(bases[2], per_region_module(bases[2])));
    let witness = AllocationWitness::of(&tie, &images);
    assert!(witness.dump_records());
    assert_eq!(witness.refusals("x").len(), 2);
}

/// `PE0232` lists at most [`INCONSISTENT_IMAGES_LISTED`] images and counts the
/// rest.
#[test]
fn the_inconsistency_lists_a_bounded_number_of_images() {
    let unrecorded = INCONSISTENT_IMAGES_LISTED as u64 + 1;
    let total = 2 * unrecorded + 1;
    let base_of = |index: u64| 0x1000_0000 + index * 0x10_0000;
    let images: Vec<(u64, u64)> = (0..total).map(|i| (base_of(i), 0x83000)).collect();
    let rows: Vec<InfoRow> = (0..total)
        .flat_map(|i| {
            let rows = per_region_module(base_of(i));
            if i < unrecorded {
                rows
            } else {
                recorded_at(base_of(i), rows)
            }
        })
        .collect();
    let witness = AllocationWitness::of(&rows, &images);
    let entries = witness.refusals("x");
    assert_eq!(entries[1].code, "PE0232");
    let last_listed = format!(
        "{:#x} and 1 more)",
        base_of(INCONSISTENT_IMAGES_LISTED as u64 - 1)
    );
    assert!(
        entries[1].message.contains(&last_listed),
        "{}",
        entries[1].message
    );
}

/// Every row is cut at each granule header strictly inside it — never at its own
/// base or end — each header once, in the first row that holds it; an
/// overlapping row is kept whole, and the pieces come back sorted.
#[test]
fn rows_are_cut_at_granule_headers_once_each() {
    let rows = vec![
        row(0x10000, 0x30000, 0x10000, MEM_IMAGE),
        // Inside the first, and holding no header of its own.
        row(0x18000, 0x1000, 0x18000, 0x2_0000),
        // Overlapping the first's end, and holding the next header.
        row(0x38000, 0x10000, 0x38000, MEM_IMAGE),
        row(0x50000, 0x20000, 0x50000, MEM_IMAGE),
    ];
    let headers = [0x10000u64, 0x20000, 0x30000, 0x40000, 0x50000, 0x70000];
    // A cursor that stops advancing loops forever; the budget turns that into a
    // failure (4 rows and 6 headers take well under 64 steps).
    let pieces = within(64, || cut_at_headers(rows, &headers));
    let shape: Vec<(u64, u64)> = pieces.iter().map(|r| (r.base, r.size)).collect();
    assert_eq!(
        shape,
        vec![
            (0x10000, 0x10000),
            (0x18000, 0x1000),
            (0x20000, 0x10000),
            (0x30000, 0x10000),
            (0x38000, 0x8000),
            (0x40000, 0x8000),
            (0x50000, 0x20000),
        ]
    );
    assert_eq!(pieces[1].kind, 0x2_0000, "a piece keeps its row's fields");
    assert_eq!(pieces[2].allocation_base, 0x10000);
    assert_eq!(pieces[5].allocation_base, 0x38000);
    // Nothing to cut at: the rows as they are.
    let rows = vec![row(0x10000, 0x30000, 0x10000, MEM_IMAGE)];
    assert_eq!(cut_at_headers(rows.clone(), &[]), rows);
    // A header cut out of one row and the base of another: one row at that base,
    // the larger.
    let rows = vec![
        row(0x10000, 0x20000, 0x10000, MEM_IMAGE),
        row(0x20000, 0x1000, 0x20000, MEM_IMAGE),
    ];
    let shape: Vec<(u64, u64)> = cut_at_headers(rows, &[0x20000])
        .iter()
        .map(|r| (r.base, r.size))
        .collect();
    assert_eq!(shape, vec![(0x10000, 0x10000), (0x20000, 0x10000)]);
}

/// The security review of `81442119`, finding 2 and ruling 3: one `MEM_IMAGE`
/// row spanning a known image's end and an injected image's header (and a
/// header whose `SizeOfImage` was raised over both) does not carry the first
/// image's ownership across the second's header. The second is its own run, the
/// first's typed run names it `foreign`, and the first's extent is not proven.
#[test]
fn a_row_spanning_another_images_header_does_not_carry_ownership_across_it() {
    let base = 0x1000_0000u64;
    let injected = base + 0x10_0000;
    let rows = vec![
        row(base, 0x1000, base, MEM_IMAGE),
        // One edited row: from the first image's .text through the injected one.
        row(
            base + 0x1000,
            0x10_0000 + 0x5000 - 0x1000,
            base + 0x1000,
            MEM_IMAGE,
        ),
    ];
    let forged = 0x10_5000u64;
    let known = std::collections::HashMap::from([(base, Some(forged))]);
    let header_at = |at: u64| (at == injected).then_some(0x5000u64);

    // Without the cut, this is the hole: one run, nothing foreign, proven.
    let uncut = image_runs(&rows, &known, header_at, &[], |_| false);
    assert_eq!(uncut.len(), 1);
    let typed = ModuleExtent {
        claimed: forged,
        header: Some(forged),
        allocation: None,
        typed: Some(uncut[0].typed()),
    };
    assert!(typed.is_proven(), "the shape the finding describes");

    let runs = image_runs(&rows, &known, header_at, &[injected], |_| false);
    let shape: Vec<(u64, u64, bool, Option<u64>)> = runs
        .iter()
        .map(|r| (r.base, r.extent, r.known, r.foreign))
        .collect();
    assert_eq!(
        shape,
        vec![
            (base, 0x10_0000, true, Some(injected)),
            (injected, 0x5000, false, None)
        ]
    );
    let typed = ModuleExtent {
        claimed: forged,
        header: Some(forged),
        allocation: None,
        typed: Some(runs[0].typed()),
    };
    assert!(!typed.is_proven() && typed.is_contradicted());
}

/// Allocation bases split a run only where **both** the run's first row and the
/// later row are recorded; a row of an image that does not record them is
/// grouped by headers and contiguity alone.
#[test]
fn allocation_bases_split_runs_only_where_both_rows_are_recorded() {
    let rows = vec![
        row(0x10000, 0x1000, 0x10000, MEM_IMAGE),
        row(0x11000, 0x1000, 0x99000, MEM_IMAGE),
    ];
    let known = std::collections::HashMap::new();
    let all = image_runs(&rows, &known, |_| None, &[], |_| true);
    assert_eq!(all.len(), 2, "both recorded and different: split");
    let first_only = image_runs(
        &rows,
        &known,
        |_| None,
        &[],
        |r: &InfoRow| r.base == 0x10000,
    );
    assert_eq!(
        first_only.len(),
        1,
        "the later row's allocation is not read"
    );
    let later_only = image_runs(
        &rows,
        &known,
        |_| None,
        &[],
        |r: &InfoRow| r.base == 0x11000,
    );
    assert_eq!(later_only.len(), 1, "the run's allocation is not read");

    // Past a header's end on a 64 KiB boundary: taken when both rows record the
    // same allocation, not taken when either does not.
    let rows = vec![
        row(0x40000, 0x10000, 0x40000, MEM_IMAGE),
        row(0x50000, 0x1000, 0x40000, MEM_IMAGE),
    ];
    let known = std::collections::HashMap::from([(0x40000u64, Some(0x10000u64))]);
    let recorded = image_runs(&rows, &known, |_| None, &[], |_| true);
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].extent, 0x11000);
    let unrecorded = image_runs(
        &rows,
        &known,
        |_| None,
        &[],
        |r: &InfoRow| r.base == 0x40000,
    );
    assert_eq!(unrecorded.len(), 2);
}

/// The owner's dump, in four rows: grouped by headers and contiguity, comctl32's
/// sections are **one** image — the known one — and nothing is fabricated.
#[test]
fn per_region_allocation_bases_make_one_image_per_module_not_one_per_section() {
    let base = 0x7266_0000u64;
    let rows = per_region_module(base);
    let known = std::collections::HashMap::from([(base, Some(0x83000u64))]);
    let runs = image_runs(&rows, &known, |_| None, &[], |_| false);
    assert_eq!(
        runs,
        vec![ImageRun {
            base,
            extent: 0x83000,
            header: Some(0x83000),
            known: true,
            foreign: None
        }],
        "one image, typed over exactly its SizeOfImage"
    );
    let typed = ModuleExtent {
        claimed: 0x83000,
        header: Some(0x83000),
        allocation: None,
        typed: Some(runs[0].typed()),
    };
    assert!(
        typed.is_proven(),
        "the typed run is the second witness here"
    );

    // The pre-round-3 grouping, by AllocationBase, is the defect: four images.
    let mut diagnostics = Diagnostics::new();
    assert_eq!(image_allocations(&rows, &mut diagnostics).len(), 4);
}

/// Runs nothing starts: one per contiguous stretch, never one per row; split
/// at a gap, at a row of another type, at a known base and at a PE header; and,
/// only where allocation bases are recorded, at an allocation change.
#[test]
fn image_runs_group_by_headers_and_contiguity() {
    // Two headerless rows back to back, a gap, one more, a private row, then a
    // known image.
    let rows = vec![
        row(0x10000, 0x1000, 0x10000, MEM_IMAGE),
        row(0x11000, 0x2000, 0x11000, MEM_IMAGE),
        row(0x20000, 0x1000, 0x20000, MEM_IMAGE),
        row(0x21000, 0x1000, 0x21000, 0x2_0000),
        row(0x30000, 0x1000, 0x30000, MEM_IMAGE),
        row(0x31000, 0x1000, 0x30000, MEM_IMAGE),
    ];
    let known = std::collections::HashMap::from([(0x30000u64, Some(0x2000u64))]);
    let runs = image_runs(&rows, &known, |_| None, &[], |_| false);
    let shape: Vec<(u64, u64, bool)> = runs.iter().map(|r| (r.base, r.extent, r.known)).collect();
    assert_eq!(
        shape,
        vec![
            (0x10000, 0x3000, false),
            (0x20000, 0x1000, false),
            (0x30000, 0x2000, true)
        ]
    );

    // Split on an allocation change only when the dump records them.
    let runs = image_runs(&rows, &known, |_| None, &[], |_| true);
    assert_eq!(runs.len(), 4, "0x11000 names another allocation");

    // A captured PE header starts its own image. Rows past its SizeOfImage that
    // do not begin on a 64 KiB boundary are still its allocation's — no other
    // allocation can begin there — and a row on the next boundary is a run of
    // its own.
    let rows = vec![
        row(0x40000, 0x1000, 0x40000, MEM_IMAGE),
        row(0x41000, 0x1000, 0x41000, MEM_IMAGE),
        row(0x42000, 0x1000, 0x42000, MEM_IMAGE),
        row(0x43000, 0xd000, 0x43000, MEM_IMAGE),
        row(0x50000, 0x1000, 0x50000, MEM_IMAGE),
    ];
    let runs = image_runs(
        &rows,
        &std::collections::HashMap::new(),
        |base| (base == 0x40000).then_some(0x2000),
        &[],
        |_| false,
    );
    let shape: Vec<(u64, u64, Option<u64>)> =
        runs.iter().map(|r| (r.base, r.extent, r.header)).collect();
    assert_eq!(
        shape,
        vec![(0x40000, 0x10000, Some(0x2000)), (0x50000, 0x1000, None)]
    );

    // Owned rows ending a whole granule short of the claim contradict it.
    let short = ModuleExtent {
        claimed: 0x30000,
        header: Some(0x30000),
        allocation: None,
        typed: Some(TypedRun {
            reach: 0x10000,
            foreign: None,
        }),
    };
    assert!(!short.is_proven() && short.is_contradicted());
    assert!(
        short
            .why_unproven()
            .unwrap()
            .contains("types from this base")
    );
    // Something foreign inside the claim contradicts it, whatever the reach.
    let foreign = ModuleExtent {
        claimed: 0x30000,
        header: Some(0x30000),
        allocation: None,
        typed: Some(TypedRun {
            reach: 0x30000,
            foreign: Some(0x1_0000),
        }),
    };
    assert!(!foreign.is_proven() && foreign.is_contradicted());
    assert!(
        foreign
            .why_unproven()
            .unwrap()
            .contains("is not this image")
    );
    // A claim that is not page-aligned is held to its page-rounded end.
    let unaligned = ModuleExtent {
        claimed: 0x2800,
        header: Some(0x2800),
        allocation: None,
        typed: Some(TypedRun {
            reach: 0x3000,
            foreign: None,
        }),
    };
    assert!(unaligned.is_proven());
    // 64 KiB section alignment: the last section ends inside the last granule.
    let kernel32 = ModuleExtent {
        claimed: 0xf0000,
        header: Some(0xf0000),
        allocation: None,
        typed: Some(TypedRun {
            reach: 0xe5000,
            foreign: None,
        }),
    };
    assert!(kernel32.is_proven());
}

/// The owner's dump's 32-bit `kernel32.dll`: 64 KiB section alignment, so its
/// sections are rows with unlisted space between them, and two of them listed
/// twice. With its header it is **one** image, typed and proven; without the
/// gap rule it was seven.
#[test]
fn an_image_with_64k_section_alignment_owns_its_sections_across_gaps() {
    let base = 0x7617_0000u64;
    let at = |offset: u64, size: u64| row(base + offset, size, base + offset, MEM_IMAGE);
    let rows = vec![
        at(0, 0x1000),
        at(0x10000, 0x6c000),
        at(0x80000, 0x2e000),
        at(0xb0000, 0x2000),
        at(0xb0000, 0x2000),
        at(0xc0000, 0x1000),
        at(0xc0000, 0x1000),
        at(0xd0000, 0x1000),
        at(0xe0000, 0x5000),
    ];
    let known = std::collections::HashMap::from([(base, Some(0xf0000u64))]);
    let runs = image_runs(&rows, &known, |_| None, &[], |_| false);
    assert_eq!(runs.len(), 1, "one image, not one per section: {runs:x?}");
    assert_eq!(runs[0].extent, 0xe5000);
    assert_eq!(runs[0].foreign, None);
    let extent = ModuleExtent {
        claimed: 0xf0000,
        header: Some(0xf0000),
        allocation: None,
        typed: Some(runs[0].typed()),
    };
    assert!(extent.is_proven());

    // A committed private row inside its range ends the ownership and is named:
    // the rows after it are a run of their own, and the claim is contradicted.
    let mut tampered = rows.clone();
    tampered.push(row(base + 0x70000, 0x1000, base + 0x70000, 0x2_0000));
    let runs = image_runs(&tampered, &known, |_| None, &[], |_| false);
    assert_eq!(runs[0].foreign, Some(base + 0x70000));
    assert!(
        runs.len() > 1,
        "the rows past the foreign one are not hidden in it"
    );

    // Another image starting inside its range (a captured PE header at a 64 KiB
    // boundary) is its own image, and foreign to the first.
    let runs = image_runs(
        &rows,
        &known,
        |b| (b == base + 0x80000).then_some(0x40000),
        &[],
        |_| false,
    );
    assert_eq!(runs[0].foreign, Some(base + 0x80000));
    assert!(
        runs.iter()
            .any(|run| run.base == base + 0x80000 && !run.known)
    );
}

/// Windows 11 maps a committed page past `SizeOfImage` in the image's own
/// allocation (every module of the corpus's `cdb /ma` dumps: header `0x3b000`,
/// allocation `0x3c000`). It is the image's, recorded allocation or not — no
/// other allocation can begin off a 64 KiB boundary — and the typed witness
/// still confirms the claim. A row past the end **at** a 64 KiB boundary, with no
/// recorded allocation, may be another allocation and is not taken.
#[test]
fn the_page_past_size_of_image_is_the_images_own() {
    let base = 0x7ffe_30d3_0000u64;
    let rows = vec![
        row(base, 0x1000, base, MEM_IMAGE),
        row(base + 0x1000, 0x3a000, base, MEM_IMAGE),
        row(base + 0x3b000, 0x1000, base, MEM_IMAGE),
    ];
    let known = std::collections::HashMap::from([(base, Some(0x3b000u64))]);
    for split in [true, false] {
        let runs = image_runs(&rows, &known, |_| None, &[], |_| split);
        assert_eq!(runs.len(), 1, "split {split}: {runs:x?}");
        assert_eq!(runs[0].extent, 0x3c000);
        let extent = ModuleExtent {
            claimed: 0x3b000,
            header: Some(0x3b000),
            allocation: None,
            typed: Some(runs[0].typed()),
        };
        assert!(extent.is_proven(), "split {split}");
    }

    // An image of exactly 64 KiB, and a headerless MEM_IMAGE row right after it on
    // the next 64 KiB boundary: with no recorded allocation it is not the first
    // image's — it is a run of its own.
    let rows = vec![
        row(0x50000, 0x10000, 0x50000, MEM_IMAGE),
        row(0x60000, 0x1000, 0x60000, MEM_IMAGE),
    ];
    let known = std::collections::HashMap::from([(0x50000u64, Some(0x10000u64))]);
    let runs = image_runs(&rows, &known, |_| None, &[], |_| false);
    let shape: Vec<(u64, u64, bool)> = runs.iter().map(|r| (r.base, r.extent, r.known)).collect();
    assert_eq!(
        shape,
        vec![(0x50000, 0x10000, true), (0x60000, 0x1000, false)]
    );
}

/// Ruling 2 of the security review of `81442119`: a proven range suppresses a
/// header only off the allocation granularity. A header on a 64 KiB boundary
/// inside it — where a mapping can begin — stays a candidate; one between
/// boundaries (PE bytes in a resource, say) is skipped.
#[test]
fn a_proven_range_never_absorbs_a_header_on_a_granule_boundary() {
    let base = 0x3_0000_0000u64;
    let modules = [module(base, 0x3_0000, Some(0x3_0000), Some(0x3_0000))];
    assert!(modules[0].extent.is_proven());
    let bases = std::collections::HashSet::from([base]);
    let skip = SweepSkip::new(&modules, bases, std::collections::HashSet::new());
    assert!(skip.skips(base + 0x1000));
    assert!(skip.skips(base + 0x2_f000));
    assert!(!skip.skips(base + 0x1_0000));
    assert!(!skip.skips(base + 0x2_0000));
}

/// A minimal PE header — `MZ`, `e_lfanew` 0x40, `PE\0\0`, 3 sections,
/// `SizeOfImage` 0x5000 — in `len` bytes.
fn tiny_header(len: usize) -> Vec<u8> {
    let mut page = vec![0u8; len];
    page[0..2].copy_from_slice(b"MZ");
    page[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    page[0x40..0x44].copy_from_slice(b"PE\0\0");
    page[0x46..0x48].copy_from_slice(&3u16.to_le_bytes());
    page[0x90..0x94].copy_from_slice(&0x5000u32.to_le_bytes());
    page
}

/// The security review of `94a83ba4`, finding 2: every reader of a PE header
/// in both doors — the sweep, a known base's `SizeOfImage`, the section count,
/// the layout — sees the **same bytes** for one address. Before, the sweep read
/// the page's slice of its own captured region and the others read a whole
/// page across regions: a header on a page the dump holds in part was a sweep
/// finding with no `SizeOfImage`, and one split across two adjacent regions
/// had a `SizeOfImage` and was no sweep finding.
#[test]
fn every_header_reader_sees_the_bytes_the_sweep_sees() {
    let partial = tiny_header(0x200);
    let whole = tiny_header(0x1000);
    let (first, rest) = whole.split_at(0x40);
    let regions = vec![
        // A page the dump holds in part.
        remu64::memory::MemoryRegionRef {
            address: 0x1_0000,
            data: &partial,
            permissions: remu64::memory::Permission::READ,
        },
        // One page split across two adjacent captured regions.
        remu64::memory::MemoryRegionRef {
            address: 0x2_0000,
            data: first,
            permissions: remu64::memory::Permission::READ,
        },
        remu64::memory::MemoryRegionRef {
            address: 0x2_0040,
            data: rest,
            permissions: remu64::memory::Permission::READ,
        },
    ];
    let memory = MinidumpMemory::from_sorted_regions(regions);
    let swept = header_sweep(&memory, &|_| false, &Checkpoint::never()).expect("a small sweep");
    for address in [0x1_0000u64, 0x2_0000] {
        let by_sweep = swept
            .iter()
            .find(|&&(base, _, _)| base == address)
            .map(|&(_, _, size)| u64::from(size));
        assert_eq!(
            size_of_image_at(&memory, address),
            by_sweep,
            "the sweep and SizeOfImage disagree about the header at {address:#x}"
        );
        assert_eq!(
            header_at(&memory, address),
            swept
                .iter()
                .find(|&&(base, _, _)| base == address)
                .map(|&(_, sections, size)| (sections, size)),
            "the sweep and the section count disagree about the header at {address:#x}"
        );
    }
    assert_eq!(swept, vec![(0x1_0000, 3, 0x5000)]);
    // The layout is read out of the same bytes: the partial page's gap is
    // readable, the split page has no header to read.
    assert_eq!(
        header_layout(&memory, 0x1_0000),
        layout_of_header_page(&partial)
    );
    assert_eq!(header_layout(&memory, 0x2_0000), HeaderLayout::Undecided);
    assert_eq!(header_layout(&memory, 0x3_0000), HeaderLayout::Undecided);
    assert_eq!(header_at(&memory, 0x3_0000), None, "nothing captured there");
}

/// A [`HeaderWitness`] as the tests build one.
fn witness(own: Option<bool>, allocation: Option<bool>, data_view: bool) -> HeaderWitness {
    HeaderWitness {
        own,
        allocation,
        data_view,
        kind: own.map(|_| MEM_PRIVATE),
    }
}

/// One judgement for a swept header, in both doors (fix round M-FINAL2): an
/// executable own region or allocation admits it; held by a row, only a
/// `MEM_MAPPED` data view of its whole allocation makes it data — the bytes
/// never do, the process writes them — and everything else is undecided. A
/// header no row holds is undecided too: the layout is asked and kept as a
/// hint, and a file layout is not data memory.
#[test]
fn a_swept_header_is_judged_by_its_region_then_its_allocation_then_its_bytes() {
    let never = || -> HeaderLayout { panic!("the layout is not asked where a row decides") };
    for data_view in [false, true] {
        assert_eq!(
            judge_header(witness(Some(true), None, data_view), never),
            SweptHeader::Module
        );
        assert_eq!(
            judge_header(witness(Some(true), Some(false), data_view), never),
            SweptHeader::Module
        );
        assert_eq!(
            judge_header(witness(Some(false), Some(true), data_view), never),
            SweptHeader::Module
        );
        assert_eq!(
            judge_header(witness(None, Some(true), data_view), never),
            SweptHeader::Module
        );
    }
    for allocation in [None, Some(false)] {
        assert_eq!(
            judge_header(witness(Some(false), allocation, true), never),
            SweptHeader::DataMemory,
            "a MEM_MAPPED data view across the allocation"
        );
        assert_eq!(
            judge_header(witness(Some(false), allocation, false), never),
            SweptHeader::Undecided,
            "anything else a row holds, whatever its bytes say"
        );
    }
    // No row holds it. Each layout is read, and none of them is data memory.
    let none = witness(None, None, false);
    for layout in [
        HeaderLayout::Mapped,
        HeaderLayout::FileLayout,
        HeaderLayout::Undecided,
    ] {
        let mut asked = false;
        assert_eq!(
            judge_header(none, || {
                asked = true;
                layout
            }),
            SweptHeader::Undecided
        );
        assert!(asked, "{layout:?}");
        assert!(
            call_header(0x10_0000, none, layout, &ClaimIndex::new(&[])).admit,
            "{layout:?} with no row is reported, not dropped as data"
        );
    }
    // The undecided entry carries the layout as a hint and the region type.
    let entry = undecided_header(0x1234_0000, HeaderLayout::Undecided, None);
    assert_eq!(entry.code, "PE0226");
    assert_eq!(entry.subject, "0x12340000");
    assert!(entry.message.contains(HeaderLayout::Undecided.why()));
    assert!(entry.message.contains("(no memory-info row)"));
    let file = undecided_header(0x1234_0000, HeaderLayout::FileLayout, Some(MEM_PRIVATE));
    assert!(file.message.contains("(MEM_PRIVATE)"), "{}", file.message);
    assert!(
        file.message
            .contains("file layout: likely a PE file read into a buffer")
    );
    let mapped = undecided_header(0x1234_0000, HeaderLayout::Mapped, Some(MEM_MAPPED));
    assert!(mapped.message.contains("(MEM_MAPPED)"));
    assert!(mapped.message.contains("mapped layout"));
    for (kind, name) in [
        (Some(MEM_IMAGE), "MEM_IMAGE"),
        (Some(MEM_MAPPED), "MEM_MAPPED"),
        (Some(MEM_PRIVATE), "MEM_PRIVATE"),
        (Some(0x1234), "an unknown region type"),
        (None, "no memory-info row"),
    ] {
        assert_eq!(region_type(kind), name);
    }
}

/// An image run's size is its header's `SizeOfImage` where one is captured,
/// else the bytes its rows reach.
#[test]
fn an_image_runs_size_is_its_header_else_its_reach() {
    let run = |header| ImageRun {
        base: 0x10000,
        extent: 0x3000,
        header,
        known: false,
        foreign: None,
    };
    assert_eq!(run(Some(0x2800)).size(), 0x2800);
    assert_eq!(run(None).size(), 0x3000);
}

/// Which judgements the memory-info list made — the ones a claimed range never
/// reclassifies — and the spans both doors hold a swept header against.
#[test]
fn the_memory_manager_decides_module_and_data_and_runs_span_their_extent() {
    for (verdict, by_memory) in [
        (SweptHeader::Module, true),
        (SweptHeader::DataMemory, true),
        (SweptHeader::Undecided, false),
    ] {
        assert_eq!(verdict.by_the_memory_manager(), by_memory, "{verdict:?}");
    }
    let run = |base, extent| ImageRun {
        base,
        extent,
        header: None,
        known: false,
        foreign: None,
    };
    let spans = run_spans(&[run(0x1_0000, 0x3000), run(0x4_0000, 0x1000)]);
    for (address, inside) in [
        (0xffff, false),
        (0x1_0000, true),
        (0x1_2fff, true),
        (0x1_3000, false),
        (0x4_0fff, true),
        (0x4_1000, false),
    ] {
        assert_eq!(spans.contains(address), inside, "{address:#x}");
    }
}

/// Where [`mapped_image`] maps its image.
const IMAGE_AT: u64 = 0x10_0000;

/// A mapped PE32+ image of `0x2000` bytes: data directory slot `index` set to
/// `(rva, size)` for each of `slots`, and each `(offset, bytes)` of `writes`
/// copied in — an export directory, a debug directory, a string.
fn mapped_image(slots: &[(usize, u32, u32)], writes: &[(usize, &[u8])]) -> Vec<u8> {
    let lfanew = 0x80usize;
    let optional = lfanew + 24;
    let mut image = vec![0u8; 0x2000];
    image[0..2].copy_from_slice(b"MZ");
    image[0x3c..0x40].copy_from_slice(&u32::try_from(lfanew).unwrap().to_le_bytes());
    image[lfanew..lfanew + 4].copy_from_slice(b"PE\0\0");
    image[lfanew + 4..lfanew + 6].copy_from_slice(&0x8664u16.to_le_bytes());
    image[lfanew + 6..lfanew + 8].copy_from_slice(&1u16.to_le_bytes());
    image[lfanew + 20..lfanew + 22].copy_from_slice(&0xf0u16.to_le_bytes());
    image[optional..optional + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    image[optional + 56..optional + 60].copy_from_slice(&0x2000u32.to_le_bytes());
    image[optional + 60..optional + 64].copy_from_slice(&0x400u32.to_le_bytes());
    image[optional + 108..optional + 112].copy_from_slice(&16u32.to_le_bytes());
    for &(index, rva, size) in slots {
        let slot = optional + 112 + index * 8;
        image[slot..slot + 4].copy_from_slice(&rva.to_le_bytes());
        image[slot + 4..slot + 8].copy_from_slice(&size.to_le_bytes());
    }
    for &(offset, bytes) in writes {
        image[offset..offset + bytes.len()].copy_from_slice(bytes);
    }
    image
}

/// `image` as the one captured region of a dump, at [`IMAGE_AT`].
fn memory_of(image: &[u8]) -> MinidumpMemory<'_> {
    MinidumpMemory::from_sorted_regions(vec![remu64::memory::MemoryRegionRef {
        address: IMAGE_AT,
        data: image,
        permissions: remu64::memory::Permission::READ,
    }])
}

/// The export directory names the image when its slot is at least the 16 bytes
/// that reach `Name`, its `Name` RVA is set and the string is printable: one
/// byte short of the slot, a zero RVA, a zero `Name`, a blank or a spaced name,
/// and a name that does not end inside the cap are each no name.
#[test]
fn an_export_directory_names_the_image_only_when_every_part_of_it_holds() {
    let name_at = 0x1100u32;
    let directory = |name_rva: u32| -> Vec<u8> {
        let mut directory = vec![0u8; 0x28];
        directory[12..16].copy_from_slice(&name_rva.to_le_bytes());
        directory
    };
    let name = |slot_size: u32, text: &[u8]| -> Option<String> {
        let directory = directory(name_at);
        let image = mapped_image(
            &[(0, 0x1000, slot_size)],
            &[(0x1000, &directory), (name_at as usize, text)],
        );
        export_directory_name(&memory_of(&image), IMAGE_AT)
    };
    assert_eq!(name(0x28, b"named.dll\0").as_deref(), Some("named.dll"));
    assert_eq!(name(16, b"named.dll\0").as_deref(), Some("named.dll"));
    assert_eq!(
        name(15, b"named.dll\0"),
        None,
        "a slot that ends before Name"
    );
    assert_eq!(name(0x28, b"\0"), None, "an empty name");
    assert_eq!(name(0x28, b"two words\0"), None, "a name with a space");

    // A zero directory RVA is no directory, whatever the slot's size and
    // whatever the DOS header holds where `Name` would then be read.
    let image = mapped_image(
        &[(0, 0, 0x28)],
        &[
            (12, &name_at.to_le_bytes()),
            (name_at as usize, b"named.dll\0"),
        ],
    );
    assert_eq!(export_directory_name(&memory_of(&image), IMAGE_AT), None);
    // A zero `Name` RVA is no name.
    let zero = directory(0);
    let image = mapped_image(&[(0, 0x1000, 0x28)], &[(0x1000, &zero)]);
    assert_eq!(export_directory_name(&memory_of(&image), IMAGE_AT), None);

    // The cap: a name of exactly `MAX_MODULE_SET_NAME` bytes does not end inside
    // it; one byte shorter does.
    let long = |len: usize| -> Vec<u8> {
        let mut text = vec![b'a'; len];
        text.push(0);
        text
    };
    assert_eq!(name(0x28, &long(MAX_MODULE_SET_NAME)), None);
    assert_eq!(
        name(0x28, &long(MAX_MODULE_SET_NAME - 1)).map(|text| text.len()),
        Some(MAX_MODULE_SET_NAME - 1)
    );
}

/// The debug directory's CodeView record names the build's PDB; a record whose
/// path is blank names nothing.
#[test]
fn a_codeview_record_names_the_pdb_and_a_blank_one_names_nothing() {
    let pdb = |path: &[u8]| -> Option<String> {
        let mut record = b"RSDS".to_vec();
        record.extend_from_slice(&[0x11; 16]);
        record.extend_from_slice(&1u32.to_le_bytes());
        record.extend_from_slice(path);
        record.push(0);
        let mut entry = vec![0u8; 28];
        entry[12..16].copy_from_slice(&2u32.to_le_bytes());
        entry[16..20].copy_from_slice(&u32::try_from(record.len()).unwrap().to_le_bytes());
        entry[20..24].copy_from_slice(&0x1300u32.to_le_bytes());
        let image = mapped_image(&[(6, 0x1200, 28)], &[(0x1200, &entry), (0x1300, &record)]);
        pdb_path(&memory_of(&image), IMAGE_AT)
    };
    assert_eq!(
        pdb(b"C:\\build\\named.pdb").as_deref(),
        Some("C:\\build\\named.pdb")
    );
    assert_eq!(pdb(b"   "), None);
    let image = mapped_image(&[], &[]);
    assert_eq!(
        pdb_path(&memory_of(&image), IMAGE_AT),
        None,
        "no debug directory"
    );
}

/// No gap is read where there is none to read: headers that end where the first
/// section begins, inside the page, and headers that end at the page's end
/// with the first section past it, are both undecided — never "a zero gap".
#[test]
fn a_gap_that_is_empty_or_outside_the_page_is_not_a_zero_gap() {
    assert_eq!(
        layout_of_header_page(&header_page(0x800, 0x800, 0)),
        HeaderLayout::Undecided
    );
    assert_eq!(
        layout_of_header_page(&header_page(0x1000, 0x2000, 0)),
        HeaderLayout::Undecided
    );
    assert_eq!(
        layout_of_header_page(&header_page(0x800, 0x2000, 0)),
        HeaderLayout::Mapped,
        "a gap running past the page is read up to the page's end"
    );
}

/// The counted entries say each fact once and only when there is one: images
/// without bytes counted, two images at one base paired, a contradicted extent
/// named per image, and the unconfirmed ones counted.
#[test]
fn counted_entries_count_what_there_is_and_say_nothing_otherwise() {
    let held = |mut module: SetModule| {
        module.bytes.captured = 0x1000;
        module
    };
    // Every image held, proven, at its own base: nothing to say.
    let clean = [
        held(module(0x1_0000, 0x1000, Some(0x1000), Some(0x1000))),
        held(module(0x2_0000, 0x1000, Some(0x1000), Some(0x1000))),
    ];
    assert_eq!(counted_entries(&clean), Vec::new());

    let modules = [
        // Not held, unconfirmed (no header).
        module(0x1_0000, 0x1000, None, None),
        // Held, contradicted by its header.
        held(module(0x2_0000, 0x1000, Some(0x2000), Some(0x2000))),
        // Held, at the same base as the next, both unconfirmed.
        held(module(0x3_0000, 0x1000, Some(0x1000), None)),
        held(module(0x3_0000, 0x2000, Some(0x2000), None)),
    ];
    let entries = counted_entries(&modules);
    let codes: Vec<(&str, String)> = entries
        .iter()
        .map(|entry| (entry.code, entry.subject.clone()))
        .collect();
    assert_eq!(
        codes,
        vec![
            ("PE0223", "captured bytes".to_string()),
            ("PE0224", "0x30000".to_string()),
            ("PE0227", "0x20000".to_string()),
            ("PE0227", "claimed extents".to_string()),
        ]
    );
    assert!(entries[0].message.starts_with("1 of the 4 images"));
    assert!(
        entries[3]
            .message
            .contains("the extent of 3 of the 4 images")
    );
}

/// Only committed rows take part in the region types' images: a reserved
/// `MEM_IMAGE` row is part of no image.
#[test]
fn a_reserved_image_row_is_part_of_no_image() {
    let reserved = InfoRow {
        state: 0x2000,
        ..row(0x10000, 0x1000, 0x10000, MEM_IMAGE)
    };
    let runs = image_runs(
        &[reserved],
        &std::collections::HashMap::new(),
        |_| None,
        &[],
        |_| true,
    );
    assert_eq!(runs, Vec::new());
}

/// The one call both doors make on a swept header: a claim decides only what
/// the memory manager did not, and makes it undecided (`PE0230`); otherwise the
/// verdict's own entry.
#[test]
fn a_header_call_defers_to_the_memory_manager_and_names_a_claim_undecided() {
    let claims = ClaimIndex::new(&[module(0x10_0000, 0x10_0000, None, None)]);
    let inside = 0x10_8000u64;
    let call = call_header(
        inside,
        witness(Some(true), None, false),
        HeaderLayout::Undecided,
        &claims,
    );
    assert_eq!((call.admit, call.inside, call.entry), (true, None, None));
    let call = call_header(
        inside,
        witness(Some(false), Some(false), true),
        HeaderLayout::Mapped,
        &claims,
    );
    assert_eq!((call.admit, call.inside), (false, None));
    assert_eq!(call.entry.map(|entry| entry.code), Some("PE0225"));
    // Held, no data view: undecided, and inside an unproven claim that is PE0230.
    let call = call_header(
        inside,
        witness(Some(false), Some(false), false),
        HeaderLayout::FileLayout,
        &claims,
    );
    assert_eq!((call.admit, call.inside), (true, Some(0x10_0000)));
    assert_eq!(call.entry.map(|entry| entry.code), Some("PE0230"));
    for layout in [
        HeaderLayout::Mapped,
        HeaderLayout::FileLayout,
        HeaderLayout::Undecided,
    ] {
        let call = call_header(inside, witness(None, None, false), layout, &claims);
        assert_eq!(
            (call.admit, call.inside),
            (true, Some(0x10_0000)),
            "{layout:?}"
        );
        let entry = call.entry.expect("named");
        assert_eq!(entry.code, "PE0230");
        assert_eq!(entry.subject, "0x108000");
        assert!(entry.message.contains("the image at 0x100000"));
    }
    // No row holds it, outside every claim: undecided, layout as a hint.
    // A file layout used to be dropped as data (`PE0225`).
    let outside = 0x30_0000u64;
    for layout in [
        HeaderLayout::Mapped,
        HeaderLayout::FileLayout,
        HeaderLayout::Undecided,
    ] {
        let call = call_header(outside, witness(None, None, false), layout, &claims);
        assert_eq!(
            (
                call.admit,
                call.inside,
                call.entry.as_ref().map(|entry| entry.code)
            ),
            (true, None, Some("PE0226")),
            "{layout:?}"
        );
        assert!(
            call.entry.unwrap().message.contains(layout.why()),
            "{layout:?}"
        );
    }
}

/// The second witnesses of an extent: the allocation exactly at the base, only
/// where its allocation bases are read; the typed run of a held image where
/// they are not.
#[test]
fn extent_witnesses_read_the_allocation_where_trusted_and_the_typed_run_elsewhere() {
    let (a, b) = (0x1000_0000u64, 0x2000_0000u64);
    let mut rows = recorded_at(a, per_region_module(a));
    rows.extend(per_region_module(b));
    rows.extend(recorded_at(0x4000_0000, per_region_module(0x4000_0000)));
    let images = [(a, 0x83000), (b, 0x83000), (0x4000_0000, 0x83000)];
    let witness = AllocationWitness::of(&rows, &images);
    let run = |base, extent, header, known| ImageRun {
        base,
        extent,
        header,
        known,
        foreign: None,
    };
    let runs = [
        run(a, 0x83000, Some(0x83000), true),
        run(b, 0x83000, Some(0x83000), true),
        run(0x3000_0000, 0x1000, None, false),
    ];
    let allocations = vec![(a, 0x83000), (a + 0x10_0000, 0x1000), (b, 0x83000)];
    let seconds = ExtentWitnesses::new(Some(&witness), allocations, &runs, Vec::new());
    assert!(seconds.trusts(a) && !seconds.trusts(b));
    assert_eq!(seconds.allocation(a), Some(0x83000));
    assert_eq!(
        seconds.allocation(a + 0x1000),
        None,
        "not at an allocation base"
    );
    assert_eq!(
        seconds.allocation(a + 0x10_0000),
        Some(0x1000),
        "the next one"
    );
    assert_eq!(
        seconds.allocation(b),
        None,
        "allocation bases not read there"
    );
    let extent = seconds.extent(a, 0x83000, Some(0x83000));
    assert_eq!((extent.allocation, extent.typed), (Some(0x83000), None));
    let extent = seconds.extent(b, 0x83000, Some(0x83000));
    assert_eq!(extent.allocation, None);
    assert_eq!(
        extent.typed,
        Some(runs[1].typed()),
        "the typed run of a held image"
    );
    assert!(extent.is_proven());
    assert_eq!(
        seconds.extent(0x3000_0000, 0x1000, None).typed,
        None,
        "a run no source holds is not typed here"
    );
    let none = ExtentWitnesses::new(None, Vec::new(), &runs, Vec::new());
    assert!(!none.trusts(a));
    assert_eq!(none.allocation(a), None);
}

/// A captured header on a 64 KiB boundary begins a mapping; a headerless run, or
/// a header off the boundary, does not.
#[test]
fn only_a_header_on_a_granule_begins_a_mapping() {
    let run = |base, header| ImageRun {
        base,
        extent: 0x1000,
        header,
        known: false,
        foreign: None,
    };
    assert!(run(0x1_0000, Some(0x1000)).begins_a_mapping());
    assert!(!run(0x1_0000, None).begins_a_mapping());
    assert!(!run(0x1_1000, Some(0x1000)).begins_a_mapping());
}

/// S2: two rows at one base that disagree on type never merge to `MEM_MAPPED`,
/// and an execute bit in either `AllocationProtect` is kept. A mapped header
/// row beside a private one is therefore not a data-file view.
#[test]
fn rows_that_disagree_on_type_do_not_merge_to_a_mapped_view() {
    let mapped = InfoRow {
        kind: MEM_MAPPED,
        protection: 0x02,
        allocation_protection: 0x02,
        ..row(0x10_0000, 0x1000, 0x10_0000, MEM_MAPPED)
    };
    let private = InfoRow {
        kind: MEM_PRIVATE,
        protection: 0x04,
        allocation_protection: 0x20,
        ..row(0x10_0000, 0x1000, 0x10_0000, MEM_PRIVATE)
    };
    for pair in [vec![mapped, private], vec![private, mapped]] {
        let (rows, entry) = resolve_rows(pair);
        assert_eq!(rows.len(), 1);
        assert_ne!(
            rows[0].kind, MEM_MAPPED,
            "never MEM_MAPPED if either is not"
        );
        assert_ne!(
            rows[0].allocation_protection & 0xF0,
            0,
            "execute if either AllocationProtect has it"
        );
        assert!(entry.is_some());
        let data_view = rows[0].kind == MEM_MAPPED
            && (rows[0].protection | rows[0].allocation_protection) & 0xF0 == 0;
        let verdict = judge_header(
            HeaderWitness {
                own: Some(false),
                allocation: Some(false),
                data_view,
                kind: Some(rows[0].kind),
            },
            || HeaderLayout::FileLayout,
        );
        assert_ne!(verdict, SweptHeader::DataMemory);
    }
    // Both mapped, one allocated executable: the execute bit survives, so the
    // merged row is still not a data view.
    let quiet = mapped;
    let allocated = InfoRow {
        allocation_protection: 0x20,
        ..mapped
    };
    let (rows, _) = resolve_rows(vec![quiet, allocated]);
    assert_eq!(rows[0].kind, MEM_MAPPED);
    assert_eq!(rows[0].allocation_protection, 0x20);
}

/// Fix round M-FINAL, I-3: one row per base for both doors, in list order. An
/// identical repeat is folded without a word; a disagreeing one is read the
/// safe way — `MEM_IMAGE`, committed, executable where either says so, the
/// larger size, the first row's allocation base — and named once (`PE0234`).
#[test]
fn rows_at_one_base_are_one_row_read_the_safe_way_and_named_when_they_disagree() {
    let first = InfoRow {
        protection: 0x04,
        ..row(0x20000, 0x1000, 0x20000, 0x2_0000)
    };
    let (rows, entry) = resolve_rows(vec![
        row(0x10000, 0x1000, 0x10000, MEM_IMAGE),
        first,
        row(0x10000, 0x1000, 0x10000, MEM_IMAGE),
    ]);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].base, 0x10000, "list order");
    assert!(entry.is_none(), "an identical repeat is folded silently");

    let disagreeing = InfoRow {
        state: 0x2000,
        protection: 0x20,
        ..row(0x20000, 0x3000, 0x99000, MEM_IMAGE)
    };
    let (rows, entry) = resolve_rows(vec![first, disagreeing, first]);
    assert_eq!(rows.len(), 1);
    let kept = rows[0];
    assert_eq!(kept.kind, MEM_IMAGE, "MEM_IMAGE if either");
    assert_eq!(kept.state, MEM_COMMIT, "committed if either");
    assert_eq!(kept.protection, 0x20, "executable if either");
    assert_eq!(kept.size, 0x3000, "the larger size");
    assert_eq!(kept.allocation_base, 0x20000, "the first row's allocation");
    let entry = entry.expect("named");
    assert_eq!(entry.code, "PE0234");
    assert!(
        entry.message.contains("contradicts itself: 1 more row(s)"),
        "{}",
        entry.message
    );
    assert!(entry.message.contains("(at 0x20000)"), "{}", entry.message);

    // An executable first row keeps its own protection.
    let executable = InfoRow {
        protection: 0x40,
        ..first
    };
    let (rows, _) = resolve_rows(vec![
        executable,
        InfoRow {
            protection: 0x20,
            ..first
        },
    ]);
    assert_eq!(rows[0].protection, 0x40);
    // A non-executable later row does not replace a non-executable first one.
    let (rows, entry) = resolve_rows(vec![
        first,
        InfoRow {
            protection: 0x02,
            ..first
        },
    ]);
    assert_eq!(rows[0].protection, 0x04);
    assert!(entry.is_some(), "they still disagree");
    // A reserved image row and a committed private one: committed MEM_IMAGE.
    let reserved = InfoRow {
        state: 0x2000,
        ..row(0x30000, 0x1000, 0x30000, MEM_IMAGE)
    };
    let (rows, entry) = resolve_rows(vec![reserved, row(0x30000, 0x1000, 0x30000, 0x2_0000)]);
    assert_eq!((rows[0].kind, rows[0].state), (MEM_IMAGE, MEM_COMMIT));
    assert!(entry.is_some());

    // Many disagreeing bases: counted all, listed up to the cap.
    let many: Vec<InfoRow> = (0..(INCONSISTENT_IMAGES_LISTED as u64 + 2))
        .flat_map(|index| {
            let base = 0x100_0000 + index * 0x10000;
            [
                row(base, 0x1000, base, 0x2_0000),
                row(base, 0x2000, base, 0x2_0000),
            ]
        })
        .collect();
    let (_, entry) = resolve_rows(many);
    let message = entry.expect("named").message;
    assert!(
        message.contains(&format!("itself: {} more", INCONSISTENT_IMAGES_LISTED + 2)),
        "{message}"
    );
    assert_eq!(message.matches("0x").count(), INCONSISTENT_IMAGES_LISTED);
}

/// Fix round M-FINAL, I-2: names are compared by file part — a path and a bare
/// name, in any case, agree — and each disagreeing file part is kept once.
#[test]
fn names_disagree_by_file_part_and_each_disagreement_is_kept_once() {
    let name = |text: &str, source| ModuleName {
        text: text.to_string(),
        source,
    };
    let chosen = name(
        "C:\\Windows\\System32\\VERSION.dll",
        ModuleNameSource::ModuleList,
    );
    assert_eq!(file_part(&chosen.text), "version.dll");
    assert_eq!(file_part("dir/sub/Name.DLL "), "name.dll");
    assert_eq!(file_part("bare.dll"), "bare.dll");
    let others = disagreeing_names(
        &chosen,
        [
            name("version.dll", ModuleNameSource::LdrBaseDllName),
            name("C:\\x\\other.dll", ModuleNameSource::LdrFullDllName),
            name("OTHER.dll", ModuleNameSource::ExportDirectory),
            name("third.dll", ModuleNameSource::ExportDirectory),
        ],
    );
    assert_eq!(
        others
            .iter()
            .map(|name| (name.source, name.text.as_str()))
            .collect::<Vec<_>>(),
        [
            (ModuleNameSource::LdrFullDllName, "C:\\x\\other.dll"),
            (ModuleNameSource::ExportDirectory, "third.dll"),
        ]
    );
    assert!(disagreeing_names(&chosen, []).is_empty());
}

/// The `Ldr` names kept per base: each once, and no more than the cap.
#[test]
fn ldr_names_are_kept_once_each_up_to_the_cap() {
    let name = |index: usize| ModuleName {
        text: format!("n{index}.dll"),
        source: ModuleNameSource::LdrBaseDllName,
    };
    let mut held = Vec::new();
    keep_names(&mut held, &[name(0), name(0), name(1)]);
    assert_eq!(held, [name(0), name(1)], "a repeat is kept once");
    keep_names(&mut held, &[name(1)]);
    assert_eq!(held.len(), 2);
    let many: Vec<ModuleName> = (0..MAX_MODULE_SET_NAMES_PER_BASE + 3).map(name).collect();
    keep_names(&mut held, &many);
    assert_eq!(held.len(), MAX_MODULE_SET_NAMES_PER_BASE);
    assert_eq!(
        held[MAX_MODULE_SET_NAMES_PER_BASE - 1],
        name(MAX_MODULE_SET_NAMES_PER_BASE - 1)
    );
}

/// Fix round M-FINAL2, I-B: rows come back sorted by base, and a row whose
/// `RegionSize` runs past the next row's base is clipped there and named
/// (`PE0234`, with the clipped span) — one enlarged field must not carry a
/// `MEM_IMAGE` type over a neighbour's memory. A row ending exactly at the next
/// one is not a contradiction.
#[test]
fn a_row_running_past_the_next_is_clipped_and_named() {
    let (rows, entry) = resolve_rows(vec![
        row(0x30000, 0x1000, 0x30000, 0x2_0000),
        row(0x10000, 0x1000, 0x10000, MEM_IMAGE),
        row(0x11000, 0x1000, 0x10000, MEM_IMAGE),
    ]);
    assert_eq!(
        rows.iter().map(|row| row.base).collect::<Vec<_>>(),
        [0x10000, 0x11000, 0x30000],
        "sorted by base"
    );
    assert!(entry.is_none(), "touching rows do not contradict");

    let enlarged = row(0x10000, 0x30000, 0x10000, MEM_IMAGE);
    let (rows, entry) = resolve_rows(vec![
        enlarged,
        row(0x20000, 0x1000, 0x20000, 0x2_0000),
        row(0x21000, 0x1000, 0x21000, 0x2_0000),
    ]);
    assert_eq!(rows[0].size, 0x10000, "clipped to the next base");
    assert_eq!(rows[1].size, 0x1000);
    assert_eq!(rows[2].size, 0x1000, "the last row keeps its size");
    let message = entry.expect("named").message;
    assert!(
        message.contains("1 row(s) whose RegionSize runs past"),
        "{message}"
    );
    assert!(message.contains("0x20000..0x40000"), "{message}");
    assert!(!message.contains("more row(s) at a base"), "{message}");

    // A row whose end does not fit is clipped too.
    let (rows, entry) = resolve_rows(vec![
        row(0x10000, u64::MAX, 0x10000, MEM_IMAGE),
        row(0x20000, 0x1000, 0x20000, 0x2_0000),
    ]);
    assert_eq!(rows[0].size, 0x10000);
    assert!(entry.is_some());

    // Many clipped rows: counted all, listed up to the cap.
    let many: Vec<InfoRow> = (0..(INCONSISTENT_IMAGES_LISTED as u64 + 2))
        .map(|index| row(0x100_0000 + index * 0x1000, 0x2000, 0x100_0000, 0x2_0000))
        .collect();
    let message = resolve_rows(many).1.expect("named").message;
    assert!(
        message.contains(&format!("{} row(s) whose", INCONSISTENT_IMAGES_LISTED + 1)),
        "{message}"
    );
    assert_eq!(message.matches("..").count(), INCONSISTENT_IMAGES_LISTED);
}

/// Fix round M-FINAL2, I-B: an image's span stops at its header's `SizeOfImage`
/// when its rows reach past what that allows; a confirmed run spans its rows.
#[test]
fn a_run_spans_no_further_than_its_header_when_its_rows_contradict_it() {
    let run = |extent, header, foreign| ImageRun {
        base: 0x10000,
        extent,
        header,
        known: true,
        foreign,
    };
    assert_eq!(
        run(0x30000, Some(0x2f000), None).span(),
        0x30000,
        "confirmed"
    );
    assert_eq!(
        run(0x80000, Some(0x2800), None).span(),
        0x3000,
        "too far: the header's"
    );
    assert_eq!(
        run(0x1000, Some(0x30000), None).span(),
        0x1000,
        "short: its rows"
    );
    assert_eq!(
        run(0x30000, Some(0x30000), Some(0x18000)).span(),
        0x30000,
        "a foreign row inside: its own rows, no further"
    );
    assert_eq!(
        run(0x80000, None, None).span(),
        0x80000,
        "no header: its rows"
    );
    let spans = run_spans(&[run(0x80000, Some(0x2800), None)]);
    assert!(spans.contains(0x12fff));
    assert!(!spans.contains(0x13000));
}
