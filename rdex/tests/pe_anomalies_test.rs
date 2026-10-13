//! Wave 6 task 5 (VectRE items 18 and 16): `PeInspect::anomalies` on a
//! fixture per variant, its negative leg over every System32 sample and
//! every corpus file, its order under both feature sets, and its cost on a
//! 300 MiB image; the `RT_STRING` decoder, enumeration by kind and the
//! embedded-image scan on fixtures that carry what the shipped samples do
//! not (a PE inside `RT_RCDATA`, the three archive magics).
//!
//! Every rule is restated here from the format, not from the reader: the
//! entropy fixture's value is computed a second time in this file from
//! the histogram; the string ids are `(block - 1) * 16 + slot` written out;
//! the overlap fixture's ranges are the section table's numbers rounded by
//! hand. The host oracle (`pe_resources_host_oracle.rs`) holds the string
//! tables to `LoadStringW` on the really mapped module.
//!
//! # The negative leg is a floor on clean samples
//!
//! [`every_system32_sample_reports_nothing`] and
//! [`every_corpus_file_reports_exactly_what_was_measured`] pin what the
//! scan says about real files: **nothing** on the ten System32 samples,
//! and on the corpus (`RDEX_PE_CORPUS`, 216 PE files measured 2026-09-19)
//! exactly the findings [`CORPUS_ANOMALIES`] lists by file, code and
//! section — `Engine.dll`'s `.ncg0` at 5.57 times its raw data and 7.974
//! bits of entropy, `clmods.dll`'s `.text` and `.aaz0` with no raw data at
//! all, `bb.dll`'s `.winlice` attributed to WinLicense, and the honest
//! compressed data (`NPSWF32.dll`'s `.rdata`) that shows why every finding
//! is evidence. A rule that starts firing on a clean file, or stops firing
//! on a protected one, is red here by name.

mod host_files;

use std::path::PathBuf;
use std::time::Instant;

use rdex::pe_anomalies::{
    Anomaly, ENTROPY_THRESHOLD, PACKER_SECTION_NAMES, VIRTUAL_TO_RAW_RATIO, packer_family,
    read_pe_anomalies, read_pe_anomalies_typed, shannon_entropy,
};
use rdex::pe_resources::{
    EMULATED_RESOURCE_LANGUAGES, EmbeddedKind, PeResourceDataError, RT_BITMAP, RT_RCDATA,
    RT_STRING, STRINGS_PER_BLOCK, decode_string_block, embedded_images, resource_entries_of_kind,
    string_table, string_table_with, string_table_with_diagnostics, string_tables,
    string_tables_with_diagnostics,
};
use rdex::{PeImage, PeInspect, ResourceId, ResourceLanguages, Severity, read_pe_resources};

mod pe_fixture;
use pe_fixture::{
    DATA_RVA, Fixture, HOST_LOADABLE_DLL_CHARACTERISTICS, IMAGE_SCN_CNT_CODE,
    IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE,
    RDATA_RVA, RSRC_RVA, ResName, Resource, SECTION_ALIGNMENT, SIZE_OF_HEADERS, Section, TEXT_RVA,
    build_resource_blob,
};

// ===========================================================================
// Helpers
// ===========================================================================

/// SplitMix64, the same generator the differential oracle seeds with —
/// so the entropy fixtures are the same bytes on every run and every host.
struct SplitMix64(u64);

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// `n` bytes, each drawn uniformly from `alphabet` distinct values —
    /// so the entropy is `log2(alphabet)` less the sampling shortfall.
    fn bytes(&mut self, n: usize, alphabet: u16) -> Vec<u8> {
        (0..n)
            .map(|_| (self.next() % u64::from(alphabet)) as u8)
            .collect()
    }
}

/// A second statement of Shannon entropy, from the histogram, written
/// without looking at the reader.
fn entropy_by_hand(bytes: &[u8]) -> f64 {
    let mut histogram = [0usize; 256];
    for &b in bytes {
        histogram[b as usize] += 1;
    }
    let n = bytes.len() as f64;
    let mut h = 0.0;
    for &count in &histogram {
        if count > 0 {
            let p = count as f64 / n;
            h -= p * p.log2();
        }
    }
    h
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn write32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

/// File offset of the optional header.
fn optional_header(file: &[u8]) -> usize {
    u32_at(file, 0x3c) as usize + 24
}

/// A plain x64 DLL: `.text` with a `ret`, `.data`, entry at `.text`.
fn plain() -> Fixture {
    Fixture::x64()
        .section(Section::text(vec![0xC3; 0x100]))
        .section(Section::data(vec![1, 2, 3, 4]))
        .with_entry(TEXT_RVA)
}

trait FixtureExt {
    fn with_entry(self, rva: u32) -> Self;
    fn dll(self) -> Self;
}

impl FixtureExt for Fixture {
    fn with_entry(mut self, rva: u32) -> Self {
        self.entry_point = rva;
        self
    }

    fn dll(mut self) -> Self {
        self.file_characteristics = HOST_LOADABLE_DLL_CHARACTERISTICS;
        self
    }
}

fn anomalies_of(file: &[u8]) -> Vec<Anomaly> {
    let inspect = PeInspect::from_bytes(file).expect("the fixture parses");
    let through_probe = inspect.anomalies(file);
    let through_reader = read_pe_anomalies(file).expect("the fixture parses");
    assert_eq!(
        through_probe, through_reader,
        "PeInspect::anomalies and read_pe_anomalies disagree"
    );
    through_probe
}

fn codes(anomalies: &[Anomaly]) -> Vec<&'static str> {
    anomalies.iter().map(Anomaly::code).collect()
}

// ===========================================================================
// A fixture per variant
// ===========================================================================

#[test]
fn a_plain_fixture_has_no_anomaly() {
    let file = plain().build();
    assert_eq!(anomalies_of(&file), Vec::<Anomaly>::new());
    let dll = plain().dll().build();
    assert_eq!(anomalies_of(&dll), Vec::<Anomaly>::new());
}

#[test]
fn an_executable_section_with_no_raw_data_is_the_unpacker_s_target() {
    // UPX0's shape: executable, VirtualSize 0x8000, SizeOfRawData 0.
    let mut empty = Section::new(
        "UPX0",
        TEXT_RVA,
        IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        Vec::new(),
    );
    empty.virtual_size = 0x8000;
    empty.size_of_raw_data = Some(0);
    let file = Fixture::x64()
        .section(empty)
        .section(Section::new(
            "UPX1",
            TEXT_RVA + 0x8000,
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            vec![0xC3; 0x200],
        ))
        .with_entry(TEXT_RVA + 0x8000)
        .build();
    let found = anomalies_of(&file);
    assert_eq!(
        found,
        vec![
            Anomaly::VirtualMuchLargerThanRaw {
                section: "UPX0".into(),
                virtual_size: 0x8000,
                raw_size: 0,
                ratio: None,
                threshold: VIRTUAL_TO_RAW_RATIO,
            },
            Anomaly::WritableAndExecutable {
                section: "UPX0".into()
            },
            Anomaly::PackerSectionName {
                section: "UPX0".into(),
                family: "UPX".into(),
            },
            Anomaly::WritableAndExecutable {
                section: "UPX1".into()
            },
            Anomaly::PackerSectionName {
                section: "UPX1".into(),
                family: "UPX".into(),
            },
        ],
        "{found:#?}"
    );
    for anomaly in &found {
        assert_eq!(anomaly.severity(), Severity::Note);
        assert!(!anomaly.to_string().is_empty());
        assert!(anomaly.to_string().contains(anomaly.section().unwrap()));
    }
}

#[test]
fn the_virtual_to_raw_ratio_is_measured_against_the_threshold_on_executable_sections_only() {
    // 0x200 raw bytes declared 0x401 virtual: 2.002 > 2.0.
    let mut packed = Section::text(vec![0xC3; 0x200]);
    packed.virtual_size = 0x401;
    let file = Fixture::x64().section(packed).with_entry(TEXT_RVA).build();
    let found = anomalies_of(&file);
    assert_eq!(
        found,
        vec![Anomaly::VirtualMuchLargerThanRaw {
            section: ".text".into(),
            virtual_size: 0x401,
            raw_size: 0x200,
            ratio: Some(0x401 as f64 / 0x200 as f64),
            threshold: VIRTUAL_TO_RAW_RATIO,
        }],
        "{found:#?}"
    );

    // Exactly the threshold is not above it.
    let mut at_threshold = Section::text(vec![0xC3; 0x200]);
    at_threshold.virtual_size = 0x400;
    let file = Fixture::x64()
        .section(at_threshold)
        .with_entry(TEXT_RVA)
        .build();
    assert_eq!(anomalies_of(&file), Vec::<Anomaly>::new());

    // A data section with a large virtual size is `.bss` folded in — what
    // every MSVC image does — and is not judged.
    let mut bss = Section::data(vec![1; 0x200]);
    bss.virtual_size = 0x10_0000;
    let file = Fixture::x64()
        .section(Section::text(vec![0xC3; 0x200]))
        .section(bss)
        .with_entry(TEXT_RVA)
        .build();
    assert_eq!(anomalies_of(&file), Vec::<Anomaly>::new());
}

#[test]
fn a_section_that_is_writable_and_executable_is_named_and_one_that_is_only_writable_is_not() {
    let wx = Section::new(
        ".text",
        TEXT_RVA,
        IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        vec![0xC3; 0x100],
    );
    let file = Fixture::x64()
        .section(wx)
        .section(Section::data(vec![1; 0x100]))
        .with_entry(TEXT_RVA)
        .build();
    assert_eq!(
        anomalies_of(&file),
        vec![Anomaly::WritableAndExecutable {
            section: ".text".into()
        }]
    );
    // `.data` above is W without X and produced nothing; the same for X
    // without W is the plain fixture.
}

#[test]
fn every_packer_prefix_in_the_table_is_reported_with_its_family_and_a_near_miss_is_not() {
    for (prefix, family) in PACKER_SECTION_NAMES {
        // The prefix itself, padded with a digit where the real names carry
        // one (`.vmp0`), or bare when it already fills the eight bytes.
        let name: &'static str = if prefix.len() < 8 {
            Box::leak(format!("{prefix}0").into_boxed_str())
        } else {
            prefix
        };
        let section = Section::new(
            name,
            TEXT_RVA,
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
            vec![0xC3; 0x100],
        );
        let file = Fixture::x64().section(section).with_entry(TEXT_RVA).build();
        let found = anomalies_of(&file);
        assert_eq!(
            found,
            vec![Anomaly::PackerSectionName {
                section: name.to_string(),
                family: (*family).into(),
            }],
            "{prefix} -> {family}"
        );
        assert_eq!(packer_family(name), Some(*family));
    }
    // A name that shares letters but not the prefix.
    for name in [
        ".vm", "UP", ".themid", ".text", ".textbss", "PAGE", ".aaz0", ".ncg0", ".boot",
    ] {
        assert_eq!(packer_family(name), None, "{name}");
    }
}

/// Fix round 1, M1: every variant survives a JSON round trip — `family`
/// as text (a `Cow`, so the type is `DeserializeOwned`), a section with
/// no raw data as `ratio: null`. Under `--features serde` only.
#[cfg(feature = "serde")]
#[test]
fn every_variant_round_trips_through_serde_json() {
    let all = vec![
        Anomaly::VirtualMuchLargerThanRaw {
            section: "UPX0".into(),
            virtual_size: 0x8000,
            raw_size: 0,
            ratio: None,
            threshold: VIRTUAL_TO_RAW_RATIO,
        },
        Anomaly::VirtualMuchLargerThanRaw {
            section: ".text".into(),
            virtual_size: 0x401,
            raw_size: 0x200,
            ratio: Some(0x401 as f64 / 0x200 as f64),
            threshold: VIRTUAL_TO_RAW_RATIO,
        },
        Anomaly::WritableAndExecutable {
            section: ".text".into(),
        },
        Anomaly::PackerSectionName {
            section: ".vmp0".into(),
            family: "VMProtect".into(),
        },
        Anomaly::HighEntropy {
            section: ".rdata".into(),
            entropy: 7.604578336925061,
            threshold: ENTROPY_THRESHOLD,
            bytes: 0x1000,
        },
        Anomaly::EntryPointOutsideCode {
            entry_rva: 0x200,
            section: None,
        },
        Anomaly::EntryPointOutsideCode {
            entry_rva: DATA_RVA + 2,
            section: Some(".data".into()),
        },
        Anomaly::EntryPointZero,
        Anomaly::SectionsOverlap {
            first: ".text".into(),
            first_range: (TEXT_RVA, 0x4000),
            second: ".rdata".into(),
            second_range: (RDATA_RVA, RDATA_RVA + 0x1000),
        },
        Anomaly::HeadersTooSmallForSectionTable {
            size_of_headers: 0x1f7,
            needed: 0x1f8,
        },
        Anomaly::RichHeaderErasedOrForged {
            checksum_mismatch: true,
            zeroed_bytes: 0,
        },
        Anomaly::RichHeaderErasedOrForged {
            checksum_mismatch: false,
            zeroed_bytes: 32,
        },
        Anomaly::ManagedImage {
            il_only: Some(true),
        },
        Anomaly::ManagedImage { il_only: None },
        Anomaly::ImportsDestroyed {
            iat_slots: 12,
            descriptors: 0,
        },
    ];
    // Every variant is in the list (the count is the enum's arity, plus
    // the four second shapes above).
    assert_eq!(all.len(), 11 + 4);
    // Through an owned buffer, the shape a consumer's cache reads back:
    // `from_slice` on a `Vec<u8>` needs `DeserializeOwned`.
    let json: Vec<u8> = serde_json::to_vec(&all).unwrap();
    let back: Vec<Anomaly> = serde_json::from_slice(&json).unwrap();
    assert_eq!(back, all);
    // And one at a time, so a failing variant is named.
    for anomaly in &all {
        let json = serde_json::to_string(anomaly).unwrap();
        let back: Anomaly = serde_json::from_str(&json).unwrap();
        assert_eq!(&back, anomaly, "{json}");
    }
    // The real scan's output, too — on the fixture with a section that has
    // no raw data, the finding a `ratio` that is not a number would lose.
    let mut empty = Section::new(
        "UPX0",
        TEXT_RVA,
        IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        Vec::new(),
    );
    empty.virtual_size = 0x8000;
    empty.size_of_raw_data = Some(0);
    let file = Fixture::x64().section(empty).with_entry(0).build();
    let found = anomalies_of(&file);
    assert!(
        found
            .iter()
            .any(|a| matches!(a, Anomaly::VirtualMuchLargerThanRaw { ratio: None, .. })),
        "{found:#?}"
    );
    let back: Vec<Anomaly> = serde_json::from_slice(&serde_json::to_vec(&found).unwrap()).unwrap();
    assert_eq!(back, found);
}

#[test]
fn entropy_above_the_threshold_is_reported_with_the_value_and_below_it_is_not() {
    let mut prng = SplitMix64(0x5EED);
    // 200 distinct values: log2(200) = 7.64, above 7.2.
    let random = prng.bytes(0x1000, 200);
    // 128 distinct values: log2(128) = 7.0, below 7.2.
    let mild = prng.bytes(0x1000, 128);
    let expected = entropy_by_hand(&random);
    assert!(expected > ENTROPY_THRESHOLD && expected < 7.7, "{expected}");
    let mild_expected = entropy_by_hand(&mild);
    assert!(
        mild_expected < ENTROPY_THRESHOLD && mild_expected > 6.9,
        "{mild_expected}"
    );

    let file = Fixture::x64()
        .section(Section::text(vec![0xC3; 0x100]))
        .section(Section::rdata(random.clone()))
        .section(Section::data(mild))
        .with_entry(TEXT_RVA)
        .build();
    let found = anomalies_of(&file);
    assert_eq!(found.len(), 1, "{found:#?}");
    match &found[0] {
        Anomaly::HighEntropy {
            section,
            entropy,
            threshold,
            bytes,
        } => {
            assert_eq!(section, ".rdata");
            assert_eq!(*threshold, ENTROPY_THRESHOLD);
            assert_eq!(*bytes, 0x1000);
            assert!((entropy - expected).abs() < 1e-9, "{entropy} vs {expected}");
            assert!((shannon_entropy(&random) - expected).abs() < 1e-9);
        }
        other => panic!("{other:?}"),
    }
}

/// The entropy is over the bytes the loader copies — `min(SizeOfRawData,
/// VirtualSize rounded up to SectionAlignment)` — not over everything the
/// file holds for the section (fix round 1, L7): a section that declares
/// 0x10 bytes virtual over 0x2000 raw is measured over one page.
#[test]
fn entropy_is_over_the_mapped_extent_not_the_whole_raw_data() {
    let mut prng = SplitMix64(0x1707);
    let random = prng.bytes(0x2000, 256);
    let mut short = Section::rdata(random.clone());
    short.virtual_size = 0x10;
    let file = Fixture::x64()
        .section(Section::text(vec![0xC3; 0x100]))
        .section(short)
        .with_entry(TEXT_RVA)
        .build();
    let found = anomalies_of(&file);
    assert_eq!(found.len(), 1, "{found:#?}");
    match &found[0] {
        Anomaly::HighEntropy {
            section,
            entropy,
            bytes,
            ..
        } => {
            assert_eq!(section, ".rdata");
            assert_eq!(*bytes, 0x1000, "one page, not the 0x2000 raw bytes");
            let expected = entropy_by_hand(&random[..0x1000]);
            assert!((entropy - expected).abs() < 1e-9, "{entropy} vs {expected}");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_entry_point_outside_every_executable_section_is_named_with_where_it_landed() {
    // In `.data` (not executable).
    let file = plain().with_entry(DATA_RVA + 2).build();
    assert_eq!(
        anomalies_of(&file),
        vec![Anomaly::EntryPointOutsideCode {
            entry_rva: DATA_RVA + 2,
            section: Some(".data".into()),
        }]
    );
    // In the headers.
    let file = plain().with_entry(0x200).build();
    assert_eq!(
        anomalies_of(&file),
        vec![Anomaly::EntryPointOutsideCode {
            entry_rva: 0x200,
            section: None,
        }]
    );
    // In a gap between sections: `.text` at 0x1000 maps one page (its
    // VirtualSize 0x100 rounds up to 0x1000), `.data` starts at 0x3000,
    // so 0x2800 is in no section.
    let file = plain().with_entry(TEXT_RVA + 0x1800).build();
    assert_eq!(
        anomalies_of(&file),
        vec![Anomaly::EntryPointOutsideCode {
            entry_rva: TEXT_RVA + 0x1800,
            section: None,
        }]
    );
    // At the last byte of `.text`'s VirtualSize (0x100 bytes): inside.
    let file = plain().with_entry(TEXT_RVA + 0xFF).build();
    assert_eq!(anomalies_of(&file), Vec::<Anomaly>::new());
    // One past VirtualSize, and at the last byte of the page: the zero
    // fill the loader maps executable — inside, by the page-rounded rule
    // `PeImage::is_code_rva` uses (fix round 1, M2), so this scan and
    // task 2's `PE0018` cannot disagree on it.
    for entry in [TEXT_RVA + 0x100, TEXT_RVA + 0xFFF] {
        let file = plain().with_entry(entry).build();
        assert_eq!(anomalies_of(&file), Vec::<Anomaly>::new(), "{entry:#x}");
        let image = PeImage::load(&file).unwrap();
        assert!(
            image.is_code_rva(entry),
            "{entry:#x}: is_code_rva disagrees"
        );
    }
    // The first byte of the next page: outside (a gap).
    let file = plain().with_entry(TEXT_RVA + 0x1000).build();
    assert_eq!(
        anomalies_of(&file),
        vec![Anomaly::EntryPointOutsideCode {
            entry_rva: TEXT_RVA + 0x1000,
            section: None,
        }]
    );
}

/// "Executable" is `IMAGE_SCN_MEM_EXECUTE` — what the loader grants —
/// not `IMAGE_SCN_CNT_CODE`, which is a content hint some protectors
/// leave off their code sections and some linkers put on data (fix round
/// 1, M3: the fixtures that pin it on this host, not only the corpus).
#[test]
fn executable_means_mem_execute_not_cnt_code() {
    // MEM_EXECUTE without CNT_CODE: the entry point is in code.
    let file = Fixture::x64()
        .section(Section::new(
            ".text",
            TEXT_RVA,
            IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
            vec![0xC3; 0x100],
        ))
        .with_entry(TEXT_RVA)
        .build();
    assert_eq!(anomalies_of(&file), Vec::<Anomaly>::new());
    // CNT_CODE without MEM_EXECUTE: the loader maps it read-only, and the
    // entry point is outside code, in `.text`.
    let file = Fixture::x64()
        .section(Section::new(
            ".text",
            TEXT_RVA,
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ,
            vec![0xC3; 0x100],
        ))
        .with_entry(TEXT_RVA)
        .build();
    assert_eq!(
        anomalies_of(&file),
        vec![Anomaly::EntryPointOutsideCode {
            entry_rva: TEXT_RVA,
            section: Some(".text".into()),
        }]
    );
    // W+X is by the same bit: CNT_CODE | WRITE is not W+X.
    let file = Fixture::x64()
        .section(Section::new(
            ".text",
            TEXT_RVA,
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
            vec![0xC3; 0x100],
        ))
        .section(Section::new(
            ".odd",
            DATA_RVA,
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            vec![1; 0x100],
        ))
        .with_entry(TEXT_RVA)
        .build();
    assert_eq!(anomalies_of(&file), Vec::<Anomaly>::new());
}

/// In an overlapping table (the packers' shape) a non-executable section
/// listed first must not shadow the executable one that also maps the
/// entry point (fix round 1, M2).
#[test]
fn a_data_section_listed_first_does_not_shadow_the_code_section_that_maps_the_entry_point() {
    let file = Fixture::x64()
        .section(Section::new(
            ".data",
            TEXT_RVA,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            vec![1; 0x100],
        ))
        .section(Section::new(
            ".text",
            TEXT_RVA,
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
            vec![0xC3; 0x100],
        ))
        .with_entry(TEXT_RVA + 0x10)
        .build();
    let found = anomalies_of(&file);
    // The overlap is reported; the entry point is not outside code.
    assert_eq!(codes(&found), ["PE0004"], "{found:#?}");
}

#[test]
fn a_zero_entry_point_is_an_anomaly_on_an_exe_and_ordinary_on_a_dll() {
    let exe = plain().with_entry(0).build();
    assert_eq!(anomalies_of(&exe), vec![Anomaly::EntryPointZero]);
    let dll = plain().with_entry(0).dll().build();
    assert_eq!(anomalies_of(&dll), Vec::<Anomaly>::new());
}

#[test]
fn overlapping_sections_are_reported_by_the_loader_s_rounding_rule_adjacent_or_not() {
    // Three sections: `.text` at 0x1000 declared 0x2001 bytes (rounds to
    // 0x3000, so it reaches 0x4000); `.rdata` at 0x2000 — inside `.text`
    // and adjacent to it in the table; `.data` at 0x3800 — inside `.text`
    // and **not** adjacent to it in the table (`.rdata` sits between).
    let mut text = Section::text(vec![0xC3; 0x200]);
    text.virtual_size = 0x2001;
    let file = Fixture::x64()
        .section(text)
        .section(Section::rdata(vec![1; 0x100]))
        .section(Section::new(
            ".data",
            0x3800,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            vec![2; 0x100],
        ))
        .with_entry(TEXT_RVA)
        .build();
    let found = anomalies_of(&file);
    let text_end = (0x2001u32).next_multiple_of(SECTION_ALIGNMENT) + TEXT_RVA;
    assert_eq!(text_end, 0x4000);
    assert_eq!(
        found,
        vec![
            Anomaly::VirtualMuchLargerThanRaw {
                section: ".text".into(),
                virtual_size: 0x2001,
                raw_size: 0x200,
                ratio: Some(0x2001 as f64 / 0x200 as f64),
                threshold: VIRTUAL_TO_RAW_RATIO,
            },
            Anomaly::SectionsOverlap {
                first: ".text".into(),
                first_range: (TEXT_RVA, text_end),
                second: ".rdata".into(),
                second_range: (RDATA_RVA, RDATA_RVA + 0x1000),
            },
            Anomaly::SectionsOverlap {
                first: ".text".into(),
                first_range: (TEXT_RVA, text_end),
                second: ".data".into(),
                second_range: (0x3800, 0x3800 + 0x1000),
            },
        ],
        "{found:#?}"
    );

    // A section that starts inside the headers overlaps `the headers` —
    // and, rounded to a page from 0x200, reaches 0x1200 and so `.text` at
    // 0x1000 as well: two findings, the second named after `.low`.
    let file = Fixture::x64()
        .section(Section::new(
            ".low",
            0x200,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            vec![3; 0x10],
        ))
        .section(Section::text(vec![0xC3; 0x100]))
        .with_entry(TEXT_RVA)
        .build();
    assert_eq!(
        anomalies_of(&file),
        vec![
            Anomaly::SectionsOverlap {
                first: "the headers".into(),
                first_range: (0, SIZE_OF_HEADERS),
                second: ".low".into(),
                second_range: (0x200, 0x200 + 0x1000),
            },
            Anomaly::SectionsOverlap {
                first: ".low".into(),
                first_range: (0x200, 0x200 + 0x1000),
                second: ".text".into(),
                second_range: (TEXT_RVA, TEXT_RVA + 0x1000),
            }
        ]
    );

    // Two sections that touch exactly (end == next start) do not overlap.
    let file = Fixture::x64()
        .section(Section::text(vec![0xC3; 0x1000]))
        .section(Section::rdata(vec![1; 0x10]))
        .with_entry(TEXT_RVA)
        .build();
    assert_eq!(anomalies_of(&file), Vec::<Anomaly>::new());
}

#[test]
fn size_of_headers_below_the_end_of_the_section_table_is_reported_with_the_number_needed() {
    let mut file = plain().build();
    let e_lfanew = u32_at(&file, 0x3c);
    let optional = optional_header(&file);
    let size_of_optional =
        u16::from_le_bytes([file[e_lfanew as usize + 20], file[e_lfanew as usize + 21]]);
    let sections = u16::from_le_bytes([file[e_lfanew as usize + 6], file[e_lfanew as usize + 7]]);
    let needed = e_lfanew + 24 + u32::from(size_of_optional) + u32::from(sections) * 40;
    assert!(needed < SIZE_OF_HEADERS);
    // Exactly enough: nothing.
    write32(&mut file, optional + 60, needed);
    assert_eq!(anomalies_of(&file), Vec::<Anomaly>::new());
    // One byte short.
    write32(&mut file, optional + 60, needed - 1);
    assert_eq!(
        anomalies_of(&file),
        vec![Anomaly::HeadersTooSmallForSectionTable {
            size_of_headers: needed - 1,
            needed,
        }]
    );
}

/// A DOS stub with a Rich block laid out as `pe_provenance_test.rs` does:
/// `DanS ^ key`, three masked zeros, one masked pair, `Rich`, key — with
/// the key either the checksum (verifies) or one off (forged).
fn with_rich_block(file: &[u8], forge: bool) -> Vec<u8> {
    // Move the headers up: new e_lfanew = 0x80 + 32 (the block) -> 0xA0.
    let old = u32_at(file, 0x3c) as usize;
    let new = 0xA0usize;
    let mut out = Vec::with_capacity(file.len() + (new - old));
    out.extend_from_slice(&file[..0x40]);
    out.resize(new, 0);
    out.extend_from_slice(&file[old..]);
    write32(&mut out, 0x3c, new as u32);
    // Every PointerToRawData moves by (new - old).
    let delta = (new - old) as u32;
    let e_lfanew = new;
    let sections = u16::from_le_bytes([out[e_lfanew + 6], out[e_lfanew + 7]]) as usize;
    let size_of_optional = u16::from_le_bytes([out[e_lfanew + 20], out[e_lfanew + 21]]) as usize;
    let table = e_lfanew + 24 + size_of_optional;
    for index in 0..sections {
        let at = table + index * 40 + 20;
        let ptr = u32_at(&out, at);
        if ptr != 0 {
            write32(&mut out, at, ptr + delta);
        }
    }
    // The data is now `delta` bytes later than the section table says
    // for the file bytes before the move; but the raw data was moved too
    // (everything from `old` on), so the pointers above are right.
    // Now the block at 0x80: the checksum rule from pe_rich.rs.
    let dos_head = &out[..0x80];
    let entries: [(u32, u32); 1] = [(0x0001_0002, 3)];
    let mut key: u32 = 0x80;
    for (i, &b) in dos_head.iter().enumerate() {
        if (0x3c..0x40).contains(&i) {
            continue;
        }
        key = key.wrapping_add((b as u32).rotate_left((i % 32) as u32));
    }
    for &(comp, count) in &entries {
        key = key.wrapping_add(comp.rotate_left(count % 32));
    }
    let key = if forge { key.wrapping_add(1) } else { key };
    let mut block = Vec::new();
    block.extend_from_slice(&(0x536E_6144u32 ^ key).to_le_bytes());
    for _ in 0..3 {
        block.extend_from_slice(&key.to_le_bytes());
    }
    for &(comp, count) in &entries {
        block.extend_from_slice(&(comp ^ key).to_le_bytes());
        block.extend_from_slice(&(count ^ key).to_le_bytes());
    }
    block.extend_from_slice(b"Rich");
    block.extend_from_slice(&key.to_le_bytes());
    assert_eq!(block.len(), 32);
    out[0x80..0xA0].copy_from_slice(&block);
    out
}

#[test]
fn a_rich_header_that_verifies_is_nothing_a_forged_key_is_reported_and_so_is_a_zeroed_slot() {
    let file = plain().build();
    // The fixture's e_lfanew is 0x40: no slot at all -> nothing.
    assert_eq!(u32_at(&file, 0x3c), 0x40);
    assert_eq!(anomalies_of(&file), Vec::<Anomaly>::new());

    let verifies = with_rich_block(&file, false);
    assert!(rdex::read_rich_header(&verifies).is_some_and(|r| r.checksum_ok));
    assert_eq!(anomalies_of(&verifies), Vec::<Anomaly>::new());

    let forged = with_rich_block(&file, true);
    assert!(rdex::read_rich_header(&forged).is_some_and(|r| !r.checksum_ok));
    assert_eq!(
        anomalies_of(&forged),
        vec![Anomaly::RichHeaderErasedOrForged {
            checksum_mismatch: true,
            zeroed_bytes: 0,
        }]
    );

    // Erased: the same layout with the 32 bytes zeroed.
    let mut erased = verifies.clone();
    erased[0x80..0xA0].fill(0);
    assert!(rdex::read_rich_header(&erased).is_none());
    assert_eq!(
        anomalies_of(&erased),
        vec![Anomaly::RichHeaderErasedOrForged {
            checksum_mismatch: false,
            zeroed_bytes: 32,
        }]
    );
    // A slot that is not all zero is a stub program, not an erased block.
    let mut stub = erased.clone();
    stub[0x90] = b'$';
    assert_eq!(anomalies_of(&stub), Vec::<Anomaly>::new());
}

#[test]
fn a_clr_directory_makes_a_managed_image_with_its_il_only_flag() {
    // A 72-byte IMAGE_COR20_HEADER in `.rdata`: cb 72, runtime 2.5, flags.
    let header = |flags: u32| {
        let mut h = vec![0u8; 72];
        write32(&mut h, 0, 72);
        h[4..6].copy_from_slice(&2u16.to_le_bytes());
        h[6..8].copy_from_slice(&5u16.to_le_bytes());
        write32(&mut h, 0x10, flags);
        h
    };
    for (flags, il_only) in [(0x1u32, true), (0x0, false), (0x9, true)] {
        let file = Fixture::x64()
            .section(Section::text(vec![0xC3; 0x100]))
            .section(Section::rdata(header(flags)))
            .directory(14, RDATA_RVA, 72)
            .with_entry(TEXT_RVA)
            .build();
        assert_eq!(
            anomalies_of(&file),
            vec![Anomaly::ManagedImage {
                il_only: Some(il_only)
            }],
            "flags {flags:#x}"
        );
    }
    // The directory declared, the header unreadable (cb 8): named as such.
    let mut short = header(1);
    write32(&mut short, 0, 8);
    let file = Fixture::x64()
        .section(Section::text(vec![0xC3; 0x100]))
        .section(Section::rdata(short))
        .directory(14, RDATA_RVA, 72)
        .with_entry(TEXT_RVA)
        .build();
    assert_eq!(
        anomalies_of(&file),
        vec![Anomaly::ManagedImage { il_only: None }]
    );
}

#[test]
fn a_non_pe_is_refused_and_the_probe_answers_nothing_for_it() {
    assert!(read_pe_anomalies(b"MZ but nothing else").is_err());
    assert!(read_pe_anomalies_typed(&[]).is_err());
}

// ===========================================================================
// Order, both feature sets
// ===========================================================================

/// The one fixture that exercises every rank: image-level findings, three
/// sections each with several, and an overlap — its list must come out in
/// the documented order whether the per-section pass ran on one thread or
/// on rayon. The test binary is built with `--features parallel` (the
/// default) and with `--no-default-features`, and the same list is
/// required of both; nothing in the assertion depends on the feature.
#[test]
fn the_order_is_image_level_then_by_section_index_then_by_variant_under_either_feature_set() {
    let mut prng = SplitMix64(0xC0FFEE);
    let random = prng.bytes(0x2000, 256);
    let mut upx0 = Section::new(
        "UPX0",
        TEXT_RVA,
        IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        Vec::new(),
    );
    upx0.virtual_size = 0x1000;
    upx0.size_of_raw_data = Some(0);
    let vmp = Section::new(
        ".vmp0",
        TEXT_RVA + 0x1000,
        IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        random.clone(),
    );
    let inside = Section::new(
        ".data",
        TEXT_RVA + 0x1800,
        IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        vec![7; 0x10],
    );
    let file = Fixture::x64()
        .section(upx0)
        .section(vmp)
        .section(inside)
        .with_entry(0)
        .build();
    let found = anomalies_of(&file);
    let expected_codes = [
        "PE0025", // EntryPointZero (image-level)
        "PE0020", // UPX0: virtual much larger than raw
        "PE0021", // UPX0: W+X
        "PE0022", // UPX0: packer name
        "PE0021", // .vmp0: W+X
        "PE0022", // .vmp0: packer name
        "PE0023", // .vmp0: entropy
        "PE0004", // .data overlaps .vmp0
    ];
    assert_eq!(codes(&found), expected_codes, "{found:#?}");
    assert_eq!(
        found[7],
        Anomaly::SectionsOverlap {
            first: ".vmp0".into(),
            first_range: (TEXT_RVA + 0x1000, TEXT_RVA + 0x1000 + 0x2000),
            second: ".data".into(),
            second_range: (TEXT_RVA + 0x1800, TEXT_RVA + 0x1800 + 0x1000),
        }
    );
    // Deterministic across calls, too.
    for _ in 0..8 {
        assert_eq!(anomalies_of(&file), found);
    }
    eprintln!(
        "pe_anomalies order: 8 findings in the documented order with parallel = {}",
        cfg!(feature = "parallel")
    );
}

// ===========================================================================
// The 300 MiB image
// ===========================================================================

/// A file whose sections hold 300 MiB of raw data — three 100 MiB sections
/// of seeded random bytes — and whose `SizeOfImage` is 300 MiB plus the
/// headers: the entropy pass has to read every byte, and the D4 amendment
/// says it does so inside the bench's budget. The bench (`readers.rs`,
/// `anomalies/300 MiB`) carries the number; this test carries a ceiling
/// no honest implementation approaches (60 s) so that a scan that
/// materialised `SizeOfImage`, or ran quadratic in the sections, is red
/// and not merely slow.
#[test]
fn a_300_mib_image_is_scanned_in_one_pass_over_its_raw_bytes() {
    const SECTION: usize = 100 << 20;
    let mut prng = SplitMix64(0x300);
    let mut fixture = Fixture::x64().with_entry(TEXT_RVA);
    for index in 0..3u32 {
        let bytes = prng.bytes(SECTION, 256);
        let name: &'static str = ["big0", "big1", "big2"][index as usize];
        let characteristics = if index == 0 {
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ
        } else {
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ
        };
        fixture = fixture.section(Section::new(
            name,
            TEXT_RVA + index * (SECTION as u32),
            characteristics,
            bytes,
        ));
    }
    let size_of_image = (TEXT_RVA + 3 * SECTION as u32).next_multiple_of(SECTION_ALIGNMENT);
    let file = fixture.size_of_image(size_of_image).build();
    assert!(file.len() > 300 << 20);
    let started = Instant::now();
    let found = read_pe_anomalies(&file).expect("parses");
    let elapsed = started.elapsed();
    assert_eq!(found.len(), 3, "{found:#?}");
    for (index, anomaly) in found.iter().enumerate() {
        match anomaly {
            Anomaly::HighEntropy {
                section,
                entropy,
                bytes,
                ..
            } => {
                assert_eq!(section, &format!("big{index}"));
                assert_eq!(*bytes as usize, SECTION);
                assert!(*entropy > 7.99, "{entropy}");
            }
            other => panic!("{other:?}"),
        }
    }
    assert!(
        elapsed.as_secs() < 60,
        "anomalies() over 300 MiB took {elapsed:?}"
    );
    eprintln!(
        "pe_anomalies: 300 MiB of raw section bytes scanned in {elapsed:?} (parallel = {})",
        cfg!(feature = "parallel")
    );
}

// ===========================================================================
// The negative leg: real files
// ===========================================================================

/// `structure_census.rs::PE_SAMPLE`, the ten System32 images every PE
/// oracle compares on; `appverifUI.dll` may be absent.
const SYSTEM32_SAMPLE: &[&str] = &[
    "C:\\Windows\\System32\\wintrust.dll",
    "C:\\Windows\\System32\\netapi32.dll",
    "C:\\Windows\\System32\\dbghelp.dll",
    "C:\\Windows\\System32\\winhttp.dll",
    "C:\\Windows\\System32\\esent.dll",
    "C:\\Windows\\System32\\kernel32.dll",
    "C:\\Windows\\System32\\ntdll.dll",
    "C:\\Windows\\System32\\advapi32.dll",
    "C:\\Windows\\System32\\shlwapi.dll",
    "C:\\Windows\\System32\\appverifUI.dll",
];

#[test]
#[cfg(windows)]
fn every_system32_sample_reports_nothing() {
    let mut seen = 0usize;
    for path in SYSTEM32_SAMPLE {
        let file = match host_files::read(path) {
            Ok(file) => file,
            Err(failure) => {
                assert!(
                    path.ends_with("appverifUI.dll") && failure.is_absent(),
                    "a required sample cannot be read: {failure}"
                );
                eprintln!("pe_anomalies negative leg: {path} absent, skipped by name ({failure})");
                continue;
            }
        };
        let found = anomalies_of(&file);
        assert!(found.is_empty(), "{path}: {found:#?}");
        seen += 1;
    }
    assert!(seen >= 9, "only {seen} System32 samples were read");
    eprintln!("pe_anomalies negative leg: {seen} System32 samples, no anomaly on any");
}

/// What the scan found on the corpus, measured 2026-09-19 over the 216 PE
/// files of `F:\Games\AdenLand\system-aden.land` (`RDEX_PE_CORPUS`), as
/// `(file, [(code, section)])` — every other PE file in the corpus reports
/// nothing. Two specimens read as a listing:
///
/// * `Engine.dll` — `.ncg0`, the only executable section, declares
///   `VirtualSize 0x2df1b40` over `SizeOfRawData 0x83fc00`, **5.57** times
///   what the file holds, and its raw bytes measure **7.974** bits of
///   entropy: 8.6 MB of compressed or encrypted code the file unpacks into
///   48 MB of address space. `Core.dll` and `NWindow.dll` are the same
///   shape at 3.68 and 3.92. No published list names `.ncg`, so no family
///   is claimed.
/// * `clmods.dll` — `.text` (`VirtualSize 0x10090e`) and `.aaz0`
///   (`0x70911a`) have **no raw data at all**: executable address space
///   the file does not fill, and `.aaz2` — where the entry point is — is
///   7.913 bits of entropy over 12 MB. `e_lfanew` is `0x80` with no Rich
///   header and no slot for one (absence alone is not reported).
///
/// `aegisty.bin` is the third shape: every section writable and
/// executable, two of them named by spaces alone (reported as `""`), one
/// declared 802 times its raw data, `.v-lizer` — the name Detect It Easy's
/// section-name table attributes to Themida (fix round 1, L1) — and a Rich
/// header whose key does not verify (`PE0027`), rewritten by whatever
/// built it. `bb.dll` carries
/// `.winlice` (no raw data, W+X, the one name the table attributes — to
/// WinLicense) and `.boot`, its entry-point section, at 7.951.
///
/// The list is a floor: a file that starts reporting, or stops, is red by
/// name. `NPSWF32.dll`'s `.rdata` at 7.311 and `.data` at 7.575 are honest
/// compressed data in a Flash plug-in and stay listed as the reason a
/// finding is evidence.
const CORPUS_ANOMALIES: &[(&str, &[(&str, &str)])] = &[
    ("Core.dll", &[("PE0020", ".ncg0"), ("PE0023", ".ncg0")]),
    ("Engine.dll", &[("PE0020", ".ncg0"), ("PE0023", ".ncg0")]),
    (
        "L2.exe",
        &[
            ("PE0023", ".aaz0"),
            ("PE0023", ".aaz2"),
            ("PE0023", ".rsrc"),
        ],
    ),
    ("NPSWF32.dll", &[("PE0023", ".rdata"), ("PE0023", ".data")]),
    ("NWindow.dll", &[("PE0020", ".ncg0"), ("PE0023", ".ncg0")]),
    (
        "aegisty.bin",
        &[
            ("PE0027", ""),
            ("PE0020", ""),
            ("PE0021", ""),
            ("PE0023", ""),
            ("PE0021", ".v-lizer"),
            ("PE0022", ".v-lizer"),
            ("PE0020", ""),
            ("PE0021", ""),
            ("PE0021", "scanydka"),
            ("PE0023", "scanydka"),
            ("PE0021", "esxkdwhf"),
        ],
    ),
    (
        "bb.dll",
        &[
            ("PE0020", ""),
            ("PE0023", ""),
            ("PE0023", ""),
            ("PE0023", ""),
            ("PE0023", ""),
            ("PE0023", ""),
            ("PE0020", ".winlice"),
            ("PE0021", ".winlice"),
            ("PE0022", ".winlice"),
            ("PE0023", ".boot"),
        ],
    ),
    (
        "clmods.dll",
        &[
            ("PE0020", ".text"),
            ("PE0020", ".aaz0"),
            ("PE0023", ".aaz2"),
        ],
    ),
];

/// Every file under every directory `RDEX_PE_CORPUS` names, or empty.
fn corpus_files() -> Vec<PathBuf> {
    let Ok(value) = std::env::var("RDEX_PE_CORPUS") else {
        return Vec::new();
    };
    let mut paths = Vec::new();
    for directory in value.split(';').filter(|d| !d.trim().is_empty()) {
        let entries = std::fs::read_dir(directory.trim()).unwrap_or_else(|error| {
            panic!("RDEX_PE_CORPUS names `{directory}`, which cannot be read: {error}")
        });
        let mut here: Vec<PathBuf> = entries
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| path.is_file())
            .collect();
        here.sort();
        paths.extend(here);
    }
    paths
}

#[test]
fn every_corpus_file_reports_exactly_what_was_measured() {
    let files = corpus_files();
    if files.is_empty() {
        eprintln!("pe_anomalies corpus leg: RDEX_PE_CORPUS unset, skipped by name");
        return;
    }
    let mut pe_files = 0usize;
    let mut clean = 0usize;
    let mut listing = Vec::new();
    let mut unexpected = Vec::new();
    let mut seen_expected = std::collections::BTreeSet::new();
    let mut unread = host_files::HostFiles::new();
    for path in &files {
        let Some(file) = unread.read(path) else {
            continue;
        };
        if PeInspect::from_bytes(&file).is_err() {
            continue;
        }
        pe_files += 1;
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        let found = anomalies_of(&file);
        let expected = CORPUS_ANOMALIES
            .iter()
            .find(|(f, _)| *f == name)
            .map(|(_, list)| *list)
            .unwrap_or(&[]);
        let got: Vec<(&str, &str)> = found
            .iter()
            .map(|a| (a.code(), a.section().unwrap_or("")))
            .collect();
        if got.is_empty() {
            clean += 1;
        } else {
            listing.push(format!(
                "{name}:\n    {}",
                found
                    .iter()
                    .map(|a| format!("{} {a}", a.code()))
                    .collect::<Vec<_>>()
                    .join("\n    ")
            ));
        }
        if got != expected {
            unexpected.push(format!("{name}: expected {expected:?}, got {got:?}"));
        }
        if !expected.is_empty() {
            seen_expected.insert(name);
        }
    }
    eprintln!(
        "pe_anomalies corpus leg: {pe_files} PE files ({}), {clean} with no anomaly, {} with findings:\n  {}",
        unread.summary(),
        listing.len(),
        listing.join("\n  ")
    );
    assert!(unexpected.is_empty(), "{}", unexpected.join("\n"));
    for (name, _) in CORPUS_ANOMALIES {
        assert!(
            seen_expected.contains(*name),
            "{name} is listed in CORPUS_ANOMALIES and was not seen in the corpus; {}",
            unread.report()
        );
    }
    assert!(pe_files >= 200, "only {pe_files} PE files in the corpus");
}

// ===========================================================================
// Strings and resources (item 16)
// ===========================================================================

/// One `RT_STRING` block laid out from the format: sixteen `u16` lengths,
/// each followed by its UTF-16 units, no terminator.
fn string_block(strings: &[&str; 16]) -> Vec<u8> {
    let mut out = Vec::new();
    for text in strings {
        let units: Vec<u16> = text.encode_utf16().collect();
        out.extend_from_slice(&(units.len() as u16).to_le_bytes());
        for unit in units {
            out.extend_from_slice(&unit.to_le_bytes());
        }
    }
    out
}

const BLOCK_3: [&str; 16] = [
    "",
    "thirty-three",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "forty-seven",
];
const BLOCK_1: [&str; 16] = [
    "zero", "one", "", "", "", "", "", "", "", "", "", "", "", "", "", "fifteen",
];

#[test]
fn a_string_block_decodes_to_ids_of_block_minus_one_times_sixteen_plus_slot() {
    let decoded = decode_string_block(3, &string_block(&BLOCK_3)).unwrap();
    assert_eq!(
        decoded,
        vec![
            (33, "thirty-three".to_string()),
            (47, "forty-seven".to_string())
        ]
    );
    let decoded = decode_string_block(1, &string_block(&BLOCK_1)).unwrap();
    assert_eq!(
        decoded,
        vec![
            (0, "zero".to_string()),
            (1, "one".to_string()),
            (15, "fifteen".to_string())
        ]
    );
    // The last block: ids 65520..65535.
    let mut last = [""; 16];
    last[15] = "top";
    assert_eq!(
        decode_string_block(4096, &string_block(&last)).unwrap(),
        vec![(65535, "top".to_string())]
    );
    assert_eq!(STRINGS_PER_BLOCK, 16);
}

#[test]
fn a_string_block_s_refusals_are_named() {
    let block = string_block(&BLOCK_3);
    // Truncated inside the second string's units.
    let cut = &block[..2 + 2 + 6];
    assert_eq!(
        decode_string_block(3, cut).unwrap_err(),
        PeResourceDataError::StringBlockTruncated {
            block: 3,
            slot: 1,
            size: cut.len() as u32
        }
    );
    // Fifteen strings only.
    let fifteen = &block[..block.len() - 2 - 2 * "forty-seven".len()];
    assert_eq!(
        decode_string_block(3, fifteen).unwrap_err(),
        PeResourceDataError::StringBlockTruncated {
            block: 3,
            slot: 15,
            size: fifteen.len() as u32
        }
    );
    // Zero padding after the sixteenth is fine; a non-zero byte is not.
    let mut padded = block.clone();
    padded.extend_from_slice(&[0, 0, 0, 0]);
    assert_eq!(decode_string_block(3, &padded).unwrap().len(), 2);
    padded.push(1);
    assert_eq!(
        decode_string_block(3, &padded).unwrap_err(),
        PeResourceDataError::StringBlockTrailingBytes {
            block: 3,
            trailing: 5
        }
    );
    // Block 0 and block 4097 name no id.
    assert_eq!(
        decode_string_block(0, &block).unwrap_err(),
        PeResourceDataError::StringBlockOutOfRange { block: 0 }
    );
    assert_eq!(
        decode_string_block(4097, &block).unwrap_err(),
        PeResourceDataError::StringBlockOutOfRange { block: 4097 }
    );
    // Above the format's own maximum.
    let huge = vec![0u8; rdex::limits::MAX_STRING_TABLE_BLOCK_SIZE as usize + 1];
    assert_eq!(
        decode_string_block(3, &huge).unwrap_err(),
        PeResourceDataError::StringBlockTooLarge {
            block: 3,
            size: huge.len() as u32,
            cap: rdex::limits::MAX_STRING_TABLE_BLOCK_SIZE
        }
    );
    // Exactly the maximum, all sixteen at 65,535 units: decodes.
    let mut max = Vec::new();
    for _ in 0..16 {
        max.extend_from_slice(&65535u16.to_le_bytes());
        for _ in 0..65535 {
            max.extend_from_slice(&(b'a' as u16).to_le_bytes());
        }
    }
    assert_eq!(max.len() as u32, rdex::limits::MAX_STRING_TABLE_BLOCK_SIZE);
    let decoded = decode_string_block(1, &max).unwrap();
    assert_eq!(decoded.len(), 16);
    assert_eq!(decoded[0].1.len(), 65535);
}

/// A fixture with two string blocks in two languages each, an `RT_RCDATA`
/// leaf carrying a PE and the three archive magics, and an `RT_BITMAP`.
fn strings_and_payloads() -> (Vec<u8>, Vec<u8>) {
    let block1_en = string_block(&BLOCK_1);
    let mut de = BLOCK_1;
    de[0] = "null";
    let block1_de = string_block(&de);
    let block3 = string_block(&BLOCK_3);
    // The payload: a whole PE (the plain fixture), then the archive magics
    // with filler between them, then an `MZ` with no `PE\0\0` at its
    // e_lfanew (a false positive the scan must not report).
    let inner = plain().build();
    let mut payload = vec![0xEEu8; 0x40];
    payload.extend_from_slice(&inner);
    payload.extend_from_slice(&[0x11; 0x20]);
    payload.extend_from_slice(b"PK\x03\x04zip-local-header");
    payload.extend_from_slice(&[0x22; 0x20]);
    payload.extend_from_slice(b"7z\xBC\xAF\x27\x1C");
    payload.extend_from_slice(&[0x33; 0x20]);
    payload.extend_from_slice(b"Rar!\x1A\x07\x01\x00");
    payload.extend_from_slice(&[0x44; 0x20]);
    let mut decoy = vec![0u8; 0x40];
    decoy[0] = b'M';
    decoy[1] = b'Z';
    write32(&mut decoy, 0x3c, 0x3c);
    payload.extend_from_slice(&decoy);
    let bitmap = vec![0x42u8, 0x4D, 0, 0, 0, 0, 0, 0];
    let resources = [
        Resource::new(ResName::Id(RT_STRING), ResName::Id(1), 0x0409, &block1_en),
        Resource::new(ResName::Id(RT_STRING), ResName::Id(1), 0x0407, &block1_de),
        Resource::new(ResName::Id(RT_STRING), ResName::Id(3), 0x0409, &block3),
        Resource::new(ResName::Id(RT_RCDATA), ResName::Id(101), 0x0409, &payload),
        Resource::new(
            ResName::Id(RT_RCDATA),
            ResName::Name("PAYLOAD"),
            0,
            &payload,
        ),
        Resource::new(ResName::Id(RT_BITMAP), ResName::Id(7), 0x0409, &bitmap),
    ];
    let blob = build_resource_blob(RSRC_RVA, &resources);
    let file = Fixture::x64()
        .section(Section::text(vec![0xC3; 0x100]))
        .resources(&blob)
        .with_entry(TEXT_RVA)
        .build();
    (file, payload)
}

#[test]
fn the_string_table_is_what_load_string_would_return_on_the_emulated_thread() {
    let (file, _) = strings_and_payloads();
    let image = PeImage::load(&file).unwrap();
    let resources = read_pe_resources(&image).unwrap();
    // The emulated thread is en-US: block 1's en-US leaf, block 3.
    let table = string_table(&resources, &image).unwrap();
    assert_eq!(
        table,
        vec![
            (0, "zero".to_string()),
            (1, "one".to_string()),
            (15, "fifteen".to_string()),
            (33, "thirty-three".to_string()),
            (47, "forty-seven".to_string()),
        ]
    );
    // A German thread gets block 1's de-DE leaf.
    let german = string_table_with(
        &resources,
        &image,
        ResourceLanguages {
            thread: 0x0407,
            user: 0x0407,
        },
    )
    .unwrap();
    assert_eq!(german[0], (0, "null".to_string()));
    assert_eq!(german[1..], table[1..]);
    // Every block in every language.
    let all = string_tables(&resources, &image).unwrap();
    let mut keys: Vec<(u16, u16, usize)> = all
        .iter()
        .map(|t| (t.block, t.language, t.strings.len()))
        .collect();
    keys.sort_unstable();
    assert_eq!(keys, vec![(1, 0x0407, 3), (1, 0x0409, 3), (3, 0x0409, 2)]);
}

#[test]
fn a_string_block_named_by_a_string_is_skipped_with_a_note_and_the_numbered_blocks_are_the_result()
{
    let resources = [
        Resource::new(
            ResName::Id(RT_STRING),
            ResName::Name("NAMED"),
            0x0409,
            &string_block(&BLOCK_1),
        ),
        Resource::new(
            ResName::Id(RT_STRING),
            ResName::Id(3),
            0x0409,
            &string_block(&BLOCK_3),
        ),
    ];
    let blob = build_resource_blob(RSRC_RVA, &resources);
    let file = Fixture::x64()
        .section(Section::text(vec![0xC3; 0x100]))
        .resources(&blob)
        .with_entry(TEXT_RVA)
        .build();
    let image = PeImage::load(&file).unwrap();
    let resources = read_pe_resources(&image).unwrap();
    // Windows never reads a string-named RT_STRING leaf (no LoadString id
    // reaches it), so neither does the reader: block 3 is the result and
    // the named leaf is a PE0029 note (fix round 1, L8).
    let (tables, diagnostics) = string_tables_with_diagnostics(&resources, &image).unwrap();
    assert_eq!(tables.len(), 1);
    assert_eq!(tables[0].block, 3);
    assert_eq!(diagnostics.len(), 1);
    let note = diagnostics.iter().next().unwrap();
    assert_eq!(note.code, "PE0029");
    assert_eq!(note.severity, Severity::Note);
    assert!(note.message.contains("\"NAMED\""), "{note}");
    assert!(note.message.contains("0x0409"), "{note}");
    let (table, diagnostics) =
        string_table_with_diagnostics(&resources, &image, EMULATED_RESOURCE_LANGUAGES).unwrap();
    assert_eq!(table.len(), 2);
    assert_eq!(table[0].0, 33);
    assert_eq!(diagnostics.by_code("PE0029").len(), 1);
    // The plain doors give the same result without the note.
    assert_eq!(string_table(&resources, &image).unwrap(), table);
    assert_eq!(string_tables(&resources, &image).unwrap(), tables);
}

/// Fix round 1, H1: the embedded-image scan stops allocating at
/// `MAX_EMBEDDED_IMAGES + 1` findings, so a leaf that is one magic
/// repeated costs the cap plus one, never the total — and the refusal's
/// `found` is that budget, which is what pins it: an unbounded scan on
/// this leaf would report `cap + 2`.
#[test]
fn a_leaf_of_repeated_magics_is_refused_at_the_cap_plus_one_and_the_scan_stops_there() {
    let cap = rdex::limits::MAX_EMBEDDED_IMAGES;
    let payload: Vec<u8> = b"PK\x03\x04"
        .iter()
        .copied()
        .cycle()
        .take(4 * (cap + 2))
        .collect();
    let resources = [Resource::new(
        ResName::Id(RT_RCDATA),
        ResName::Id(1),
        0x0409,
        &payload,
    )];
    let blob = build_resource_blob(RSRC_RVA, &resources);
    let file = Fixture::x64()
        .section(Section::text(vec![0xC3; 0x100]))
        .resources(&blob)
        .size_of_image(0x10000)
        .with_entry(TEXT_RVA)
        .build();
    let image = PeImage::load(&file).unwrap();
    let error = embedded_images(&image).unwrap_err();
    assert_eq!(
        error,
        PeResourceDataError::TooManyEmbeddedImages {
            found: cap + 1,
            cap
        },
        "{error}"
    );
    assert!(error.to_string().contains("stopped at 4097"), "{error}");
    // Exactly the cap is a result, not a refusal.
    let payload: Vec<u8> = b"PK\x03\x04"
        .iter()
        .copied()
        .cycle()
        .take(4 * cap)
        .collect();
    let resources = [Resource::new(
        ResName::Id(RT_RCDATA),
        ResName::Id(1),
        0x0409,
        &payload,
    )];
    let blob = build_resource_blob(RSRC_RVA, &resources);
    let file = Fixture::x64()
        .section(Section::text(vec![0xC3; 0x100]))
        .resources(&blob)
        .size_of_image(0x10000)
        .with_entry(TEXT_RVA)
        .build();
    let image = PeImage::load(&file).unwrap();
    assert_eq!(embedded_images(&image).unwrap().len(), cap);
}

#[test]
fn resources_are_enumerated_by_kind_with_their_sizes() {
    let (file, payload) = strings_and_payloads();
    let image = PeImage::load(&file).unwrap();
    let resources = read_pe_resources(&image).unwrap();
    let rcdata = resource_entries_of_kind(&resources, &ResourceId::Id(RT_RCDATA));
    assert_eq!(rcdata.len(), 2);
    for leaf in &rcdata {
        assert_eq!(leaf.size as usize, payload.len());
    }
    let names: Vec<&ResourceId> = rcdata.iter().map(|r| &r.name).collect();
    assert!(names.contains(&&ResourceId::Id(101)));
    assert!(names.contains(&&ResourceId::Name("PAYLOAD".into())));
    let bitmaps = resource_entries_of_kind(&resources, &ResourceId::Id(RT_BITMAP));
    assert_eq!(bitmaps.len(), 1);
    assert_eq!(bitmaps[0].size, 8);
    assert_eq!(bitmaps[0].name, ResourceId::Id(7));
    assert_eq!(
        resource_entries_of_kind(&resources, &ResourceId::Id(RT_STRING)).len(),
        3
    );
    assert!(resource_entries_of_kind(&resources, &ResourceId::Id(16)).is_empty());
}

#[test]
fn a_pe_and_the_three_archive_magics_inside_rcdata_are_found_by_header_bytes_and_a_bare_mz_is_not()
{
    let (file, payload) = strings_and_payloads();
    let image = PeImage::load(&file).unwrap();
    let found = embedded_images(&image).unwrap();
    let resources = read_pe_resources(&image).unwrap();
    // Both RCDATA leaves carry the same bytes, at different RVAs (the
    // builder places each resource's data once per resource).
    let rcdata = resource_entries_of_kind(&resources, &ResourceId::Id(RT_RCDATA));
    let mut expected = Vec::new();
    for leaf in rcdata {
        let at = |magic: &[u8]| {
            payload
                .windows(magic.len())
                .position(|w| w == magic)
                .unwrap() as u32
        };
        for (kind, magic) in [
            (EmbeddedKind::Pe, &b"MZ"[..]),
            (EmbeddedKind::Zip, b"PK\x03\x04"),
            (EmbeddedKind::SevenZip, b"7z\xBC\xAF\x27\x1C"),
            (EmbeddedKind::Rar, b"Rar!\x1A\x07"),
        ] {
            let offset = at(magic);
            expected.push((kind, leaf.data_rva + offset, leaf.size - offset, offset));
        }
    }
    expected.sort_by_key(|e| (e.1, e.0));
    let got: Vec<(EmbeddedKind, u32, u32, u32)> = found
        .iter()
        .map(|e| (e.kind, e.rva, e.len, e.offset_in_resource))
        .collect();
    assert_eq!(got, expected, "{found:#?}");
    assert_eq!(
        found.len(),
        8,
        "the decoy MZ (no PE signature) is not counted"
    );
    assert_eq!(found[0].kind, EmbeddedKind::Pe);
    assert_eq!(found[0].offset_in_resource, 0x40);
    assert_eq!(found[0].resource_kind, ResourceId::Id(RT_RCDATA));
    // The inner PE is a whole PE: it parses.
    let inner = &image
        .image()
        .get(found[0].rva as usize..(found[0].rva + found[0].len) as usize)
        .unwrap()[..];
    assert!(PeInspect::from_bytes(inner).is_ok());
    for kind in [
        EmbeddedKind::Pe,
        EmbeddedKind::Zip,
        EmbeddedKind::SevenZip,
        EmbeddedKind::Rar,
    ] {
        assert!(!kind.magic().is_empty());
    }
}

#[test]
fn an_image_with_no_resources_has_no_embedded_images() {
    let file = plain().build();
    let image = PeImage::load(&file).unwrap();
    assert_eq!(embedded_images(&image).unwrap(), Vec::new());
}

/// The System32 samples carry **no** `RT_STRING` of their own — since
/// Windows 10 19H1 an inbox DLL's localisable resources live in its
/// `<lang>\<name>.mui` companion (measured 2026-09-19: ten samples, zero
/// string blocks between them) — so the string tables decoded here are
/// the companions', every language directory that has one; the host
/// oracle holds them to `LoadStringW`. The samples themselves are read
/// for the other half: no embedded image in any.
#[test]
#[cfg(windows)]
fn every_system32_sample_s_mui_string_tables_decode_and_no_sample_carries_an_embedded_image() {
    let mut blocks = 0usize;
    let mut strings = 0usize;
    let mut companions = 0usize;
    let mut own_blocks = 0usize;
    let mut modules = 0usize;
    // Absent files (appverifUI.dll, a language not installed) are expected;
    // every other failure is kept and shown.
    let mut unread = host_files::HostFiles::new();
    for path in SYSTEM32_SAMPLE {
        let file = match host_files::read(path) {
            Ok(file) => file,
            Err(failure) if failure.is_absent() => continue,
            Err(failure) => {
                unread.leave_out(failure);
                continue;
            }
        };
        let image = PeImage::load(&file).unwrap();
        let resources = read_pe_resources(&image).unwrap();
        own_blocks += string_tables(&resources, &image).unwrap().len();
        let embedded = embedded_images(&image).unwrap();
        assert!(embedded.is_empty(), "{path}: {embedded:#?}");
        modules += 1;
        let name = std::path::Path::new(path)
            .file_name()
            .unwrap()
            .to_string_lossy();
        for language in ["en-US", "ru-RU", "de-DE"] {
            let mui = format!("C:\\Windows\\System32\\{language}\\{name}.mui");
            let file = match host_files::read(&mui) {
                Ok(file) => file,
                Err(failure) if failure.is_absent() => continue,
                Err(failure) => {
                    unread.leave_out(failure);
                    continue;
                }
            };
            let image = PeImage::load(&file).unwrap_or_else(|e| panic!("{mui}: {e:#}"));
            let resources = read_pe_resources(&image).unwrap();
            let tables =
                string_tables(&resources, &image).unwrap_or_else(|error| panic!("{mui}: {error}"));
            blocks += tables.len();
            strings += tables.iter().map(|t| t.strings.len()).sum::<usize>();
            let table = string_table(&resources, &image).unwrap();
            let mut ids: Vec<u16> = table.iter().map(|(id, _)| *id).collect();
            ids.dedup();
            assert_eq!(ids.len(), table.len(), "{mui}: an id listed twice");
            companions += 1;
        }
    }
    if modules == 0 {
        eprintln!(
            "pe_anomalies strings: no System32 sample readable, skipped by name; {}",
            unread.report()
        );
        return;
    }
    assert_eq!(
        own_blocks, 0,
        "a System32 sample now carries its own RT_STRING; the MUI note above is stale"
    );
    // Then every `.mui` of the English resource directory: the decoder
    // must refuse none of them (full result or named refusal, on real
    // files), and the count is the floor.
    let mut english = 0usize;
    let mut english_blocks = 0usize;
    let mut english_strings = 0usize;
    let mut with_embedded = Vec::new();
    if let Ok(entries) = std::fs::read_dir("C:\\Windows\\System32\\en-US") {
        let mut paths: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("mui")))
            .collect();
        paths.sort();
        for path in paths {
            let Some(file) = unread.read(&path) else {
                continue;
            };
            let Ok(image) = PeImage::load(&file) else {
                continue;
            };
            let resources =
                read_pe_resources(&image).unwrap_or_else(|e| panic!("{}: {e:#}", path.display()));
            let tables = string_tables(&resources, &image)
                .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
            english_blocks += tables.len();
            english_strings += tables.iter().map(|t| t.strings.len()).sum::<usize>();
            let embedded = embedded_images(&image).unwrap();
            if !embedded.is_empty() {
                with_embedded.push(format!("{}: {embedded:?}", path.display()));
            }
            english += 1;
        }
    }
    eprintln!(
        "pe_anomalies strings: {modules} System32 samples with no RT_STRING of their own and no embedded image; {companions} MUI companions of theirs ({blocks} RT_STRING blocks, {strings} non-empty strings); {english} en-US .mui files decoded ({english_blocks} blocks, {english_strings} strings), {} with an embedded image ({}):\n  {}",
        with_embedded.len(),
        unread.summary(),
        with_embedded.join("\n  ")
    );
    assert!(
        companions >= 2,
        "only {companions} MUI companions found for {modules} samples; {}",
        unread.report()
    );
    assert!(
        english_blocks >= 4000,
        "only {english_blocks} string blocks across {english} en-US .mui files; {}",
        unread.report()
    );
}
