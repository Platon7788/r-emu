//! Task R40 (VectRE request R40): the languages a resource tree uses and
//! the `Translation` pairs of its `VS_VERSIONINFO`, on synthetic images
//! whose every byte is known before the reader sees it — and every refusal
//! the two make, each reached by a malformed shape and named by its code.
//!
//! What real images say is compared with the host's own
//! `EnumResourceLanguagesExW` and `VerQueryValueW` in
//! `pe_resource_facts_host_oracle.rs`; what a linker never emits — a loop,
//! an entry past the directory, a `wLength` that lies — is built here.

mod pe_fixture;

use pe_fixture::*;
use rdex::diagnostics::{REGISTRY, Severity};
use rdex::pe_resources::{
    LANG_ENGLISH_US, LanguageCount, PeResourceError, RT_STRING, RT_VERSION, ResourceCeiling,
    ResourceFacts, Translations, TypeCount, VersionInfoState, read_pe_resources,
    read_pe_resources_typed, resource_facts, resource_facts_from,
};
use rdex::{PeImage, ResourceId};

const LANG_RUSSIAN: u16 = 0x0419;
const LANG_GERMAN: u16 = 0x0407;

fn code() -> Vec<u8> {
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    code.finish()
}

fn image_with(blob: &ResourceBlob) -> Vec<u8> {
    Fixture::x64()
        .section(Section::text(code()))
        .resources(blob)
        .build()
}

fn facts_of(resources: &[Resource]) -> Result<ResourceFacts, PeResourceError> {
    let blob = build_resource_blob(RSRC_RVA, resources);
    resource_facts(&PeImage::load(&image_with(&blob)).unwrap())
}

// ── VS_VERSIONINFO, built ──────────────────────────────────────────────────

fn pad4(bytes: &mut Vec<u8>) {
    while !bytes.len().is_multiple_of(4) {
        bytes.push(0);
    }
}

/// One version block: `wLength`, `wValueLength`, `wType`, the key
/// NUL-terminated, padding, the value, padding, the children — the layout
/// `VerQueryValueW` reads, every offset 4-aligned from the block's start.
fn block(key: &str, kind: u16, value: &[u8], value_length: u16, children: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![0u8; 6];
    for unit in key.encode_utf16().chain([0]) {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    pad4(&mut out);
    out.extend_from_slice(value);
    for child in children {
        pad4(&mut out);
        out.extend_from_slice(child);
    }
    let length = out.len() as u16;
    out[0..2].copy_from_slice(&length.to_le_bytes());
    out[2..4].copy_from_slice(&value_length.to_le_bytes());
    out[4..6].copy_from_slice(&kind.to_le_bytes());
    out
}

fn pairs(pairs: &[(u16, u16)]) -> Vec<u8> {
    pairs
        .iter()
        .flat_map(|(language, page)| {
            let mut pair = language.to_le_bytes().to_vec();
            pair.extend_from_slice(&page.to_le_bytes());
            pair
        })
        .collect()
}

fn translation(value: &[u8]) -> Vec<u8> {
    block("Translation", 0, value, value.len() as u16, &[])
}

fn var_file_info(vars: &[Vec<u8>]) -> Vec<u8> {
    block("VarFileInfo", 1, &[], 0, vars)
}

fn string_file_info() -> Vec<u8> {
    let company = block("CompanyName", 1, &utf16z("Synthetic"), 10, &[]);
    let table = block("040904b0", 1, &[], 0, &[company]);
    block("StringFileInfo", 1, &[], 0, &[table])
}

fn utf16z(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}

fn fixed_file_info() -> Vec<u8> {
    let mut fixed = vec![0u8; 52];
    fixed[0..4].copy_from_slice(&0xFEEF_04BDu32.to_le_bytes());
    fixed[4..8].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    fixed
}

fn version_info(children: &[Vec<u8>]) -> Vec<u8> {
    block("VS_VERSION_INFO", 0, &fixed_file_info(), 52, children)
}

fn version_leaf(language: u16, data: &[u8]) -> Resource {
    Resource::new(ResName::Id(RT_VERSION), ResName::Id(1), language, data)
}

fn translations_of(facts: &ResourceFacts) -> &Translations {
    match &facts.version {
        VersionInfoState::Read(info) => &info.translations,
        other => panic!("the version block was not read: {other:?}"),
    }
}

fn listed(facts: &ResourceFacts) -> Vec<(u16, u16)> {
    match translations_of(facts) {
        Translations::Listed { pairs, .. } => {
            pairs.iter().map(|p| (p.language, p.code_page)).collect()
        }
        other => panic!("no Translation listed: {other:?}"),
    }
}

fn refused_version(facts: &ResourceFacts) -> &PeResourceError {
    match &facts.version {
        VersionInfoState::Refused(error) => error,
        other => panic!("the version block was not refused: {other:?}"),
    }
}

// ── The answers ───────────────────────────────────────────────────────────

#[test]
fn languages_are_counted_per_language_and_per_type_and_every_translation_is_listed() {
    let version = version_info(&[
        string_file_info(),
        var_file_info(&[translation(&pairs(&[
            (LANG_ENGLISH_US, 1200),
            (LANG_RUSSIAN, 1251),
        ]))]),
    ]);
    let resources = vec![
        Resource::new(
            ResName::Id(RT_STRING),
            ResName::Id(1),
            LANG_ENGLISH_US,
            b"a",
        ),
        Resource::new(
            ResName::Id(RT_STRING),
            ResName::Id(2),
            LANG_ENGLISH_US,
            b"b",
        ),
        Resource::new(ResName::Id(RT_STRING), ResName::Id(1), LANG_RUSSIAN, b"c"),
        // The neutral language is a language like any other.
        version_leaf(0, &version),
        Resource::new(
            ResName::Name("CUSTOM"),
            ResName::Id(1),
            LANG_ENGLISH_US,
            b"d",
        ),
    ];
    let facts = facts_of(&resources).unwrap();
    assert_eq!(facts.leaves, 5);
    let count = |kind: ResourceId, leaves: u32| (kind, leaves);
    type Counted = (u16, u32, Vec<(ResourceId, u32)>);
    let got: Vec<Counted> = facts
        .languages
        .iter()
        .map(
            |LanguageCount {
                 language,
                 leaves,
                 types,
                 ..
             }| {
                (
                    *language,
                    *leaves,
                    types
                        .iter()
                        .map(|TypeCount { kind, leaves, .. }| (kind.clone(), *leaves))
                        .collect(),
                )
            },
        )
        .collect();
    assert_eq!(
        got,
        vec![
            (0x0000, 1, vec![count(ResourceId::Id(RT_VERSION), 1)]),
            (
                LANG_ENGLISH_US,
                3,
                vec![
                    count(ResourceId::Id(RT_STRING), 2),
                    count(ResourceId::Name("CUSTOM".into()), 1),
                ]
            ),
            (LANG_RUSSIAN, 1, vec![count(ResourceId::Id(RT_STRING), 1)]),
        ]
    );
    // Two Translations, in the block's order; the neutral leaf that holds
    // them is no language either names.
    assert_eq!(
        listed(&facts),
        vec![(LANG_ENGLISH_US, 1200), (LANG_RUSSIAN, 1251)]
    );
    let VersionInfoState::Read(info) = &facts.version else {
        unreachable!()
    };
    assert_eq!(info.language, 0);
    assert_eq!(info.size, version.len() as u32);
}

#[test]
fn an_image_without_a_resource_directory_has_no_languages_and_no_version() {
    let image = PeImage::load(&Fixture::x64().section(Section::text(code())).build()).unwrap();
    let facts = resource_facts(&image).unwrap();
    assert_eq!(facts.leaves, 0);
    assert!(facts.languages.is_empty());
    assert_eq!(facts.version, VersionInfoState::Absent);
}

#[test]
fn languages_with_no_version_resource_are_an_answer_and_absent_is_not_refused() {
    let facts = facts_of(&[Resource::new(
        ResName::Id(RT_STRING),
        ResName::Id(1),
        LANG_GERMAN,
        b"strings",
    )])
    .unwrap();
    assert_eq!(facts.languages.len(), 1);
    assert_eq!(facts.languages[0].language, LANG_GERMAN);
    assert_eq!(facts.version, VersionInfoState::Absent);
    // An RT_VERSION leaf not named 1 is not the one GetFileVersionInfoW
    // asks for: still absent.
    let facts = facts_of(&[Resource::new(
        ResName::Id(RT_VERSION),
        ResName::Id(2),
        LANG_GERMAN,
        &version_info(&[]),
    )])
    .unwrap();
    assert_eq!(facts.version, VersionInfoState::Absent);
}

#[test]
fn no_var_file_info_and_no_translation_are_answers_told_apart() {
    let facts = facts_of(&[version_leaf(
        LANG_ENGLISH_US,
        &version_info(&[string_file_info()]),
    )])
    .unwrap();
    assert_eq!(translations_of(&facts), &Translations::NoVarFileInfo);

    let other_var = block("NotTranslation", 0, &pairs(&[(1, 2)]), 4, &[]);
    let facts = facts_of(&[version_leaf(
        LANG_ENGLISH_US,
        &version_info(&[var_file_info(&[other_var])]),
    )])
    .unwrap();
    assert_eq!(translations_of(&facts), &Translations::NoTranslation);

    // A zero-length Translation: there, and empty.
    let facts = facts_of(&[version_leaf(
        LANG_ENGLISH_US,
        &version_info(&[var_file_info(&[translation(&[])])]),
    )])
    .unwrap();
    assert_eq!(listed(&facts), Vec::new());
}

#[test]
fn a_translation_may_name_a_language_the_tree_does_not_use() {
    let facts = facts_of(&[version_leaf(
        LANG_ENGLISH_US,
        &version_info(&[var_file_info(&[translation(&pairs(&[(
            LANG_GERMAN,
            1252,
        )]))])]),
    )])
    .unwrap();
    assert_eq!(listed(&facts), vec![(LANG_GERMAN, 1252)]);
    assert_eq!(facts.languages.len(), 1);
    assert_eq!(facts.languages[0].language, LANG_ENGLISH_US);
}

// ── The refusals, each reached ────────────────────────────────────────────

/// The registry line of `code` says `Refused`, and the error writes it so.
fn assert_refused(error: &PeResourceError, code: &str) {
    assert_eq!(error.code(), code, "{error}");
    let refusal = error.to_refusal();
    assert_eq!(refusal.severity, Severity::Refused);
    assert_eq!(refusal.code, code);
    let entry = REGISTRY
        .iter()
        .find(|entry| entry.code == code)
        .unwrap_or_else(|| panic!("{code} is not in the registry"));
    assert_eq!(entry.severities, &[Severity::Refused]);
}

/// A resource directory in a plain buffer at RVA [`RAW_RVA`], read through
/// the byte seam.
const RAW_RVA: u32 = 0x1000;

fn facts_of_raw(bytes: &[u8]) -> Result<ResourceFacts, PeResourceError> {
    resource_facts_from(RAW_RVA, bytes.len() as u32, &mut |rva, buffer| {
        let at = (rva - RAW_RVA) as usize;
        let end = at + buffer.len();
        anyhow::ensure!(end <= bytes.len(), "past the buffer");
        buffer.copy_from_slice(&bytes[at..end]);
        Ok(())
    })
}

fn put32(bytes: &mut Vec<u8>, at: usize, value: u32) {
    if bytes.len() < at + 4 {
        bytes.resize(at + 4, 0);
    }
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

/// A directory header at `at` declaring `named` named and `ids` id entries.
fn directory(bytes: &mut Vec<u8>, at: usize, named: u16, ids: u16) {
    if bytes.len() < at + 16 {
        bytes.resize(at + 16, 0);
    }
    bytes[at + 12..at + 14].copy_from_slice(&named.to_le_bytes());
    bytes[at + 14..at + 16].copy_from_slice(&ids.to_le_bytes());
}

fn entry(bytes: &mut Vec<u8>, at: usize, name: u32, target: u32) {
    put32(bytes, at, name);
    put32(bytes, at + 4, target);
}

const HIGH: u32 = 0x8000_0000;

/// root(0) -> type 16 at 0x18 -> name 1 at 0x30 -> one language entry at
/// 0x48, whose target and name are the caller's; a data entry at 0x60.
fn three_levels(language_name: u32, language_target: u32) -> Vec<u8> {
    let mut bytes = Vec::new();
    directory(&mut bytes, 0x00, 0, 1);
    entry(&mut bytes, 0x10, 16, HIGH | 0x18);
    directory(&mut bytes, 0x18, 0, 1);
    entry(&mut bytes, 0x28, 1, HIGH | 0x30);
    directory(&mut bytes, 0x30, 0, 1);
    entry(&mut bytes, 0x40, language_name, language_target);
    // A data entry at 0x60 naming eight bytes at 0x70, and a directory of no
    // entries at 0x80 for the fourth level.
    put32(&mut bytes, 0x60, RAW_RVA + 0x70);
    put32(&mut bytes, 0x64, 8);
    directory(&mut bytes, 0x80, 0, 0);
    bytes
}

#[test]
fn the_raw_three_levels_read_through_the_seam() {
    let facts = facts_of_raw(&three_levels(LANG_ENGLISH_US.into(), 0x60)).unwrap();
    assert_eq!(facts.leaves, 1);
    assert_eq!(facts.languages[0].language, LANG_ENGLISH_US);
    // Eight zero bytes are no VS_VERSIONINFO — a root declaring wLength 0,
    // shorter than its own header: refused, and the language stays.
    assert_refused(refused_version(&facts), "PE0301");
}

#[test]
fn pe0290_a_directory_past_the_address_space_is_refused() {
    let error =
        resource_facts_from(0xFFFF_F000, 0x2000, &mut |_, _| Ok(())).expect_err("past 4 GiB");
    assert!(matches!(
        error,
        PeResourceError::DirectoryOutsideImage {
            image_len: None,
            ..
        }
    ));
    assert_refused(&error, "PE0290");
}

#[test]
fn pe0291_an_entry_pointing_outside_the_section_is_refused() {
    let blob = build_resource_blob(RSRC_RVA, &[version_leaf(LANG_ENGLISH_US, b"x")])
        .with_first_type_pointing_past_the_directory();
    let image = PeImage::load(&image_with(&blob)).unwrap();
    let error = resource_facts(&image).expect_err("past the directory");
    assert_refused(&error, "PE0291");
}

#[test]
fn pe0292_a_cyclic_directory_is_refused_by_both_doors_with_one_code() {
    let blob = build_resource_blob(RSRC_RVA, &[version_leaf(LANG_ENGLISH_US, b"x")])
        .with_first_type_looping_to_the_root();
    let image = PeImage::load(&image_with(&blob)).unwrap();
    assert_refused(&resource_facts(&image).expect_err("a loop"), "PE0292");
    assert_refused(
        &read_pe_resources_typed(&image).expect_err("a loop"),
        "PE0292",
    );
    // The anyhow door's error is the typed one, with the old sentence.
    let error = read_pe_resources(&image).expect_err("a loop");
    let typed = error
        .downcast_ref::<PeResourceError>()
        .expect("the anyhow door's error downcasts");
    assert_eq!(typed.code(), "PE0292");
    assert!(format!("{error}").contains("loops"), "{error}");
}

/// Found by the `pe_resources` fuzz target (task R40,
/// `tests/fuzz_regressions/pe_resources/overlapping_directories_share_entries`):
/// directories whose tables overlap share their entries, so a tree laid out
/// eight bytes apart has more leaves than its directory has entries — up to
/// quadratically many. Each table claims its bytes once.
#[test]
fn pe0304_directory_tables_that_overlap_are_refused() {
    let mut bytes = vec![0u8; 0x1000];
    directory(&mut bytes, 0x00, 0, 1);
    entry(&mut bytes, 0x10, 16, HIGH | 0x20);
    // The type's two names: one directory at 0x40, the other at 0x48,
    // inside the first one's table.
    directory(&mut bytes, 0x20, 0, 2);
    entry(&mut bytes, 0x30, 1, HIGH | 0x40);
    entry(&mut bytes, 0x38, 2, HIGH | 0x48);
    directory(&mut bytes, 0x40, 0, 1);
    entry(&mut bytes, 0x50, LANG_ENGLISH_US.into(), 0x80);
    put32(&mut bytes, 0x80, RAW_RVA + 0x90);
    put32(&mut bytes, 0x84, 4);
    let error = facts_of_raw(&bytes).unwrap_err();
    assert!(
        matches!(error, PeResourceError::DirectoriesOverlap { .. }),
        "{error:?}"
    );
    assert_refused(&error, "PE0304");
}

#[test]
fn pe0293_a_fourth_level_is_refused() {
    let error = facts_of_raw(&three_levels(LANG_ENGLISH_US.into(), HIGH | 0x80)).unwrap_err();
    assert_refused(&error, "PE0293");
}

#[test]
fn pe0294_a_data_entry_at_the_type_level_is_refused() {
    let mut bytes = three_levels(LANG_ENGLISH_US.into(), 0x60);
    entry(&mut bytes, 0x10, 16, 0x60);
    assert_refused(&facts_of_raw(&bytes).unwrap_err(), "PE0294");
}

#[test]
fn pe0295_an_id_wider_than_sixteen_bits_is_refused() {
    let mut bytes = three_levels(LANG_ENGLISH_US.into(), 0x60);
    entry(&mut bytes, 0x10, 0x1_0010, HIGH | 0x18);
    assert_refused(&facts_of_raw(&bytes).unwrap_err(), "PE0295");
}

#[test]
fn pe0296_a_named_language_is_refused() {
    let mut bytes = three_levels(HIGH | 0x90, 0x60);
    // The name "EN" at 0x90.
    bytes.resize(0x98, 0);
    bytes[0x90..0x96].copy_from_slice(&[2, 0, b'E', 0, b'N', 0]);
    assert_refused(&facts_of_raw(&bytes).unwrap_err(), "PE0296");
}

#[test]
fn pe0297_a_leaf_whose_data_runs_past_the_image_is_refused() {
    let blob = build_resource_blob(RSRC_RVA, &[version_leaf(LANG_ENGLISH_US, b"x")])
        .with_data_of(0, 0x7FFF_0000);
    let image = PeImage::load(&image_with(&blob)).unwrap();
    assert_refused(
        &resource_facts(&image).expect_err("past the image"),
        "PE0297",
    );
}

#[test]
fn pe0298_unreadable_tree_bytes_refuse_the_tree_and_unreadable_version_bytes_only_the_version() {
    // The tree's own bytes withheld: no facts.
    let error = resource_facts_from(RAW_RVA, 0x100, &mut |_, _| {
        anyhow::bail!("page not captured")
    })
    .unwrap_err();
    assert_refused(&error, "PE0298");
    assert!(format!("{error}").contains("page not captured"), "{error}");

    // The version leaf's bytes withheld: the languages stand, the version is
    // refused — unreadable, which is not absent.
    let bytes = three_levels(LANG_ENGLISH_US.into(), 0x60);
    let facts = resource_facts_from(RAW_RVA, bytes.len() as u32, &mut |rva, buffer| {
        anyhow::ensure!(rva < RAW_RVA + 0x70, "page not captured");
        let at = (rva - RAW_RVA) as usize;
        buffer.copy_from_slice(&bytes[at..at + buffer.len()]);
        Ok(())
    })
    .unwrap();
    assert_eq!(facts.languages.len(), 1);
    assert_refused(refused_version(&facts), "PE0298");
}

#[test]
fn pe0299_more_entries_than_the_ceiling_is_refused_not_cut() {
    // root: one type -> one name directory of 17 names -> 17 language
    // directories of 65,535 leaves each, every leaf naming one data entry:
    // 1 + 17 + 17 * 65,535 entries, past MAX_RESOURCE_ENTRIES.
    const NAMES: u32 = 17;
    let languages_at = |i: u32| 0x200 + i * (16 + 8 * 65_535);
    let data_entry = languages_at(NAMES);
    let mut bytes = vec![0u8; data_entry as usize + 16];
    directory(&mut bytes, 0, 0, 1);
    entry(&mut bytes, 0x10, RT_STRING.into(), HIGH | 0x18);
    directory(&mut bytes, 0x18, 0, NAMES as u16);
    for i in 0..NAMES {
        entry(
            &mut bytes,
            (0x28 + 8 * i) as usize,
            i + 1,
            HIGH | languages_at(i),
        );
        let at = languages_at(i) as usize;
        directory(&mut bytes, at, 0, u16::MAX);
        for j in 0..65_535usize {
            entry(&mut bytes, at + 16 + 8 * j, j as u32, data_entry);
        }
    }
    let error = facts_of_raw(&bytes).unwrap_err();
    assert!(matches!(
        error,
        PeResourceError::Ceiling {
            ceiling: ResourceCeiling::Entries,
            ..
        }
    ));
    assert_refused(&error, "PE0299");
}

#[test]
fn pe0299_names_handed_out_past_the_ceiling_are_refused() {
    // One type named by a 65,535-unit string, one name, 16 languages: the
    // name decoded once and carried by each leaf, 17 times 65,535 units in
    // all, past MAX_RESOURCE_NAME_UNITS.
    let mut bytes = Vec::new();
    directory(&mut bytes, 0x00, 1, 0);
    entry(&mut bytes, 0x10, HIGH | 0x1000, HIGH | 0x18);
    directory(&mut bytes, 0x18, 0, 1);
    entry(&mut bytes, 0x28, 1, HIGH | 0x30);
    directory(&mut bytes, 0x30, 0, 16);
    for j in 0..16usize {
        entry(&mut bytes, 0x40 + 8 * j, j as u32, 0x240);
    }
    put32(&mut bytes, 0x240, RAW_RVA);
    bytes.resize(0x1000, 0);
    bytes.extend_from_slice(&u16::MAX.to_le_bytes());
    bytes.extend(std::iter::repeat_n(b'A', 2 * 65_535));
    let error = facts_of_raw(&bytes).unwrap_err();
    assert!(matches!(
        error,
        PeResourceError::Ceiling {
            ceiling: ResourceCeiling::NameUnits,
            ..
        }
    ));
    assert_refused(&error, "PE0299");
}

#[test]
fn pe0300_a_truncated_version_info_is_refused_and_the_languages_stand() {
    let whole = version_info(&[var_file_info(&[translation(&pairs(&[(1, 2)]))])]);
    // Shorter than its own header.
    let facts = facts_of(&[version_leaf(LANG_ENGLISH_US, &whole[..4])]).unwrap();
    assert_refused(refused_version(&facts), "PE0300");
    assert_eq!(facts.languages.len(), 1);
    // Shorter than the wLength its root declares.
    let facts = facts_of(&[version_leaf(LANG_ENGLISH_US, &whole[..whole.len() - 8])]).unwrap();
    let error = refused_version(&facts);
    assert_refused(error, "PE0300");
    assert!(matches!(
        error,
        PeResourceError::VersionTruncated { needed, .. } if *needed == whole.len() as u32
    ));
}

#[test]
fn pe0301_lying_lengths_are_refused() {
    // A child whose wLength runs past its parent.
    let mut long_child = var_file_info(&[translation(&pairs(&[(1, 2)]))]);
    long_child[0..2].copy_from_slice(&0x400u16.to_le_bytes());
    let facts = facts_of(&[version_leaf(LANG_ENGLISH_US, &version_info(&[long_child]))]).unwrap();
    assert_refused(refused_version(&facts), "PE0301");

    // A child of wLength 0: shorter than its own header, and a walk that
    // trusted it would never move.
    let mut empty_child = var_file_info(&[]);
    empty_child[0..2].copy_from_slice(&0u16.to_le_bytes());
    let facts = facts_of(&[version_leaf(LANG_ENGLISH_US, &version_info(&[empty_child]))]).unwrap();
    assert_refused(refused_version(&facts), "PE0301");

    // A Translation whose wValueLength runs past its block.
    let mut var = translation(&pairs(&[(1, 2)]));
    var[2..4].copy_from_slice(&0x40u16.to_le_bytes());
    let facts = facts_of(&[version_leaf(
        LANG_ENGLISH_US,
        &version_info(&[var_file_info(&[var])]),
    )])
    .unwrap();
    assert_refused(refused_version(&facts), "PE0301");

    // A root whose wLength is shorter than its header.
    let mut root = version_info(&[]);
    root[0..2].copy_from_slice(&4u16.to_le_bytes());
    let facts = facts_of(&[version_leaf(LANG_ENGLISH_US, &root)]).unwrap();
    assert_refused(refused_version(&facts), "PE0301");
}

#[test]
fn pe0302_a_wrong_root_key_or_an_unterminated_key_is_refused() {
    let wrong = block("VS_VERSION_INFX", 0, &fixed_file_info(), 52, &[]);
    let facts = facts_of(&[version_leaf(LANG_ENGLISH_US, &wrong)]).unwrap();
    let error = refused_version(&facts);
    assert_refused(error, "PE0302");
    assert!(matches!(
        error,
        PeResourceError::VersionKey {
            terminated: true,
            ..
        }
    ));

    // A root of only its header and a key that fills the block to its end.
    let mut unterminated = vec![0u8; 6];
    unterminated.extend("VS_VERSION_INFO".encode_utf16().flat_map(u16::to_le_bytes));
    let length = unterminated.len() as u16;
    unterminated[0..2].copy_from_slice(&length.to_le_bytes());
    let facts = facts_of(&[version_leaf(LANG_ENGLISH_US, &unterminated)]).unwrap();
    let error = refused_version(&facts);
    assert_refused(error, "PE0302");
    assert!(matches!(
        error,
        PeResourceError::VersionKey {
            terminated: false,
            ..
        }
    ));
}

#[test]
fn pe0303_a_translation_of_an_odd_length_is_refused_not_truncated() {
    let facts = facts_of(&[version_leaf(
        LANG_ENGLISH_US,
        &version_info(&[var_file_info(&[translation(&[9, 4, 0xB0, 4, 7, 4])])]),
    )])
    .unwrap();
    let error = refused_version(&facts);
    assert_refused(error, "PE0303");
    assert!(matches!(
        error,
        PeResourceError::TranslationOddLength { length: 6, .. }
    ));
}
