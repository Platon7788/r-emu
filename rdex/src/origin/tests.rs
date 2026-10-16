//! The origin table against images whose layout the test states (brief
//! step 2): every class of the rule in `origin`'s module documentation, at
//! an RVA the fixture placed it, and the sets that accept each.

use super::*;
use crate::parsed_image::pe_fixture::{
    Fixture, IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_MEM_EXECUTE,
    IMAGE_SCN_MEM_READ, LOAD_CONFIG_64_THROUGH_GUARD_FLAGS, Library, LoadConfig, PREFERRED_BASE_64,
    Section, Wanted, build_delay_import_blob, build_import_blob, build_load_config_blob,
};

const R: u32 = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;
const RX: u32 = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;

/// Where the fixture's pieces are.
struct Layout {
    image: PeImage,
    iat_slot: u32,
    import_descriptor: u32,
    delay_slot: u32,
    guard_slot: u32,
    cookie: u32,
}

const IMPORTS_RVA: u32 = 0x5000;
const DELAY_RVA: u32 = 0x8000;
const GUARD_SLOT: u32 = 0x2200;
const COOKIE: u32 = 0x3010;
const SIZE: u32 = 0xC000;

/// An x64 image with every class the table tells apart:
///
/// | RVA | what |
/// |---|---|
/// | `0x0000` | headers, then the header page's zero fill |
/// | `0x1000` | `.text`, read-only code |
/// | `0x2000` | `.rdata`: the load configuration, `GuardCFCheckFunctionPointer`'s slot at `0x2200` |
/// | `0x3000` | `.data`, writable: 0x200 raw bytes (the cookie at `0x3010`), zero fill to `0x5000` |
/// | `0x5000` | `.idata`, read-only: an import directory with one IAT slot |
/// | `0x6000` | `.rozero`, read-only: 0x100 raw bytes, zero fill to `0x7000` |
/// | `0x7000` | `.mrdata`, read-only: mutable read-only data |
/// | `0x8000` | `.didat`, writable: a delay-import directory |
/// | `0x9000` | nothing: the tail to `SizeOfImage` `0xC000` |
fn layout() -> Layout {
    let base = PREFERRED_BASE_64;
    let imports = build_import_blob(
        IMPORTS_RVA,
        8,
        &[Library::new("kernel32.dll", &[Wanted::Name("Sleep")])],
    );
    let delay = build_delay_import_blob(
        DELAY_RVA,
        8,
        &[Library::new("user32.dll", &[Wanted::Name("MessageBoxW")])],
    );
    let mut config = build_load_config_blob(
        true,
        &LoadConfig {
            size: LOAD_CONFIG_64_THROUGH_GUARD_FLAGS,
            security_cookie: base + u64::from(COOKIE),
            se_handler_table: (0, 0),
            guard_cf_check_function_pointer: base + u64::from(GUARD_SLOT),
            guard_cf_function_table: (0, 0),
            guard_flags: 0,
        },
    );
    config.resize(0x300, 0x77);
    let mut data = vec![0x44u8; 0x200];
    data[0x10..0x18].copy_from_slice(&0x2B99_2DDF_A232u64.to_le_bytes());
    let mut fixture = Fixture::x64()
        .size_of_image(SIZE)
        .section(Section::text(vec![0xC3; 0x100]))
        .section(Section::new(".rdata", 0x2000, R, config))
        .directory(10, 0x2000, LOAD_CONFIG_64_THROUGH_GUARD_FLAGS);
    let mut data_section = Section::data(data);
    data_section.virtual_size = 0x1800;
    fixture = fixture
        .section(data_section)
        .section(Section::new(
            ".idata",
            IMPORTS_RVA,
            R,
            imports.bytes.clone(),
        ))
        .directory(1, imports.directory_rva, imports.directory_size);
    let mut rozero = Section::new(".rozero", 0x6000, R, vec![0x66; 0x100]);
    rozero.virtual_size = 0x800;
    fixture = fixture
        .section(rozero)
        .section(Section::new(".mrdata", 0x7000, R, vec![0x77; 0x100]))
        .delay_imports(&delay);
    let file = fixture.build();
    let image = PeImage::load(&file).expect("the fixture loads");
    Layout {
        image,
        iat_slot: imports.slot_of("Sleep"),
        import_descriptor: imports.directory_rva,
        delay_slot: delay.slot_of("MessageBoxW"),
        guard_slot: GUARD_SLOT,
        cookie: COOKIE,
    }
}

fn origin(table: &OriginTable, rva: u32) -> Origin {
    table
        .span_at(rva)
        .unwrap_or_else(|| panic!("no span at {rva:#x}: {:x?}", table.spans()))
        .2
}

fn lw(kind: LoaderWrittenKind) -> Origin {
    Origin::FileInitial(InitialKind::LoaderWritten(kind))
}

/// The spans are sorted, gapless, cover `[0, size)`, and neighbours differ.
fn well_formed(table: &OriginTable, size: u32) {
    let spans = table.spans();
    assert_eq!(spans.first().map(|s| s.0), Some(0), "{spans:x?}");
    assert_eq!(spans.last().map(|s| s.1), Some(size), "{spans:x?}");
    for pair in spans.windows(2) {
        assert_eq!(pair[0].1, pair[1].0, "a gap or overlap: {spans:x?}");
        assert_ne!(pair[0].2, pair[1].2, "unmerged neighbours: {spans:x?}");
    }
    for span in spans {
        assert!(span.0 < span.1, "an empty span: {spans:x?}");
    }
}

#[test]
fn every_class_of_the_rule_is_where_the_fixture_put_it() {
    let layout = layout();
    let table = OriginTable::with_file(&layout.image, SIZE, &[]).expect("the table");
    well_formed(&table, SIZE);
    let size_of_headers = layout.image.size_of_headers();
    let expect = [
        (0x10, Origin::FileInferred, "the headers"),
        (
            size_of_headers,
            Origin::ZeroFill,
            "the header page past SizeOfHeaders",
        ),
        (0x1010, Origin::FileInferred, ".text"),
        (
            0x2008,
            Origin::FileInferred,
            "the load configuration in .rdata",
        ),
        (
            layout.guard_slot,
            lw(LoaderWrittenKind::LoadConfig(
                LoadConfigSlot::GuardCfCheckFunctionPointer,
            )),
            "GuardCFCheckFunctionPointer's slot",
        ),
        (
            layout.guard_slot + 8,
            Origin::FileInferred,
            "past the guard slot",
        ),
        (
            layout.cookie,
            lw(LoaderWrittenKind::SecurityCookie),
            "the cookie, in .data",
        ),
        (
            0x3100,
            Origin::FileInitial(InitialKind::Writable),
            ".data's raw bytes",
        ),
        (
            0x4000,
            Origin::FileInitial(InitialKind::Writable),
            ".data's zero fill",
        ),
        (layout.iat_slot, lw(LoaderWrittenKind::Iat), "the IAT slot"),
        (
            layout.import_descriptor,
            Origin::FileInferred,
            "the import descriptor",
        ),
        (0x6010, Origin::FileInferred, ".rozero's raw bytes"),
        (0x6200, Origin::ZeroFill, ".rozero's zero fill"),
        (0x7010, lw(LoaderWrittenKind::MutableReadOnly), ".mrdata"),
        (
            layout.delay_slot,
            lw(LoaderWrittenKind::DelayIat),
            "the delay IAT slot",
        ),
        (0x9000, Origin::Reserved, "the tail"),
        (SIZE - 1, Origin::Reserved, "the tail's last byte"),
    ];
    let mut wrong = Vec::new();
    for (rva, want, what) in expect {
        let got = origin(&table, rva);
        if got != want {
            wrong.push(format!("{what} at {rva:#x}: {got:?}, expected {want:?}"));
        }
    }
    assert!(
        wrong.is_empty(),
        "{}\nspans: {:x?}",
        wrong.join("\n"),
        table.spans()
    );
}

/// Item (d), measured by `loaded_image_host_oracle.rs` (2026-10-16): the
/// loader writes `OptionalHeader.ImageBase` of a relocated module and no
/// other header field, and the page past `SizeOfHeaders` reads as zeros.
/// `PeImage` mapped at the module's base already holds the base the loader
/// writes, so the field is `FileInferred` (no loader-written kind), and the
/// page's rest is `ZeroFill`.
#[test]
fn a_relocated_headers_image_base_is_inferred_because_the_mapping_already_holds_it() {
    let file = Fixture::x64()
        .section(Section::text(vec![0xC3; 0x100]))
        .reloc_block(0x1000, &[(0, 0)])
        .build();
    let base = 0x7ff6_1234_0000u64;
    let image = PeImage::load_at(&file, base).unwrap();
    let e_lfanew = u32::from_le_bytes(file[0x3c..0x40].try_into().unwrap());
    let image_base_field = e_lfanew + 24 + 24;
    assert_eq!(
        image.image().read_u64(image_base_field as usize),
        Some(base),
        "the premise: PeImage rewrites ImageBase as the loader does"
    );
    let size = image.size_of_image() as u32;
    let table = OriginTable::with_file(&image, size, &[]).unwrap();
    assert_eq!(origin(&table, image_base_field), Origin::FileInferred);
    assert_eq!(origin(&table, image_base_field + 7), Origin::FileInferred);
    assert_eq!(origin(&table, image.size_of_headers()), Origin::ZeroFill);
    assert_eq!(origin(&table, 0xfff), Origin::ZeroFill);
}

#[test]
fn a_producer_edit_is_its_own_origin_over_any_file_class() {
    let layout = layout();
    let edits = [
        ProducerEdit::new(0x40, 8, ProducerEditKind::ImageBase),
        ProducerEdit::new(0x6200, 4, ProducerEditKind::ImportDirectory),
    ];
    let table = OriginTable::with_file(&layout.image, SIZE, &edits).expect("the table");
    well_formed(&table, SIZE);
    assert_eq!(
        origin(&table, 0x40),
        Origin::ProducerEdit(ProducerEditKind::ImageBase)
    );
    assert_eq!(
        origin(&table, 0x47),
        Origin::ProducerEdit(ProducerEditKind::ImageBase)
    );
    assert_eq!(origin(&table, 0x48), Origin::FileInferred);
    assert_eq!(
        origin(&table, 0x6203),
        Origin::ProducerEdit(ProducerEditKind::ImportDirectory)
    );
    assert_eq!(origin(&table, 0x6204), Origin::ZeroFill);
}

#[test]
fn without_a_file_every_byte_is_no_file_but_the_edits() {
    let edits = [ProducerEdit::new(0x50, 4, ProducerEditKind::SizeOfImage)];
    let table = OriginTable::without_file(0x3000, Origin::NoFile, &edits);
    well_formed(&table, 0x3000);
    assert_eq!(origin(&table, 0), Origin::NoFile);
    assert_eq!(
        origin(&table, 0x52),
        Origin::ProducerEdit(ProducerEditKind::SizeOfImage)
    );
    assert_eq!(origin(&table, 0x2fff), Origin::NoFile);
    assert_eq!(table.span_at(0x3000), None);
}

/// A loaded file's slack under a 64 KiB `SectionAlignment` is `Reserved`, as
/// the host leaves it (2a0's `TAIL_ANSWER`).
#[test]
fn slack_under_a_large_section_alignment_is_reserved() {
    let mut file = Fixture::x64()
        .size_of_image(0x40000)
        .section(Section::new(".text", 0x10000, RX, vec![0xC3; 0x100]))
        .section(Section::new(".rdata", 0x20000, R, vec![0x5A; 0x100]))
        .build();
    let e_lfanew = u32::from_le_bytes(file[0x3c..0x40].try_into().unwrap()) as usize;
    let alignment = e_lfanew + 24 + 32;
    file[alignment..alignment + 4].copy_from_slice(&0x10000u32.to_le_bytes());
    let image = PeImage::load(&file).unwrap();
    let table = OriginTable::with_file(&image, 0x40000, &[]).unwrap();
    well_formed(&table, 0x40000);
    for (rva, want) in [
        (0x10, Origin::FileInferred),
        (0x1000, Origin::Reserved),
        (0x10010, Origin::FileInferred),
        (0x10200, Origin::ZeroFill),
        (0x11000, Origin::Reserved),
        (0x21000, Origin::Reserved),
        (0x30000, Origin::Reserved),
    ] {
        assert_eq!(
            origin(&table, rva),
            want,
            "at {rva:#x}: {:x?}",
            table.spans()
        );
    }
}

/// This host's `SysWOW64\kernel32.dll`, whose `SectionAlignment` is 64 KiB:
/// the slack 2a0 measured reserved is `Reserved` here.
#[cfg(windows)]
#[test]
fn syswow64_kernel32s_slack_is_reserved() {
    let Ok(file) = std::fs::read(r"C:\Windows\SysWOW64\kernel32.dll") else {
        eprintln!("no SysWOW64 kernel32.dll on this host");
        return;
    };
    let image = PeImage::load(&file).unwrap();
    let size = image.size_of_image() as u32;
    let table = OriginTable::with_file(&image, size, &[]).unwrap();
    well_formed(&table, size);
    let text = image
        .sections()
        .iter()
        .find(|s| s.name == ".text")
        .expect(".text");
    let page_end = (text.rva + text.virtual_size).next_multiple_of(0x1000);
    assert!(
        page_end < text.rva + text.mapped_size,
        "the fixture premise: slack exists"
    );
    assert_eq!(
        origin(&table, page_end),
        Origin::Reserved,
        "{:x?}",
        table.spans()
    );
    assert_eq!(origin(&table, text.rva + 0x10), Origin::FileInferred);
    assert_eq!(
        origin(&table, 0x1000),
        Origin::Reserved,
        "the header page's slack"
    );
}

#[test]
fn the_presets_accept_what_their_documentation_says() {
    let writable = Origin::FileInitial(InitialKind::Writable);
    let iat = lw(LoaderWrittenKind::Iat);
    let edit = Origin::ProducerEdit(ProducerEditKind::ImageBase);
    let byte_bearing = [
        Origin::Captured,
        Origin::FileInferred,
        Origin::ZeroFill,
        writable,
        iat,
        edit,
    ];
    let accepted =
        |set: OriginSet| -> Vec<bool> { byte_bearing.iter().map(|&o| set.accepts(o)).collect() };
    assert_eq!(
        accepted(OriginSet::CURRENT),
        [true, false, false, false, false, false]
    );
    assert_eq!(
        accepted(OriginSet::IMAGE_STATIC),
        [true, true, true, false, false, false]
    );
    assert_eq!(
        accepted(OriginSet::IMAGE),
        [true, true, true, true, true, true]
    );
    assert_eq!(
        accepted(OriginSet::IMAGE_STATIC.with(OriginClass::FileInitialLoaderWritten)),
        [true, true, true, false, true, false]
    );
    for set in [
        OriginSet::CURRENT,
        OriginSet::IMAGE_STATIC,
        OriginSet::IMAGE,
    ] {
        for none in [
            Origin::NotCaptured,
            Origin::NoFile,
            Origin::FileNotSearchedYet,
            Origin::Reserved,
            Origin::Free,
            Origin::Unknown,
        ] {
            assert!(!set.accepts(none), "{set:?} accepts {none:?}");
        }
    }
}
