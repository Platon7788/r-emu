//! The seed readers over hand-built images whose every table is known
//! before the file exists — wave 6, task 2 (VectRE items 9 and 10a).
//!
//! `pe_seeds_host_oracle.rs` holds the same readers to compiled fixtures and
//! to shipped DLLs; what a real image cannot prove is the *shape* cases —
//! a table entry outside every section, an XFG-flagged entry whose hash is
//! known, a TLS array with something after its terminator, a `Size` that
//! stops before `GuardFlags`, a count over the ceiling, a scope table of
//! every record kind behind a thunk to `__C_specific_handler` and behind a
//! `__GSHandlerCheck_SEH` with its GS suffix. Each shape is placed at a
//! fixed RVA here and the assertion names the exact seed.
//!
//! The load-config offsets are stated here a second time, independently of
//! `pe_load_config.rs`'s own table (from `winnt.h` 10.0.28000.0), so the
//! two can disagree — which is what a fixture test is for.

mod pe_fixture;

use pe_fixture::*;
use rdex::diagnostics::{GUARD_TABLE_DECLARATION_INCONSISTENT, SEED_OUTSIDE_CODE};
use rdex::pe_exception::{
    GsHandlerData, HandlerKind, ScopeEntry, ScopeTable, gs_handler_data_of, handler_name_in_image,
    read_scope_table, read_unwind_info, scope_table_of,
};
use rdex::pe_load_config::{
    GuardTable, GuardTableEntry, IMAGE_GUARD_FLAG_EXPORT_SUPPRESSED, IMAGE_GUARD_FLAG_FID_XFG,
    MAX_GUARD_CF_ENTRIES, read_guard_table, read_guard_table_declaration, read_pe_load_config,
    read_se_handler_table,
};
use rdex::pe_seeds::{
    EntryKind, Seed, entry_points, entry_points_with_diagnostics, handler_data_seeds, scope_seeds,
};
use rdex::{MAX_SCOPE_RECORDS, PeImage, read_pe_exports, read_pe_imports};

/// `IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_DLL`.
const DLL_CHARACTERISTICS: u16 = 0x0002 | 0x2000;

/// Where each table sits inside the `.rdata` blob, past the structure.
const CF_TABLE_AT: u32 = 0x200;
const EH_TABLE_AT: u32 = 0x300;
const IAT_TABLE_AT: u32 = 0x340;
const LJ_TABLE_AT: u32 = 0x360;
const SEH_TABLE_AT: u32 = 0x380;
/// An "IAT slot" the address-taken table names: any RVA inside the image.
const IAT_SLOT_RVA: u32 = RDATA_RVA + 0x400;

/// The XFG hash written before the function at `TEXT_RVA + 0x50`.
const XFG_HASH: u64 = 0x7148_DA56_963E_F185;

/// A `.text` of `ret`s, with the XFG hash in the eight bytes before
/// `TEXT_RVA + 0x50`.
fn text() -> Vec<u8> {
    let mut code = vec![0xC3u8; 0x300];
    code[0x48..0x50].copy_from_slice(&XFG_HASH.to_le_bytes());
    code
}

fn put(bytes: &mut [u8], at: u32, width: usize, value: u64) {
    let at = at as usize;
    bytes[at..at + width].copy_from_slice(&value.to_le_bytes()[..width]);
}

/// `(rva, flags)` entries at `stride` bytes each.
fn put_table(bytes: &mut [u8], at: u32, stride: usize, entries: &[(u32, u8)]) {
    for (index, (rva, flags)) in entries.iter().enumerate() {
        let at = at as usize + index * stride;
        bytes[at..at + 4].copy_from_slice(&rva.to_le_bytes());
        if stride > 4 {
            bytes[at + 4] = *flags;
        }
    }
}

/// The load config structure at its `winnt.h` offsets, restated, plus the
/// tables after it. `guard_flags` carries the stride in its top nibble.
#[allow(clippy::too_many_arguments)]
fn load_config_blob(
    is_64_bit: bool,
    base: u64,
    size: u32,
    guard_flags: u32,
    cf: &[(u32, u8)],
    eh: &[(u32, u8)],
    iat: &[(u32, u8)],
    lj: &[(u32, u8)],
    seh: &[u32],
    cf_count_override: Option<u64>,
) -> Vec<u8> {
    let mut bytes = vec![0u8; 0x600];
    let stride = 4 + (guard_flags >> 28) as usize;
    let va = |at: u32| base + u64::from(RDATA_RVA + at);
    put(&mut bytes, 0, 4, u64::from(size));
    let cf_count = cf_count_override.unwrap_or(cf.len() as u64);
    if is_64_bit {
        // IMAGE_LOAD_CONFIG_DIRECTORY64
        put(&mut bytes, 0x80, 8, va(CF_TABLE_AT));
        put(&mut bytes, 0x88, 8, cf_count);
        put(&mut bytes, 0x90, 4, u64::from(guard_flags));
        put(&mut bytes, 0xA0, 8, va(IAT_TABLE_AT));
        put(&mut bytes, 0xA8, 8, iat.len() as u64);
        put(&mut bytes, 0xB0, 8, va(LJ_TABLE_AT));
        put(&mut bytes, 0xB8, 8, lj.len() as u64);
        put(&mut bytes, 0x108, 8, va(EH_TABLE_AT));
        put(&mut bytes, 0x110, 8, eh.len() as u64);
    } else {
        // IMAGE_LOAD_CONFIG_DIRECTORY32
        put(&mut bytes, 0x40, 4, va(SEH_TABLE_AT));
        put(&mut bytes, 0x44, 4, seh.len() as u64);
        put(&mut bytes, 0x50, 4, va(CF_TABLE_AT));
        put(&mut bytes, 0x54, 4, cf_count);
        put(&mut bytes, 0x58, 4, u64::from(guard_flags));
        put(&mut bytes, 0x68, 4, va(IAT_TABLE_AT));
        put(&mut bytes, 0x6C, 4, iat.len() as u64);
        put(&mut bytes, 0x70, 4, va(LJ_TABLE_AT));
        put(&mut bytes, 0x74, 4, lj.len() as u64);
        put(&mut bytes, 0xA4, 4, va(EH_TABLE_AT));
        put(&mut bytes, 0xA8, 4, eh.len() as u64);
    }
    put_table(&mut bytes, CF_TABLE_AT, stride, cf);
    put_table(&mut bytes, EH_TABLE_AT, stride, eh);
    put_table(&mut bytes, IAT_TABLE_AT, stride, iat);
    put_table(&mut bytes, LJ_TABLE_AT, stride, lj);
    for (index, rva) in seh.iter().enumerate() {
        put(
            &mut bytes,
            SEH_TABLE_AT + 4 * index as u32,
            4,
            u64::from(*rva),
        );
    }
    bytes
}

/// The TLS directory at the image's width in `.data`, its callback array at
/// `+0x40`: `callbacks`, a null, and then one more entry that a reader
/// walking past the terminator would hand out.
fn tls_blob(is_64_bit: bool, base: u64, callbacks: &[u64], after_terminator: u64) -> Vec<u8> {
    let mut bytes = vec![0u8; 0x100];
    let pointer = if is_64_bit { 8 } else { 4 };
    let array = base + u64::from(DATA_RVA) + 0x40;
    // Start, End, Index, Callbacks, then SizeOfZeroFill and Characteristics.
    put(&mut bytes, 0, pointer, base + u64::from(DATA_RVA) + 0x80);
    put(
        &mut bytes,
        pointer as u32,
        pointer,
        base + u64::from(DATA_RVA) + 0x84,
    );
    put(
        &mut bytes,
        2 * pointer as u32,
        pointer,
        base + u64::from(DATA_RVA) + 0x88,
    );
    put(&mut bytes, 3 * pointer as u32, pointer, array);
    let mut at = 0x40u32;
    for callback in callbacks {
        put(&mut bytes, at, pointer, *callback);
        at += pointer as u32;
    }
    at += pointer as u32; // the null terminator
    put(&mut bytes, at, pointer, after_terminator);
    bytes
}

/// The full fixture at one width: every table populated, the shapes rule 3
/// names included.
fn seeds_fixture(is_64_bit: bool) -> (Vec<u8>, u64) {
    let base = if is_64_bit {
        PREFERRED_BASE_64
    } else {
        PREFERRED_BASE_32
    };
    let t = |offset: u32| TEXT_RVA + offset;
    let cf = [
        (t(0x30), 0u8),
        (t(0x40), IMAGE_GUARD_FLAG_EXPORT_SUPPRESSED),
        (t(0x50), IMAGE_GUARD_FLAG_FID_XFG),
        // L1: an XFG-flagged entry at the very start of `.text`, whose
        // "hash" would be the headers' last eight bytes — kept, no hash, a
        // PE0019 note.
        (t(0x00), IMAGE_GUARD_FLAG_FID_XFG),
        // Rule 3: outside every executable section, three ways — in
        // `.rdata`, on a page inside SizeOfImage that no section covers,
        // and past the image.
        (RDATA_RVA + 0x500, 0),
        (0x5100, 0),
        (0x9000, 0),
    ];
    let eh = [(t(0x60), 0u8)];
    let iat = [(IAT_SLOT_RVA, 0u8), (0x9100, 0)];
    let lj = [(t(0x70), 0u8)];
    let seh = [t(0x80)];
    let config = load_config_blob(
        is_64_bit,
        base,
        if is_64_bit { 0x140 } else { 0xC0 },
        0x1041_7500,
        &cf,
        &eh,
        &iat,
        &lj,
        &seh,
        None,
    );
    let tls = tls_blob(
        is_64_bit,
        base,
        &[base + u64::from(t(0x10)), base + u64::from(t(0x20))],
        base + u64::from(t(0x30)),
    );
    let exports = build_export_blob(
        PDATA_RVA,
        "seeds.dll",
        1,
        &[
            (Some("code_export"), Exported::Rva(t(0x90))),
            (Some("data_export"), Exported::Rva(DATA_RVA + 0x80)),
            (None, Exported::Forward("OTHER.Thing")),
        ],
    );
    let mut fixture = if is_64_bit {
        Fixture::x64()
    } else {
        Fixture::x86()
    };
    fixture.entry_point = TEXT_RVA;
    fixture.file_characteristics = DLL_CHARACTERISTICS;
    let file = fixture
        .size_of_image(0x6000)
        .section(Section::text(text()))
        .load_config(&config)
        .section(Section::data(tls))
        .directory(9, DATA_RVA, if is_64_bit { 40 } else { 24 })
        .exports(&exports)
        .build();
    (file, base)
}

fn seed(base: u64, rva: u32, kind: EntryKind) -> Seed {
    Seed::new(base + u64::from(rva), kind)
}

#[test]
fn every_table_yields_its_seeds_at_both_widths_and_nothing_outside_code() {
    for is_64_bit in [true, false] {
        let (file, base) = seeds_fixture(is_64_bit);
        let image = PeImage::load(&file).expect("the fixture loads");
        let t = |offset: u32| TEXT_RVA + offset;
        let (seeds, diagnostics) =
            entry_points_with_diagnostics(&image).expect("every table reads");

        let mut expected = vec![
            seed(base, t(0x00), EntryKind::DllMain),
            seed(
                base,
                t(0x00),
                EntryKind::GuardCfFunction {
                    flags: IMAGE_GUARD_FLAG_FID_XFG,
                    xfg_hash: None,
                },
            ),
            seed(base, t(0x10), EntryKind::TlsCallback),
            seed(base, t(0x20), EntryKind::TlsCallback),
            seed(
                base,
                t(0x30),
                EntryKind::GuardCfFunction {
                    flags: 0,
                    xfg_hash: None,
                },
            ),
            seed(
                base,
                t(0x40),
                EntryKind::GuardCfFunction {
                    flags: IMAGE_GUARD_FLAG_EXPORT_SUPPRESSED,
                    xfg_hash: None,
                },
            ),
            seed(
                base,
                t(0x50),
                EntryKind::GuardCfFunction {
                    flags: IMAGE_GUARD_FLAG_FID_XFG,
                    xfg_hash: Some(XFG_HASH),
                },
            ),
            seed(base, t(0x60), EntryKind::GuardEhContinuation),
            seed(base, t(0x70), EntryKind::GuardLongJumpTarget),
            seed(base, t(0x90), EntryKind::Export { ordinal: 1 }),
            seed(base, IAT_SLOT_RVA, EntryKind::GuardAddressTakenIatEntry),
        ];
        if !is_64_bit {
            expected.push(seed(base, t(0x80), EntryKind::SeHandler));
        }
        expected.sort_unstable();
        assert_eq!(
            seeds,
            expected,
            "{}-bit: the seed list is not the fixture's tables",
            if is_64_bit { 64 } else { 32 }
        );
        assert_eq!(
            entry_points(&image).expect("reads"),
            seeds,
            "entry_points is the same list without the findings"
        );

        // Rule 3: the four entries outside code are dropped **and named**.
        let dropped: Vec<&str> = diagnostics
            .by_code(SEED_OUTSIDE_CODE)
            .iter()
            .map(|entry| entry.message.as_str())
            .collect();
        assert_eq!(
            dropped.len(),
            4,
            "four table entries lie outside code or the image; findings: {diagnostics}"
        );
        for (va, what) in [
            (
                base + u64::from(RDATA_RVA) + 0x500,
                "GuardCFFunctionTable entry",
            ),
            (base + 0x5100, "GuardCFFunctionTable entry"),
            (base + 0x9000, "GuardCFFunctionTable entry"),
            (base + 0x9100, "GuardAddressTakenIatEntryTable entry"),
        ] {
            let text = format!("{what} at {va:#x}");
            assert!(
                dropped.iter().any(|m| m.contains(&text)),
                "no PE0018 names `{text}`; findings: {dropped:?}"
            );
        }
        assert_eq!(
            diagnostics.degraded().len(),
            4,
            "a dropped seed is Degraded, not a Note: {diagnostics}"
        );
        // L1: the hash outside the function's section is a Note, the seed
        // is kept without a hash.
        let notes = diagnostics.by_code(GUARD_TABLE_DECLARATION_INCONSISTENT);
        assert_eq!(notes.len(), 1, "{diagnostics}");
        assert!(
            notes[0]
                .message
                .contains("not in the function's code section"),
            "{}",
            notes[0]
        );
        assert_eq!(
            diagnostics.len(),
            5,
            "nothing else was found: {diagnostics}"
        );
    }
}

/// The TLS array stops at its null: the entry the fixture placed after the
/// terminator (`TEXT_RVA + 0x30`, which is also a CFG entry — so a reader
/// walking past the null would still produce a *plausible* seed) is not a
/// TLS callback.
#[test]
fn the_tls_array_stops_at_its_terminator() {
    let (file, base) = seeds_fixture(true);
    let image = PeImage::load(&file).expect("loads");
    assert_eq!(
        image.tls_callbacks().expect("reads"),
        vec![
            base + u64::from(TEXT_RVA) + 0x10,
            base + u64::from(TEXT_RVA) + 0x20
        ]
    );
    let seeds = entry_points(&image).expect("reads");
    assert!(
        !seeds.contains(&seed(base, TEXT_RVA + 0x30, EntryKind::TlsCallback)),
        "the entry after the null terminator was handed out as a callback"
    );
}

/// The stride comes from `GuardFlags`, and a table read at the wrong one is
/// garbage: the same six entries written at stride 4 (flags `0x00417500`)
/// read back as six entries with no flags, and at stride 5 as the flagged
/// ones — so a reader that ignored the top nibble would see, at stride 5,
/// RVAs with the flag bytes shifted into them.
#[test]
fn the_stride_is_read_from_guard_flags() {
    let base = PREFERRED_BASE_64;
    let t = |offset: u32| TEXT_RVA + offset;
    let cf = [(t(0x30), 0u8), (t(0x40), 2), (t(0x50), 8)];
    for (flags, stride) in [(0x1041_7500u32, 5usize), (0x0041_7500, 4)] {
        let config = load_config_blob(true, base, 0x140, flags, &cf, &[], &[], &[], &[], None);
        let file = Fixture::x64()
            .section(Section::text(text()))
            .load_config(&config)
            .build();
        let image = PeImage::load(&file).expect("loads");
        let table = read_guard_table(&image, GuardTable::CfFunction).expect("reads");
        let expected: Vec<GuardTableEntry> = cf
            .iter()
            .map(|(rva, flags)| GuardTableEntry::new(*rva, if stride > 4 { *flags } else { 0 }))
            .collect();
        assert_eq!(table, expected, "stride {stride} (GuardFlags {flags:#x})");
        assert_eq!(
            read_pe_load_config(&image)
                .expect("reads")
                .expect("present")
                .guard_table_stride(),
            Some(stride)
        );
    }
}

#[test]
fn a_count_over_the_ceiling_and_a_table_outside_the_image_are_refused_by_name() {
    let base = PREFERRED_BASE_64;
    let cf = [(TEXT_RVA, 0u8)];
    // Over the ceiling.
    let config = load_config_blob(
        true,
        base,
        0x140,
        0x1041_7500,
        &cf,
        &[],
        &[],
        &[],
        &[],
        Some(MAX_GUARD_CF_ENTRIES + 1),
    );
    let file = Fixture::x64()
        .section(Section::text(text()))
        .load_config(&config)
        .build();
    let image = PeImage::load(&file).expect("loads");
    let error = read_guard_table(&image, GuardTable::CfFunction)
        .expect_err("a count over the ceiling is refused")
        .to_string();
    assert!(
        error.contains("MAX_GUARD_CF_ENTRIES") && error.contains("GuardCFFunctionTable"),
        "{error}"
    );
    let error = entry_points(&image)
        .expect_err("the seed list is refused whole, not shortened")
        .to_string();
    assert!(error.contains("CFG function table"), "{error}");

    // Past the image: a count that fits the ceiling and not the image.
    let config = load_config_blob(
        true,
        base,
        0x140,
        0x1041_7500,
        &cf,
        &[],
        &[],
        &[],
        &[],
        Some(0x1000),
    );
    let file = Fixture::x64()
        .section(Section::text(text()))
        .load_config(&config)
        .build();
    let image = PeImage::load(&file).expect("loads");
    let error = read_guard_table(&image, GuardTable::CfFunction)
        .expect_err("a table past the image is refused")
        .to_string();
    assert!(
        error.contains("runs past the mapped image") && error.contains("4096 entries of 5 bytes"),
        "{error}"
    );

    // A table VA outside the image.
    let mut config = load_config_blob(
        true,
        base,
        0x140,
        0x1041_7500,
        &cf,
        &[],
        &[],
        &[],
        &[],
        None,
    );
    put(&mut config, 0x80, 8, base + 0x10_0000);
    let file = Fixture::x64()
        .section(Section::text(text()))
        .load_config(&config)
        .build();
    let image = PeImage::load(&file).expect("loads");
    let error = read_guard_table(&image, GuardTable::CfFunction)
        .expect_err("a table outside the image is refused")
        .to_string();
    assert!(error.contains("is not inside the"), "{error}");
}

/// A `Size` that covers the CFG table fields (`0x88 + 8 = 0x90`) but not
/// `GuardFlags` (`0x90 + 4`) has a table and no stride: refused, not read
/// at a guess.
#[test]
fn a_size_that_stops_before_guard_flags_cannot_read_a_table_it_declares() {
    let base = PREFERRED_BASE_64;
    let cf = [(TEXT_RVA, 0u8)];
    let config = load_config_blob(true, base, 0x90, 0x1041_7500, &cf, &[], &[], &[], &[], None);
    let file = Fixture::x64()
        .section(Section::text(text()))
        .load_config(&config)
        .build();
    let image = PeImage::load(&file).expect("loads");
    let error = read_guard_table(&image, GuardTable::CfFunction)
        .expect_err("no stride, no table")
        .to_string();
    assert!(error.contains("stops before GuardFlags"), "{error}");
    // The tables past `Size` are simply absent.
    assert!(
        read_guard_table(&image, GuardTable::EhContinuation)
            .expect("reads")
            .is_empty()
    );
}

/// A count declared with a zero table VA, and a declared table whose
/// `IMAGE_GUARD_*_PRESENT` flag is clear, are notes (PE0019): the seed list
/// is what the structure declares, and the inconsistency is named.
#[test]
fn a_count_without_a_table_and_a_table_without_its_flag_are_notes() {
    let base = PREFERRED_BASE_64;
    let cf = [(TEXT_RVA, 0u8)];
    // GuardFlags without CF_FUNCTION_TABLE_PRESENT (0x400) and without
    // EH_CONTINUATION_TABLE_PRESENT (0x400000); the EH table declared with a
    // count of 7 and no VA.
    let mut config = load_config_blob(
        true,
        base,
        0x140,
        0x1001_7100,
        &cf,
        &[],
        &[],
        &[],
        &[],
        None,
    );
    put(&mut config, 0x108, 8, 0);
    put(&mut config, 0x110, 8, 7);
    let file = Fixture::x64()
        .section(Section::text(text()))
        .load_config(&config)
        .build();
    let image = PeImage::load(&file).expect("loads");
    let (seeds, diagnostics) = entry_points_with_diagnostics(&image).expect("reads");
    assert_eq!(
        seeds,
        vec![seed(
            base,
            TEXT_RVA,
            EntryKind::GuardCfFunction {
                flags: 0,
                xfg_hash: None
            }
        )],
        "the declared table is read, flag or no flag"
    );
    assert_eq!(
        read_guard_table_declaration(&image, GuardTable::EhContinuation).expect("reads"),
        Some((0, 7))
    );
    let notes: Vec<String> = diagnostics
        .by_code(GUARD_TABLE_DECLARATION_INCONSISTENT)
        .iter()
        .map(|note| note.message.clone())
        .collect();
    assert_eq!(notes.len(), 2, "{diagnostics}");
    assert!(
        notes
            .iter()
            .any(|m| m.contains("7 GuardEHContinuationTable entries with a zero table VA")),
        "{notes:?}"
    );
    assert!(
        notes
            .iter()
            .any(|m| m.contains("GuardCFFunctionTable at")
                && m.contains("present bit (0x400) clear")),
        "{notes:?}"
    );
    assert!(diagnostics.degraded().is_empty(), "{diagnostics}");
}

/// The SafeSEH table is a PE32 thing: the same bytes at `SEHandlerTable` in
/// a PE32+ structure are never read as one.
#[test]
fn the_safeseh_table_is_read_at_pe32_only() {
    let (file, _) = seeds_fixture(false);
    let image = PeImage::load(&file).expect("loads");
    assert_eq!(
        read_se_handler_table(&image).expect("reads"),
        vec![TEXT_RVA + 0x80]
    );
    let (file, _) = seeds_fixture(true);
    let image = PeImage::load(&file).expect("loads");
    assert!(read_se_handler_table(&image).expect("reads").is_empty());
}

#[test]
fn is_code_rva_is_the_executable_sections_and_nothing_else() {
    let (file, _) = seeds_fixture(true);
    let image = PeImage::load(&file).expect("loads");
    assert!(image.is_code_rva(TEXT_RVA));
    assert!(image.is_code_rva(TEXT_RVA + 0xFFF), "the whole mapped page");
    assert!(!image.is_code_rva(0), "the headers are not code");
    assert!(!image.is_code_rva(RDATA_RVA));
    assert!(!image.is_code_rva(DATA_RVA));
    assert!(!image.is_code_rva(PDATA_RVA), "the export section");
    assert!(!image.is_code_rva(0x5100), "a page no section covers");
    assert!(!image.is_code_rva(0x6000), "SizeOfImage itself");
    assert!(!image.is_code_rva(u32::MAX));
}

// ---------------------------------------------------------------------------
// Scope tables
// ---------------------------------------------------------------------------

/// A `__try` shape per record kind: an `__except` with a filter, an
/// `__except(EXCEPTION_EXECUTE_HANDLER)`, a `__finally`. Only the funclets
/// are seeds: the filter and the finally handler, never a landing pad.
#[test]
fn handler_data_seeds_are_the_funclets_and_a_finally_is_a_handler_not_a_filter() {
    let base = 0x1_4000_0000u64;
    let table = ScopeTable {
        entries: vec![
            ScopeEntry::new(0x1000, 0x1010, 0x1100, 0x1008),
            ScopeEntry::new(0x1010, 0x1020, 1, 0x1018),
            ScopeEntry::new(0x1020, 0x1030, 0x1110, 0),
        ],
    };
    assert_eq!(
        handler_data_seeds(&table, base),
        vec![
            Seed::new(base + 0x1100, EntryKind::ScopeFilter),
            Seed::new(base + 0x1110, EntryKind::ScopeHandler),
        ]
    );
    let [except, constant, finally] = table.entries[..] else {
        unreachable!()
    };
    assert_eq!(except.filter_rva(), Some(0x1100));
    assert_eq!(except.except_rva(), Some(0x1008));
    assert_eq!(except.finally_rva(), None);
    assert_eq!(
        constant.filter_rva(),
        None,
        "EXCEPTION_EXECUTE_HANDLER is not a filter"
    );
    assert_eq!(constant.except_rva(), Some(0x1018));
    assert!(finally.is_finally());
    assert_eq!(
        finally.filter_rva(),
        None,
        "a __finally's handler is not a filter"
    );
    assert_eq!(finally.except_rva(), None);
    assert_eq!(finally.finally_rva(), Some(0x1110));
}

/// Where the three functions' funclets and handlers sit in `.text`.
const FILTER_RVA: u32 = TEXT_RVA + 0x100;
const FINALLY_RVA: u32 = TEXT_RVA + 0x110;
const THUNK_RVA: u32 = TEXT_RVA + 0x200;
const GS_SEH_HANDLER_RVA: u32 = TEXT_RVA + 0x210;
const UNKNOWN_HANDLER_RVA: u32 = TEXT_RVA + 0x220;
/// Where the three `UNWIND_INFO`s sit in `.data`.
const INFO_C_SPECIFIC: u32 = DATA_RVA;
const INFO_GS_SEH: u32 = DATA_RVA + 0x100;
const INFO_UNKNOWN: u32 = DATA_RVA + 0x200;

/// `UNWIND_INFO` version 1, `EHANDLER | UHANDLER`, no codes, then the
/// handler RVA and `data`.
fn unwind_info(handler_rva: u32, data: &[u8]) -> Vec<u8> {
    let mut bytes = vec![(3 << 3) | 1, 0, 0, 0];
    bytes.extend_from_slice(&handler_rva.to_le_bytes());
    bytes.extend_from_slice(data);
    bytes
}

fn scope_table_bytes(entries: &[ScopeEntry]) -> Vec<u8> {
    let mut bytes = (entries.len() as u32).to_le_bytes().to_vec();
    for entry in entries {
        for field in [entry.begin, entry.end, entry.handler, entry.jump_target] {
            bytes.extend_from_slice(&field.to_le_bytes());
        }
    }
    bytes
}

/// A PE32+ with three handled functions: one behind an import thunk to
/// `__C_specific_handler`, one behind a local `__GSHandlerCheck_SEH` (named
/// only by the symbols closure, as a PDB would), one behind a handler
/// nobody can name.
fn scope_fixture() -> (Vec<u8>, u32) {
    let imports = build_import_blob(
        RDATA_RVA,
        8,
        &[Library::new(
            "ntdll.dll",
            &[Wanted::Name("__C_specific_handler")],
        )],
    );
    let slot = imports.slot_of("__C_specific_handler");
    let mut code = vec![0xC3u8; 0x300];
    // `jmp qword ptr [rip + disp32]` to the slot.
    let disp = i64::from(slot) - i64::from(THUNK_RVA + 6);
    let thunk = THUNK_RVA - TEXT_RVA;
    code[thunk as usize] = 0xFF;
    code[thunk as usize + 1] = 0x25;
    code[thunk as usize + 2..thunk as usize + 6].copy_from_slice(&(disp as i32).to_le_bytes());

    let mut data = vec![0u8; 0x300];
    let c_specific = unwind_info(
        THUNK_RVA,
        &scope_table_bytes(&[
            ScopeEntry::new(TEXT_RVA, TEXT_RVA + 0x10, FILTER_RVA, TEXT_RVA + 0x08),
            ScopeEntry::new(TEXT_RVA + 0x10, TEXT_RVA + 0x20, 1, TEXT_RVA + 0x18),
            ScopeEntry::new(TEXT_RVA + 0x20, TEXT_RVA + 0x30, FINALLY_RVA, 0),
        ]),
    );
    data[..c_specific.len()].copy_from_slice(&c_specific);
    // The GS shape measured on `seh_with_gs_buffer`: the scope table, then
    // the GS data `0x61` (cookie at 0x60, EHandler).
    let mut gs = scope_table_bytes(&[ScopeEntry::new(
        TEXT_RVA + 0x40,
        TEXT_RVA + 0x50,
        FILTER_RVA,
        TEXT_RVA + 0x48,
    )]);
    gs.extend_from_slice(&0x61u32.to_le_bytes());
    let gs_seh = unwind_info(GS_SEH_HANDLER_RVA, &gs);
    data[0x100..0x100 + gs_seh.len()].copy_from_slice(&gs_seh);
    // A handler nobody names, over data that would read as a huge table.
    let unknown = unwind_info(UNKNOWN_HANDLER_RVA, &0xFFFF_FFFFu32.to_le_bytes());
    data[0x200..0x200 + unknown.len()].copy_from_slice(&unknown);

    let pdata = build_exception_blob(&[
        (TEXT_RVA, TEXT_RVA + 0x30, INFO_C_SPECIFIC),
        (TEXT_RVA + 0x40, TEXT_RVA + 0x50, INFO_GS_SEH),
        (TEXT_RVA + 0x60, TEXT_RVA + 0x70, INFO_UNKNOWN),
    ]);
    let file = Fixture::x64()
        .section(Section::text(code))
        .imports(&imports)
        .section(Section::data(data))
        .exception_directory(PDATA_RVA, &pdata)
        .build();
    (file, slot)
}

#[test]
fn gs_seh_noexcept_keeps_its_name_and_reads_both_metadata_records() {
    let (file, _) = scope_fixture();
    let image = PeImage::load(&file).unwrap();
    let base = image.base();
    let memory = image.as_memory();
    let info = read_unwind_info(&memory, base, INFO_GS_SEH).unwrap();
    let read = |label: &str| {
        let resolve = |_| Some(label.to_owned());
        (
            scope_table_of(&memory, base, &info, &resolve).unwrap(),
            gs_handler_data_of(&memory, base, &info, &resolve).unwrap(),
        )
    };
    let reference = read("__GSHandlerCheck_SEH");
    assert_eq!(reference.0.as_ref().unwrap().entries.len(), 1);
    assert_eq!(reference.1.as_ref().unwrap().cookie_offset, 0x60);
    let name = "ucrtbase!__imp___GSHandlerCheck_SEH_noexcept";
    assert_eq!(
        HandlerKind::from_name(name).to_string(),
        "__GSHandlerCheck_SEH_noexcept"
    );
    assert_eq!(read(name), reference);
    assert_eq!(read("__GSHandlerCheck_SEH_noexcept_extra"), (None, None));
    assert!(read("__C_specific_handler_noexcept").1.is_none());
}

#[test]
fn named_noexcept_scope_metadata_does_not_alias_dispatch_identity() {
    let (file, _) = scope_fixture();
    let image = PeImage::load(&file).expect("fixture loads");
    let base = image.base();
    let memory = image.as_memory();
    let info = read_unwind_info(&memory, base, INFO_C_SPECIFIC).expect("unwind info");
    let read = |label: &str| {
        scope_table_of(&memory, base, &info, &|_| Some(label.to_owned())).expect("scope metadata")
    };
    let reference = read("__C_specific_handler").expect("ordinary scope table");
    assert_eq!(reference.entries.len(), 3);
    for label in [
        "__C_specific_handler_noexcept",
        "crt!__imp___C_specific_handler_noexcept",
    ] {
        assert_eq!(read(label).as_ref(), Some(&reference));
        assert_eq!(
            HandlerKind::from_name(label),
            HandlerKind::Other("__C_specific_handler_noexcept".to_owned()),
            "a shared table layout is not shared dispatch behavior"
        );
    }
    assert_eq!(read("__C_specific_handler_noexcept_extra"), None);
    assert_eq!(read("vendor_noexcept"), None);
}

#[test]
fn the_import_thunk_names_the_handler_and_the_scope_table_is_read_behind_it() {
    let (file, _) = scope_fixture();
    let image = PeImage::load(&file).expect("loads");
    let base = image.base();
    let imports = read_pe_imports(&image).expect("imports");
    let exports = read_pe_exports(&image).expect("exports");
    let symbols = |va: u64| {
        (va == base + u64::from(GS_SEH_HANDLER_RVA)).then(|| "__GSHandlerCheck_SEH".to_string())
    };
    let names = |va: u64| handler_name_in_image(&image, &imports, &exports, &symbols, va);

    assert_eq!(
        names(base + u64::from(THUNK_RVA)).as_deref(),
        Some("__C_specific_handler"),
        "the FF 25 thunk resolves through the IAT slot to the import's name"
    );
    assert_eq!(
        names(base + u64::from(GS_SEH_HANDLER_RVA)).as_deref(),
        Some("__GSHandlerCheck_SEH")
    );
    assert_eq!(names(base + u64::from(UNKNOWN_HANDLER_RVA)), None);
    assert_eq!(
        HandlerKind::from_name("ntdll!__C_specific_handler"),
        HandlerKind::CSpecificHandler
    );
    assert_eq!(
        HandlerKind::from_name("__imp___C_specific_handler"),
        HandlerKind::CSpecificHandler
    );
    assert_eq!(
        HandlerKind::from_name("_C_specific_handler"),
        HandlerKind::Other("_C_specific_handler".into())
    );

    let memory = image.as_memory();
    let info = read_unwind_info(&memory, base, INFO_C_SPECIFIC).expect("info");
    let table = scope_table_of(&memory, base, &info, &names)
        .expect("reads")
        .expect("__C_specific_handler has a scope table");
    assert_eq!(table.entries.len(), 3);
    assert_eq!(table.entries[2].finally_rva(), Some(FINALLY_RVA));
    assert_eq!(
        gs_handler_data_of(&memory, base, &info, &names).expect("reads"),
        None,
        "a bare __C_specific_handler has no GS data"
    );

    let info = read_unwind_info(&memory, base, INFO_GS_SEH).expect("info");
    let table = scope_table_of(&memory, base, &info, &names)
        .expect("reads")
        .expect("__GSHandlerCheck_SEH has a scope table first");
    assert_eq!(table.entries.len(), 1);
    assert_eq!(table.entries[0].filter_rva(), Some(FILTER_RVA));
    assert_eq!(
        gs_handler_data_of(&memory, base, &info, &names).expect("reads"),
        Some(GsHandlerData::new(0x60, true, false, None)),
        "the GS data follows the scope table"
    );

    let info = read_unwind_info(&memory, base, INFO_UNKNOWN).expect("info");
    assert_eq!(
        scope_table_of(&memory, base, &info, &names).expect("no table, no error"),
        None,
        "an unnamed handler's data is not read as a scope table"
    );
    // The same bytes read as one would be refused by the ceiling — which is
    // what a resolver that named every handler `__C_specific_handler` would
    // hit.
    let error = read_scope_table(&memory, base + u64::from(INFO_UNKNOWN) + 8)
        .expect_err("0xffffffff records is over the ceiling")
        .to_string();
    assert!(
        error.contains(&MAX_SCOPE_RECORDS.to_string()),
        "the refusal names the ceiling: {error}"
    );

    let (seeds, diagnostics) = scope_seeds(&image, &names).expect("reads");
    assert_eq!(
        seeds,
        vec![
            Seed::new(base + u64::from(FILTER_RVA), EntryKind::ScopeFilter),
            Seed::new(base + u64::from(FINALLY_RVA), EntryKind::ScopeHandler),
        ],
        "the filter (named by two scopes, once) and the finally handler"
    );
    assert!(diagnostics.is_empty(), "{diagnostics}");
}

/// A funclet a scope table names outside every code section is dropped and
/// named like any other seed.
#[test]
fn a_funclet_outside_code_is_a_finding_not_a_seed() {
    let (mut file, _) = scope_fixture();
    // Retarget the first scope's filter into `.data` by editing the file:
    // the scope table sits right after the 8-byte UNWIND_INFO head in
    // `.data`, whose raw bytes the fixture places at a known file offset —
    // found by searching for the record.
    let needle = [
        TEXT_RVA.to_le_bytes(),
        (TEXT_RVA + 0x10).to_le_bytes(),
        FILTER_RVA.to_le_bytes(),
    ]
    .concat();
    let at = file
        .windows(needle.len())
        .position(|window| window == needle)
        .expect("the first scope record is in the file");
    file[at + 8..at + 12].copy_from_slice(&(DATA_RVA + 0x2F0).to_le_bytes());
    let image = PeImage::load(&file).expect("loads");
    let base = image.base();
    let imports = read_pe_imports(&image).expect("imports");
    let names = |va: u64| handler_name_in_image(&image, &imports, &[], &|_| None, va);
    let (seeds, diagnostics) = scope_seeds(&image, &names).expect("reads");
    assert_eq!(
        seeds,
        vec![Seed::new(
            base + u64::from(FINALLY_RVA),
            EntryKind::ScopeHandler
        )]
    );
    let dropped = diagnostics.by_code(SEED_OUTSIDE_CODE);
    assert_eq!(dropped.len(), 1, "{diagnostics}");
    assert!(
        dropped[0].message.contains(&format!(
            "__except filter at {:#x}",
            base + u64::from(DATA_RVA) + 0x2F0
        )),
        "{}",
        dropped[0]
    );
}

// ===========================================================================
// Wave 6 task 11b: `read_pe_seh_targets` (VectRE's request)
// ===========================================================================

use rdex::pe_seh::{ScopeRecognition, read_pe_seh_targets, read_pe_seh_targets_with};

/// A fourth handled function, beside the scope fixture's three.
const SECOND_BEGIN: u32 = TEXT_RVA + 0x70;
const INFO_SECOND: u32 = DATA_RVA + 0x280;

/// [`scope_fixture`] with the nameless handler at `GS_SEH_HANDLER_RVA` over
/// `first` (the function `TEXT_RVA + 0x40..0x50`), and — when `second` is
/// given — a fourth function `TEXT_RVA + 0x70..0x80` naming the same handler
/// over `second`.
fn seh_fixture(first: &[ScopeEntry], second: Option<&[ScopeEntry]>) -> Vec<u8> {
    let imports = build_import_blob(
        RDATA_RVA,
        8,
        &[Library::new(
            "ntdll.dll",
            &[Wanted::Name("__C_specific_handler")],
        )],
    );
    let slot = imports.slot_of("__C_specific_handler");
    let mut code = vec![0xC3u8; 0x300];
    let disp = i64::from(slot) - i64::from(THUNK_RVA + 6);
    let thunk = THUNK_RVA - TEXT_RVA;
    code[thunk as usize] = 0xFF;
    code[thunk as usize + 1] = 0x25;
    code[thunk as usize + 2..thunk as usize + 6].copy_from_slice(&(disp as i32).to_le_bytes());
    let mut data = vec![0u8; 0x300];
    let c_specific = unwind_info(
        THUNK_RVA,
        &scope_table_bytes(&[
            ScopeEntry::new(TEXT_RVA, TEXT_RVA + 0x10, FILTER_RVA, TEXT_RVA + 0x08),
            ScopeEntry::new(TEXT_RVA + 0x10, TEXT_RVA + 0x20, 1, TEXT_RVA + 0x18),
            ScopeEntry::new(TEXT_RVA + 0x20, TEXT_RVA + 0x30, FINALLY_RVA, 0),
        ]),
    );
    data[..c_specific.len()].copy_from_slice(&c_specific);
    let first = unwind_info(GS_SEH_HANDLER_RVA, &scope_table_bytes(first));
    data[0x100..0x100 + first.len()].copy_from_slice(&first);
    let unknown = unwind_info(UNKNOWN_HANDLER_RVA, &0xFFFF_FFFFu32.to_le_bytes());
    data[0x200..0x200 + unknown.len()].copy_from_slice(&unknown);
    let mut pdata = vec![
        (TEXT_RVA, TEXT_RVA + 0x30, INFO_C_SPECIFIC),
        (TEXT_RVA + 0x40, TEXT_RVA + 0x50, INFO_GS_SEH),
        (TEXT_RVA + 0x60, TEXT_RVA + 0x70, INFO_UNKNOWN),
    ];
    if let Some(second) = second {
        let second = unwind_info(GS_SEH_HANDLER_RVA, &scope_table_bytes(second));
        data[0x280..0x280 + second.len()].copy_from_slice(&second);
        pdata.push((SECOND_BEGIN, SECOND_BEGIN + 0x10, INFO_SECOND));
    }
    Fixture::x64()
        .section(Section::text(code))
        .imports(&imports)
        .section(Section::data(data))
        .exception_directory(PDATA_RVA, &build_exception_blob(&pdata))
        .build()
}

/// A scope record of the function `TEXT_RVA + 0x40..0x50` that passes the
/// structural test: an `__except` with a filter, its landing pad inside.
fn good_record() -> ScopeEntry {
    ScopeEntry::new(
        TEXT_RVA + 0x40,
        TEXT_RVA + 0x50,
        FILTER_RVA,
        TEXT_RVA + 0x48,
    )
}

#[test]
fn aggregate_scope_provenance_uses_the_known_layout_not_the_dispatch_kind() {
    let (file, _) = scope_fixture();
    let image = PeImage::load(&file).expect("fixture loads");
    let handler = image.base() + u64::from(GS_SEH_HANDLER_RVA);
    for (label, expected) in [
        (
            Some("__C_specific_handler_noexcept"),
            Some(ScopeRecognition::Name),
        ),
        (Some("private_noexcept"), Some(ScopeRecognition::Structure)),
        (None, Some(ScopeRecognition::Structure)),
        (Some("__CxxFrameHandler4"), None),
    ] {
        let symbols = |va| {
            if va == handler {
                label.map(str::to_owned)
            } else {
                None
            }
        };
        let targets = read_pe_seh_targets_with(&image, &symbols).expect("reads");
        let row = targets
            .functions
            .iter()
            .find(|f| f.handler_rva == GS_SEH_HANDLER_RVA)
            .unwrap();
        assert_eq!(row.recognised, expected, "{label:?}");
        assert_eq!(row.handler_kind, label.map(HandlerKind::from_name));
        match expected {
            Some(_) => assert_eq!(row.scope_table.as_ref().unwrap().entries, [good_record()]),
            None => assert!(row.scope_table.is_none()),
        }
    }
}

#[test]
fn seh_targets_name_every_handler_and_read_a_table_only_when_something_says_it_is_one() {
    let (file, _) = scope_fixture();
    let image = PeImage::load(&file).expect("loads");
    let base = image.base();
    let targets = read_pe_seh_targets(&image).expect("reads");
    assert_eq!(
        targets.handlers,
        vec![THUNK_RVA, GS_SEH_HANDLER_RVA, UNKNOWN_HANDLER_RVA]
    );
    let function = |begin: u32| {
        targets
            .functions
            .iter()
            .find(|f| f.begin == begin)
            .unwrap_or_else(|| panic!("no function at {begin:#x}: {targets:#?}"))
    };
    // By name: the import thunk's `__C_specific_handler`.
    let named = function(TEXT_RVA);
    assert_eq!(named.handler_kind, Some(HandlerKind::CSpecificHandler));
    assert_eq!(named.recognised, Some(ScopeRecognition::Name));
    assert_eq!(named.scope_table.as_ref().map(|t| t.entries.len()), Some(3));
    // No name and no measured shape (its code is `ret`s): the structure.
    let structural = function(TEXT_RVA + 0x40);
    assert_eq!(structural.handler_kind, None);
    assert_eq!(structural.recognised, Some(ScopeRecognition::Structure));
    assert_eq!(
        structural.scope_table.as_ref().map(|t| t.entries.clone()),
        Some(vec![good_record()])
    );
    // Data that reads as 0xFFFFFFFF records: not a table, and said so.
    let unknown = function(TEXT_RVA + 0x60);
    assert_eq!((unknown.recognised, &unknown.scope_table), (None, &None));
    assert_eq!(targets.diagnostics.by_code("PE0111").len(), 1);
    let refused = targets.diagnostics.by_code("PE0112");
    assert_eq!(refused.len(), 1, "{}", targets.diagnostics);
    assert!(
        refused[0].message.contains("MAX_SCOPE_RECORDS"),
        "{}",
        refused[0]
    );

    // With the PDB's name for the nameless handler, the name decides.
    let symbols = |va: u64| {
        (va == base + u64::from(GS_SEH_HANDLER_RVA)).then(|| "__GSHandlerCheck_SEH".to_string())
    };
    let with_names = read_pe_seh_targets_with(&image, &symbols).expect("reads");
    let gs = with_names
        .functions
        .iter()
        .find(|f| f.begin == TEXT_RVA + 0x40)
        .unwrap();
    assert_eq!(gs.handler_kind, Some(HandlerKind::GsHandlerCheckSeh));
    assert_eq!(gs.recognised, Some(ScopeRecognition::Name));

    // VectRE's raw shape: the four RVAs as stored, per recognised table.
    assert_eq!(
        targets.scopes(),
        vec![
            (
                THUNK_RVA,
                vec![
                    TEXT_RVA,
                    TEXT_RVA + 0x10,
                    FILTER_RVA,
                    TEXT_RVA + 0x08,
                    TEXT_RVA + 0x10,
                    TEXT_RVA + 0x20,
                    1,
                    TEXT_RVA + 0x18,
                    TEXT_RVA + 0x20,
                    TEXT_RVA + 0x30,
                    FINALLY_RVA,
                    0,
                ]
            ),
            (
                GS_SEH_HANDLER_RVA,
                vec![
                    TEXT_RVA + 0x40,
                    TEXT_RVA + 0x50,
                    FILTER_RVA,
                    TEXT_RVA + 0x48
                ]
            ),
        ]
    );

    // The seeds: every handler, the filter, the finally — never a
    // JumpTarget (the `__except` block inside the function).
    let (seeds, diagnostics) = targets.seeds(&image);
    assert!(diagnostics.is_empty(), "{diagnostics}");
    assert_eq!(
        seeds,
        vec![
            Seed::new(base + u64::from(FILTER_RVA), EntryKind::ScopeFilter),
            Seed::new(base + u64::from(FINALLY_RVA), EntryKind::ScopeHandler),
            Seed::new(base + u64::from(THUNK_RVA), EntryKind::ExceptionHandler),
            Seed::new(
                base + u64::from(GS_SEH_HANDLER_RVA),
                EntryKind::ExceptionHandler
            ),
            Seed::new(
                base + u64::from(UNKNOWN_HANDLER_RVA),
                EntryKind::ExceptionHandler
            ),
        ]
    );
    for jump_target in [TEXT_RVA + 0x08, TEXT_RVA + 0x18, TEXT_RVA + 0x48] {
        assert!(
            seeds.iter().all(|s| s.va != base + u64::from(jump_target)),
            "the __except block at {jump_target:#x} is not a function start"
        );
    }
}

/// Each clause of the structural test, broken alone in one record of the
/// nameless handler's table: the handler's data is then not read as a scope
/// table, and the note names the clause. The control (the constant
/// `EXCEPTION_EXECUTE_HANDLER` with the landing pad inside) is read.
#[test]
fn every_clause_of_the_structural_test_refuses_a_table_alone() {
    let t = TEXT_RVA;
    let cases: [(&str, ScopeEntry, Option<&str>); 7] = [
        (
            "control: EXCEPTION_EXECUTE_HANDLER, landing pad inside",
            ScopeEntry::new(t + 0x40, t + 0x50, 1, t + 0x48),
            None,
        ),
        (
            "begin not below end",
            ScopeEntry::new(t + 0x48, t + 0x44, FILTER_RVA, t + 0x48),
            Some("is not below EndAddress"),
        ),
        (
            "the __try range outside the function",
            ScopeEntry::new(t + 0x40, t + 0x58, FILTER_RVA, t + 0x48),
            Some("is not inside one range of the function"),
        ),
        (
            "HandlerAddress neither 1 nor code",
            ScopeEntry::new(t + 0x40, t + 0x50, DATA_RVA + 0x10, t + 0x48),
            Some("is neither 1 (EXCEPTION_EXECUTE_HANDLER) nor code"),
        ),
        (
            "JumpTarget outside the function",
            ScopeEntry::new(t + 0x40, t + 0x50, FILTER_RVA, t + 0x08),
            Some("is not inside the function"),
        ),
        (
            "a __finally whose handler is the constant 1",
            ScopeEntry::new(t + 0x40, t + 0x50, 1, 0),
            Some("(a __finally) and HandlerAddress 0x1 is not code"),
        ),
        (
            "a __finally whose handler is not code",
            ScopeEntry::new(t + 0x40, t + 0x50, DATA_RVA + 0x10, 0),
            Some("(a __finally) and HandlerAddress"),
        ),
    ];
    for (what, record, refusal) in cases {
        let image = PeImage::load(&seh_fixture(&[good_record(), record], None)).expect("loads");
        let targets = read_pe_seh_targets(&image).expect("reads");
        let function = targets
            .functions
            .iter()
            .find(|f| f.begin == t + 0x40)
            .expect("the function is there");
        let ranges = function.ranges();
        let table = ScopeTable {
            entries: vec![good_record(), record],
        };
        let mismatch = rdex::scope_structure_mismatch(&image, &ranges, &table);
        match refusal {
            None => {
                assert_eq!(mismatch, None, "{what}");
                assert_eq!(
                    function.recognised,
                    Some(ScopeRecognition::Structure),
                    "{what}"
                );
            }
            Some(clause) => {
                assert!(
                    mismatch.as_deref().is_some_and(|m| m.contains(clause)),
                    "{what}: {mismatch:?}"
                );
                assert_eq!(function.scope_table, None, "{what}: read anyway");
                let note = targets.diagnostics.by_code("PE0112");
                assert!(
                    note.iter()
                        .any(|n| n.message.contains(clause) && n.message.contains("record 1")),
                    "{what}: {}",
                    targets.diagnostics
                );
            }
        }
    }
}

/// The structural rule is per handler: one function naming it whose data
/// fails is enough to read none of that handler's tables — a rule that holds
/// "mostly" is a guess.
#[test]
fn one_failing_function_leaves_every_table_of_its_handler_unread() {
    let good_second = [ScopeEntry::new(
        SECOND_BEGIN,
        SECOND_BEGIN + 0x10,
        FILTER_RVA,
        SECOND_BEGIN + 0x08,
    )];
    let image = PeImage::load(&seh_fixture(&[good_record()], Some(&good_second))).expect("loads");
    let targets = read_pe_seh_targets(&image).expect("reads");
    let recognised = |targets: &rdex::SehTargets, begin: u32| {
        targets
            .functions
            .iter()
            .find(|f| f.begin == begin)
            .and_then(|f| f.recognised)
    };
    assert_eq!(
        recognised(&targets, TEXT_RVA + 0x40),
        Some(ScopeRecognition::Structure)
    );
    assert_eq!(
        recognised(&targets, SECOND_BEGIN),
        Some(ScopeRecognition::Structure)
    );

    // The second function's landing pad moved into the first function.
    let bad_second = [ScopeEntry::new(
        SECOND_BEGIN,
        SECOND_BEGIN + 0x10,
        FILTER_RVA,
        TEXT_RVA + 0x48,
    )];
    let image = PeImage::load(&seh_fixture(&[good_record()], Some(&bad_second))).expect("loads");
    let targets = read_pe_seh_targets(&image).expect("reads");
    assert_eq!(recognised(&targets, TEXT_RVA + 0x40), None);
    assert_eq!(recognised(&targets, SECOND_BEGIN), None);
    let note = targets.diagnostics.by_code("PE0112");
    assert_eq!(note.len(), 2, "{}", targets.diagnostics);
    assert!(
        note.iter().any(|n| n
            .message
            .contains(&format!("the function at RVA {SECOND_BEGIN:#x}"))
            && n.message.contains("JumpTarget")),
        "{}",
        targets.diagnostics
    );
}

/// A PE32 image has no `.pdata`: no handler, no table, no error — its
/// handlers are the SafeSEH table's.
#[test]
fn a_pe32_image_has_no_seh_targets() {
    let file = Fixture::x86().section(Section::text(text())).build();
    let image = PeImage::load(&file).expect("loads");
    let targets = read_pe_seh_targets(&image).expect("reads");
    assert!(targets.handlers.is_empty() && targets.functions.is_empty());
}
