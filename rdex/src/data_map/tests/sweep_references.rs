//! Task K3h-d: the tests the mutation sweep over the K3 lines of
//! `data_map/references.rs` asked for. The record is `rdex/tests/mutants.recorded`.

#[allow(unused_imports)]
use super::*;
use crate::cancel::Checkpoint;
use crate::data_map::references::{Found, gather};
use crate::diagnostics::{DATA_MAP_CEILING, Diagnostics, STRING_UNTERMINATED};
use crate::function_map::test_image::{self, CODE, RDATA};

/// The x86 image base [`test_image::build`] writes.
const BASE32: u64 = 0x1000_0000;

/// What [`gather`] gives for `image`, with no relocated words.
fn gathered(
    image: &PeImage,
    relocated_words_read: bool,
    ceilings: &Ceilings,
) -> (Found, Diagnostics, Vec<PartialReason>) {
    let mut diagnostics = Diagnostics::new();
    let mut partial = Vec::new();
    let parsed = ParsedImage::new(image);
    let checkpoint = Checkpoint::never();
    let scanned = super::super::references::scan(
        &parsed,
        ceilings,
        &checkpoint,
        &mut diagnostics,
        &mut partial,
    )
    .expect("no probe");
    let found = gather(
        &parsed,
        scanned,
        &[],
        relocated_words_read,
        ceilings,
        &Checkpoint::never(),
        &mut diagnostics,
        &mut partial,
    )
    .expect("no probe");
    (found, diagnostics, partial)
}

/// The strings found, as `(start, end)`.
fn string_spans(found: &Found) -> Vec<(u32, u32)> {
    found.strings.iter().map(|s| (s.start, s.end)).collect()
}

/// The `PE0258` messages.
fn unterminated(diagnostics: &Diagnostics) -> Vec<String> {
    diagnostics
        .by_code(STRING_UNTERMINATED)
        .iter()
        .map(|d| d.message.clone())
        .collect()
}

/// An x64 image: `code` at 0x1000 and `rdata` read-only at 0x2000.
fn x64_rdata(code: Vec<u8>, rdata: Vec<u8>) -> PeImage {
    test_image::build(
        true,
        &[
            (".text", 0x1000, CODE, code),
            (".rdata", 0x2000, RDATA, rdata),
        ],
        &[],
        0x1000,
    )
}

/// A UTF-16LE encoding of `units`.
fn wide(units: &[u16]) -> Vec<u8> {
    units.iter().flat_map(|u| u.to_le_bytes()).collect()
}

/// A section's file bytes end at its `VirtualSize`, not at its
/// `SizeOfRawData` rounded to the file alignment: a run reaching the
/// declared end is unterminated even where the file's padding past it is
/// zero.
#[test]
fn a_run_ends_at_the_virtual_size_not_at_the_raw_size_past_it() {
    let mut rdata = vec![0u8; 0x100];
    rdata.extend_from_slice(b"BBBBB");
    assert_eq!(rdata.len(), 0x105, "a VirtualSize short of the raw 0x200");
    let image = x64_rdata(Code::new().lea_rcx(0x2100).done(), rdata);
    let (found, diagnostics, _) = gathered(&image, true, &Ceilings::default());
    assert_eq!(
        string_spans(&found),
        vec![],
        "the run ends at VirtualSize 0x105 with no terminator: no string"
    );
    let messages = unterminated(&diagnostics);
    assert_eq!(messages.len(), 1, "{diagnostics}");
    assert!(
        messages[0].contains("its section's bytes, which end at 0x140002105"),
        "the run is unterminated at the section's VirtualSize: {}",
        messages[0]
    );
}

/// A section is code when it is executable **or** holds code: a string in
/// a section marked only `IMAGE_SCN_CNT_CODE`, or only
/// `IMAGE_SCN_MEM_EXECUTE`, is not read as a string.
#[test]
fn a_section_that_only_holds_code_or_is_only_executable_holds_no_strings() {
    // CNT_CODE | MEM_READ, no MEM_EXECUTE; and INITIALIZED_DATA |
    // MEM_EXECUTE | MEM_READ, no CNT_CODE.
    for characteristics in [0x4000_0020u32, 0x6000_0040] {
        let mut bytes = Vec::new();
        put(&mut bytes, 0x10, b"in code\0");
        bytes.resize(0x40, 0);
        let image = test_image::build(
            true,
            &[
                (".text", 0x1000, CODE, Code::new().lea_rcx(0x2010).done()),
                (".code2", 0x2000, characteristics, bytes),
            ],
            &[],
            0x1000,
        );
        let (found, _, _) = gathered(&image, true, &Ceilings::default());
        assert_eq!(
            string_spans(&found),
            vec![],
            "characteristics {characteristics:#x} make a code section: no string in it"
        );
    }
}

/// An access at the first byte past a data section, in a gap before the
/// next one, is in no section and starts no access group.
#[test]
fn an_access_at_a_sections_end_is_in_no_section() {
    let code = Code::new().mov_eax(0x3010).mov_eax(0x4000).done();
    let image = test_image::build(
        true,
        &[
            (".text", 0x1000, CODE, code),
            (".data", 0x3000, DATA, vec![0x11; 0x100]),
            (".rdata", 0x5000, RDATA, vec![0x22; 0x100]),
        ],
        &[],
        0x1000,
    );
    let (found, _, _) = gathered(&image, true, &Ceilings::default());
    let groups: Vec<(u32, u32)> = found.groups.iter().map(|g| (g.start, g.end)).collect();
    assert_eq!(
        groups,
        vec![(0x3010, 0x3014)],
        "0x4000 is the end of .data (0x3000 + 0x1000) and in no section"
    );
    assert_eq!(found.named, vec![0x3010, 0x4000], "both are named");
}

/// `PE0259` for the referenced addresses reaches the cap plus the namings
/// dropped past it.
#[test]
fn the_reference_ceiling_reaches_the_cap_plus_what_was_dropped() {
    let rdata = vec![0x11u8; 0x100];
    let code = Code::new()
        .lea_rcx(0x2010)
        .lea_rcx(0x2020)
        .lea_rcx(0x2030)
        .done();
    let image = x64_rdata(code, rdata);
    let ceilings = Ceilings {
        references: 2,
        ..Ceilings::default()
    };
    let (_, diagnostics, partial) = gathered(&image, true, &ceilings);
    let reached: Vec<(u64, u64)> = partial
        .iter()
        .filter_map(|r| match r {
            PartialReason::Ceiling {
                limit: "MAX_DATA_REFERENCED_ADDRESSES",
                cap,
                reached,
            } => Some((*cap, *reached)),
            _ => None,
        })
        .collect();
    assert_eq!(
        reached,
        vec![(2, 3)],
        "two kept and one dropped: the count reached is 2 + 1"
    );
    let ceiling = diagnostics.by_code(DATA_MAP_CEILING);
    assert!(
        ceiling
            .iter()
            .any(|d| d.message.contains("the count reached is 3")),
        "{diagnostics}"
    );
}

/// Which addresses start an object (taken or an array base), which are
/// named at all (taken or accessed), and which are written: an array base
/// alone is a start and not named; an access alone is named and not a
/// start; a taking is both.
#[test]
fn starts_named_and_written_are_told_apart_by_how_the_code_names_them() {
    let x = BASE32 as u32 + 0x2010; // array base
    let y = BASE32 as u32 + 0x2020; // read
    let w = BASE32 as u32 + 0x2030; // written
    let z = BASE32 as u32 + 0x2040; // taken
    let mut code = vec![0x8B, 0x0C, 0x95]; // mov ecx, [edx*4 + x]
    code.extend_from_slice(&x.to_le_bytes());
    code.push(0xA1); // mov eax, [y]
    code.extend_from_slice(&y.to_le_bytes());
    code.push(0xA3); // mov [w], eax
    code.extend_from_slice(&w.to_le_bytes());
    code.push(0xB8); // mov eax, z
    code.extend_from_slice(&z.to_le_bytes());
    code.push(0xC3);
    let image = test_image::build(
        false,
        &[
            (".text", 0x1000, CODE, code),
            (".data", 0x2000, DATA, vec![0x11; 0x100]),
        ],
        &[],
        0x1000,
    );
    let (found, _, _) = gathered(&image, true, &Ceilings::default());
    assert_eq!(
        found.starts,
        vec![0x2010, 0x2040],
        "the array base and the taking start objects"
    );
    assert_eq!(
        found.named,
        vec![0x2020, 0x2030, 0x2040],
        "the read, the write and the taking are named; the array base is not"
    );
    assert_eq!(found.written, vec![0x2030], "only the store writes");
}

/// A string in a writable section is not read: its bytes are not only the
/// file's.
#[test]
fn a_string_in_a_writable_section_is_not_read() {
    let mut data = Vec::new();
    put(&mut data, 0x10, b"writable text\0");
    data.resize(0x40, 0);
    let image = test_image::build(
        true,
        &[
            (".text", 0x1000, CODE, Code::new().lea_rcx(0x3010).done()),
            (".data", 0x3000, DATA, data),
        ],
        &[],
        0x1000,
    );
    let (found, diagnostics, _) = gathered(&image, true, &Ceilings::default());
    assert_eq!(
        string_spans(&found),
        vec![],
        "no string in .data: {diagnostics}"
    );
}

/// Each reading is charged by the bytes it looks at, up to its terminator or
/// the first unit no string holds (task K3h-g; the whole window of
/// `MAX_DATA_STRING_BYTES + 2` was charged before, 18 bytes an address
/// here). A chunk is charged before it is looked at and what lies past the
/// stop is given back: `first\0` costs 6 narrow bytes and 4 wide ones (the
/// unit `fi` is above Latin-1, and the unit after it goes with it), `second\0`
/// 7 and 4, `third\0` 6 and 4, 31 in all.
#[test]
fn the_string_scan_spends_what_each_reading_looks_at_and_reads_up_to_the_budget() {
    let mut rdata = Vec::new();
    put(&mut rdata, 0x10, b"first\0");
    put(&mut rdata, 0x40, b"second\0");
    put(&mut rdata, 0x70, b"third\0");
    rdata.resize(0x100, 0);
    let code = Code::new()
        .lea_rcx(0x2010)
        .lea_rcx(0x2040)
        .lea_rcx(0x2070)
        .done();
    let image = x64_rdata(code, rdata);
    let scan_reached = |partial: &[PartialReason]| -> Vec<(u64, u64)> {
        partial
            .iter()
            .filter_map(|r| match r {
                PartialReason::Ceiling {
                    limit: "MAX_DATA_STRING_SCAN_BYTES",
                    cap,
                    reached,
                } => Some((*cap, *reached)),
                _ => None,
            })
            .collect()
    };
    // 45: the third address's wide chunk (18) fits after 27 spent; all three
    // are read for 31, and no ceiling is reached. The old charge, 54 for
    // three windows, left the third unread.
    let ceilings = Ceilings {
        string_bytes: 16,
        string_scan: 45,
        ..Ceilings::default()
    };
    let (found, diagnostics, partial) = gathered(&image, true, &ceilings);
    assert_eq!(
        string_spans(&found),
        vec![(0x2010, 0x2016), (0x2040, 0x2047), (0x2070, 0x2076)],
        "three short strings fit a budget below three windows: {diagnostics}"
    );
    assert_eq!(scan_reached(&partial), vec![], "no ceiling: {diagnostics}");
    // 36: after 21 spent, the third address's first narrow chunk (17) does
    // not fit; the count reached is what was spent.
    let ceilings = Ceilings {
        string_bytes: 16,
        string_scan: 36,
        ..Ceilings::default()
    };
    let (found, diagnostics, partial) = gathered(&image, true, &ceilings);
    assert_eq!(
        string_spans(&found),
        vec![(0x2010, 0x2016), (0x2040, 0x2047)],
        "{diagnostics}"
    );
    assert_eq!(
        scan_reached(&partial),
        vec![(36, 21)],
        "the third address is past the budget, and 21 bytes were looked at"
    );
}

/// A lone character at the last byte of a section is ambiguous between the
/// two readings, and neither is a run: it is no string and no `PE0258`.
#[test]
fn one_character_at_a_sections_end_is_no_unterminated_run() {
    let mut rdata = vec![0u8; 0x100];
    rdata.push(b'A');
    let image = x64_rdata(Code::new().lea_rcx(0x2100).done(), rdata);
    let (found, diagnostics, _) = gathered(&image, true, &Ceilings::default());
    assert_eq!(string_spans(&found), vec![]);
    assert_eq!(
        unterminated(&diagnostics),
        Vec::<String>::new(),
        "one narrow character and no wide one are not a run"
    );
}

/// A UTF-16 run of ASCII text reaching the section's end with no zero unit
/// reads narrow as one character and is an unterminated UTF-16 run.
#[test]
fn an_unterminated_wide_run_at_a_sections_end_is_a_utf16_pe0258() {
    let mut rdata = vec![0u8; 0x100];
    rdata.extend_from_slice(&wide(&[0x41, 0x42, 0x43, 0x44]));
    let image = x64_rdata(Code::new().lea_rcx(0x2100).done(), rdata);
    let (found, diagnostics, _) = gathered(&image, true, &Ceilings::default());
    assert_eq!(string_spans(&found), vec![]);
    let messages = unterminated(&diagnostics);
    assert_eq!(messages.len(), 1, "{diagnostics}");
    assert!(
        messages[0].starts_with("the UTF-16 run of characters referenced at 0x140002100"),
        "{}",
        messages[0]
    );
}

/// A reference into a string already read that ends at its terminator is
/// its tail, not a string; the string's proofs name the code reference at
/// the string's own address.
#[test]
fn a_reference_to_a_strings_tail_is_no_string_and_the_proof_names_the_address() {
    let mut rdata = Vec::new();
    put(&mut rdata, 0x10, b"hello\0");
    rdata.resize(0x40, 0);
    let code = Code::new().lea_rcx(0x2010).lea_rcx(0x2012).done();
    let image = x64_rdata(code, rdata);
    let (found, _, _) = gathered(&image, true, &Ceilings::default());
    assert_eq!(
        string_spans(&found),
        vec![(0x2010, 0x2016)],
        "`lea [s + 2]` names the tail of the string at 0x2010"
    );
    assert_eq!(
        found.strings[0].proofs,
        vec![
            ProofStep::CodeReference {
                site: BASE + 0x1000,
                address: BASE + 0x2010,
            },
            ProofStep::StringTerminator {
                at: BASE + 0x2015,
                unit: 1,
            },
        ]
    );
}

/// Past 64 listed `PE0258`s the rest are counted in one more.
#[test]
fn unterminated_runs_past_the_listed_ones_are_counted_in_one_more() {
    let rdata = vec![b'A'; 0x100];
    let mut code = Code::new();
    for i in 0..66 {
        code.lea_rcx(0x2000 + i);
    }
    let image = x64_rdata(code.done(), rdata);
    let (found, diagnostics, _) = gathered(&image, true, &Ceilings::default());
    assert_eq!(string_spans(&found), vec![]);
    let messages = unterminated(&diagnostics);
    assert_eq!(messages.len(), 65, "64 listed and one count: {diagnostics}");
    assert!(
        messages[64].starts_with("2 more referenced runs of characters"),
        "{}",
        messages[64]
    );
}

/// A narrow string of exactly `MAX_DATA_STRING_BYTES` characters, its NUL
/// the byte after the cap, is a string.
#[test]
fn a_narrow_string_of_exactly_the_cap_is_a_string() {
    let mut rdata = Vec::new();
    put(&mut rdata, 0x10, b"ABCDEFGHIJKLMNOP\0");
    rdata.resize(0x40, 0);
    let image = x64_rdata(Code::new().lea_rcx(0x2010).done(), rdata);
    let ceilings = Ceilings {
        string_bytes: 16,
        ..Ceilings::default()
    };
    let (found, diagnostics, _) = gathered(&image, true, &ceilings);
    assert_eq!(
        found
            .strings
            .iter()
            .map(|s| (s.start, s.end, s.kind.clone()))
            .collect::<Vec<_>>(),
        vec![(
            0x2010,
            0x2021,
            ItemKind::String {
                encoding: StringEncoding::Narrow,
                chars: 16
            }
        )],
        "{diagnostics}"
    );
}

/// A UTF-16 string of exactly `MAX_DATA_STRING_BYTES / 2` units, its zero
/// unit just past the cap, is a string.
#[test]
fn a_wide_string_of_exactly_the_cap_is_a_string() {
    let mut rdata = Vec::new();
    put(
        &mut rdata,
        0x10,
        &wide(&[0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0]),
    );
    rdata.resize(0x40, 0);
    let image = x64_rdata(Code::new().lea_rcx(0x2010).done(), rdata);
    let ceilings = Ceilings {
        string_bytes: 16,
        ..Ceilings::default()
    };
    let (found, diagnostics, _) = gathered(&image, true, &ceilings);
    assert_eq!(
        found
            .strings
            .iter()
            .map(|s| (s.start, s.end, s.kind.clone()))
            .collect::<Vec<_>>(),
        vec![(
            0x2010,
            0x2022,
            ItemKind::String {
                encoding: StringEncoding::Utf16,
                chars: 8
            }
        )],
        "{diagnostics}"
    );
}

/// An unterminated narrow run with an invalid byte in it is not a run of
/// characters: no `PE0258`.
#[test]
fn an_invalid_byte_in_an_unterminated_narrow_run_makes_no_run() {
    let mut rdata = vec![0u8; 0x101];
    rdata.extend_from_slice(b"AB\xffCD");
    // Odd, so there is no wide reading.
    let image = x64_rdata(Code::new().lea_rcx(0x2101).done(), rdata);
    let (found, diagnostics, _) = gathered(&image, true, &Ceilings::default());
    assert_eq!(string_spans(&found), vec![]);
    assert_eq!(
        unterminated(&diagnostics),
        Vec::<String>::new(),
        "0xff is no UTF-8: the run is invalid, not unterminated"
    );
}

/// A narrow run cut inside a character at the end of what was read is
/// unterminated, not invalid.
#[test]
fn a_narrow_run_cut_inside_a_character_is_unterminated() {
    let mut rdata = vec![0u8; 0x101];
    rdata.extend_from_slice(b"ABCD\xc3");
    let image = x64_rdata(Code::new().lea_rcx(0x2101).done(), rdata);
    let (_, diagnostics, _) = gathered(&image, true, &Ceilings::default());
    let messages = unterminated(&diagnostics);
    assert_eq!(messages.len(), 1, "{diagnostics}");
    assert!(
        messages[0].starts_with("the narrow run of characters referenced at 0x140002101"),
        "{}",
        messages[0]
    );
}

/// An unterminated UTF-16 run reads `MAX_DATA_STRING_BYTES / 2` units: the
/// unit past them (the terminator's slot) is not judged.
#[test]
fn an_unterminated_wide_run_reads_only_the_capped_units() {
    let mut rdata = Vec::new();
    put(&mut rdata, 0x10, &wide(&[0x41, 0x42, 0x0201, 0x41]));
    rdata.resize(0x40, 0);
    let image = x64_rdata(Code::new().lea_rcx(0x2010).done(), rdata);
    let ceilings = Ceilings {
        string_bytes: 4,
        ..Ceilings::default()
    };
    let (_, diagnostics, _) = gathered(&image, true, &ceilings);
    let messages = unterminated(&diagnostics);
    assert_eq!(messages.len(), 1, "{diagnostics}");
    assert!(
        messages[0].starts_with("the UTF-16 run of characters referenced at 0x140002010")
            && messages[0].contains("MAX_DATA_STRING_BYTES (4)"),
        "the two units under the cap are a run past it: {}",
        messages[0]
    );
}

/// A high surrogate cut at the end of an unterminated UTF-16 run is the
/// end of what was read, not an invalid unit.
#[test]
fn a_high_surrogate_cut_at_the_cap_ends_an_unterminated_wide_run() {
    let mut rdata = Vec::new();
    put(&mut rdata, 0x10, &wide(&[0x41, 0x42, 0x43, 0xD800, 0x45]));
    rdata.resize(0x40, 0);
    let image = x64_rdata(Code::new().lea_rcx(0x2010).done(), rdata);
    let ceilings = Ceilings {
        string_bytes: 8,
        ..Ceilings::default()
    };
    let (_, diagnostics, _) = gathered(&image, true, &ceilings);
    let messages = unterminated(&diagnostics);
    assert_eq!(messages.len(), 1, "{diagnostics}");
    assert!(
        messages[0].starts_with("the UTF-16 run of characters referenced at 0x140002010"),
        "{}",
        messages[0]
    );
}

/// On an image whose relocations were not read, a short string is a
/// pointer's low bytes only at a pointer-aligned address: the same bytes
/// one byte off alignment are a string.
#[test]
fn a_pointer_shaped_string_off_pointer_alignment_is_a_string() {
    let mut rdata = Vec::new();
    // BASE + 0x2a41: `A*`, a zero, then the rest of the address.
    put(&mut rdata, 0x11, &(BASE + 0x2a41).to_le_bytes());
    put(&mut rdata, 0x20, &(BASE + 0x2a41).to_le_bytes());
    rdata.resize(0x40, 0);
    let code = Code::new().lea_rcx(0x2011).lea_rcx(0x2020).done();
    let image = x64_rdata(code, rdata);
    assert!(image.size_of_image() > 0x2a41);
    let (found, _, _) = gathered(&image, false, &Ceilings::default());
    assert_eq!(
        string_spans(&found),
        vec![(0x2011, 0x2014)],
        "the misaligned copy is a string; the aligned one is a pointer"
    );
}

/// A string and its terminator filling exactly one pointer-aligned word
/// whose value is an address of the image are a pointer.
#[test]
fn a_string_filling_exactly_one_pointer_word_that_is_an_address_is_a_pointer() {
    // x86, its base moved to 0x0041_0000 so that `AAA\0` is base + 0x4141.
    let base: u32 = 0x0041_0000;
    let mut rdata = Vec::new();
    put(&mut rdata, 0x10, b"AAA\0");
    put(&mut rdata, 0x20, b"zzz\0");
    rdata.resize(0x40, 0);
    let mut code = Vec::new();
    for rva in [0x2010u32, 0x2020] {
        code.push(0x68); // push imm32
        code.extend_from_slice(&(base + rva).to_le_bytes());
    }
    code.push(0xC3);
    let mut file = test_image::build_file(
        false,
        &[
            (".text", 0x1000, CODE, code),
            (".rdata", 0x2000, RDATA, rdata),
            (".data", 0x4000, DATA, vec![0; 0x200]),
        ],
        &[],
        0x1000,
    );
    let image_base = test_image::OPTIONAL_HEADER + 28;
    file[image_base..image_base + 4].copy_from_slice(&base.to_le_bytes());
    let image = PeImage::load(&file).expect("the test image loads");
    assert_eq!(image.base(), u64::from(base));
    assert!(image.size_of_image() > 0x4141);
    let (found, _, _) = gathered(&image, false, &Ceilings::default());
    assert_eq!(
        string_spans(&found),
        vec![(0x2020, 0x2024)],
        "`AAA` and its NUL are the four bytes of base + 0x4141; `zzz` is no address"
    );
}

/// A word whose value is the image's end, one past its last byte, is no
/// address of the image: the string it reads as stays a string.
#[test]
fn a_word_whose_value_is_the_images_end_is_not_a_pointer() {
    let mut rdata = Vec::new();
    put(&mut rdata, 0x10, &(BASE + 0x3141).to_le_bytes());
    put(&mut rdata, 0x20, &(BASE + 0x3140).to_le_bytes());
    rdata.resize(0x40, 0);
    let code = Code::new().lea_rcx(0x2010).lea_rcx(0x2020).done();
    let mut file = test_image::build_file(
        true,
        &[
            (".text", 0x1000, CODE, code),
            (".rdata", 0x2000, RDATA, rdata),
        ],
        &[],
        0x1000,
    );
    let size_of_image = test_image::OPTIONAL_HEADER + 56;
    file[size_of_image..size_of_image + 4].copy_from_slice(&0x3141u32.to_le_bytes());
    let image = PeImage::load(&file).expect("the test image loads");
    assert_eq!(image.size_of_image(), 0x3141);
    let (found, _, _) = gathered(&image, false, &Ceilings::default());
    assert_eq!(
        string_spans(&found),
        vec![(0x2010, 0x2013)],
        "base + 0x3141 is the image's end and no address of it; base + 0x3140 is its last byte"
    );
}

// ===========================================================================
// Task K3h-g: the scan charged by what it looks at
// ===========================================================================

/// A string longer than one scan chunk (256 bytes) is read chunk after
/// chunk from where it starts, whole.
#[test]
fn a_string_longer_than_a_scan_chunk_is_read_whole() {
    let mut rdata = vec![0u8; 0x400];
    let text: Vec<u8> = (0..300u32).map(|i| b'a' + (i % 26) as u8).collect();
    put(&mut rdata, 0x10, &text);
    let image = x64_rdata(Code::new().lea_rcx(0x2010).done(), rdata);
    let (found, diagnostics, _) = gathered(&image, true, &Ceilings::default());
    assert_eq!(
        string_spans(&found),
        vec![(0x2010, 0x2010 + 301)],
        "{diagnostics}"
    );
}

/// A wide reading the budget cannot pay for leaves its address unread, as
/// a narrow one does, and the `PE0259` counts every address left: here the
/// first and second addresses' narrow readings fit (6 and 7 bytes, a 17-byte
/// chunk charged first) and their wide ones (18) do not; the third's narrow
/// one does not either.
#[test]
fn an_address_whose_wide_reading_the_budget_cannot_pay_for_is_unread() {
    let mut rdata = Vec::new();
    put(&mut rdata, 0x10, b"first\0");
    put(&mut rdata, 0x40, b"second\0");
    put(&mut rdata, 0x70, b"third\0");
    rdata.resize(0x100, 0);
    let code = Code::new()
        .lea_rcx(0x2010)
        .lea_rcx(0x2040)
        .lea_rcx(0x2070)
        .done();
    let image = x64_rdata(code, rdata);
    let ceilings = Ceilings {
        string_bytes: 16,
        string_scan: 23,
        ..Ceilings::default()
    };
    let (found, diagnostics, _) = gathered(&image, true, &ceilings);
    assert_eq!(string_spans(&found), vec![], "{diagnostics}");
    let ceiling = diagnostics.by_code(DATA_MAP_CEILING);
    assert_eq!(ceiling.len(), 1, "{diagnostics}");
    assert!(
        ceiling[0]
            .message
            .contains("the 3 referenced address(es) past it are not read as strings"),
        "{}",
        ceiling[0].message
    );
}

/// The `MAX_DATA_STRING_BYTES` `PE0259` names the longest run past the cap,
/// whichever order the runs come in, and a run that ends at its section's
/// end is not taken for one as long that ends at its terminator.
#[test]
fn the_string_cap_names_the_longest_run_past_it() {
    let reached = |rdata: Vec<u8>, refs: &[u32]| -> String {
        let mut code = Code::new();
        for &at in refs {
            code.lea_rcx(at);
        }
        let image = x64_rdata(code.done(), rdata);
        let ceilings = Ceilings {
            string_bytes: 0x100,
            ..Ceilings::default()
        };
        let (_, diagnostics, _) = gathered(&image, true, &ceilings);
        let ceiling = diagnostics.by_code(DATA_MAP_CEILING);
        ceiling
            .iter()
            .find(|d| d.message.contains("MAX_DATA_STRING_BYTES"))
            .map(|d| d.message.clone())
            .unwrap_or_default()
    };
    // A short run past the cap, then a longer one.
    let mut rdata = vec![b'A'; 0x180];
    rdata.push(0);
    rdata.resize(0x200, 0);
    rdata.extend(std::iter::repeat_n(b'B', 0x300));
    rdata.push(0);
    rdata.resize(0x600, 0);
    let message = reached(rdata, &[0x2000, 0x2200]);
    assert!(
        message.contains("the count reached is 768,")
            && message.contains("the longest runs 768 bytes to its terminator"),
        "{message}"
    );
    // A run of 0x180 to its terminator, then one of 0x180 to its section's
    // end: the first is named.
    let mut rdata = vec![b'A'; 0x180];
    rdata.push(0);
    rdata.resize(0x280, 0);
    rdata.extend(std::iter::repeat_n(b'B', 0x180));
    assert_eq!(
        rdata.len(),
        0x400,
        "the section's file bytes end with the run"
    );
    let message = reached(rdata, &[0x2000, 0x2280]);
    assert!(
        message.contains("the longest runs 384 bytes to its terminator"),
        "{message}"
    );
}
