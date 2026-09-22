//! Wave 6 task 4: the provenance and identity readers over fixtures, each
//! held to a **second statement** of its layout written here from the
//! specification and not from the reader — the Rich header's checksum, the
//! `IMAGE_COR20_HEADER` fields, the overlay's arithmetic, `imagehlp`'s
//! checksum rule, the mitigation bits, the DVRT entry formats, the
//! `pefile` import-hash normalisation and the Authenticode hashing order.
//!
//! The host oracle (`pe_provenance_host_oracle.rs`) holds the same readers
//! to `imagehlp`, `crypt32`/`wintrust`, `ImageDirectoryEntryToDataEx`,
//! `dumpbin`, `pefile` and the D2 fixtures; this file is the half that runs
//! on every host and pins each rule on inputs the shipped samples do not
//! have (a forged Rich key, a `cb` below 72, a truncated section, a DVRT
//! block with padding, an ordinal import from `ws2_32`).

use md5::{Digest as _, Md5};
use sha1::Sha1;
use sha2::Sha256;

use rdex::pe_clr::{
    COMIMAGE_FLAGS_ILONLY, COMIMAGE_FLAGS_NATIVE_ENTRYPOINT, DIRECTORY_COM_DESCRIPTOR,
};
use rdex::pe_dvrt::{DvrtFixup, DvrtKind};
use rdex::pe_image::{checksum, checksum_matches, overlay};
use rdex::pe_rich::{RichEntry, read_rich_header, rich_hash};
use rdex::{
    DigestAlgorithm, PeImage, PeInspect, authentihash, imphash, imphash_string, read_clr_header,
    read_dynamic_relocation_table, security_features,
};

mod pe_fixture;
use pe_fixture::{
    DATA_RVA, DIRECTORY_SECURITY, Fixture, IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_MEM_READ,
    Library, RDATA_RVA, RELOC_RVA, SIZE_OF_HEADERS, Section, TEXT_RVA, Wanted,
    build_certificate_blob, build_debug_blob, build_import_blob,
};

// ===========================================================================
// Shared helpers: independent readings of the built file's headers
// ===========================================================================

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn write32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

/// `e_lfanew`.
fn pe_offset(file: &[u8]) -> usize {
    u32_at(file, 0x3c) as usize
}

/// File offset of the optional header.
fn optional_header(file: &[u8]) -> usize {
    pe_offset(file) + 24
}

/// The section table as `(name, rva, virtual_size, raw_offset, raw_size)`,
/// read here rather than through the crate.
fn section_table(file: &[u8]) -> Vec<(String, u32, u32, u32, u32)> {
    let pe = pe_offset(file);
    let count = u16_at(file, pe + 6) as usize;
    let optional_size = u16_at(file, pe + 20) as usize;
    let table = pe + 24 + optional_size;
    (0..count)
        .map(|i| {
            let at = table + i * 40;
            (
                String::from_utf8_lossy(&file[at..at + 8])
                    .trim_end_matches('\0')
                    .to_string(),
                u32_at(file, at + 12),
                u32_at(file, at + 8),
                u32_at(file, at + 20),
                u32_at(file, at + 16),
            )
        })
        .collect()
}

/// File offset of an RVA inside a section, by the section table.
fn file_offset_of(file: &[u8], rva: u32) -> usize {
    for (_, section_rva, _, raw_offset, raw_size) in section_table(file) {
        if rva >= section_rva && rva < section_rva + raw_size {
            return (raw_offset + rva - section_rva) as usize;
        }
    }
    panic!("RVA {rva:#x} is in no section's raw data");
}

fn text(len: usize) -> Section {
    Section::text(vec![0x90; len])
}

// ===========================================================================
// The Rich header
// ===========================================================================

/// A DOS header (`MZ`, `e_lfanew`), a stub, and a Rich block encoded here
/// from the layout: `DanS ^ key`, three `key`s, the masked pairs, `Rich`,
/// `key`, then `PE\0\0`. The key is [`rich_checksum`]'s, so the block
/// verifies; a caller that wants a forged key passes one.
fn dos_with_rich(stub: &[u8], entries: &[(u16, u16, u32)], forged_key: Option<u32>) -> Vec<u8> {
    let dans_offset = 0x40 + stub.len();
    assert_eq!(dans_offset % 4, 0, "the block is DWORD-aligned");
    let block_len = 16 + 8 * entries.len() + 8;
    let e_lfanew = dans_offset + block_len;
    let mut file = vec![0u8; e_lfanew + 4];
    file[0] = b'M';
    file[1] = b'Z';
    write32(&mut file, 0x3c, e_lfanew as u32);
    file[0x40..dans_offset].copy_from_slice(stub);
    let key = forged_key.unwrap_or_else(|| rich_checksum(&file[..dans_offset], entries));
    let mut at = dans_offset;
    for word in [0x536E_6144 ^ key, key, key, key] {
        write32(&mut file, at, word);
        at += 4;
    }
    for &(tool, build, count) in entries {
        write32(
            &mut file,
            at,
            ((u32::from(tool) << 16) | u32::from(build)) ^ key,
        );
        write32(&mut file, at + 4, count ^ key);
        at += 8;
    }
    file[at..at + 4].copy_from_slice(b"Rich");
    write32(&mut file, at + 4, key);
    file[e_lfanew..e_lfanew + 4].copy_from_slice(b"PE\0\0");
    file
}

/// The checksum rule, stated independently: the DanS offset, plus each
/// byte of the DOS header and stub rotated left by its offset (`e_lfanew`'s
/// four bytes skipped), plus each `comp_id` rotated left by its count.
fn rich_checksum(head: &[u8], entries: &[(u16, u16, u32)]) -> u32 {
    let mut sum = head.len() as u32;
    for (i, &byte) in head.iter().enumerate() {
        if (0x3c..0x40).contains(&i) {
            continue;
        }
        sum = sum.wrapping_add((byte as u32).rotate_left((i % 32) as u32));
    }
    for &(tool, build, count) in entries {
        let comp_id = (u32::from(tool) << 16) | u32::from(build);
        sum = sum.wrapping_add(comp_id.rotate_left(count % 32));
    }
    sum
}

const STUB: &[u8] = b"\x0e\x1f\xba\x0e\x00\xb4\x09\xcd\x21\xb8\x01\x4c\xcd\x21This program cannot be run in DOS mode.\r\r\n$\0\0\0\0\0\0\0";
const ENTRIES: &[(u16, u16, u32)] = &[
    (0x0001, 0x0000, 0x6f),
    (0x0104, 0x8FD3, 0x11),
    (0x0103, 0x8FD3, 0x02),
    (0x0102, 0x8FD3, 0x01),
];

#[test]
fn a_rich_header_is_decoded_and_its_checksum_verifies() {
    assert_eq!(STUB.len() % 4, 0);
    let file = dos_with_rich(STUB, ENTRIES, None);
    let rich = read_rich_header(&file).expect("the block is there");
    assert!(rich.checksum_ok, "{rich:?}");
    assert_eq!(rich.xor_key, rich.expected_key);
    assert_eq!(rich.offset, 0x40 + STUB.len() as u64);
    assert_eq!(rich.length, (16 + 8 * ENTRIES.len() + 8) as u64);
    let expected: Vec<RichEntry> = ENTRIES
        .iter()
        .map(|&(tool_id, build, count)| RichEntry {
            tool_id,
            build,
            count,
        })
        .collect();
    assert_eq!(rich.entries, expected);
    assert!(
        PeInspect::from_bytes(&file).is_err(),
        "the DOS-only file is not a PE, and the Rich reader does not need it to be"
    );
}

#[test]
fn a_forged_key_is_reported_not_refused() {
    let file = dos_with_rich(STUB, ENTRIES, Some(0xDEAD_BEEF));
    let rich = read_rich_header(&file).expect("the block is still a block");
    assert!(!rich.checksum_ok);
    assert_eq!(rich.xor_key, 0xDEAD_BEEF);
    assert_eq!(rich.entries.len(), ENTRIES.len());
    assert_eq!(
        rich.expected_key,
        rich_checksum(&file[..rich.offset as usize], ENTRIES)
    );
}

#[test]
fn a_patched_stub_byte_breaks_the_checksum_and_e_lfanew_does_not() {
    let mut file = dos_with_rich(STUB, ENTRIES, None);
    file[0x50] ^= 0x01;
    assert!(!read_rich_header(&file).unwrap().checksum_ok);
    file[0x50] ^= 0x01;
    // `e_lfanew` is skipped by the rule, so rewriting it (to the same
    // value plus a change that keeps the block in the window) must not
    // break the checksum. The block ends at e_lfanew; pointing e_lfanew
    // further is only the four skipped bytes changing.
    let e_lfanew = u32_at(&file, 0x3c);
    file.extend_from_slice(&[0u8; 16]);
    write32(&mut file, 0x3c, e_lfanew + 16);
    assert!(read_rich_header(&file).unwrap().checksum_ok);
}

#[test]
fn an_erased_block_is_no_header_and_a_stub_with_the_word_rich_is_not_one_either() {
    let mut file = dos_with_rich(STUB, ENTRIES, None);
    let offset = 0x40 + STUB.len();
    for byte in &mut file[offset..offset + 16 + 8 * ENTRIES.len() + 8] {
        *byte = 0;
    }
    assert_eq!(read_rich_header(&file), None);
    assert_eq!(rich_hash(&file), None);

    let mut stub = STUB.to_vec();
    stub[4..8].copy_from_slice(b"Rich");
    let file = dos_with_rich(&stub, &[], None);
    // The real block (with zero entries) is still found; erase it and the
    // stub's own "Rich" delimits nothing.
    assert!(read_rich_header(&file).is_some());
    let offset = 0x40 + stub.len();
    let mut erased = file.clone();
    for byte in &mut erased[offset..offset + 24] {
        *byte = 0;
    }
    assert_eq!(read_rich_header(&erased), None);
}

#[test]
fn a_body_that_is_not_whole_pairs_is_read_to_the_last_pair() {
    let file = dos_with_rich(STUB, ENTRIES, None);
    let rich_at = 0x40 + STUB.len() + 16 + 8 * ENTRIES.len();
    // Insert four bytes before "Rich": half a pair.
    let mut trimmed = file[..rich_at].to_vec();
    trimmed.extend_from_slice(&[0u8; 4]);
    trimmed.extend_from_slice(&file[rich_at..]);
    write32(&mut trimmed, 0x3c, u32_at(&file, 0x3c) + 4);
    let rich = read_rich_header(&trimmed).expect("still a block");
    assert_eq!(rich.entries.len(), ENTRIES.len());
    // The half pair is neither an entry nor in the checksum, which covers
    // the DOS head and the whole pairs: the block still verifies. (The
    // first draft of this test expected `checksum_ok == false` here; the
    // rule says otherwise, and the rule is what is pinned.)
    assert!(rich.checksum_ok);
    assert_eq!(rich.length, (16 + 8 * ENTRIES.len() + 4 + 8) as u64);
}

#[test]
fn the_rich_hash_is_the_md5_of_the_cleartext_block() {
    let file = dos_with_rich(STUB, ENTRIES, None);
    let rich = read_rich_header(&file).unwrap();
    let mut clear = Vec::new();
    clear.extend_from_slice(b"DanS");
    clear.extend_from_slice(&[0u8; 12]);
    for &(tool, build, count) in ENTRIES {
        clear.extend_from_slice(&((u32::from(tool) << 16) | u32::from(build)).to_le_bytes());
        clear.extend_from_slice(&count.to_le_bytes());
    }
    let expected: [u8; 16] = Md5::digest(&clear).into();
    assert_eq!(rich_hash(&file), Some(expected));
    // The hash is key-independent: a forged key changes the file bytes
    // but not the cleartext, so the hash stays and only checksum_ok moves.
    let forged = dos_with_rich(STUB, ENTRIES, Some(0x1234_5678));
    assert_eq!(rich_hash(&forged), Some(expected));
    assert_ne!(forged[rich.offset as usize..], file[rich.offset as usize..]);
}

// ===========================================================================
// The CLR header
// ===========================================================================

/// An `IMAGE_COR20_HEADER` laid out here from `winnt.h`.
fn cor20(cb: u32, flags: u32, entry: u32) -> Vec<u8> {
    let mut bytes = vec![0u8; 72];
    write32(&mut bytes, 0, cb);
    bytes[4..6].copy_from_slice(&2u16.to_le_bytes());
    bytes[6..8].copy_from_slice(&5u16.to_le_bytes());
    write32(&mut bytes, 8, 0x2100); // MetaData.rva
    write32(&mut bytes, 12, 0x0800); // MetaData.size
    write32(&mut bytes, 0x10, flags);
    write32(&mut bytes, 0x14, entry);
    write32(&mut bytes, 0x18, 0x2900); // Resources
    write32(&mut bytes, 0x1c, 0x40);
    write32(&mut bytes, 0x20, 0x2940); // StrongNameSignature
    write32(&mut bytes, 0x24, 0x80);
    write32(&mut bytes, 0x30, 0x29c0); // VTableFixups
    write32(&mut bytes, 0x34, 0x10);
    write32(&mut bytes, 0x40, 0x2a00); // ManagedNativeHeader
    write32(&mut bytes, 0x44, 0x20);
    bytes
}

fn managed_fixture(header: Vec<u8>) -> Vec<u8> {
    let size = header.len() as u32;
    Fixture::x64()
        .section(text(0x40))
        .section(Section::rdata(header))
        .directory(DIRECTORY_COM_DESCRIPTOR, RDATA_RVA, size)
        .build()
}

#[test]
fn the_clr_header_is_read_field_for_field_from_the_file() {
    let file = managed_fixture(cor20(72, COMIMAGE_FLAGS_ILONLY, 0x0600_0001));
    let header = read_clr_header(&file).expect("reads").expect("managed");
    assert_eq!(header.cb, 72);
    assert_eq!(header.runtime_version, (2, 5));
    assert_eq!(header.metadata, (0x2100, 0x800));
    assert_eq!(header.flags, COMIMAGE_FLAGS_ILONLY);
    assert_eq!(header.entry_point_token_or_rva, 0x0600_0001);
    assert_eq!(header.resources, (0x2900, 0x40));
    assert_eq!(header.strong_name_signature, (0x2940, 0x80));
    assert_eq!(header.code_manager_table, (0, 0));
    assert_eq!(header.vtable_fixups, (0x29c0, 0x10));
    assert_eq!(header.export_address_table_jumps, (0, 0));
    assert_eq!(header.managed_native_header, (0x2a00, 0x20));
    assert!(header.is_il_only());
    assert!(!header.has_native_entry_point());

    let file = managed_fixture(cor20(72, COMIMAGE_FLAGS_NATIVE_ENTRYPOINT, 0x1000));
    let header = read_clr_header(&file).unwrap().unwrap();
    assert!(!header.is_il_only());
    assert!(header.has_native_entry_point());
}

#[test]
fn pe_inspect_describes_a_managed_image_and_pe_image_load_still_refuses_it() {
    let file = managed_fixture(cor20(72, COMIMAGE_FLAGS_ILONLY, 1));
    let inspect = PeInspect::from_bytes(&file).expect("a probe describes a managed image");
    let header = inspect.clr_header(&file).unwrap().expect("managed");
    assert!(header.is_il_only());
    let error = PeImage::load(&file)
        .err()
        .map(|e| format!("{e:#}"))
        .expect("load refuses a managed image, unchanged");
    assert!(error.contains(".NET"), "{error}");
}

#[test]
fn a_native_image_has_no_clr_header() {
    let file = Fixture::x64().section(text(0x40)).build();
    assert_eq!(read_clr_header(&file).unwrap(), None);
    assert_eq!(
        PeInspect::from_bytes(&file)
            .unwrap()
            .clr_header(&file)
            .unwrap(),
        None
    );
}

#[test]
fn a_cb_below_the_structure_and_a_directory_past_the_file_are_refused_by_name() {
    let error = read_clr_header(&managed_fixture(cor20(64, 0, 0)))
        .expect_err("cb 64")
        .to_string();
    assert!(error.contains("cb = 64"), "{error}");

    let file = Fixture::x64()
        .section(text(0x40))
        .directory(DIRECTORY_COM_DESCRIPTOR, 0x4800, 72)
        .build();
    let error = read_clr_header(&file).expect_err("no section").to_string();
    assert!(error.contains("0x4800"), "{error}");
}

// ===========================================================================
// The overlay
// ===========================================================================

/// The overlay by the specification's arithmetic, read here from the
/// section table.
fn expected_overlay(file: &[u8]) -> Option<(u64, u64)> {
    let size_of_headers = u32_at(file, optional_header(file) + 60);
    let mut end = u64::from(size_of_headers);
    for (_, _, _, raw_offset, raw_size) in section_table(file) {
        if raw_size != 0 {
            end = end.max(u64::from(raw_offset) + u64::from(raw_size));
        }
    }
    (file.len() as u64 > end).then(|| (end, file.len() as u64 - end))
}

#[test]
fn a_hundred_appended_bytes_are_the_overlay() {
    let mut file = Fixture::x64()
        .section(text(0x40))
        .section(Section::data(vec![1; 0x300]))
        .build();
    assert_eq!(overlay(&file).unwrap(), None);
    assert_eq!(expected_overlay(&file), None);
    let raw_end = file.len() as u64;
    file.extend_from_slice(&[0xAB; 100]);
    assert_eq!(overlay(&file).unwrap(), Some((raw_end, 100)));
    assert_eq!(expected_overlay(&file), Some((raw_end, 100)));
    assert_eq!(
        PeInspect::from_bytes(&file)
            .unwrap()
            .overlay(&file)
            .unwrap(),
        Some((raw_end, 100))
    );
}

/// Wave 6 task 12: `overlay` ended `(file_len > end).then_some((end,
/// file_len - end))`, and `then_some` evaluates its argument before the
/// test, so a `SizeOfHeaders` past the end of the file — which no check
/// above it covered, every section's raw end being inside the file — was a
/// debug-build underflow panic instead of "no overlay".
#[test]
fn headers_that_claim_more_than_the_file_are_no_overlay_and_no_panic() {
    let mut file = Fixture::x64().section(text(0x40)).build();
    let past = file.len() as u32 + 0x1000;
    let at = optional_header(&file) + 60;
    write32(&mut file, at, past);
    assert_eq!(overlay(&file).unwrap(), None);
    assert_eq!(expected_overlay(&file), None);
}

#[test]
fn the_overlay_is_measured_from_raw_ends_not_virtual_ends() {
    // A `.data` section whose VirtualSize is far larger than its raw data
    // (`.bss`-like): the overlay begins at the raw end regardless.
    let mut data = Section::data(vec![1; 0x100]);
    data.virtual_size = 0x1000;
    let mut file = Fixture::x64().section(text(0x40)).section(data).build();
    let raw_end = file.len() as u64;
    file.extend_from_slice(&[7; 100]);
    assert_eq!(overlay(&file).unwrap(), Some((raw_end, 100)));
}

#[test]
fn the_certificate_table_lies_inside_the_overlay_exactly() {
    let table = build_certificate_blob(&[(0x200, 2, b"a-signature-body")]);
    let file = Fixture::x64()
        .section(text(0x40))
        .certificate_table(table.clone())
        .build();
    let (offset, len) = overlay(&file).unwrap().expect("the table is the overlay");
    let slot = optional_header(&file) + 112 + DIRECTORY_SECURITY * 8;
    let (cert_offset, cert_size) = (u32_at(&file, slot), u32_at(&file, slot + 4));
    assert_eq!(
        (offset, len),
        (u64::from(cert_offset), u64::from(cert_size))
    );
    assert_eq!(len, table.len() as u64);
}

#[test]
fn a_truncated_image_has_no_overlay_and_says_so() {
    let file = Fixture::x64()
        .section(text(0x40))
        .section(Section::data(vec![1; 0x300]))
        .build();
    let cut = &file[..file.len() - 0x100];
    let error = overlay(cut).expect_err("truncated").to_string();
    assert!(error.contains("past the end of the file"), "{error}");
}

#[test]
fn an_image_with_no_raw_data_has_its_overlay_after_the_headers() {
    let mut bss = Section::data(Vec::new());
    bss.virtual_size = 0x100;
    let mut file = Fixture::x64().section(bss).build();
    assert_eq!(file.len(), SIZE_OF_HEADERS as usize);
    file.extend_from_slice(&[1; 10]);
    assert_eq!(
        overlay(&file).unwrap(),
        Some((u64::from(SIZE_OF_HEADERS), 10))
    );
}

// ===========================================================================
// The checksum
// ===========================================================================

/// `CheckSumMappedFile`'s rule stated the simple way: the field zeroed, a
/// one's-complement sum of words, the length added.
fn expected_checksum(file: &[u8]) -> u32 {
    let field = optional_header(file) + 64;
    let mut copy = file.to_vec();
    write32(&mut copy, field, 0);
    let mut sum: u64 = 0;
    for word in copy.chunks(2) {
        let word = if word.len() == 2 {
            u16::from_le_bytes([word[0], word[1]])
        } else {
            u16::from(word[0])
        };
        sum += u64::from(word);
    }
    while sum > 0xFFFF {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    (sum as u32).wrapping_add(file.len() as u32)
}

#[test]
fn the_checksum_is_imagehlp_s_rule_and_the_field_does_not_influence_it() {
    let mut file = Fixture::x64()
        .section(text(0x40))
        .section(Section::data((0..=255u8).cycle().take(0x300).collect()))
        .build();
    let computed = checksum(&file).unwrap();
    assert_eq!(computed, expected_checksum(&file));
    assert_eq!(checksum_matches(&file).unwrap(), None, "the field is zero");

    let field = optional_header(&file) + 64;
    write32(&mut file, field, computed);
    assert_eq!(
        checksum(&file).unwrap(),
        computed,
        "the field's value is not counted"
    );
    assert_eq!(checksum_matches(&file).unwrap(), Some(true));
    assert_eq!(
        PeInspect::from_bytes(&file)
            .unwrap()
            .checksum_matches(&file)
            .unwrap(),
        Some(true)
    );

    write32(&mut file, field, computed.wrapping_add(1));
    assert_eq!(checksum(&file).unwrap(), computed);
    assert_eq!(checksum_matches(&file).unwrap(), Some(false));

    // Every other byte counts.
    file[0x500] ^= 1;
    assert_ne!(checksum(&file).unwrap(), computed);
}

#[test]
fn an_odd_length_file_counts_its_last_byte_as_a_low_byte() {
    let mut file = Fixture::x64().section(text(0x40)).build();
    file.push(0x7F);
    assert_eq!(checksum(&file).unwrap(), expected_checksum(&file));
    file.push(0x01);
    assert_eq!(checksum(&file).unwrap(), expected_checksum(&file));
}

#[test]
fn a_file_that_is_not_a_pe_has_no_checksum() {
    assert!(checksum(b"MZ").is_err());
    assert!(checksum_matches(b"nothing").is_err());
}

// ===========================================================================
// Security features
// ===========================================================================

/// A load config of `size` bytes with the named fields written at their
/// `winnt.h` offsets — stated here for both widths, independently of
/// `pe_security.rs` and `pe_load_config.rs`.
struct LoadConfigSpec {
    size: u32,
    security_cookie: u64,
    se_handler_table: (u64, u64),
    guard_flags: u32,
    dvrt: (u32, u16),
}

fn load_config_blob(is_64_bit: bool, spec: &LoadConfigSpec) -> Vec<u8> {
    let mut bytes = vec![0u8; spec.size as usize];
    write32(&mut bytes, 0, spec.size);
    let mut put = |at: usize, width: usize, value: u64| {
        if at + width <= bytes.len() {
            bytes[at..at + width].copy_from_slice(&value.to_le_bytes()[..width]);
        }
    };
    if is_64_bit {
        put(0x58, 8, spec.security_cookie);
        put(0x60, 8, spec.se_handler_table.0);
        put(0x68, 8, spec.se_handler_table.1);
        put(0x90, 4, u64::from(spec.guard_flags));
        put(0xE0, 4, u64::from(spec.dvrt.0));
        put(0xE4, 2, u64::from(spec.dvrt.1));
    } else {
        put(0x3C, 4, spec.security_cookie);
        put(0x40, 4, spec.se_handler_table.0);
        put(0x44, 4, spec.se_handler_table.1);
        put(0x58, 4, u64::from(spec.guard_flags));
        put(0x88, 4, u64::from(spec.dvrt.0));
        put(0x8C, 2, u64::from(spec.dvrt.1));
    }
    bytes
}

const DYNAMIC_BASE: u16 = 0x40;
const HIGH_ENTROPY_VA: u16 = 0x20;
const NX_COMPAT: u16 = 0x100;
const NO_SEH: u16 = 0x400;
const GUARD_CF: u16 = 0x4000;
const FORCE_INTEGRITY: u16 = 0x80;
const APPCONTAINER: u16 = 0x1000;
const RELOCS_STRIPPED: u16 = 0x1;
const GUARD_CF_INSTRUMENTED: u32 = 0x100;
const GUARD_XFG_ENABLED: u32 = 0x0080_0000;
const GUARD_EH_CONTINUATION: u32 = 0x0040_0000;
const GUARD_RETPOLINE: u32 = 0x0010_0000;
const DEBUG_TYPE_VC_FEATURE: u32 = 12;
const DEBUG_TYPE_EX_DLLCHARACTERISTICS: u32 = 20;

/// A fixture with every source of the summary: header bits, a load config
/// at `RDATA_RVA`, a debug directory at `DATA_RVA` with `VC_FEATURE` and
/// `EX_DLLCHARACTERISTICS` payloads whose `PointerToRawData` is computed
/// from where the fixture will place the section.
fn security_fixture(
    is_64_bit: bool,
    dll_characteristics: u16,
    file_characteristics: u16,
    config: Option<&LoadConfigSpec>,
    ex_dll: Option<u32>,
    gs_objects: Option<u32>,
) -> Vec<u8> {
    let mut fixture = if is_64_bit {
        Fixture::x64()
    } else {
        Fixture::x86()
    };
    fixture.dll_characteristics = dll_characteristics;
    fixture.file_characteristics = file_characteristics;
    fixture = fixture.section(text(0x40));
    // Section order: .text (0x200 raw), then .rdata (load config), then the
    // debug .rdata. Raw offsets: 0x400, 0x600, 0x800 (or 0x600 when there
    // is no load config).
    let mut raw = SIZE_OF_HEADERS + 0x200;
    if let Some(config) = config {
        fixture = fixture.load_config(&load_config_blob(is_64_bit, config));
        raw += 0x200;
    }
    if ex_dll.is_some() || gs_objects.is_some() {
        let ex = ex_dll.map(|bits| bits.to_le_bytes());
        let mut vc = [0u8; 20];
        if let Some(count) = gs_objects {
            vc[8..12].copy_from_slice(&count.to_le_bytes());
        }
        let mut specs = Vec::new();
        // Payload file offsets: the blob places payloads after the entries
        // (28 each), 4-aligned; the entries start at the section's raw
        // offset.
        let count = usize::from(ex.is_some()) + usize::from(gs_objects.is_some());
        let mut payload_at = (28 * count as u32).next_multiple_of(4);
        if let Some(ex) = ex.as_ref() {
            specs.push((
                DEBUG_TYPE_EX_DLLCHARACTERISTICS,
                0,
                raw + payload_at,
                Some(&ex[..]),
            ));
            payload_at = (payload_at + 4).next_multiple_of(4);
        }
        if gs_objects.is_some() {
            specs.push((DEBUG_TYPE_VC_FEATURE, 0, raw + payload_at, Some(&vc[..])));
        }
        let blob = build_debug_blob(DATA_RVA, &specs);
        fixture = fixture.debug_directory(&blob);
    }
    let file = fixture.build();
    // The computed PointerToRawData must be where the blob's payload
    // landed, or this fixture is lying to the reader under test.
    if ex_dll.is_some() || gs_objects.is_some() {
        let debug_rva = DATA_RVA;
        let entries_at = file_offset_of(&file, debug_rva);
        assert_eq!(entries_at as u32, raw, "the debug section's raw offset");
        let address_of_raw_data = u32_at(&file, entries_at + 20);
        let pointer_to_raw_data = u32_at(&file, entries_at + 24);
        assert_eq!(
            file_offset_of(&file, address_of_raw_data) as u32,
            pointer_to_raw_data
        );
    }
    file
}

#[test]
fn the_summary_is_the_header_bits_the_load_config_and_the_debug_directory() {
    let config = LoadConfigSpec {
        size: 0x148,
        security_cookie: 0x1_4000_3000,
        se_handler_table: (0, 0),
        guard_flags: GUARD_CF_INSTRUMENTED | GUARD_XFG_ENABLED | GUARD_EH_CONTINUATION,
        dvrt: (0x10, 3),
    };
    let file = security_fixture(
        true,
        DYNAMIC_BASE | HIGH_ENTROPY_VA | NX_COMPAT | GUARD_CF,
        0,
        Some(&config),
        Some(0x1),
        Some(7),
    );
    let features = security_features(&file).unwrap();
    assert!(features.dynamic_base && features.aslr && !features.relocations_stripped);
    assert!(features.high_entropy_va && features.dep && !features.no_seh);
    assert!(!features.force_integrity && !features.app_container);
    assert!(features.cfg && features.xfg && features.eh_continuation);
    assert!(!features.rfg && !features.retpoline);
    assert!(features.cet_compat && !features.cet_compat_strict_mode);
    assert_eq!(features.safe_seh, None);
    assert!(features.gs_cookie);
    assert_eq!(features.gs_objects, Some(7));
    assert!(features.dvrt);
    assert!(!features.authenticode_present);
    assert_eq!(features.guard_flags, Some(config.guard_flags));
    assert_eq!(features.ex_dll_characteristics, Some(1));
    assert_eq!(
        PeInspect::from_bytes(&file)
            .unwrap()
            .security_features(&file)
            .unwrap(),
        features
    );
}

#[test]
fn each_bit_flips_exactly_its_field() {
    let none = security_features(&security_fixture(true, 0, 0, None, None, None)).unwrap();
    assert!(
        !none.dynamic_base
            && !none.aslr
            && !none.high_entropy_va
            && !none.dep
            && !none.cfg
            && !none.xfg
            && !none.cet_compat
            && !none.gs_cookie
            && !none.dvrt
            && !none.authenticode_present
    );
    assert_eq!(none.guard_flags, None);
    assert_eq!(none.ex_dll_characteristics, None);
    assert_eq!(none.gs_objects, None);

    for (bits, check) in [
        (
            DYNAMIC_BASE,
            (|f: &rdex::SecurityFeatures| f.dynamic_base && f.aslr) as fn(&_) -> bool,
        ),
        (HIGH_ENTROPY_VA, |f| f.high_entropy_va),
        (NX_COMPAT, |f| f.dep),
        (NO_SEH, |f| f.no_seh),
        (FORCE_INTEGRITY, |f| f.force_integrity),
        (APPCONTAINER, |f| f.app_container),
    ] {
        let one = security_features(&security_fixture(true, bits, 0, None, None, None)).unwrap();
        assert!(check(&one), "bit {bits:#x}: {one:?}");
        assert!(!check(&none), "bit {bits:#x} off: {none:?}");
    }

    // DYNAMIC_BASE with relocations stripped is not ASLR.
    let stripped = security_features(&security_fixture(
        true,
        DYNAMIC_BASE,
        RELOCS_STRIPPED,
        None,
        None,
        None,
    ))
    .unwrap();
    assert!(stripped.dynamic_base && stripped.relocations_stripped && !stripped.aslr);

    // GUARD_CF in the header without CF_INSTRUMENTED in the load config is
    // not CFG, and CF_INSTRUMENTED without the header bit is not either.
    let config = LoadConfigSpec {
        size: 0x148,
        security_cookie: 0,
        se_handler_table: (0, 0),
        guard_flags: GUARD_CF_INSTRUMENTED | GUARD_RETPOLINE,
        dvrt: (0, 0),
    };
    let header_only =
        security_features(&security_fixture(true, GUARD_CF, 0, None, None, None)).unwrap();
    assert!(!header_only.cfg);
    let config_only =
        security_features(&security_fixture(true, 0, 0, Some(&config), None, None)).unwrap();
    assert!(!config_only.cfg && config_only.retpoline && !config_only.gs_cookie);
    let both = security_features(&security_fixture(
        true,
        GUARD_CF,
        0,
        Some(&config),
        None,
        None,
    ))
    .unwrap();
    assert!(both.cfg);

    // A load config too short for GuardFlags: no Guard fields at all.
    let short = LoadConfigSpec {
        size: 0x40,
        security_cookie: 0x1000,
        se_handler_table: (0, 0),
        guard_flags: 0xFFFF_FFFF,
        dvrt: (0, 0),
    };
    let short = security_features(&security_fixture(
        true,
        GUARD_CF,
        0,
        Some(&short),
        None,
        None,
    ))
    .unwrap();
    assert_eq!(short.guard_flags, None);
    assert!(
        !short.cfg && !short.gs_cookie,
        "0x40 stops before SecurityCookie at 0x58"
    );

    // CET strict mode.
    let strict = security_features(&security_fixture(true, 0, 0, None, Some(0x3), None)).unwrap();
    assert!(strict.cet_compat && strict.cet_compat_strict_mode);
}

#[test]
fn safe_seh_is_answered_on_x86_only_and_needs_both_table_and_count() {
    let with = LoadConfigSpec {
        size: 0x5C,
        security_cookie: 0x1000_3000,
        se_handler_table: (0x1000_2000, 3),
        guard_flags: 0,
        dvrt: (0, 0),
    };
    let f = security_features(&security_fixture(false, 0, 0, Some(&with), None, None)).unwrap();
    assert_eq!(f.safe_seh, Some(true));
    assert!(f.gs_cookie);
    let without = LoadConfigSpec {
        se_handler_table: (0x1000_2000, 0),
        ..with
    };
    let f = security_features(&security_fixture(false, 0, 0, Some(&without), None, None)).unwrap();
    assert_eq!(f.safe_seh, Some(false));
    let f = security_features(&security_fixture(false, 0, 0, None, None, None)).unwrap();
    assert_eq!(f.safe_seh, Some(false), "no load config: no handler table");
    let f = security_features(&security_fixture(true, 0, 0, Some(&with), None, None)).unwrap();
    assert_eq!(
        f.safe_seh, None,
        "PE32+ has no SafeSEH whatever the fields say"
    );
}

#[test]
fn a_certificate_table_is_authenticode_present() {
    let file = Fixture::x64()
        .section(text(0x40))
        .certificate_table(build_certificate_blob(&[(0x200, 2, b"sig")]))
        .build();
    assert!(security_features(&file).unwrap().authenticode_present);
}

// ===========================================================================
// The dynamic value relocation table
// ===========================================================================

/// One relocation of a fixture DVRT: the symbol and its blocks as
/// `(page RVA, entry bytes)`.
type FixtureRelocation = (u64, Vec<(u32, Vec<u8>)>);

/// A version-1 DVRT built here from the layout: a header, then for each
/// `(symbol, blocks)` an `IMAGE_DYNAMIC_RELOCATION64` (or 32) and the
/// `IMAGE_BASE_RELOCATION` blocks of `(page, entry bytes)`.
fn dvrt_bytes(is_64_bit: bool, relocations: &[FixtureRelocation]) -> Vec<u8> {
    let mut body = Vec::new();
    for (symbol, blocks) in relocations {
        let mut payload = Vec::new();
        for (page, entries) in blocks {
            payload.extend_from_slice(&page.to_le_bytes());
            payload.extend_from_slice(&(8 + entries.len() as u32).to_le_bytes());
            payload.extend_from_slice(entries);
        }
        if is_64_bit {
            body.extend_from_slice(&symbol.to_le_bytes());
        } else {
            body.extend_from_slice(&(*symbol as u32).to_le_bytes());
        }
        body.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        body.extend_from_slice(&payload);
    }
    let mut table = Vec::new();
    table.extend_from_slice(&1u32.to_le_bytes());
    table.extend_from_slice(&(body.len() as u32).to_le_bytes());
    table.extend_from_slice(&body);
    table
}

fn words(values: &[u16]) -> Vec<u8> {
    values.iter().flat_map(|w| w.to_le_bytes()).collect()
}

fn dwords(values: &[u32]) -> Vec<u8> {
    values.iter().flat_map(|w| w.to_le_bytes()).collect()
}

/// `.text`, then `.rdata` with the load config, then `.reloc` (section 3)
/// holding `padding` bytes and then the table at that offset.
fn dvrt_fixture(is_64_bit: bool, table: &[u8], padding: usize) -> Vec<u8> {
    let config = LoadConfigSpec {
        size: if is_64_bit { 0x148 } else { 0xC4 },
        security_cookie: 0,
        se_handler_table: (0, 0),
        guard_flags: 0,
        dvrt: (padding as u32, 3),
    };
    let mut reloc = vec![0xEE; padding];
    reloc.extend_from_slice(table);
    let fixture = if is_64_bit {
        Fixture::x64()
    } else {
        Fixture::x86()
    };
    fixture
        .section(text(0x40))
        .load_config(&load_config_blob(is_64_bit, &config))
        .section(Section::new(
            ".reloc",
            RELOC_RVA,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            reloc,
        ))
        .build()
}

#[test]
fn every_entry_kind_is_decoded_by_its_bit_layout() {
    // Symbol 3: DWORD PageRelativeOffset:12, IndirectCall:1, IATIndex:19.
    let import_a = (0x182u32) | (1 << 12) | (0xE7 << 13);
    let import_b = (0xE90u32) | (0x8D << 13);
    // Symbol 4: WORD PageRelativeOffset:12, IndirectCall:1, RexWPrefix:1, CfgCheck:1.
    let indir_a = 0x776u16 | (1 << 12);
    let indir_b = 0x9A0u16 | (1 << 13) | (1 << 14);
    // Symbol 5: WORD PageRelativeOffset:12, RegisterNumber:4.
    let switch_a = 0x4FEu16 | (1 << 12);
    let switch_b = 0x816u16 | (0xA << 12);
    // Absolute: WORD PageRelativeOffset:12, Type:4.
    let abs_a = 0xCACu16;
    let abs_b = 0xD7Bu16 | (0x3 << 12);
    let table = dvrt_bytes(
        true,
        &[
            (3, vec![(0x34C000, dwords(&[import_a, import_b]))]),
            (
                4,
                vec![
                    (0x3AF000, words(&[indir_a, 0])),
                    (0x3C8000, words(&[indir_b, indir_a])),
                ],
            ),
            (5, vec![(0x204000, words(&[switch_a, switch_b, 0]))]),
            (7, vec![(0x11111111, vec![1, 2, 3, 4])]),
            (
                0xFFFF_DE00_0000_0000,
                vec![(0x209000, words(&[abs_a, abs_b, 0]))],
            ),
        ],
    );
    let file = dvrt_fixture(true, &table, 0x10);
    let read = read_dynamic_relocation_table(&file)
        .unwrap()
        .expect("declared");
    assert_eq!(read.version, 1);
    assert_eq!(read.size, table.len() as u32 - 8);
    assert_eq!(
        read.file_offset,
        file_offset_of(&file, RELOC_RVA) as u64 + 0x10
    );
    assert_eq!(read.relocations.len(), 5);

    let r = &read.relocations[0];
    assert_eq!(
        (r.symbol, r.kind),
        (3, DvrtKind::GuardImportControlTransfer)
    );
    assert_eq!(r.pages.len(), 1);
    assert_eq!(r.pages[0].page_rva, 0x34C000);
    assert_eq!(
        r.pages[0].fixups,
        vec![
            DvrtFixup::ImportControlTransfer {
                rva: 0x34C182,
                indirect_call: true,
                iat_index: 0xE7
            },
            DvrtFixup::ImportControlTransfer {
                rva: 0x34CE90,
                indirect_call: false,
                iat_index: 0x8D
            },
        ]
    );

    let r = &read.relocations[1];
    assert_eq!(r.kind, DvrtKind::GuardIndirControlTransfer);
    assert_eq!(r.pages.len(), 2);
    assert_eq!(
        r.pages[0].fixups,
        vec![DvrtFixup::IndirControlTransfer {
            rva: 0x3AF776,
            indirect_call: true,
            rex_w_prefix: false,
            cfg_check: false
        }],
        "the trailing zero word is padding"
    );
    assert_eq!(
        r.pages[1].fixups,
        vec![
            DvrtFixup::IndirControlTransfer {
                rva: 0x3C89A0,
                indirect_call: false,
                rex_w_prefix: true,
                cfg_check: true
            },
            DvrtFixup::IndirControlTransfer {
                rva: 0x3C8776,
                indirect_call: true,
                rex_w_prefix: false,
                cfg_check: false
            },
        ]
    );

    let r = &read.relocations[2];
    assert_eq!(r.kind, DvrtKind::GuardSwitchtableBranch);
    assert_eq!(
        r.pages[0].fixups,
        vec![
            DvrtFixup::SwitchtableBranch {
                rva: 0x2044FE,
                register: 1
            },
            DvrtFixup::SwitchtableBranch {
                rva: 0x204816,
                register: 0xA
            },
        ]
    );

    let r = &read.relocations[3];
    assert_eq!(r.kind, DvrtKind::FunctionOverride);
    assert!(r.pages.is_empty());
    assert_eq!(
        r.undecoded.as_deref(),
        Some(&[0x11, 0x11, 0x11, 0x11, 12, 0, 0, 0, 1, 2, 3, 4][..])
    );

    let r = &read.relocations[4];
    assert_eq!(
        (r.symbol, r.kind),
        (0xFFFF_DE00_0000_0000, DvrtKind::Absolute)
    );
    assert_eq!(
        r.pages[0].fixups,
        vec![
            DvrtFixup::Absolute {
                rva: 0x209CAC,
                kind: 0
            },
            DvrtFixup::Absolute {
                rva: 0x209D7B,
                kind: 3
            },
        ]
    );
    assert_eq!(r.fixups().count(), 2);

    assert_eq!(
        PeInspect::from_bytes(&file).unwrap().dvrt(&file).unwrap(),
        Some(read)
    );
}

#[test]
fn a_pe32_table_uses_the_four_byte_symbol() {
    let table = dvrt_bytes(
        false,
        &[(4, vec![(0x1000, words(&[0x123 | (1 << 12), 0]))])],
    );
    let file = dvrt_fixture(false, &table, 0);
    let read = read_dynamic_relocation_table(&file).unwrap().unwrap();
    assert_eq!(read.relocations.len(), 1);
    assert_eq!(read.relocations[0].symbol, 4);
    assert_eq!(read.relocations[0].fixups().count(), 1);
    assert_eq!(read.relocations[0].fixups().next().unwrap().rva(), 0x1123);
}

#[test]
fn an_image_without_a_dvrt_answers_none() {
    let file = Fixture::x64().section(text(0x40)).build();
    assert_eq!(read_dynamic_relocation_table(&file).unwrap(), None);
    let config = LoadConfigSpec {
        size: 0x148,
        security_cookie: 0,
        se_handler_table: (0, 0),
        guard_flags: 0,
        dvrt: (0, 0),
    };
    let file = Fixture::x64()
        .section(text(0x40))
        .load_config(&load_config_blob(true, &config))
        .build();
    assert_eq!(read_dynamic_relocation_table(&file).unwrap(), None);
    // A structure that stops before the DVRT fields declares none.
    let short = LoadConfigSpec {
        size: 0x94,
        ..config
    };
    let file = Fixture::x64()
        .section(text(0x40))
        .load_config(&load_config_blob(true, &short))
        .build();
    assert_eq!(read_dynamic_relocation_table(&file).unwrap(), None);
}

#[test]
fn the_dvrt_refusals_name_the_byte() {
    let good = dvrt_bytes(true, &[(4, vec![(0x1000, words(&[0x123, 0]))])]);

    let mut version2 = good.clone();
    write32(&mut version2, 0, 2);
    let error = read_dynamic_relocation_table(&dvrt_fixture(true, &version2, 0))
        .expect_err("v2")
        .to_string();
    assert!(error.contains("version 2"), "{error}");

    let mut oversize = good.clone();
    write32(&mut oversize, 4, 0x1000);
    let error = read_dynamic_relocation_table(&dvrt_fixture(true, &oversize, 0))
        .expect_err("past the section")
        .to_string();
    assert!(error.contains("past the end of section 3"), "{error}");

    let mut short_block = good.clone();
    // The block's SizeOfBlock is at 8 (header) + 12 (relocation) + 4.
    write32(&mut short_block, 8 + 12 + 4, 4);
    let error = read_dynamic_relocation_table(&dvrt_fixture(true, &short_block, 0))
        .expect_err("SizeOfBlock 4")
        .to_string();
    assert!(error.contains("SizeOfBlock 4 is below"), "{error}");

    let mut long_reloc = good.clone();
    write32(&mut long_reloc, 8 + 8, 0x100);
    let error = read_dynamic_relocation_table(&dvrt_fixture(true, &long_reloc, 0))
        .expect_err("BaseRelocSize past the table")
        .to_string();
    assert!(error.contains("BaseRelocSize 0x100"), "{error}");

    let config = LoadConfigSpec {
        size: 0x148,
        security_cookie: 0,
        se_handler_table: (0, 0),
        guard_flags: 0,
        dvrt: (0, 9),
    };
    let file = Fixture::x64()
        .section(text(0x40))
        .load_config(&load_config_blob(true, &config))
        .build();
    let error = read_dynamic_relocation_table(&file)
        .expect_err("section 9")
        .to_string();
    assert!(error.contains("DynamicValueRelocTableSection 9"), "{error}");
}

// ===========================================================================
// The import hash
// ===========================================================================

#[test]
fn the_imphash_is_the_md5_of_pefile_s_string_over_the_import_directory() {
    let blob = build_import_blob(
        RDATA_RVA,
        8,
        &[
            Library::new(
                "KERNEL32.dll",
                &[Wanted::Name("GetProcAddress"), Wanted::Name("LoadLibraryA")],
            ),
            Library::new("WS2_32.dll", &[Wanted::Ordinal(1), Wanted::Ordinal(23)]),
            Library::new("Custom.ocx", &[Wanted::Ordinal(7)]),
            Library::new("oleaut32.DLL", &[Wanted::Ordinal(2)]),
        ],
    );
    let file = Fixture::x64().section(text(0x40)).imports(&blob).build();
    let image = PeImage::load(&file).unwrap();
    let expected = "kernel32.getprocaddress,kernel32.loadlibrarya,ws2_32.accept,ws2_32.socket,custom.ord7,oleaut32.sysallocstring";
    let imports = rdex::read_pe_imports(&image).unwrap();
    assert_eq!(imphash_string(&imports), expected);
    let digest: [u8; 16] = Md5::digest(expected.as_bytes()).into();
    assert_eq!(imphash(&image).unwrap(), Some(digest));
    assert_eq!(
        PeInspect::from_bytes(&file)
            .unwrap()
            .imphash(&image)
            .unwrap(),
        Some(digest)
    );
}

#[test]
fn an_image_with_no_import_directory_has_no_imphash() {
    let file = Fixture::x64().section(text(0x40)).build();
    let image = PeImage::load(&file).unwrap();
    assert_eq!(imphash(&image).unwrap(), None);
}

// ===========================================================================
// The Authenticode digest
// ===========================================================================

/// The hashing order stated independently from the specification: the
/// headers in three pieces, the sections by raw offset, the tail minus the
/// certificate table.
fn authenticode_pieces(file: &[u8]) -> Vec<&[u8]> {
    let optional = optional_header(file);
    let is_64 = u16_at(file, optional) == 0x20b;
    let checksum_at = optional + 64;
    let security_slot = optional + if is_64 { 112 } else { 96 } + DIRECTORY_SECURITY * 8;
    let size_of_headers = u32_at(file, optional + 60) as usize;
    let mut pieces = vec![
        &file[..checksum_at],
        &file[checksum_at + 4..security_slot],
        &file[security_slot + 8..size_of_headers],
    ];
    let mut sections = section_table(file);
    sections.retain(|s| s.4 != 0);
    sections.sort_by_key(|s| s.3);
    let mut hashed = size_of_headers;
    for (_, _, _, raw_offset, raw_size) in sections {
        pieces.push(&file[raw_offset as usize..(raw_offset + raw_size) as usize]);
        hashed += raw_size as usize;
    }
    let cert_size = u32_at(file, security_slot + 4) as usize;
    if file.len() > hashed {
        let extra = file.len() - hashed - cert_size;
        pieces.push(&file[hashed..hashed + extra]);
    }
    pieces
}

fn sha256_of(pieces: &[&[u8]]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    for piece in pieces {
        hasher.update(piece);
    }
    hasher.finalize().to_vec()
}

fn sha1_of(pieces: &[&[u8]]) -> Vec<u8> {
    let mut hasher = Sha1::new();
    for piece in pieces {
        hasher.update(piece);
    }
    hasher.finalize().to_vec()
}

#[test]
fn the_authentihash_skips_exactly_the_checksum_the_security_slot_and_the_table() {
    let mut file = Fixture::x64()
        .section(text(0x40))
        .section(Section::data((0..=255u8).cycle().take(0x300).collect()))
        .certificate_table(build_certificate_blob(&[(0x200, 2, b"a-signature-body")]))
        .build();
    let sha256 = authentihash(&file, DigestAlgorithm::Sha256).unwrap();
    let sha1 = authentihash(&file, DigestAlgorithm::Sha1).unwrap();
    assert_eq!(sha256, sha256_of(&authenticode_pieces(&file)));
    assert_eq!(sha1, sha1_of(&authenticode_pieces(&file)));
    assert_eq!(sha256.len(), 32);
    assert_eq!(sha1.len(), 20);
    assert_eq!(
        PeInspect::from_bytes(&file)
            .unwrap()
            .authentihash(&file, DigestAlgorithm::Sha256)
            .unwrap(),
        sha256
    );

    // The checksum field is not hashed.
    let checksum_at = optional_header(&file) + 64;
    write32(&mut file, checksum_at, 0x1234_5678);
    assert_eq!(
        authentihash(&file, DigestAlgorithm::Sha256).unwrap(),
        sha256
    );
    // Nor the certificate table's bytes.
    let len = file.len();
    file[len - 1] ^= 0xFF;
    assert_eq!(
        authentihash(&file, DigestAlgorithm::Sha256).unwrap(),
        sha256
    );
    // The section bytes are.
    file[0x500] ^= 1;
    assert_ne!(
        authentihash(&file, DigestAlgorithm::Sha256).unwrap(),
        sha256
    );
}

#[test]
fn an_unsigned_file_hashes_its_overlay_and_a_truncated_one_refuses() {
    let mut file = Fixture::x64().section(text(0x40)).build();
    let bare = authentihash(&file, DigestAlgorithm::Sha256).unwrap();
    assert_eq!(bare, sha256_of(&authenticode_pieces(&file)));
    file.extend_from_slice(&[9; 100]);
    let with_overlay = authentihash(&file, DigestAlgorithm::Sha256).unwrap();
    assert_ne!(with_overlay, bare, "an overlay is part of what is signed");
    assert_eq!(with_overlay, sha256_of(&authenticode_pieces(&file)));

    let cut = &file[..0x500];
    let error = authentihash(cut, DigestAlgorithm::Sha256)
        .expect_err("truncated")
        .to_string();
    assert!(error.contains("past the end of the file"), "{error}");
}

#[test]
fn sections_are_hashed_in_raw_offset_order() {
    // Two sections whose table order is not their raw order: the fixture
    // places raw data in table order, so build one with the RVAs swapped
    // and then swap the two section headers in the file.
    let file = Fixture::x64()
        .section(Section::new(
            ".b",
            TEXT_RVA,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            vec![0xBB; 0x200],
        ))
        .section(Section::new(
            ".a",
            RDATA_RVA,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            vec![0xAA; 0x200],
        ))
        .build();
    let table = pe_offset(&file) + 24 + u16_at(&file, pe_offset(&file) + 20) as usize;
    let mut swapped = file.clone();
    swapped[table..table + 40].copy_from_slice(&file[table + 40..table + 80]);
    swapped[table + 40..table + 80].copy_from_slice(&file[table..table + 40]);
    // The header bytes differ, so the digests differ — but each equals
    // its own second statement, which sorts by raw offset.
    for f in [&file, &swapped] {
        assert_eq!(
            authentihash(f, DigestAlgorithm::Sha256).unwrap(),
            sha256_of(&authenticode_pieces(f))
        );
    }
    // And a reader that hashed sections in *table* order would differ on
    // `swapped`: the raw-order stream of `swapped` hashes 0xAA..(raw 0x400)
    // before 0xBB (raw 0x600) even though the table says .a second.
    let mut table_order = vec![&swapped[..optional_header(&swapped) + 64]];
    let opt = optional_header(&swapped);
    let slot = opt + 112 + DIRECTORY_SECURITY * 8;
    table_order.push(&swapped[opt + 68..slot]);
    table_order.push(&swapped[slot + 8..SIZE_OF_HEADERS as usize]);
    for (_, _, _, raw_offset, raw_size) in section_table(&swapped) {
        table_order.push(&swapped[raw_offset as usize..(raw_offset + raw_size) as usize]);
    }
    assert_ne!(
        authentihash(&swapped, DigestAlgorithm::Sha256).unwrap(),
        sha256_of(&table_order),
        "table order and raw order differ on this file, and the reader follows raw order"
    );
}

// ===========================================================================
// Fix round 1: the typed doors (M1) and the zero-pointer debug entry (L1)
// ===========================================================================

/// Every `_typed` door returns the variant its `anyhow` sibling's sentence
/// comes from, and the `anyhow` door downcasts back to it — the route
/// `diagnostics.rs` set for every reader.
#[test]
fn the_typed_doors_return_the_variant_and_the_anyhow_doors_downcast_to_it() {
    use rdex::PeProvenanceError as E;
    use rdex::{
        authentihash_typed, checksum_matches_typed, checksum_typed, overlay_typed,
        read_clr_header_typed, read_dynamic_relocation_table_typed, security_features_typed,
    };

    // Not a PE at all: every door says so with the same variant.
    let garbage = b"MZ but nothing after it";
    assert!(matches!(
        read_clr_header_typed(garbage),
        Err(E::NotPe { .. }) | Err(E::DosHeader { .. }) | Err(E::NtHeaders { .. })
    ));
    assert!(matches!(overlay_typed(garbage), Err(E::NotPe { .. })));
    assert!(matches!(checksum_typed(garbage), Err(E::NotPe { .. })));
    assert!(matches!(
        checksum_matches_typed(garbage),
        Err(E::NotPe { .. })
    ));
    assert!(matches!(
        security_features_typed(garbage),
        Err(E::NotPe { .. })
    ));
    assert!(matches!(
        read_dynamic_relocation_table_typed(garbage),
        Err(E::NotPe { .. })
    ));
    assert!(matches!(
        authentihash_typed(garbage, DigestAlgorithm::Sha256),
        Err(E::NotPe { .. })
    ));

    // A real refusal per reader, and the anyhow door carrying the same type.
    let small_cb = managed_fixture(cor20(64, 0, 0));
    assert_eq!(
        read_clr_header_typed(&small_cb).unwrap_err(),
        E::ClrHeaderTooSmall {
            rva: RDATA_RVA,
            cb: 64
        }
    );
    let error = read_clr_header(&small_cb).unwrap_err();
    assert_eq!(
        error.downcast_ref::<E>(),
        Some(&E::ClrHeaderTooSmall {
            rva: RDATA_RVA,
            cb: 64
        }),
        "the anyhow door carries the enum"
    );
    assert_eq!(
        error.to_string(),
        E::ClrHeaderTooSmall {
            rva: RDATA_RVA,
            cb: 64
        }
        .to_string()
    );

    let file = Fixture::x64()
        .section(text(0x40))
        .section(Section::data(vec![1; 0x300]))
        .build();
    let cut = &file[..file.len() - 0x100];
    assert!(matches!(
        overlay_typed(cut),
        Err(E::OverlaySectionPastFile { index: 1, .. })
    ));
    assert!(matches!(
        authentihash_typed(cut, DigestAlgorithm::Sha256),
        Err(E::AuthenticodeSectionPastFile { index: 1, .. })
    ));
    assert!(overlay(cut).unwrap_err().downcast_ref::<E>().is_some());

    let table = dvrt_bytes(true, &[(4, vec![(0x1000, words(&[0x123, 0]))])]);
    let mut version2 = table.clone();
    write32(&mut version2, 0, 2);
    assert_eq!(
        read_dynamic_relocation_table_typed(&dvrt_fixture(true, &version2, 0)).unwrap_err(),
        E::DvrtUnsupportedVersion { version: 2 }
    );
    let config = LoadConfigSpec {
        size: 0x148,
        security_cookie: 0,
        se_handler_table: (0, 0),
        guard_flags: 0,
        dvrt: (0, 9),
    };
    let nine = Fixture::x64()
        .section(text(0x40))
        .load_config(&load_config_blob(true, &config))
        .build();
    assert_eq!(
        read_dynamic_relocation_table_typed(&nine).unwrap_err(),
        E::DvrtSectionOutOfRange {
            section: 9,
            sections: 2
        }
    );
    assert!(matches!(
        security_features_typed(&nine),
        Ok(rdex::SecurityFeatures { dvrt: true, .. })
    ));
}

/// A debug entry whose `PointerToRawData` is zero names no payload the
/// file carries, and is skipped — not read from file offset 0, where the
/// four bytes `MZ\x90\0` would make `cet_compat` true on any image with
/// such an entry (fix round 1, L1).
#[test]
fn a_debug_entry_with_no_raw_pointer_is_not_read_from_offset_zero() {
    // An EX_DLLCHARACTERISTICS entry with a payload placed by the blob
    // (AddressOfRawData set) but PointerToRawData zero: the file offset is
    // what this reader follows, and zero means "not in the file".
    let ex = 0x1u32.to_le_bytes();
    let blob = build_debug_blob(
        DATA_RVA,
        &[(DEBUG_TYPE_EX_DLLCHARACTERISTICS, 0, 0, Some(&ex[..]))],
    );
    let file = Fixture::x64()
        .section(text(0x40))
        .debug_directory(&blob)
        .build();
    assert_eq!(&file[..2], b"MZ", "offset 0 is the DOS signature");
    let features = security_features(&file).unwrap();
    assert_eq!(features.ex_dll_characteristics, None);
    assert!(!features.cet_compat);

    // The same entry with the real file offset is read.
    let entries_at = file_offset_of(&file, DATA_RVA) as u32;
    let payload_at = entries_at + 28;
    let blob = build_debug_blob(
        DATA_RVA,
        &[(
            DEBUG_TYPE_EX_DLLCHARACTERISTICS,
            0,
            payload_at,
            Some(&ex[..]),
        )],
    );
    let file = Fixture::x64()
        .section(text(0x40))
        .debug_directory(&blob)
        .build();
    let features = security_features(&file).unwrap();
    assert_eq!(features.ex_dll_characteristics, Some(1));
    assert!(features.cet_compat);
}
