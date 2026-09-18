//! `rdex::pe_certificates` over fixtures: the attribute certificate table
//! (`IMAGE_DIRECTORY_ENTRY_SECURITY`) read from the **file**, not the mapped
//! image, with the one rule a one-entry table cannot show — the 8-byte
//! alignment between entries — pinned on a two-entry table, and each of the
//! reader's refusals pinned on a table built to earn it.
//!
//! What these cases cannot say is that the reader agrees with Windows; that is
//! `pe_certificates_host_oracle.rs`, which runs `imagehlp` over shipped
//! System32 images and over the same two-entry fixture as this file.

mod pe_fixture;

use pe_fixture::*;
use rdex::{PeCertificate, PeImage, read_pe_certificates};

/// A minimal x64 image with `blob` appended as its certificate table.
fn signed_image(blob: Vec<u8>) -> Vec<u8> {
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    Fixture::x64()
        .section(Section::text(code.finish()))
        .certificate_table(blob)
        .build()
}

// ---------------------------------------------------------------------------
// The well-formed cases
// ---------------------------------------------------------------------------

#[test]
fn an_image_with_no_security_directory_reads_as_no_certificates() {
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    let file = Fixture::x64().section(Section::text(code.finish())).build();
    assert_eq!(
        read_pe_certificates(&file).expect("no directory is not an error"),
        Vec::new(),
        "an unsigned image has no certificates, and that is an answer, not a failure"
    );
}

/// The alignment rule. The first entry is 17 bytes long; a reader that
/// advanced by `dwLength` would read the second header out of the first
/// entry's seven bytes of padding plus one byte of the real header, and one
/// that aligned to 4 or to 2 would land at 20 or 18, inside the padding.
/// Red, injected 2026-09-18, with the walk advancing by `dwLength` alone:
/// the second entry was read at file offset `0x611` — 17 past the table's
/// start instead of 24 — as `dwLength 0`, four of the padding's zero bytes,
/// and refused as shorter than its header; and with `next_multiple_of(4)`:
/// the same, at `0x614`. (The entry was 21 bytes at first, which 4-byte
/// alignment also rounds to 24; it was shortened so that answer is wrong
/// here too.)
#[test]
fn two_certificates_are_read_with_the_second_on_the_next_eight_byte_boundary() {
    let blob = two_entry_certificate_blob();
    let file = signed_image(blob.clone());
    let image = PeImage::load(&file).expect("a certificate table does not affect the mapping");
    let (offset, size) = image
        .data_directory(DIRECTORY_SECURITY)
        .expect("the fixture declares directory 4");
    assert_eq!(size as usize, blob.len());
    assert_eq!(
        offset as usize,
        file.len() - blob.len(),
        "the table is the file's tail"
    );
    assert!(offset.is_multiple_of(8));
    assert!(
        offset as u64 >= image.size_of_headers() as u64,
        "the table is a file offset past the headers, which an RVA-indexed reader would take for a section"
    );

    let certificates = read_pe_certificates(&file).expect("both entries are well formed");
    let first = u64::from(offset);
    assert_eq!(
        certificates,
        vec![
            PeCertificate {
                offset: first,
                length: 17,
                revision: CERT_REVISION_2_0,
                kind: CERT_TYPE_PKCS_SIGNED_DATA,
            },
            PeCertificate {
                offset: first + 24,
                length: 13,
                revision: CERT_REVISION_1_0,
                kind: CERT_TYPE_X509,
            },
        ]
    );
    // The bodies sit where the offsets say they do, and the padding between
    // them is the file's, not the entry's.
    let body = |certificate: &PeCertificate| {
        let start = certificate.offset as usize + 8;
        &file[start..certificate.offset as usize + certificate.length as usize]
    };
    assert_eq!(body(&certificates[0]), FIRST_CERT_BODY);
    assert_eq!(body(&certificates[1]), SECOND_CERT_BODY);
    assert_eq!(&file[first as usize + 17..first as usize + 24], &[0; 7]);
}

/// The same table behind a PE32 optional header, whose data directories sit
/// 16 bytes earlier: the reader has to pick the width from the magic to find
/// directory 4 at all.
#[test]
fn a_pe32_file_finds_its_certificate_table_through_the_narrower_optional_header() {
    let blob = two_entry_certificate_blob();
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    let file = Fixture::x86()
        .section(Section::text(code.finish()))
        .certificate_table(blob.clone())
        .build();
    let certificates = read_pe_certificates(&file).expect("a PE32 table reads the same");
    assert_eq!(certificates.len(), 2);
    assert_eq!(certificates[0].offset as usize, file.len() - blob.len());
    assert_eq!(certificates[1].offset, certificates[0].offset + 24);
    assert_eq!(
        (certificates[1].revision, certificates[1].kind),
        (CERT_REVISION_1_0, CERT_TYPE_X509)
    );
}

// ---------------------------------------------------------------------------
// The refusals, each on a table built to earn it
// ---------------------------------------------------------------------------

/// A table that starts at a file offset the format forbids — 4 modulo 8 —
/// is refused naming the offset, before any entry is walked. What Windows
/// makes of such a table, and why the reader refuses rather than copies
/// either of its two answers, is measured and argued in
/// `pe_certificates_host_oracle.rs`; this is the reader's half on any host.
/// Red with the refusal removed (injected 2026-09-18): the reader walked the
/// table with absolute rounding, read `dwLength 0` at `0x618` out of the
/// first entry's padding and refused *that*, blaming an entry the file does
/// not have.
#[test]
fn a_table_at_an_unaligned_file_offset_is_refused_naming_it() {
    let blob = two_entry_certificate_blob();
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    let file = Fixture::x64()
        .section(Section::text(code.finish()))
        .certificate_table(blob.clone())
        .certificate_table_skew(4)
        .build();
    let table = file.len() - blob.len();
    assert_eq!(table % 8, 4);
    let error = read_pe_certificates(&file)
        .expect_err("a table at an unaligned offset is refused")
        .to_string();
    for needle in [
        format!("file offset {table:#x}"),
        "not 8-byte aligned".to_string(),
    ] {
        assert!(
            error.contains(&needle),
            "the refusal must say `{needle}`, but said: {error}"
        );
    }
    assert!(
        !error.contains("0x618"),
        "the refusal is about the table's start, not about the entry an absolute walk would misread: {error}"
    );
}

/// `dwLength` below the 8 bytes of its own header. Red with the check
/// removed (injected 2026-09-18): the reader accepted the 7-byte entry,
/// stepped to the next boundary at 8 — inside the first entry's body — and
/// refused *that* as `dwLength 0x73726966` (`"firs"`) running past the
/// table. An error, but the wrong one, naming a corruption the file does not
/// have; the message check is what turned it red.
#[test]
fn a_certificate_shorter_than_its_own_header_is_refused() {
    let mut blob = two_entry_certificate_blob();
    write32(&mut blob, 0, 7);
    let file = signed_image(blob);
    let error = read_pe_certificates(&file)
        .expect_err("an entry cannot be shorter than its header")
        .to_string();
    assert!(
        error.contains("dwLength 7") && error.contains("below the 8-byte"),
        "the refusal must name the length and the header it undercuts, but said: {error}"
    );
}

/// `dwLength` running past the end of the table. Red with the check removed
/// (injected 2026-09-18): the reader handed back the second entry as 14
/// bytes long, one byte of body the directory does not cover.
#[test]
fn a_certificate_running_past_the_table_is_refused_naming_the_directory() {
    let mut blob = two_entry_certificate_blob();
    let table_len = blob.len() as u32;
    // The second entry, at 24, claims to run to one byte past the table.
    write32(&mut blob, 24, table_len - 24 + 1);
    let file = signed_image(blob);
    let start = (file.len() - table_len as usize) as u64;
    let error = read_pe_certificates(&file)
        .expect_err("an entry cannot run past the table")
        .to_string();
    for needle in [
        format!("entry 1 at file offset {:#x}", start + 24),
        format!("{:#x}..{:#x}", start, start + u64::from(table_len)),
        "past the end of the certificate table".to_string(),
    ] {
        assert!(
            error.contains(&needle),
            "the refusal must say `{needle}`, but said: {error}"
        );
    }
}

/// A directory that runs past the end of the file — a signature truncated
/// with the file, or an entry that was never a file offset. Red with the
/// check removed (injected 2026-09-18): the reader indexed past the slice —
/// `index out of bounds: the len is 1573 but the index is 1576` — and
/// panicked instead of refusing by name.
#[test]
fn a_certificate_table_past_the_end_of_the_file_is_refused() {
    let blob = two_entry_certificate_blob();
    let fixture = {
        let mut code = Asm::at(TEXT_RVA);
        code.zero_eax().ret();
        Fixture::x64()
            .section(Section::text(code.finish()))
            .certificate_table(blob.clone())
    };
    let mut file = fixture.build();
    let entry = fixture.directory_entry_offset(DIRECTORY_SECURITY);
    let declared_offset = u32::from_le_bytes(file[entry..entry + 4].try_into().unwrap());
    assert_eq!(declared_offset as usize, file.len() - blob.len());

    // Sixteen bytes more than the file has.
    let too_big = blob.len() as u32 + 16;
    write32(&mut file, entry + 4, too_big);
    let error = read_pe_certificates(&file)
        .expect_err("the directory runs past the file")
        .to_string();
    let end = u64::from(declared_offset) + u64::from(too_big);
    for needle in [
        format!("file offset {declared_offset:#x}"),
        format!("runs to {end:#x}"),
        format!("past the end of the file at {:#x}", file.len()),
    ] {
        assert!(
            error.contains(&needle),
            "the refusal must say `{needle}`, but said: {error}"
        );
    }

    // And the same with the offset itself beyond the file.
    let mut file = fixture.build();
    let beyond = file.len() as u32 + 0x1000;
    write32(&mut file, entry, beyond);
    let error = read_pe_certificates(&file)
        .expect_err("the directory starts past the file")
        .to_string();
    assert!(error.contains("past the end of the file"), "{error}");
}

/// A table whose declared size leaves fewer than 8 bytes after the last
/// entry's boundary: there is no room for another header, and the reader
/// says so rather than reading four bytes of length and four of nothing.
/// Red with the check removed (injected 2026-09-18): the reader indexed the
/// four missing bytes and panicked at `pe_certificates.rs:124:44`, `index
/// out of bounds`, instead of refusing by name. This is the one refusal
/// imagehlp's answer was not measured for.
#[test]
fn a_table_ending_between_entry_boundaries_is_refused() {
    let mut blob = two_entry_certificate_blob();
    // 37 bytes of table; the next boundary is 40; four more bytes reach 44,
    // which is inside the next entry's would-be header.
    blob.extend_from_slice(&[0; 7]);
    let file = signed_image(blob);
    let error = read_pe_certificates(&file)
        .expect_err("4 bytes cannot hold a WIN_CERTIFICATE header")
        .to_string();
    assert!(
        error.contains("4 byte(s) left") && error.contains("after entry 2"),
        "{error}"
    );
}
