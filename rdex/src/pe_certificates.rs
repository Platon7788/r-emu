//! Reading a PE's attribute certificate table — `IMAGE_DIRECTORY_ENTRY_SECURITY`
//! (index 4) — as the file stores it.
//!
//! # Why this takes the file and not a [`PeImage`](crate::pe_image::PeImage)
//!
//! Fifteen of the sixteen data directories are `(RVA, size)` pairs into the
//! mapped image. This one is the exception: its first field is a **file
//! offset**, because the certificate table is not mapped — it sits after the
//! last section's raw data, outside every section, and the loader never copies
//! it into the image. `PeImage::load(file)` keeps only the mapped bytes, so a
//! reader over `image()` would be indexing the wrong address space. This one
//! takes the bytes of the file and parses just enough of the headers to find
//! directory 4. `pe_image.rs::check_directories` skips the slot by index for
//! the same reason; that skip is a statement about what `PeImage` maps, not a
//! refusal of the table.
//!
//! # What is read, and what is deliberately not
//!
//! The table is a sequence of `WIN_CERTIFICATE` entries (`winnt.h`):
//!
//! ```text
//! typedef struct _WIN_CERTIFICATE {
//!     DWORD dwLength;          // of this entry, header included, padding excluded
//!     WORD  wRevision;         // WIN_CERT_REVISION_1_0 = 0x100, _2_0 = 0x200
//!     WORD  wCertificateType;  // WIN_CERT_TYPE_X509 = 1, _PKCS_SIGNED_DATA = 2, …
//!     BYTE  bCertificate[ANYSIZE_ARRAY];
//! } WIN_CERTIFICATE;
//! ```
//!
//! and each entry begins at an **8-byte boundary**: the next entry starts at
//! `offset + round_up(dwLength, 8)`. The padding is not part of `dwLength`, so
//! a walk that advanced by `dwLength` alone would read the second entry's
//! header out of the first entry's padding. `read_pe_certificates` returns the
//! header of every entry and where it sits; it does **not** interpret
//! `bCertificate`. There is no PKCS#7 parse and no Authenticode verification
//! here — the questions this answers are *is the file signed, by how many
//! entries, of which type and revision, and where are they*, which is what a
//! binary's analyst wants to list before deciding what to do about it.
//!
//! The table itself must start on an 8-byte boundary too, and that is the one
//! rule the reader **refuses** rather than tolerates. It is also what makes
//! the rounding above unambiguous: rounding the absolute file offset and
//! rounding the offset relative to the table's start give different answers
//! only when the start is not itself a multiple of 8, and such a table is
//! refused before any entry is walked. What Windows does with one was
//! measured (2026-09-18, `pe_certificates_host_oracle.rs`): imagehlp's
//! `ImageEnumerateCertificates` succeeds with a count of **zero** for every
//! type — the file is unsigned to it — while `ImageGetCertificateHeader` on
//! the same handle still reads the first entry, and reads index 1 at the
//! *absolute*-rounded offset. A file that is unsigned and signed at once,
//! depending on which of two functions is asked, is not a file this reader
//! will answer for either way.
//!
//! # The host comparison
//!
//! `rdex/tests/pe_certificates_host_oracle.rs` compares the count and every
//! header field with `imagehlp`'s own `ImageEnumerateCertificates` and
//! `ImageGetCertificateHeader` on the same file handle, and every entry's
//! bytes with `ImageGetCertificateData` — over shipped System32 images and
//! over a two-entry fixture whose first entry is not a multiple of 8 long,
//! because no sample image carries two entries and the alignment rule is only
//! observable on a file that does.

use anyhow::{Result, anyhow, bail};
use object::LittleEndian as LE;
use object::pe;
use object::read::pe::ImageNtHeaders;

/// The header of one `WIN_CERTIFICATE` entry, and where it is in the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeCertificate {
    /// File offset of the entry's `dwLength` field.
    pub offset: u64,
    /// `dwLength`: the entry's length in bytes, the 8-byte header included and
    /// the padding to the next entry excluded. The certificate body is
    /// `file[offset + 8 .. offset + length]`.
    pub length: u32,
    /// `wRevision`: `0x100` (`WIN_CERT_REVISION_1_0`) or `0x200`
    /// (`WIN_CERT_REVISION_2_0`, what every Authenticode signature since
    /// Windows 2000 carries).
    pub revision: u16,
    /// `wCertificateType`: `1` X.509, `2` PKCS#7 `SignedData` (Authenticode),
    /// `3` reserved, `4` Terminal Server protocol stack. Carried, not
    /// interpreted.
    pub kind: u16,
}

/// The size of the `WIN_CERTIFICATE` header — `dwLength`, `wRevision`,
/// `wCertificateType` — and therefore the smallest `dwLength` an entry can
/// legally declare.
const HEADER_SIZE: u32 = 8;

/// Every `WIN_CERTIFICATE` entry in `file`'s attribute certificate table, in
/// file order, headers only.
///
/// `file` is the **file's** bytes, not a mapped image — the module header says
/// why. A file with no security directory (an unsigned image, or one whose
/// signature was stripped) returns an empty list rather than an error, for the
/// reason `read_pe_exports` gives: absence is a legitimate answer. A present
/// directory that cannot be walked is an error naming the byte that broke it:
///
/// - the directory runs past the end of the file (a signature that was
///   truncated with the file, or an offset that was never a file offset);
/// - an entry declares `dwLength` below the 8 bytes its own header occupies,
///   which would make the walk advance by zero and read the same header
///   forever;
/// - the directory starts at a file offset that is not a multiple of 8 (the
///   module header says what Windows makes of one);
/// - an entry's `dwLength` runs past the end of the directory, or fewer than
///   8 bytes of the directory remain where another entry's header should be.
///
/// Every refusal is pinned by a fixture in `pe_certificates_test.rs`. Two are
/// also pinned against the host by `pe_certificates_host_oracle.rs`: the
/// unaligned start (imagehlp enumerates none) and the short `dwLength`
/// (imagehlp fails the enumeration). imagehlp's answers for a directory past
/// EOF, an entry past the directory and a tail too short for a header were
/// not measured, so those three rest on their fixtures alone.
///
/// The bytes of `bCertificate` are not interpreted, and nothing here checks
/// that the signature is valid, current or trusted.
pub fn read_pe_certificates(file: &[u8]) -> Result<Vec<PeCertificate>> {
    let Some((offset, size)) = security_directory(file)? else {
        return Ok(Vec::new());
    };

    let start = u64::from(offset);
    let end = start + u64::from(size);
    if end > file.len() as u64 {
        bail!(
            "this file's certificate table is declared at file offset {start:#x} with size {size:#x}, so it runs to {end:#x}, past the end of the file at {:#x}. Either the signature was truncated with the file or the directory entry is not a file offset",
            file.len()
        );
    }

    if !start.is_multiple_of(8) {
        bail!(
            "this file's certificate table is declared at file offset {start:#x}, which is not 8-byte aligned as the format requires. Windows' own imagehlp answers such a table with no certificates at all (ImageEnumerateCertificates succeeds with a count of zero for every type, measured 2026-09-18) while ImageGetCertificateHeader still reads its first entry, so to Windows the file is unsigned and signed at once; it is refused here rather than reported as either"
        );
    }

    let mut certificates = Vec::new();
    let mut cursor = start;
    while cursor < end {
        let remaining = end - cursor;
        if remaining < u64::from(HEADER_SIZE) {
            bail!(
                "the certificate table has {remaining} byte(s) left at file offset {cursor:#x} after entry {}, too few for a WIN_CERTIFICATE header; the directory {start:#x}..{end:#x} does not end on an entry boundary",
                certificates.len()
            );
        }
        let at = cursor as usize;
        let length = u32::from_le_bytes([file[at], file[at + 1], file[at + 2], file[at + 3]]);
        let revision = u16::from_le_bytes([file[at + 4], file[at + 5]]);
        let kind = u16::from_le_bytes([file[at + 6], file[at + 7]]);

        if length < HEADER_SIZE {
            bail!(
                "certificate entry {} at file offset {cursor:#x} declares dwLength {length}, below the {HEADER_SIZE}-byte WIN_CERTIFICATE header it starts with. An entry shorter than its own header would make the walk stand still",
                certificates.len()
            );
        }
        let entry_end = cursor + u64::from(length);
        if entry_end > end {
            bail!(
                "certificate entry {} at file offset {cursor:#x} declares dwLength {length:#x}, running to {entry_end:#x}, past the end of the certificate table at {end:#x} (directory {start:#x}..{end:#x})",
                certificates.len()
            );
        }

        certificates.push(PeCertificate {
            offset: cursor,
            length,
            revision,
            kind,
        });

        // The next entry starts on the next 8-byte boundary after this one
        // ends; the padding is not counted in `dwLength`. A table whose
        // declared size stops at the last entry's unpadded end leaves the
        // cursor past `end` here, which is the loop's exit and not an error.
        cursor = entry_end.next_multiple_of(8);
    }

    Ok(certificates)
}

/// `IMAGE_DIRECTORY_ENTRY_SECURITY` as `(file offset, size)`, or `None` when
/// the file declares fewer than five directories, leaves the slot empty or
/// declares a zero size for it — the same present-if-both-non-zero rule
/// `PeImage::data_directory` applies to the other indices.
fn security_directory(file: &[u8]) -> Result<Option<(u32, u32)>> {
    let magic = object::read::pe::optional_header_magic(file)
        .map_err(|error| anyhow!("this file is not a PE image: {error}"))?;
    let directories = match magic {
        pe::IMAGE_NT_OPTIONAL_HDR32_MAGIC => data_directories::<pe::ImageNtHeaders32>(file)?,
        pe::IMAGE_NT_OPTIONAL_HDR64_MAGIC => data_directories::<pe::ImageNtHeaders64>(file)?,
        other => bail!(
            "unsupported PE optional-header magic {other:#06x}: the certificate table is read from PE32 ({:#06x}) and PE32+ ({:#06x}) images only",
            pe::IMAGE_NT_OPTIONAL_HDR32_MAGIC,
            pe::IMAGE_NT_OPTIONAL_HDR64_MAGIC,
        ),
    };
    Ok(directories
        .get(pe::IMAGE_DIRECTORY_ENTRY_SECURITY)
        .map(|entry| (entry.virtual_address.get(LE), entry.size.get(LE)))
        .filter(|&(offset, size)| offset != 0 && size != 0))
}

fn data_directories<Nt: ImageNtHeaders>(
    file: &[u8],
) -> Result<object::read::pe::DataDirectories<'_>> {
    let dos = pe::ImageDosHeader::parse(file)
        .map_err(|error| anyhow!("this file has no usable DOS header: {error}"))?;
    let mut offset = u64::from(dos.nt_headers_offset());
    let (_, directories) = Nt::parse(file, &mut offset)
        .map_err(|error| anyhow!("this file has no usable PE headers: {error}"))?;
    Ok(directories)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Not a PE at all: an error, not an empty list. An empty list is the
    /// answer for *unsigned*, and a caller handed one for a file that was
    /// never an image would take garbage for "not signed".
    #[test]
    fn a_file_that_is_not_a_pe_is_refused_not_reported_unsigned() {
        let error = read_pe_certificates(b"not a PE image at all")
            .expect_err("a non-PE has no certificate table to read")
            .to_string();
        assert!(error.contains("not a PE image"), "{error}");
    }

    #[test]
    #[cfg(windows)]
    fn kernel32_carries_one_authenticode_entry() {
        let file =
            std::fs::read(r"C:\Windows\System32\kernel32.dll").expect("kernel32.dll readable");
        let certificates =
            read_pe_certificates(&file).expect("kernel32.dll's certificate table parses");
        assert!(
            !certificates.is_empty(),
            "a shipped kernel32.dll is Authenticode-signed"
        );
        for certificate in &certificates {
            assert_eq!(
                certificate.kind, 2,
                "WIN_CERT_TYPE_PKCS_SIGNED_DATA: {certificate:?}"
            );
            assert_eq!(
                certificate.revision, 0x200,
                "WIN_CERT_REVISION_2_0: {certificate:?}"
            );
            assert!(
                certificate.offset + u64::from(certificate.length) <= file.len() as u64,
                "{certificate:?} runs past the file"
            );
        }
    }
}
