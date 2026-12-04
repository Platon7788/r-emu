//! Identity hashes — the import hash and the Authenticode digest — with the
//! signature as the oracle for the second (audit decision D10).
//!
//! # `imphash`: the VirusTotal / `pefile` convention, exactly (on a well-formed import directory)
//!
//! The import hash (Mandiant, *Tracking Malware with Import Hashing*,
//! 2014-01-23) is the MD5 of a string built from the import directory in
//! file order: one `library.function` per import, joined with `,`. The
//! normalisation every tool that prints a comparable number follows is
//! `pefile`'s `get_imphash` (VirusTotal states its imphash is "as computed
//! by pefile"), and [`imphash_string`] restates it:
//!
//! - the library name lowercased, with a final `.dll`, `.ocx` or `.sys`
//!   removed (any other extension stays);
//! - a named import is its hint/name-table name, lowercased;
//! - an ordinal import is `ordN` in decimal — **except** for `ws2_32.dll`,
//!   `wsock32.dll` and `oleaut32.dll`, whose ordinals are resolved to names
//!   from `pefile`'s `ordlookup` tables (reproduced below, 696 entries,
//!   `pefile` 2024.8.26, MIT) because those three are so often linked by
//!   ordinal that leaving them as numbers would make the hash a statement
//!   about the linker rather than the program;
//! - the import directory only — delay-load imports are not in it;
//! - the names come from the import lookup table when the descriptor has
//!   one and from the address table otherwise, as `read_pe_imports` reads
//!   them and as `pefile` does.
//!
//! An image with no import directory has no imphash (`pefile` returns the
//! empty string); an image with a directory and no imports hashes the empty
//! string. "Exactly" is a statement about the *string rule*: on a malformed
//! directory `pefile` stops at its own caps (`MAX_IMPORT_SYMBOLS`,
//! `MAX_REPEATED_SYMBOL`, `MAX_DLL_LENGTH`) and `read_pe_imports` refuses by
//! its own ceilings, so the two can answer differently — or one not at all —
//! for a table the loader would not bind either.
//!
//! There is no citable published value for a file this host has: the
//! Mandiant post's examples are malware samples, and a System32 DLL's hash
//! changes with every build. The oracle is therefore `pefile` itself, run
//! by `tests/pe_provenance_host_oracle.rs` on every System32 sample where
//! the host has it, beside an independent second implementation in the
//! test over `object`'s import walker; the external literal pin is missing
//! and the report says so.
//!
//! # `authentihash`: what Authenticode signs
//!
//! The Authenticode digest of a PE (*Windows Authenticode Portable
//! Executable Signature Format*, "Calculating the PE Image Hash") is the
//! hash of the file with three things left out: the 4-byte `CheckSum`
//! field, the 8-byte `IMAGE_DIRECTORY_ENTRY_SECURITY` slot, and the
//! attribute certificate table the slot names. The order is the file's
//! order except that sections are hashed in ascending `PointerToRawData`
//! order, and anything after the last section (the overlay) minus the
//! certificate table is hashed last:
//!
//! ```text
//!   headers[0 .. CheckSum)                       SizeOfHeaders bytes in
//!   headers[CheckSum + 4 .. security slot)       three pieces
//!   headers[security slot + 8 .. SizeOfHeaders)
//!   each section's SizeOfRawData bytes at PointerToRawData, sorted by PointerToRawData
//!   file[sum of the above .. file length - certificate table size)
//! ```
//!
//! The last line is the specification's own arithmetic and assumes the
//! certificate table is the file's tail, which is where every signing tool
//! puts it; a table somewhere else would make the hash cover part of it,
//! and that is the specification's answer too, so it is not corrected here.
//!
//! **The oracle is the signature.** A signed file carries the signer's
//! digest inside the PKCS#7 `SpcIndirectDataContent`; the host oracle
//! extracts it with `CryptQueryObject` + `CryptMsgGetParam`, requires it to
//! equal [`authentihash`]'s, and requires `WinVerifyTrust` to accept the
//! file — so the hash here excludes exactly what the signer excluded and
//! what Windows verifies. That is a relation with the world, not a second
//! statement of the specification.

use anyhow::Result;
use md5::{Digest as _, Md5};
use sha1::Sha1;
use sha2::Sha256;

use crate::cancel::{Checkpoint, ReadOptions};
use crate::pe_file::{DIRECTORY_SECURITY, FileView};
use crate::pe_image::PeImage;
use crate::pe_imports::{ImportName, PeImport, read_pe_imports};
use crate::pe_ordinals::{OLEAUT32, WS2_32, WSOCK32};
use crate::pe_provenance::PeProvenanceError;

/// The digest algorithms Authenticode signatures use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DigestAlgorithm {
    /// SHA-1, `1.3.14.3.2.26`: what pre-2016 signatures carry.
    Sha1,
    /// SHA-256, `2.16.840.1.101.3.4.2.1`: what every current signature
    /// carries.
    Sha256,
}

/// The import hash of a mapped image: MD5 of [`imphash_string`] over
/// [`read_pe_imports`], or `None` when the image declares no import
/// directory.
pub fn imphash(image: &PeImage) -> Result<Option<[u8; 16]>> {
    if image
        .data_directory_rva(object::pe::IMAGE_DIRECTORY_ENTRY_IMPORT)
        .is_none()
    {
        return Ok(None);
    }
    let imports = read_pe_imports(image)?;
    Ok(Some(imphash_of(&imports)))
}

/// The import hash of an import list already read: MD5 of
/// [`imphash_string`]. Over an empty list this is the MD5 of the empty
/// string, `d41d8cd98f00b204e9800998ecf8427e`.
pub fn imphash_of(imports: &[PeImport]) -> [u8; 16] {
    Md5::digest(imphash_string(imports).as_bytes()).into()
}

/// The string the import hash is taken over, by the module's rule.
pub fn imphash_string(imports: &[PeImport]) -> String {
    let mut parts = Vec::with_capacity(imports.len());
    for import in imports {
        let library_lower = import.library.to_ascii_lowercase();
        let library = match library_lower.rsplit_once('.') {
            Some((stem, "dll" | "ocx" | "sys")) => stem,
            _ => library_lower.as_str(),
        };
        let function = match &import.name {
            ImportName::Named(name) => name.to_ascii_lowercase(),
            ImportName::Ordinal(ordinal) => ordinal_name(&library_lower, *ordinal),
        };
        parts.push(format!("{library}.{function}"));
    }
    parts.join(",")
}

/// `pefile`'s `ordLookup(library, ordinal, make_name=True)`, lowercased as
/// `get_imphash` lowercases every function name after the lookup.
fn ordinal_name(library_lower: &str, ordinal: u16) -> String {
    let table = match library_lower {
        "ws2_32.dll" => Some(WS2_32),
        "wsock32.dll" => Some(WSOCK32),
        "oleaut32.dll" => Some(OLEAUT32),
        _ => None,
    };
    table
        .and_then(|table| {
            table
                .binary_search_by_key(&ordinal, |&(number, _)| number)
                .ok()
                .map(|index| table[index].1.to_ascii_lowercase())
        })
        .unwrap_or_else(|| format!("ord{ordinal}"))
}

/// The Authenticode digest of `file` under `algorithm`, by the module's
/// rule.
///
/// `file` is the file's bytes; the certificate table, when declared, must
/// lie within the file, and every section's raw data must too — a
/// truncated file has no Authenticode digest (the signer hashed bytes that
/// are not there), and that is an error naming the range rather than a
/// digest of what remains.
pub fn authentihash(file: &[u8], algorithm: DigestAlgorithm) -> Result<Vec<u8>> {
    authentihash_typed(file, algorithm).map_err(anyhow::Error::from)
}

/// [`authentihash`] with its refusal typed (fix round 1, M1).
pub fn authentihash_typed(
    file: &[u8],
    algorithm: DigestAlgorithm,
) -> std::result::Result<Vec<u8>, PeProvenanceError> {
    authentihash_under(file, algorithm, &Checkpoint::never())
}

/// [`authentihash`] under `options` (task R8): the same digest, or an
/// error whose root is [`Cancelled`](crate::cancel::Cancelled) once the
/// options' probe answers `true` — the digest reads nearly every byte of
/// the file, 280 ms under SHA-256 for `msedge.dll`'s 348 MB.
pub fn authentihash_with(
    file: &[u8],
    algorithm: DigestAlgorithm,
    options: &ReadOptions,
) -> Result<Vec<u8>> {
    let checkpoint = options.checkpoint();
    let digest = authentihash_under(file, algorithm, &checkpoint).map_err(anyhow::Error::from);
    checkpoint.settle(digest)
}

/// How many bytes are hashed between two asks of a cancellable call's
/// checkpoint: 4 MiB, about 3 ms of SHA-256 on the host measured (task R8).
const HASH_CHUNK: usize = 4 << 20;

/// The body of the Authenticode doors: every piece hashed in
/// [`HASH_CHUNK`]s; once `checkpoint` says the call is cancelled, the
/// digest is not the file's and the caller settles.
fn authentihash_under(
    file: &[u8],
    algorithm: DigestAlgorithm,
    checkpoint: &Checkpoint<'_>,
) -> std::result::Result<Vec<u8>, PeProvenanceError> {
    let mut pieces = Vec::new();
    authenticode_stream(file, |piece| pieces.push(piece))?;
    let chunks = pieces
        .into_iter()
        .flat_map(|piece| piece.chunks(HASH_CHUNK))
        .take_while(|_| !checkpoint.poll());
    Ok(match algorithm {
        DigestAlgorithm::Sha1 => {
            let mut hasher = Sha1::new();
            for chunk in chunks {
                hasher.update(chunk);
            }
            hasher.finalize().to_vec()
        }
        DigestAlgorithm::Sha256 => {
            let mut hasher = Sha256::new();
            for chunk in chunks {
                hasher.update(chunk);
            }
            hasher.finalize().to_vec()
        }
    })
}

/// Hand `sink` the byte ranges of `file` Authenticode hashes, in hashing
/// order.
fn authenticode_stream<'a>(
    file: &'a [u8],
    mut sink: impl FnMut(&'a [u8]),
) -> std::result::Result<(), PeProvenanceError> {
    let view = FileView::parse(file)?;
    let file_len = file.len();
    let size_of_headers = view.size_of_headers as usize;
    if size_of_headers > file_len {
        return Err(PeProvenanceError::SizeOfHeadersPastFile {
            size_of_headers,
            file_len: file_len as u64,
        });
    }
    let checksum_at = view.checksum_field_offset();
    let Some(security_at) = view.directory_slot_offset(DIRECTORY_SECURITY) else {
        return Err(PeProvenanceError::NoSecuritySlot {
            directories: view.directories.len(),
        });
    };
    if checksum_at + 4 > security_at || security_at + 8 > size_of_headers {
        return Err(PeProvenanceError::AuthenticodeHeaderLayout {
            checksum_at,
            security_at,
            size_of_headers,
        });
    }
    sink(&file[..checksum_at]);
    sink(&file[checksum_at + 4..security_at]);
    sink(&file[security_at + 8..size_of_headers]);
    let mut hashed = size_of_headers;

    let mut sections: Vec<_> = view
        .sections
        .iter()
        .filter(|section| section.raw_size != 0)
        .collect();
    sections.sort_by_key(|section| section.raw_offset);
    for (index, section) in sections.iter().enumerate() {
        let start = section.raw_offset as usize;
        let Some(end) = start
            .checked_add(section.raw_size as usize)
            .filter(|&end| end <= file_len)
        else {
            return Err(PeProvenanceError::AuthenticodeSectionPastFile {
                index,
                raw_offset: section.raw_offset,
                raw_size: section.raw_size,
                file_len: file_len as u64,
            });
        };
        sink(&file[start..end]);
        hashed += section.raw_size as usize;
    }

    let certificate_size = match view.directories.get(DIRECTORY_SECURITY).copied() {
        Some((offset, size)) if offset != 0 && size != 0 => {
            let end = (offset as usize).checked_add(size as usize);
            if end.is_none_or(|end| end > file_len) {
                return Err(PeProvenanceError::CertificateTablePastFile {
                    offset,
                    size,
                    file_len: file_len as u64,
                });
            }
            size as usize
        }
        _ => 0,
    };
    if file_len > hashed {
        let extra = (file_len - hashed).saturating_sub(certificate_size);
        sink(&file[hashed..hashed + extra]);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn import(library: &str, name: ImportName) -> PeImport {
        PeImport {
            library: library.to_string(),
            name,
            iat_rva: 0,
        }
    }

    /// The normalisation rule, case by case, against a string written by
    /// hand from `pefile`'s `get_imphash`.
    #[test]
    fn the_imphash_string_is_pefile_s() {
        let imports = [
            import("KERNEL32.dll", ImportName::Named("GetProcAddress".into())),
            import("User32.DLL", ImportName::Named("MessageBoxW".into())),
            import(
                "api-ms-win-core-heap-l1-1-0.dll",
                ImportName::Named("HeapAlloc".into()),
            ),
            import("mfc42.ocx", ImportName::Ordinal(1234)),
            import("ntoskrnl.exe", ImportName::Named("ExAllocatePool".into())),
            import("WS2_32.dll", ImportName::Ordinal(1)),
            import("ws2_32.dll", ImportName::Ordinal(9999)),
            import("OLEAUT32.dll", ImportName::Ordinal(2)),
            import("wsock32.dll", ImportName::Ordinal(1)),
        ];
        assert_eq!(
            imphash_string(&imports),
            "kernel32.getprocaddress,user32.messageboxw,api-ms-win-core-heap-l1-1-0.heapalloc,mfc42.ord1234,ntoskrnl.exe.exallocatepool,ws2_32.accept,ws2_32.ord9999,oleaut32.sysallocstring,wsock32.accept"
        );
    }

    /// MD5 of the empty string: the one published value this convention
    /// has (RFC 1321's test suite), for an import list with nothing in it.
    #[test]
    fn an_empty_import_list_hashes_the_empty_string() {
        assert_eq!(
            imphash_of(&[]),
            [
                0xd4, 0x1d, 0x8c, 0xd9, 0x8f, 0x00, 0xb2, 0x04, 0xe9, 0x80, 0x09, 0x98, 0xec, 0xf8,
                0x42, 0x7e
            ]
        );
    }

    /// The tables are sorted, or the binary search above answers wrongly
    /// for some ordinal in silence.
    #[test]
    fn the_ordinal_tables_are_sorted_and_named() {
        for (name, table) in [
            ("ws2_32", WS2_32),
            ("wsock32", WSOCK32),
            ("oleaut32", OLEAUT32),
        ] {
            assert!(
                table.windows(2).all(|pair| pair[0].0 < pair[1].0),
                "{name}'s table is not strictly ascending by ordinal"
            );
            assert!(
                table.iter().all(|(_, symbol)| !symbol.is_empty()
                    && symbol.chars().all(|c| c.is_ascii_graphic())),
                "{name}'s table holds an empty or non-graphic name"
            );
        }
        assert_eq!(WS2_32.len() + WSOCK32.len() + OLEAUT32.len(), 696);
    }

    #[test]
    fn a_non_pe_has_no_authentihash() {
        assert!(authentihash(b"MZ but not a PE", DigestAlgorithm::Sha256).is_err());
    }
}
