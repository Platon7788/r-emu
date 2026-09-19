//! The one refusal type of the provenance and identity readers — the Rich
//! header, the CLR header, the overlay, the checksum, the mitigation
//! summary, the dynamic value relocation table and the Authenticode digest
//! (wave 6 task 4; fix round 1, M1).
//!
//! Every refusal those readers make is a variant here, by the route
//! `crate::diagnostics` set for every later task: the enum is the
//! implementation, each reader's `_typed` door returns it, and the `anyhow`
//! door the brief sketched is `typed(..).map_err(anyhow::Error::from)`, so
//! a caller on either door sees the same sentence and can
//! `downcast_ref::<PeProvenanceError>()` to get the type back. Never a
//! second implementation, never a string the enum cannot say.
//!
//! The readers that cannot refuse — `read_rich_header`, `rich_hash` — are
//! `Option`s and have no door here; `imphash` refuses through
//! `read_pe_imports`' own error and keeps that door.

use core::fmt;

/// Why a provenance or identity reader refused a file. `#[non_exhaustive]`:
/// match with a wildcard arm.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeProvenanceError {
    /// `object` finds no PE optional-header magic.
    NotPe {
        /// `object`'s own words.
        detail: String,
    },
    /// The optional header's magic is neither PE32 nor PE32+.
    UnsupportedMagic {
        /// The magic found.
        magic: u16,
    },
    /// `object` cannot parse the DOS header.
    DosHeader {
        /// `object`'s own words.
        detail: String,
    },
    /// `object` cannot parse the NT headers.
    NtHeaders {
        /// `object`'s own words.
        detail: String,
    },
    /// `object` cannot parse the section table.
    SectionTable {
        /// `object`'s own words.
        detail: String,
    },
    /// The load config directory's RVA has no room in the file for the
    /// structure's own `Size` field.
    LoadConfigSizeFieldNotInFile {
        /// The directory's RVA.
        rva: u32,
    },
    /// The load config structure's `Size` runs past the raw data the file
    /// holds for its section.
    LoadConfigPastSection {
        /// The directory's RVA.
        rva: u32,
        /// The structure's `Size`.
        size: u32,
    },
    /// The COM descriptor directory's 72 bytes are not held by the file.
    ClrHeaderNotInFile {
        /// The directory's RVA.
        rva: u32,
    },
    /// `IMAGE_COR20_HEADER.cb` is below the 72-byte structure.
    ClrHeaderTooSmall {
        /// The directory's RVA.
        rva: u32,
        /// The `cb` field.
        cb: u32,
    },
    /// A section's raw data runs past the end of the file, so the overlay
    /// cannot be measured.
    OverlaySectionPastFile {
        /// The section's index in table order.
        index: usize,
        /// `PointerToRawData`.
        raw_offset: u32,
        /// `SizeOfRawData`.
        raw_size: u32,
        /// The file's length.
        file_len: u64,
    },
    /// The optional header's `CheckSum` field lies past the end of the file.
    ChecksumFieldPastFile {
        /// The field's file offset.
        offset: usize,
        /// The file's length.
        file_len: u64,
    },
    /// The debug directory's size is not a whole number of 28-byte entries.
    DebugDirectoryNotWholeEntries {
        /// The directory's RVA.
        rva: u32,
        /// Its declared size.
        size: u32,
    },
    /// The debug directory declares more entries than `MAX_DEBUG_ENTRIES`.
    DebugDirectoryAboveCeiling {
        /// The declared count.
        count: usize,
        /// The cap.
        cap: usize,
    },
    /// The debug directory's entries are not held by the file's section data.
    DebugDirectoryNotInFile {
        /// The directory's RVA.
        rva: u32,
        /// Its declared size.
        size: u32,
    },
    /// A debug entry names a payload past the end of the file.
    DebugPayloadPastFile {
        /// The entry's `Type`.
        kind: u32,
        /// `SizeOfData`.
        size: usize,
        /// `PointerToRawData`.
        offset: usize,
        /// The file's length.
        file_len: u64,
    },
    /// `DynamicValueRelocTableSection` names a section the table does not
    /// have.
    DvrtSectionOutOfRange {
        /// The 1-based section index named.
        section: u64,
        /// How many sections the table has.
        sections: usize,
    },
    /// The table's offset leaves no room for its 8-byte header in the
    /// section's raw data.
    DvrtNoRoomForHeader {
        /// `DynamicValueRelocTableOffset`.
        offset: u64,
        /// The 1-based section index.
        section: u64,
        /// The section's `SizeOfRawData`.
        raw_size: u32,
    },
    /// The table's `Version` is not 1.
    DvrtUnsupportedVersion {
        /// The version found.
        version: u32,
    },
    /// The table's `Size` is above `MAX_DYNAMIC_RELOCATION_TABLE_SIZE`.
    DvrtAboveCeiling {
        /// The declared size.
        size: u32,
        /// The cap.
        cap: u32,
    },
    /// The table's `Size` runs past its section's raw data.
    DvrtPastSection {
        /// The table header's file offset.
        table_offset: u64,
        /// The declared size.
        size: u32,
        /// Where the body would end.
        body_end: u64,
        /// The 1-based section index.
        section: u64,
        /// Where the section's raw data ends.
        section_end: u64,
    },
    /// Fewer bytes remain in the table than an `IMAGE_DYNAMIC_RELOCATION`
    /// header takes.
    DvrtRelocationHeaderTruncated {
        /// The relocation's index.
        index: usize,
        /// Its offset in the table body.
        offset: usize,
        /// The bytes remaining.
        remaining: usize,
        /// The header's size (12 on PE32+, 8 on PE32).
        header_size: usize,
    },
    /// A relocation's `BaseRelocSize` runs past the table.
    DvrtRelocationPastTable {
        /// The relocation's index.
        index: usize,
        /// Its `Symbol`.
        symbol: u64,
        /// Its offset in the table body.
        offset: usize,
        /// Its `BaseRelocSize`.
        base_reloc_size: u32,
        /// The table's size.
        size: u32,
    },
    /// Fewer bytes remain in a relocation than an `IMAGE_BASE_RELOCATION`
    /// header takes.
    DvrtBlockHeaderTruncated {
        /// The relocation's index.
        index: usize,
        /// Its `Symbol`.
        symbol: u64,
        /// The block's offset in the relocation's payload.
        offset: usize,
        /// The bytes remaining.
        remaining: usize,
    },
    /// A block's `SizeOfBlock` is below its own 8-byte header.
    DvrtBlockTooSmall {
        /// The relocation's index.
        index: usize,
        /// Its `Symbol`.
        symbol: u64,
        /// The block's offset in the payload.
        offset: usize,
        /// The block's page RVA.
        page_rva: u32,
        /// `SizeOfBlock`.
        size_of_block: usize,
    },
    /// A block's `SizeOfBlock` runs past its relocation.
    DvrtBlockPastRelocation {
        /// The relocation's index.
        index: usize,
        /// Its `Symbol`.
        symbol: u64,
        /// The block's offset in the payload.
        offset: usize,
        /// The block's page RVA.
        page_rva: u32,
        /// `SizeOfBlock`.
        size_of_block: usize,
        /// The relocation's payload length.
        payload_len: usize,
    },
    /// A block's entry bytes are not a whole number of entries.
    DvrtBlockNotWholeEntries {
        /// The relocation's index.
        index: usize,
        /// Its `Symbol`.
        symbol: u64,
        /// The block's page RVA.
        page_rva: u32,
        /// The entry bytes.
        entry_bytes: usize,
        /// The entry width for this kind.
        width: usize,
    },
    /// A part of the table lies past the end of the file.
    DvrtPastFile {
        /// Which part.
        what: &'static str,
        /// Its file offset.
        offset: u64,
        /// Its length.
        len: usize,
        /// The file's length.
        file_len: u64,
    },
    /// `SizeOfHeaders` is larger than the file.
    SizeOfHeadersPastFile {
        /// `SizeOfHeaders`.
        size_of_headers: usize,
        /// The file's length.
        file_len: u64,
    },
    /// The header declares too few data directories to have a security
    /// slot for Authenticode to skip.
    NoSecuritySlot {
        /// How many directories are declared.
        directories: usize,
    },
    /// `CheckSum`, the security slot and `SizeOfHeaders` are not in the
    /// order Authenticode's hashing assumes.
    AuthenticodeHeaderLayout {
        /// The `CheckSum` field's offset.
        checksum_at: usize,
        /// The security slot's offset.
        security_at: usize,
        /// `SizeOfHeaders`.
        size_of_headers: usize,
    },
    /// A section's raw data runs past the end of the file, so the signer's
    /// bytes are not all there.
    AuthenticodeSectionPastFile {
        /// The section's index in raw-offset order.
        index: usize,
        /// `PointerToRawData`.
        raw_offset: u32,
        /// `SizeOfRawData`.
        raw_size: u32,
        /// The file's length.
        file_len: u64,
    },
    /// The certificate table is declared past the end of the file.
    CertificateTablePastFile {
        /// The table's file offset.
        offset: u32,
        /// Its size.
        size: u32,
        /// The file's length.
        file_len: u64,
    },
}

impl fmt::Display for PeProvenanceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use PeProvenanceError as E;
        match self {
            E::NotPe { detail } => write!(f, "this file is not a PE image: {detail}"),
            E::UnsupportedMagic { magic } => write!(
                f,
                "unsupported PE optional-header magic {magic:#06x}: only PE32 (0x010b) and PE32+ (0x020b) are read"
            ),
            E::DosHeader { detail } => write!(f, "this file has no usable DOS header: {detail}"),
            E::NtHeaders { detail } => write!(f, "this file has no usable PE headers: {detail}"),
            E::SectionTable { detail } => {
                write!(f, "this file has no usable section table: {detail}")
            }
            E::LoadConfigSizeFieldNotInFile { rva } => write!(
                f,
                "this image's load config directory at RVA {rva:#x} has no room for the structure's own 4-byte Size field in the file's section data"
            ),
            E::LoadConfigPastSection { rva, size } => write!(
                f,
                "this image's load config structure at RVA {rva:#x} says it is {size:#x} bytes, which runs past the raw data the file holds for that section"
            ),
            E::ClrHeaderNotInFile { rva } => write!(
                f,
                "this file's COM descriptor directory is at RVA {rva:#x}, where the file does not hold the 72 bytes of an IMAGE_COR20_HEADER (no section's raw data covers that range)"
            ),
            E::ClrHeaderTooSmall { rva, cb } => write!(
                f,
                "this file's IMAGE_COR20_HEADER at RVA {rva:#x} says cb = {cb}, smaller than the 72-byte structure the runtime reads; a header that disowns its own fields is not read as one"
            ),
            E::OverlaySectionPastFile {
                index,
                raw_offset,
                raw_size,
                file_len,
            } => write!(
                f,
                "section {index} declares raw data at file offset {raw_offset:#x} for {raw_size:#x} bytes, running past the end of the file ({file_len:#x} bytes): a truncated image has no overlay to measure"
            ),
            E::ChecksumFieldPastFile { offset, file_len } => write!(
                f,
                "this file's optional header puts CheckSum at file offset {offset:#x}, past the end of the file ({file_len:#x} bytes)"
            ),
            E::DebugDirectoryNotWholeEntries { rva, size } => write!(
                f,
                "this image's debug directory at RVA {rva:#x} declares {size} bytes, not a whole number of 28-byte IMAGE_DEBUG_DIRECTORY entries"
            ),
            E::DebugDirectoryAboveCeiling { count, cap } => write!(
                f,
                "this image's debug directory declares {count} entries, above MAX_DEBUG_ENTRIES ({cap})"
            ),
            E::DebugDirectoryNotInFile { rva, size } => write!(
                f,
                "this image's debug directory at RVA {rva:#x} ({size} bytes) is not held by the file's section data"
            ),
            E::DebugPayloadPastFile {
                kind,
                size,
                offset,
                file_len,
            } => write!(
                f,
                "debug entry of type {kind} names {size} bytes at file offset {offset:#x}, past the end of the file ({file_len:#x} bytes)"
            ),
            E::DvrtSectionOutOfRange { section, sections } => write!(
                f,
                "this image's load config names DynamicValueRelocTableSection {section}, but the section table has {sections} entries"
            ),
            E::DvrtNoRoomForHeader {
                offset,
                section,
                raw_size,
            } => write!(
                f,
                "this image's dynamic value relocation table is at offset {offset:#x} of section {section}, whose raw data is {raw_size:#x} bytes: no room for the 8-byte table header"
            ),
            E::DvrtUnsupportedVersion { version } => write!(
                f,
                "this image's dynamic value relocation table is version {version}; only version 1 is read (version 2's variable-length relocation headers have not been measured on a shipped image)"
            ),
            E::DvrtAboveCeiling { size, cap } => write!(
                f,
                "this image's dynamic value relocation table declares {size:#x} bytes, above MAX_DYNAMIC_RELOCATION_TABLE_SIZE ({cap:#x})"
            ),
            E::DvrtPastSection {
                table_offset,
                size,
                body_end,
                section,
                section_end,
            } => write!(
                f,
                "this image's dynamic value relocation table at file offset {table_offset:#x} declares {size:#x} bytes, running to {body_end:#x}, past the end of section {section}'s raw data at {section_end:#x}"
            ),
            E::DvrtRelocationHeaderTruncated {
                index,
                offset,
                remaining,
                header_size,
            } => write!(
                f,
                "dynamic relocation {index} at table offset {offset:#x}: {remaining} bytes remain, too few for the {header_size}-byte IMAGE_DYNAMIC_RELOCATION header"
            ),
            E::DvrtRelocationPastTable {
                index,
                symbol,
                offset,
                base_reloc_size,
                size,
            } => write!(
                f,
                "dynamic relocation {index} (symbol {symbol:#x}) at table offset {offset:#x} declares BaseRelocSize {base_reloc_size:#x}, running past the table's {size:#x} bytes"
            ),
            E::DvrtBlockHeaderTruncated {
                index,
                symbol,
                offset,
                remaining,
            } => write!(
                f,
                "dynamic relocation {index} (symbol {symbol:#x}): {remaining} bytes remain at payload offset {offset:#x}, too few for an IMAGE_BASE_RELOCATION header"
            ),
            E::DvrtBlockTooSmall {
                index,
                symbol,
                offset,
                page_rva,
                size_of_block,
            } => write!(
                f,
                "dynamic relocation {index} (symbol {symbol:#x}), block at payload offset {offset:#x} for page {page_rva:#x}: SizeOfBlock {size_of_block} is below the 8-byte header, so the walk would stand still"
            ),
            E::DvrtBlockPastRelocation {
                index,
                symbol,
                offset,
                page_rva,
                size_of_block,
                payload_len,
            } => write!(
                f,
                "dynamic relocation {index} (symbol {symbol:#x}), block at payload offset {offset:#x} for page {page_rva:#x}: SizeOfBlock {size_of_block:#x} runs past the relocation's {payload_len:#x} bytes"
            ),
            E::DvrtBlockNotWholeEntries {
                index,
                symbol,
                page_rva,
                entry_bytes,
                width,
            } => write!(
                f,
                "dynamic relocation {index} (symbol {symbol:#x}), block for page {page_rva:#x}: {entry_bytes} entry bytes is not a whole number of {width}-byte entries"
            ),
            E::DvrtPastFile {
                what,
                offset,
                len,
                file_len,
            } => write!(
                f,
                "this image's dynamic value relocation table: {what} at file offset {offset:#x} ({len} bytes) is past the end of the file ({file_len:#x} bytes)"
            ),
            E::SizeOfHeadersPastFile {
                size_of_headers,
                file_len,
            } => write!(
                f,
                "this file's SizeOfHeaders ({size_of_headers:#x}) is larger than the file ({file_len:#x} bytes)"
            ),
            E::NoSecuritySlot { directories } => write!(
                f,
                "this file declares {directories} data directories, so it has no IMAGE_DIRECTORY_ENTRY_SECURITY slot for Authenticode to skip"
            ),
            E::AuthenticodeHeaderLayout {
                checksum_at,
                security_at,
                size_of_headers,
            } => write!(
                f,
                "this file's headers are not laid out as Authenticode expects: CheckSum at {checksum_at:#x}, the security slot at {security_at:#x}, SizeOfHeaders {size_of_headers:#x}"
            ),
            E::AuthenticodeSectionPastFile {
                index,
                raw_offset,
                raw_size,
                file_len,
            } => write!(
                f,
                "section {index} (by raw order) declares raw data at file offset {raw_offset:#x} for {raw_size:#x} bytes, past the end of the file ({file_len:#x} bytes): a truncated file has no Authenticode digest"
            ),
            E::CertificateTablePastFile {
                offset,
                size,
                file_len,
            } => write!(
                f,
                "this file's certificate table is declared at file offset {offset:#x} with size {size:#x}, past the end of the file ({file_len:#x} bytes)"
            ),
        }
    }
}

impl std::error::Error for PeProvenanceError {}

#[cfg(test)]
mod tests {
    use super::*;

    /// The sentences the tests and the consumer match on, substring for
    /// substring, so a rewrite of `Display` that loses one is a red here.
    #[test]
    fn the_sentences_name_their_numbers() {
        let cases: Vec<(PeProvenanceError, &str)> = vec![
            (
                PeProvenanceError::NotPe { detail: "x".into() },
                "not a PE image",
            ),
            (
                PeProvenanceError::ClrHeaderTooSmall {
                    rva: 0x2000,
                    cb: 64,
                },
                "cb = 64",
            ),
            (
                PeProvenanceError::ClrHeaderNotInFile { rva: 0x4800 },
                "0x4800",
            ),
            (
                PeProvenanceError::OverlaySectionPastFile {
                    index: 1,
                    raw_offset: 0x600,
                    raw_size: 0x400,
                    file_len: 0x900,
                },
                "past the end of the file",
            ),
            (
                PeProvenanceError::DvrtUnsupportedVersion { version: 2 },
                "version 2",
            ),
            (
                PeProvenanceError::DvrtPastSection {
                    table_offset: 0x1000,
                    size: 0x1000,
                    body_end: 0x2008,
                    section: 3,
                    section_end: 0x1200,
                },
                "past the end of section 3",
            ),
            (
                PeProvenanceError::DvrtBlockTooSmall {
                    index: 0,
                    symbol: 4,
                    offset: 0,
                    page_rva: 0x1000,
                    size_of_block: 4,
                },
                "SizeOfBlock 4 is below",
            ),
            (
                PeProvenanceError::DvrtRelocationPastTable {
                    index: 0,
                    symbol: 4,
                    offset: 0,
                    base_reloc_size: 0x100,
                    size: 0x14,
                },
                "BaseRelocSize 0x100",
            ),
            (
                PeProvenanceError::DvrtSectionOutOfRange {
                    section: 9,
                    sections: 3,
                },
                "DynamicValueRelocTableSection 9",
            ),
            (
                PeProvenanceError::AuthenticodeSectionPastFile {
                    index: 0,
                    raw_offset: 0x400,
                    raw_size: 0x200,
                    file_len: 0x500,
                },
                "past the end of the file",
            ),
        ];
        for (error, needle) in cases {
            let text = error.to_string();
            assert!(text.contains(needle), "{error:?}: {text}");
        }
    }
}
