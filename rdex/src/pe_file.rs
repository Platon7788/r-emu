//! A PE as a **file on disk**: the header facts every file-based reader in
//! this crate shares, and the one rule for turning an RVA into a file offset.
//!
//! # Why a second view beside [`PeImage`](crate::pe_image::PeImage)
//!
//! `PeImage` is the loader's view — `SizeOfImage` bytes, sections at their
//! virtual addresses, relocations applied — and it refuses what the loader
//! refuses, a .NET image among them. The readers wave 6 task 4 adds answer
//! questions about the file *as shipped*: what the Rich header says about the
//! toolchain, whether the file is managed, what lies past the last section,
//! whether the checksum and the Authenticode digest still match the bytes.
//! Several of those are asked precisely of files `PeImage::load` will not
//! map, and none of them wants a `SizeOfImage` allocation. So they read the
//! file, through this view, the way `pe_certificates.rs` already did for the
//! one directory that is a file offset.
//!
//! # The RVA rule
//!
//! [`FileView::bytes_at_rva`] resolves an RVA to the file bytes the loader
//! would map there: inside the headers (`rva < SizeOfHeaders`) the file
//! offset is the RVA itself; inside a section it is
//! `PointerToRawData + (rva - VirtualAddress)`, valid for the section's
//! **`SizeOfRawData`** bytes — the raw bytes the file holds for it, whatever
//! `VirtualSize` says. A request that runs past that range, into the zero
//! fill the loader would supply, is `None`: the file does not hold those
//! bytes, and a reader over the file must say so rather than invent zeros.
//! Sections are matched by their *virtual* range, so an RVA between two
//! sections' virtual ends resolves nowhere, as it does in `object`. This is a
//! reading rule for well-formed directories, not the loader's mapping rule
//! (`PeImage::load` has that, sector rounding included).
//!
//! `pub(crate)`: the shape is an implementation convenience, and every reader
//! built on it names its own contract.

use object::LittleEndian as LE;
use object::pe;
use object::read::pe::{ImageNtHeaders, ImageOptionalHeader};

use crate::pe_provenance::PeProvenanceError;

/// Every refusal here is a [`PeProvenanceError`] (fix round 1, M1).
pub(crate) type Result<T> = core::result::Result<T, PeProvenanceError>;

/// `IMAGE_DIRECTORY_ENTRY_SECURITY`: the one slot that is a file offset.
pub(crate) const DIRECTORY_SECURITY: usize = pe::IMAGE_DIRECTORY_ENTRY_SECURITY;

/// One section header's four numbers, as the file states them.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SectionRange {
    /// `Name`, the eight bytes as the table holds them (wave 6 task 5: the
    /// anomaly scan matches packer prefixes against it and names sections
    /// by it; a name that is all NULs is a section with no name).
    pub name: [u8; 8],
    /// `Characteristics` (wave 6 task 5: `IMAGE_SCN_MEM_*` for the W+X and
    /// entry-point rules).
    pub characteristics: u32,
    /// `VirtualAddress`.
    pub rva: u32,
    /// `VirtualSize`.
    pub virtual_size: u32,
    /// `PointerToRawData`.
    pub raw_offset: u32,
    /// `SizeOfRawData`.
    pub raw_size: u32,
}

impl SectionRange {
    /// `PointerToRawData + SizeOfRawData`, or `None` when the sum does not
    /// fit a `u32`.
    pub fn raw_end(&self) -> Option<u32> {
        self.raw_offset.checked_add(self.raw_size)
    }

    /// The name as text: the eight bytes up to the first NUL, lossily
    /// decoded, with surrounding whitespace trimmed. A name is NUL-padded
    /// and nothing after a NUL is part of it (`aegisty.bin` in the corpus
    /// has a section named three spaces, a NUL and four spaces: its name
    /// is empty).
    pub fn name_text(&self) -> String {
        let end = self.name.iter().position(|&b| b == 0).unwrap_or(8);
        String::from_utf8_lossy(&self.name[..end])
            .trim()
            .to_string()
    }
}

/// The header facts of a PE file, parsed once from its bytes.
#[derive(Debug)]
pub(crate) struct FileView<'a> {
    /// The whole file.
    pub file: &'a [u8],
    /// PE32+ (`0x20b`) rather than PE32 (`0x10b`).
    pub is_64_bit: bool,
    /// `IMAGE_FILE_HEADER.Characteristics`.
    pub file_characteristics: u16,
    /// `e_lfanew`: the file offset of `PE\0\0`.
    pub nt_headers_offset: u32,
    /// `IMAGE_FILE_HEADER.SizeOfOptionalHeader`, as the header states it.
    pub size_of_optional_header: u16,
    /// The file offset of the optional header's first byte (`Magic`).
    pub optional_header_offset: usize,
    /// `AddressOfEntryPoint`.
    pub entry_point_rva: u32,
    /// `SizeOfHeaders`.
    pub size_of_headers: u32,
    /// `SectionAlignment` (wave 6 task 5: the anomaly scan rounds a
    /// section's extent to it, as the loader does, before asking whether
    /// two sections overlap).
    pub section_alignment: u32,
    /// `DllCharacteristics`.
    pub dll_characteristics: u16,
    /// `CheckSum`, as the header states it.
    pub checksum: u32,
    /// Every data directory the header declares, `(rva, size)` in index
    /// order, at most sixteen.
    pub directories: Vec<(u32, u32)>,
    /// The section table in table order.
    pub sections: Vec<SectionRange>,
}

/// The file offset of `CheckSum` from the start of the optional header —
/// the same at both widths.
const CHECKSUM_OFFSET_IN_OPTIONAL: usize = 64;
/// The file offset of the first data directory from the start of the
/// optional header, per width.
const DIRECTORY_OFFSET_IN_OPTIONAL_32: usize = 96;
const DIRECTORY_OFFSET_IN_OPTIONAL_64: usize = 112;

impl<'a> FileView<'a> {
    /// Parse the DOS, COFF and optional headers and the section table.
    ///
    /// Anything `object` cannot parse as a PE32/PE32+ container is an error
    /// naming what broke; nothing about machine, managed-ness or directory
    /// geometry is judged here — those are the readers' rules.
    pub fn parse(file: &'a [u8]) -> Result<Self> {
        let magic = object::read::pe::optional_header_magic(file).map_err(|error| {
            PeProvenanceError::NotPe {
                detail: error.to_string(),
            }
        })?;
        match magic {
            pe::IMAGE_NT_OPTIONAL_HDR32_MAGIC => Self::typed::<pe::ImageNtHeaders32>(file, false),
            pe::IMAGE_NT_OPTIONAL_HDR64_MAGIC => Self::typed::<pe::ImageNtHeaders64>(file, true),
            magic => Err(PeProvenanceError::UnsupportedMagic { magic }),
        }
    }

    fn typed<Nt: ImageNtHeaders>(file: &'a [u8], is_64_bit: bool) -> Result<Self> {
        let dos =
            pe::ImageDosHeader::parse(file).map_err(|error| PeProvenanceError::DosHeader {
                detail: error.to_string(),
            })?;
        let nt_headers_offset = dos.nt_headers_offset();
        let mut offset = u64::from(nt_headers_offset);
        let (nt, directories) =
            Nt::parse(file, &mut offset).map_err(|error| PeProvenanceError::NtHeaders {
                detail: error.to_string(),
            })?;
        let section_table =
            nt.sections(file, offset)
                .map_err(|error| PeProvenanceError::SectionTable {
                    detail: error.to_string(),
                })?;
        let optional = nt.optional_header();
        let file_header = nt.file_header();
        // `PE\0\0` (4) + IMAGE_FILE_HEADER (20).
        let optional_header_offset = nt_headers_offset as usize + 24;
        let sections = section_table
            .iter()
            .map(|header| SectionRange {
                name: header.name,
                characteristics: header.characteristics.get(LE).0,
                rva: header.virtual_address.get(LE),
                virtual_size: header.virtual_size.get(LE),
                raw_offset: header.pointer_to_raw_data.get(LE),
                raw_size: header.size_of_raw_data.get(LE),
            })
            .collect();
        Ok(FileView {
            file,
            is_64_bit,
            file_characteristics: file_header.characteristics.get(LE).0,
            nt_headers_offset,
            size_of_optional_header: file_header.size_of_optional_header.get(LE),
            optional_header_offset,
            entry_point_rva: optional.address_of_entry_point(),
            size_of_headers: optional.size_of_headers(),
            section_alignment: optional.section_alignment(),
            dll_characteristics: optional.dll_characteristics().0,
            checksum: optional.check_sum(),
            directories: directories
                .iter()
                .map(|entry| (entry.virtual_address.get(LE), entry.size.get(LE)))
                .collect(),
            sections,
        })
    }

    /// The file offset of the 4-byte `CheckSum` field.
    pub fn checksum_field_offset(&self) -> usize {
        self.optional_header_offset + CHECKSUM_OFFSET_IN_OPTIONAL
    }

    /// The file offset of data directory `index`'s 8-byte `(rva, size)`
    /// slot, or `None` when the header declares fewer directories than that.
    pub fn directory_slot_offset(&self, index: usize) -> Option<usize> {
        if index >= self.directories.len() {
            return None;
        }
        let first = if self.is_64_bit {
            DIRECTORY_OFFSET_IN_OPTIONAL_64
        } else {
            DIRECTORY_OFFSET_IN_OPTIONAL_32
        };
        self.optional_header_offset
            .checked_add(first)?
            .checked_add(index.checked_mul(8)?)
    }

    /// Data directory `index` as `(rva, size)` when the header declares it
    /// with **both** fields non-zero — the rule `PeImage::data_directory`
    /// applies — and `None` otherwise. For `IMAGE_DIRECTORY_ENTRY_SECURITY`
    /// the first field is a file offset, and the caller knows it.
    pub fn directory(&self, index: usize) -> Option<(u32, u32)> {
        self.directories
            .get(index)
            .copied()
            .filter(|&(rva, size)| rva != 0 && size != 0)
    }

    /// The bytes the loader would map at `rva..rva + len`, read from the
    /// file by the module doc's rule, or `None` when the file does not hold
    /// them.
    pub fn bytes_at_rva(&self, rva: u32, len: usize) -> Option<&'a [u8]> {
        let (offset, available) = self.file_range_of_rva(rva)?;
        if len > available {
            return None;
        }
        self.file.get(offset..offset.checked_add(len)?)
    }

    /// The section an RVA belongs to, and its offset into it: the first
    /// section whose `VirtualSize` **or** raw bytes — whichever reaches
    /// further — cover it. **One rule, one place** (wave 6 task 12 fix
    /// round 2): [`file_range_of_rva`](Self::file_range_of_rva) and
    /// [`section_virtual_end`](Self::section_virtual_end) must answer for
    /// the same section, or a body's bytes come from one section and its
    /// bound from another, which one overlapping section header in the
    /// table is enough to arrange.
    fn section_of(&self, rva: u32) -> Option<(&SectionRange, u32)> {
        self.sections.iter().find_map(|section| {
            let delta = rva.checked_sub(section.rva)?;
            (delta < section.virtual_size.max(section.raw_size)).then_some((section, delta))
        })
    }

    /// The RVA one past the `VirtualSize` of the section
    /// [`section_of`](Self::section_of) gives `rva`, or `None` when no
    /// section holds it **or** the RVA is past that section's
    /// `VirtualSize` (in the raw bytes a larger `SizeOfRawData` adds).
    /// That is `System.Reflection.Metadata`'s `GetSectionData` rule, which
    /// the managed-image reader holds IL bodies to (wave 6 task 12 fix
    /// 1b) — with one deliberate difference, measured and named in
    /// `tests/clr_metadata_host_oracle.rs`: a section whose `VirtualSize`
    /// is **0** occupies its raw data here, as the Windows loader and
    /// `PeImage::load` read it, where SRM finds no section at all and
    /// answers that the image has no metadata.
    pub fn section_virtual_end(&self, rva: u32) -> Option<u32> {
        let (section, delta) = self.section_of(rva)?;
        let size = if section.virtual_size == 0 {
            section.raw_size
        } else {
            section.virtual_size
        };
        (delta < size).then(|| section.rva.saturating_add(size))
    }

    /// The file offset an RVA maps to, and how many bytes the file holds
    /// from there to the end of the region (headers or section) it is in.
    pub fn file_range_of_rva(&self, rva: u32) -> Option<(usize, usize)> {
        if rva < self.size_of_headers {
            let offset = rva as usize;
            let end = (self.size_of_headers as usize).min(self.file.len());
            return (offset < end).then(|| (offset, end - offset));
        }
        let (section, delta) = self.section_of(rva)?;
        if delta >= section.raw_size {
            // Inside the section virtually, past what the file holds for
            // it: the loader's zero fill, which the file does not contain.
            return None;
        }
        let offset = section.raw_offset.checked_add(delta)? as usize;
        let end = (section.raw_end()? as usize).min(self.file.len());
        // `then`, not `then_some`: a raw offset past the file makes
        // `end - offset` negative, and it must wait for the test (wave 6
        // task 12, found by the metadata mutation test).
        (offset < end).then(|| (offset, end - offset))
    }

    /// The file offset where the last byte of section data ends: the
    /// largest `PointerToRawData + SizeOfRawData` over the sections that
    /// have raw data, or `SizeOfHeaders` for an image with none. `None` when
    /// a section's raw range does not fit a `u32`.
    pub fn raw_end(&self) -> Option<u64> {
        let mut end = u64::from(self.size_of_headers);
        for section in &self.sections {
            if section.raw_size == 0 {
                continue;
            }
            end = end.max(u64::from(section.raw_end()?));
        }
        Some(end)
    }
}

// ---------------------------------------------------------------------------
// The load configuration structure, as the file stores it
// ---------------------------------------------------------------------------

/// `IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG`.
pub(crate) const DIRECTORY_LOAD_CONFIG: usize = pe::IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG;

/// The load configuration structure's bytes, read from the file to the
/// structure's **own** `Size` — the rule `pe_load_config.rs` measured on
/// `jscript9.dll` — for the readers of this crate that work on the file
/// rather than the mapped image (`pe_security.rs`, `pe_dvrt.rs`).
///
/// [`field`](Self::field) answers `None` for any field `Size` stops before,
/// so a 0x40-byte structure from an old linker has no Guard fields rather
/// than the bytes after it. The offsets are the callers' business; the
/// `winnt.h` 10.0.28000.0 layout is quoted where each caller names its
/// fields.
pub(crate) struct LoadConfigBytes<'a> {
    /// The structure, `Size` bytes of it (or as many as the file holds — a
    /// `Size` past the section's raw data is refused by [`read`](Self::read)).
    pub bytes: &'a [u8],
}

impl<'a> LoadConfigBytes<'a> {
    /// The image's load configuration structure, or `None` when it declares
    /// no such directory. A structure whose `Size` runs past what the file
    /// holds at that RVA is an error naming both numbers.
    pub fn read(view: &FileView<'a>) -> Result<Option<Self>> {
        let Some((rva, _directory_size)) = view.directory(DIRECTORY_LOAD_CONFIG) else {
            return Ok(None);
        };
        let Some(head) = view.bytes_at_rva(rva, 4) else {
            return Err(PeProvenanceError::LoadConfigSizeFieldNotInFile { rva });
        };
        let size = u32::from_le_bytes(head.try_into().expect("four bytes"));
        let Some(bytes) = view.bytes_at_rva(rva, size as usize) else {
            return Err(PeProvenanceError::LoadConfigPastSection { rva, size });
        };
        Ok(Some(LoadConfigBytes { bytes }))
    }

    /// The field at `(offset, width)` — one of `pe_load_config::Layout`'s —
    /// zero-extended, when `Size` covers the whole of it.
    pub fn field(&self, (offset, width): (usize, usize)) -> Option<u64> {
        let bytes = self.bytes.get(offset..offset.checked_add(width)?)?;
        let mut value = [0u8; 8];
        value[..width].copy_from_slice(bytes);
        Some(u64::from_le_bytes(value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_that_is_not_a_pe_is_refused_by_name() {
        let error = FileView::parse(b"not a PE image at all")
            .expect_err("not a PE")
            .to_string();
        assert!(error.contains("not a PE image"), "{error}");
    }

    #[test]
    #[cfg(windows)]
    fn kernel32_s_view_agrees_with_its_headers() {
        let file =
            std::fs::read(r"C:\Windows\System32\kernel32.dll").expect("kernel32.dll readable");
        let view = FileView::parse(&file).expect("parses");
        assert!(view.is_64_bit);
        assert_eq!(view.directories.len(), 16);
        assert!(view.sections.len() >= 4);
        // The checksum field's file offset holds the header's CheckSum.
        let at = view.checksum_field_offset();
        let held = u32::from_le_bytes(file[at..at + 4].try_into().unwrap());
        assert_eq!(held, view.checksum);
        // The first byte of the first section resolves to its raw offset.
        let first = view.sections[0];
        assert_eq!(
            view.file_range_of_rva(first.rva).map(|(offset, _)| offset),
            Some(first.raw_offset as usize)
        );
        // An RVA inside the headers resolves to itself.
        assert_eq!(view.file_range_of_rva(0x40).map(|(o, _)| o), Some(0x40));
        // The security directory's slot offset points at the declared pair.
        let slot = view
            .directory_slot_offset(DIRECTORY_SECURITY)
            .expect("16 slots");
        let rva = u32::from_le_bytes(file[slot..slot + 4].try_into().unwrap());
        assert_eq!(rva, view.directories[DIRECTORY_SECURITY].0);
    }
}
