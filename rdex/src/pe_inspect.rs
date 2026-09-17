//! Header-only PE inspection — no `SizeOfImage` allocation.
//!
//! Used by UI/open probes that need primary facts (machine, base, entry,
//! sections, timestamp, subsystem) before a full [`crate::PeImage`] map.

use anyhow::{Result, anyhow, bail};
use object::LittleEndian as LE;
use object::pe;
use object::read::pe::{ImageNtHeaders, ImageOptionalHeader};

/// Lightweight PE facts from headers + section table only.
#[derive(Debug, Clone)]
pub struct PeInspect {
    /// `IMAGE_FILE_MACHINE_*`.
    pub machine: u16,
    /// True when the optional header is PE32+.
    pub is_64_bit: bool,
    /// Preferred `ImageBase` from the optional header.
    pub preferred_base: u64,
    /// Entry point RVA (`AddressOfEntryPoint`).
    pub entry_point_rva: u32,
    /// Declared `SizeOfImage` (not allocated by this probe).
    pub size_of_image: u32,
    /// Declared `SizeOfHeaders`.
    pub size_of_headers: u32,
    /// COFF `TimeDateStamp` (seconds since 1970-01-01 UTC). Zero means unset.
    pub time_date_stamp: u32,
    /// `IMAGE_SUBSYSTEM_*`.
    pub subsystem: u16,
    /// Optional-header `DllCharacteristics`.
    pub dll_characteristics: u16,
    /// COFF `Characteristics`.
    pub file_characteristics: u16,
    /// Section names in table order (empty names omitted).
    pub section_names: Vec<String>,
}

impl PeInspect {
    /// Parse PE headers without mapping the image into a flat buffer.
    pub fn from_bytes(file: &[u8]) -> Result<Self> {
        let magic = object::read::pe::optional_header_magic(file)
            .map_err(|error| anyhow!("this file is not a PE image: {error}"))?;
        match magic {
            pe::IMAGE_NT_OPTIONAL_HDR32_MAGIC => Self::typed::<pe::ImageNtHeaders32>(file),
            pe::IMAGE_NT_OPTIONAL_HDR64_MAGIC => Self::typed::<pe::ImageNtHeaders64>(file),
            other => bail!(
                "unsupported PE optional-header magic {other:#06x}: only PE32/PE32+ are supported"
            ),
        }
    }

    fn typed<Nt: ImageNtHeaders>(file: &[u8]) -> Result<Self> {
        let dos = pe::ImageDosHeader::parse(file)
            .map_err(|error| anyhow!("this file has no usable DOS header: {error}"))?;
        let mut offset = u64::from(dos.nt_headers_offset());
        let (nt, directories) = Nt::parse(file, &mut offset)
            .map_err(|error| anyhow!("this file has no usable PE headers: {error}"))?;
        let section_table = nt
            .sections(file, offset)
            .map_err(|error| anyhow!("this file has no usable section table: {error}"))?;

        let optional = nt.optional_header();
        let file_header = nt.file_header();
        let machine = file_header.machine.get(LE).0;
        let is_64_bit = nt.is_type_64();
        crate::pe_image::check_machine(machine, is_64_bit)?;
        crate::pe_image::check_not_managed(&directories)?;
        let mut section_names = Vec::with_capacity(section_table.len());
        for header in section_table.iter() {
            let name = String::from_utf8_lossy(&header.name)
                .trim_end_matches('\0')
                .trim()
                .to_string();
            if !name.is_empty() {
                section_names.push(name);
            }
        }

        Ok(Self {
            machine,
            is_64_bit,
            preferred_base: optional.image_base(),
            entry_point_rva: optional.address_of_entry_point(),
            size_of_image: optional.size_of_image(),
            size_of_headers: optional.size_of_headers(),
            time_date_stamp: file_header.time_date_stamp.get(LE),
            subsystem: optional.subsystem().0,
            dll_characteristics: optional.dll_characteristics().0,
            file_characteristics: file_header.characteristics.get(LE).0,
            section_names,
        })
    }

    /// Guest pointer width implied by the headers (`32`, `64`, or `0` if unknown).
    pub fn bits(&self) -> u32 {
        if self.is_64_bit {
            64
        } else if self.machine == crate::pe_image::MACHINE_I386 {
            32
        } else if self.machine == crate::pe_image::MACHINE_AMD64 {
            64
        } else {
            0
        }
    }

    /// Preferred-base VA of the entry point, when `AddressOfEntryPoint` is non-zero.
    pub fn entry_va(&self) -> Option<u64> {
        (self.entry_point_rva != 0).then_some(
            self.preferred_base
                .wrapping_add(u64::from(self.entry_point_rva)),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inspect_rejects_empty() {
        assert!(PeInspect::from_bytes(&[]).is_err());
    }
}
