//! Header-only PE inspection — no `SizeOfImage` allocation.
//!
//! Used by UI/open probes that need primary facts (machine, base, entry,
//! sections, timestamp, subsystem) before a full [`crate::PeImage`] map.

use anyhow::Result;
use object::LittleEndian as LE;
use object::pe;
use object::read::pe::{ImageNtHeaders, ImageOptionalHeader};

use crate::apiset::{ApiSetError, ApiSetMap};
use crate::pe_anomalies::Anomaly;
use crate::pe_clr::ClrHeader;
use crate::pe_dvrt::DynamicRelocationTable;
use crate::pe_identity::DigestAlgorithm;
use crate::pe_image::{PeImage, PeLoadError};
use crate::pe_rich::RichHeader;
use crate::pe_security::SecurityFeatures;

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
    /// What `PeImage::load` refuses these bytes for from their headers
    /// alone — [`load_refusal`](Self::load_refusal). Private since task R25
    /// (review item 1): the answer is the probe's, not a caller's to set.
    load_refusal: Option<PeLoadError>,
}

impl PeInspect {
    /// Parse PE headers without mapping the image into a flat buffer.
    ///
    /// Refuses what is not a PE this crate can describe — no usable DOS or
    /// PE headers or section table, a magic that is neither PE32 nor PE32+
    /// (`PE0007`), a machine or width the loader cannot run
    /// (`PE0010`/`PE0011`) — with the [`PeLoadError`] and the sentence
    /// [`PeImage::load`] refuses the same file with, under the `anyhow`
    /// (`downcast_ref`), since task R25.1.
    ///
    /// It **describes** an image whose header geometry the loader refuses
    /// (an end past the address space, sections that overlap, …), as it
    /// describes a .NET image: what is odd about such a file is what
    /// [`anomalies`](Self::anomalies) and the provenance readers here exist
    /// to say. Whether the loader will refuse it, and why, is
    /// [`load_refusal`](Self::load_refusal).
    pub fn from_bytes(file: &[u8]) -> Result<Self> {
        Self::from_bytes_typed(file).map_err(anyhow::Error::from)
    }

    fn from_bytes_typed(file: &[u8]) -> std::result::Result<Self, PeLoadError> {
        match crate::pe_image::optional_magic(file)? {
            pe::IMAGE_NT_OPTIONAL_HDR32_MAGIC => Self::typed::<pe::ImageNtHeaders32>(file),
            pe::IMAGE_NT_OPTIONAL_HDR64_MAGIC => Self::typed::<pe::ImageNtHeaders64>(file),
            other => Err(crate::pe_image::unsupported_magic(other)),
        }
    }

    /// What [`PeImage::load`] refuses the file for **from its headers
    /// alone**, or `None` when the headers give it nothing to refuse — the
    /// loader's own check, not a copy of it, run once by
    /// [`from_bytes`](Self::from_bytes) over the bytes it described (task
    /// R25.1, VectRE request R25 item 1: a probe that described an image
    /// whose `ImageBase + SizeOfImage` runs past 2^64 let the refusal arrive
    /// only at load). The answer is about those bytes and no others: the
    /// first cut took the file again and answered for whatever bytes it was
    /// handed (R25 review, item 1), so it takes none now.
    ///
    /// The same [`PeLoadError`] value and the same sentence `load` gives:
    /// `SizeOfImage` zero or over [`MAX_IMAGE_SIZE`](crate::limits::MAX_IMAGE_SIZE)
    /// (`PE0005`); the image's end past the address space at the preferred
    /// base, `SizeOfHeaders` past the image or past the bytes described, a
    /// `FileAlignment` no loader scatters by (`PE0013`); a sub-page
    /// `SectionAlignment` (`PE0015`); a section past the image (`PE0003`),
    /// off its alignment or with a raw pointer off `FileAlignment`
    /// (`PE0013`); sections that overlap each other or the headers
    /// (`PE0004`) — in the order `load` checks them, so a file with two
    /// faults is refused for the same one.
    /// `rdex/tests/pe_inspect_geometry_test.rs` holds the two to that over
    /// the geometry fields at both widths.
    ///
    /// `None` does not promise the load succeeds: what is not a fact of the
    /// headers is `load`'s alone — a file that ends inside a section's raw
    /// data (`PE0008`), the data directories (`PE0002`, `PE0012`),
    /// relocations (`PE0001`, `PE0009`) — and a .NET image (`PE0006`) is
    /// [`clr_header`](Self::clr_header)'s to name.
    ///
    /// A caller that hands [`from_bytes`](Self::from_bytes) a prefix of the
    /// file hands at least the first `SizeOfHeaders` bytes (or the whole
    /// file, when it is shorter): fewer is answered as a file truncated
    /// inside its headers, which is what the same bytes as a file would be.
    pub fn load_refusal(&self) -> Option<&PeLoadError> {
        self.load_refusal.as_ref()
    }

    fn typed<Nt: ImageNtHeaders>(file: &[u8]) -> std::result::Result<Self, PeLoadError> {
        let (_dos, nt, _directories, section_table) =
            crate::pe_image::parse_headers::<Nt, &[u8]>(file)?;

        let optional = nt.optional_header();
        let file_header = nt.file_header();
        let machine = file_header.machine.get(LE).0;
        let is_64_bit = nt.is_type_64();
        crate::pe_image::check_machine(machine, is_64_bit)?;
        // A managed image is described, not refused: `PeImage::load` refuses
        // it (`PE0006`), and the way to know that before trying is
        // [`clr_header`](Self::clr_header) on this probe (wave 6 task 4,
        // item 8). Until then `from_bytes` called `check_not_managed` too,
        // which made a header-only probe refuse the one class of file a
        // probe exists to name. The header geometry is described for the
        // same reason, and refused by name by `load_refusal` (task R25.1).
        let load_refusal = crate::pe_image::check_header_geometry(
            optional.image_base(),
            u64::from(optional.size_of_image()),
            optional.size_of_headers(),
            optional.section_alignment(),
            optional.file_alignment(),
            &section_table,
            file.len(),
        )
        .err();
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
            load_refusal,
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

    // -----------------------------------------------------------------------
    // Provenance and identity — wave 6 task 4 (VectRE items 7, 8, 17; audit
    // D9, D10). Each is a reader over the **file's** bytes: `PeInspect` keeps
    // no copy of the file (it is the no-allocation probe), so every method
    // takes the same `file` `from_bytes` was given and forwards to the
    // free function that owns the rule. The value of going through
    // `PeInspect` is that the file has already been found to be a PE this
    // crate can describe; the value of the free functions is that a caller
    // with only the bytes can ask directly.
    // -----------------------------------------------------------------------

    /// The Rich header, or `None` when the file has none —
    /// [`crate::pe_rich::read_rich_header`].
    pub fn rich_header(&self, file: &[u8]) -> Option<RichHeader> {
        crate::pe_rich::read_rich_header(file)
    }

    /// The MD5 of the Rich header in the clear —
    /// [`crate::pe_rich::rich_hash`].
    pub fn rich_hash(&self, file: &[u8]) -> Option<[u8; 16]> {
        crate::pe_rich::rich_hash(file)
    }

    /// The CLR header of a .NET image, or `None` for a native one —
    /// [`crate::pe_clr::read_clr_header`]. A `Some` is what
    /// `PeImage::load` refuses (`PE0006`); this is how to say so by name.
    pub fn clr_header(&self, file: &[u8]) -> Result<Option<ClrHeader>> {
        crate::pe_clr::read_clr_header(file)
    }

    /// The bytes after the last section's raw data, as `(offset, length)`
    /// — [`crate::pe_image::overlay`].
    pub fn overlay(&self, file: &[u8]) -> Result<Option<(u64, u64)>> {
        crate::pe_image::overlay(file)
    }

    /// The PE checksum as `imagehlp` computes it —
    /// [`crate::pe_image::checksum`].
    pub fn checksum(&self, file: &[u8]) -> Result<u32> {
        crate::pe_image::checksum(file)
    }

    /// Whether the header's `CheckSum` matches the file; `None` when the
    /// field is zero — [`crate::pe_image::checksum_matches`].
    pub fn checksum_matches(&self, file: &[u8]) -> Result<Option<bool>> {
        crate::pe_image::checksum_matches(file)
    }

    /// The mitigation summary — [`crate::pe_security::security_features`].
    pub fn security_features(&self, file: &[u8]) -> Result<SecurityFeatures> {
        crate::pe_security::security_features(file)
    }

    /// The dynamic value relocation table, or `None` when the load config
    /// declares none — [`crate::pe_dvrt::read_dynamic_relocation_table`].
    ///
    /// What is decoded, measured 2026-09-19 on this host: the retpoline
    /// kinds (symbols 3, 4, 5) and absolute symbols, which `ntoskrnl.exe`
    /// carries and is the oracle for (3,900 fixups against `dumpbin`); the
    /// user-mode DLLs measured (`kernel32.dll`, `ntdll.dll`) carry one
    /// `FunctionOverride` (symbol 7) relocation each, which is named and
    /// delimited but carried `undecoded` — decoding it is the named
    /// follow-up in `docs/VECTRE-REQUESTS-STATUS.md`.
    pub fn dvrt(&self, file: &[u8]) -> Result<Option<DynamicRelocationTable>> {
        crate::pe_dvrt::read_dynamic_relocation_table(file)
    }

    /// The Authenticode digest under `algorithm` —
    /// [`crate::pe_identity::authentihash`].
    pub fn authentihash(&self, file: &[u8], algorithm: DigestAlgorithm) -> Result<Vec<u8>> {
        crate::pe_identity::authentihash(file, algorithm)
    }

    /// The import hash of the mapped image —
    /// [`crate::pe_identity::imphash`]. It takes a [`PeImage`] rather than
    /// the file because the import walk is `read_pe_imports` over the mapped
    /// image, and a second walker over the file would be a second reader
    /// that could disagree with the first.
    pub fn imphash(&self, image: &PeImage) -> Result<Option<[u8; 16]>> {
        crate::pe_identity::imphash(image)
    }

    /// What is odd about the file, in one call —
    /// [`crate::pe_anomalies::read_pe_anomalies`] (wave 6 task 5, item 18):
    /// packed or protected sections by their numbers, W+X, packer names,
    /// entropy, the entry point, overlaps, a `SizeOfHeaders` that ends
    /// before the section table, a Rich header erased or forged, a .NET
    /// image. Deterministic order: image-level findings first, then by
    /// section-table index, then by variant (`pe_anomalies`' module doc).
    ///
    /// `file` is the bytes [`from_bytes`](Self::from_bytes) parsed — the
    /// same file-taking shape as every other reader on this probe, because
    /// `PeInspect` keeps no copy of the file. On those bytes the scan cannot
    /// refuse (the two parse the same headers), which is why there is no
    /// `Result` here. Bytes that are not a PE this crate can describe — a
    /// caller's mistake, not a property of the image — give an empty list;
    /// [`read_pe_anomalies`](crate::pe_anomalies::read_pe_anomalies) is the
    /// door that says why.
    pub fn anomalies(&self, file: &[u8]) -> Vec<Anomaly> {
        crate::pe_anomalies::read_pe_anomalies_typed(file).unwrap_or_default()
    }
}

// Here rather than in `apiset`, which sits below the readers whose
// `PeInspect` finds the section (task ARCH-AUDIT-1).
impl ApiSetMap {
    /// The map inside `apisetschema.dll`'s bytes: the raw data of its
    /// `.apiset` section, which is what the kernel maps at `PEB.ApiSetMap`.
    pub fn from_schema_file(file: &[u8]) -> Result<ApiSetMap> {
        Self::from_schema_file_typed(file).map_err(anyhow::Error::from)
    }

    /// [`from_schema_file`](Self::from_schema_file) with its refusal typed.
    pub fn from_schema_file_typed(file: &[u8]) -> std::result::Result<ApiSetMap, ApiSetError> {
        let section = apiset_section(file)?;
        Self::from_bytes_typed(section)
    }
}

/// The `.apiset` section's raw bytes out of a PE file, through this crate's
/// own file view (`pe_file.rs`): the section is found by name in the table
/// and its raw range held to the file's length — the file is trusted no
/// further than its bounds.
fn apiset_section(file: &[u8]) -> std::result::Result<&[u8], ApiSetError> {
    let not_pe = |reason: String| ApiSetError::NotPe { reason };
    let inspect = crate::pe_inspect::PeInspect::from_bytes(file)
        .map_err(|error| not_pe(format!("{error:#}")))?;
    let view = crate::pe_file::FileView::parse(file).map_err(|error| not_pe(error.to_string()))?;
    let index = inspect
        .section_names
        .iter()
        .position(|name| name == ".apiset")
        .ok_or(ApiSetError::NoApiSetSection)?;
    let section = view
        .sections
        .get(index)
        .ok_or(ApiSetError::NoApiSetSection)?;
    let start = section.raw_offset as usize;
    let len = section.raw_size as usize;
    let end = start
        .checked_add(len)
        .filter(|&end| end <= file.len())
        .ok_or_else(|| {
            not_pe(format!(
                "the `.apiset` section's raw data ({start:#x}+{len:#x}) lies outside the {:#x}-byte file",
                file.len()
            ))
        })?;
    Ok(&file[start..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inspect_rejects_empty() {
        assert!(PeInspect::from_bytes(&[]).is_err());
    }
}
