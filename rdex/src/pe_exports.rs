//! First-class walk of the PE export directory.
//!
//! [`read_pe_exports`] reads [`PeImage`]'s mapped bytes (RVA == offset into
//! [`PeImage::image`]) through `object`'s [`ExportTable`]. Forwarded exports
//! stay as forwards — they are not followed into another DLL here.
//!
//! This is the file-side counterpart of the export parse inside
//! [`crate::pe_symbolizer`]: that one walks guest memory after map; this one
//! walks the still-on-disk / freshly-mapped image for analysis and binders.

use anyhow::{Result, bail};
use object::pe;
use object::read::pe::{ExportTable, ExportTarget};

use crate::pe_image::PeImage;

/// Where one export points.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeExportTarget {
    /// RVA of the function (or data) inside this image.
    Address {
        /// Relative to the image base.
        rva: u32,
    },
    /// Forwarded to another DLL by ordinal.
    ForwardByOrdinal {
        /// DLL name as spelled in the forwarder string.
        library: String,
        /// Ordinal in that DLL.
        ordinal: u16,
    },
    /// Forwarded to another DLL by export name.
    ForwardByName {
        /// DLL name as spelled in the forwarder string.
        library: String,
        /// Export name in that DLL.
        name: String,
    },
}

/// One entry from the export address table (named or ordinal-only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeExport {
    /// Export ordinal (`OrdinalBase + address-table index`).
    pub ordinal: u16,
    /// Name from the name pointer table, when present.
    pub name: Option<String>,
    /// Local address or forwarder.
    pub target: PeExportTarget,
}

impl PeExport {
    /// True when this entry is a forwarder, not a local RVA.
    pub fn is_forward(&self) -> bool {
        !matches!(self.target, PeExportTarget::Address { .. })
    }
}

/// Walk the export directory of `image`.
///
/// An image with no export directory returns an empty `Vec`. A present but
/// unreadable directory is an error — silent empty would hide a corrupt PE.
pub fn read_pe_exports(image: &PeImage) -> Result<Vec<PeExport>> {
    let Some((directory_rva, directory_size)) =
        image.data_directory(pe::IMAGE_DIRECTORY_ENTRY_EXPORT)
    else {
        return Ok(Vec::new());
    };

    if directory_size < 40 {
        bail!(
            "this image's export directory at RVA {directory_rva:#x} declares size \
             {directory_size:#x}, which is smaller than IMAGE_EXPORT_DIRECTORY"
        );
    }

    let start = directory_rva as usize;
    let end = start.checked_add(directory_size as usize).ok_or_else(|| {
        anyhow::anyhow!(
            "export directory size {directory_size:#x} at RVA {directory_rva:#x} overflows"
        )
    })?;
    let bytes = image.image();
    if end > bytes.len() {
        bail!(
            "export directory at RVA {directory_rva:#x} size {directory_size:#x} runs past \
             the mapped image ({} bytes)",
            bytes.len()
        );
    }

    // `ExportTable::parse` expects exactly the data directory's bytes and that
    // range's RVA — `[rva, rva + size)`, the slice `object` cuts for itself —
    // because the slice is also how it tells a forwarder from a local export:
    // an address-table entry that lands *inside* the directory is a forwarder
    // string, one outside it is a function. Hand it the rest of the image and
    // every export above the directory (a data symbol in `.data`, code in a
    // section the linker placed after `.rdata`) reads as a forwarder whose
    // "string" is the bytes at that RVA. Pinned by
    // `tests/pe_exports_test.rs::an_export_above_the_directory_is_an_address_not_a_forwarder`.
    let table = ExportTable::parse(&bytes[start..end], directory_rva).map_err(|error| {
        anyhow::anyhow!(
            "this image's export directory at RVA {directory_rva:#x} could not be parsed: \
             {error}"
        )
    })?;

    let raw = table.exports().map_err(|error| {
        anyhow::anyhow!(
            "walking the export address table at RVA {directory_rva:#x} failed: {error}"
        )
    })?;

    let mut out = Vec::with_capacity(raw.len());
    for entry in raw {
        let name = match entry.name {
            Some(bytes) => Some(
                std::str::from_utf8(bytes)
                    .map_err(|error| {
                        anyhow::anyhow!(
                            "export ordinal {} has a non-UTF-8 name: {error}",
                            entry.ordinal.0
                        )
                    })?
                    .to_owned(),
            ),
            None => None,
        };
        let target = match entry.target {
            ExportTarget::Address(rva) => PeExportTarget::Address { rva },
            ExportTarget::ForwardByOrdinal(library, ordinal) => PeExportTarget::ForwardByOrdinal {
                library: std::str::from_utf8(library)
                    .map_err(|error| {
                        anyhow::anyhow!(
                            "forwarder library for export ordinal {} is not UTF-8: {error}",
                            entry.ordinal.0
                        )
                    })?
                    .to_owned(),
                ordinal: ordinal.0,
            },
            ExportTarget::ForwardByName(library, fname) => PeExportTarget::ForwardByName {
                library: std::str::from_utf8(library)
                    .map_err(|error| {
                        anyhow::anyhow!(
                            "forwarder library for export ordinal {} is not UTF-8: {error}",
                            entry.ordinal.0
                        )
                    })?
                    .to_owned(),
                name: std::str::from_utf8(fname)
                    .map_err(|error| {
                        anyhow::anyhow!(
                            "forwarder name for export ordinal {} is not UTF-8: {error}",
                            entry.ordinal.0
                        )
                    })?
                    .to_owned(),
            },
        };
        out.push(PeExport {
            ordinal: entry.ordinal.0,
            name,
            target,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(windows)]
    fn exports_on_kernel32_include_named_locals() {
        let path = r"C:\Windows\System32\kernel32.dll";
        let file = std::fs::read(path).expect("kernel32.dll readable");
        let image = PeImage::load(&file).expect("kernel32.dll loads");
        let exports = read_pe_exports(&image).expect("export directory parses");
        assert!(!exports.is_empty(), "kernel32.dll should export something");
        let named: Vec<_> = exports.iter().filter(|e| e.name.is_some()).collect();
        assert!(!named.is_empty(), "kernel32.dll should have named exports");
        assert!(
            named
                .iter()
                .any(|e| e.name.as_deref() == Some("GetProcAddress")),
            "expected GetProcAddress among named exports"
        );
        // At least one entry should be a local address (not every one is —
        // forwards exist — but GetProcAddress is local).
        let gpa = named
            .iter()
            .find(|e| e.name.as_deref() == Some("GetProcAddress"))
            .expect("GetProcAddress");
        assert!(
            matches!(gpa.target, PeExportTarget::Address { rva } if rva != 0),
            "GetProcAddress should be a non-zero local RVA"
        );
    }
}
