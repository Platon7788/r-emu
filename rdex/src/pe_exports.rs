//! First-class walk of the PE export directory.
//!
//! [`read_pe_exports`] reads [`PeImage`]'s mapped bytes (RVA == offset into
//! [`PeImage::image`]) through `object`'s [`ExportTable`]. Forwarded exports
//! stay as forwards — they are not followed into another DLL here.
//!
//! [`read_pe_exports_from_memory`] is the same walk over a module **mapped in
//! guest memory** — a dump's module, or one an engine holds — through the
//! crate's one PE header walk over guest memory
//! ([`crate::pe_image::mapped_headers`]), and returns the same [`PeExport`]s
//! in the same order, entry for entry (`tests/pe_symbolizer_host_oracle.rs`
//! pins that on the four reference DLLs, and every named export against the
//! host's `GetProcAddress`). Consumer: VectRE (`rdex-requests-2026-09-18`
//! item 1) — the exports of a dump's modules, which was the one directory
//! parser it still carried a copy of (`vect-image/src/exports.rs`). The
//! export parse inside [`crate::pe_symbolizer`] predates both and feeds the
//! symbol cache directly.

use anyhow::{Context, Result, bail};
use object::pe;
use object::read::pe::{ExportTable, ExportTarget};
use remu64::memory::MemoryTrait;

use crate::pe_image::{PeImage, directory_slot, mapped_headers};

/// `sizeof(IMAGE_EXPORT_DIRECTORY)`.
const EXPORT_DIRECTORY_SIZE: u32 = 40;

/// The most address-table or name-table entries the memory reader will
/// read. Ordinals are 16-bit, so a table above 65,536 entries names ordinals
/// no loader can look up and is refused on that ground first; this is the
/// bound on the *allocation* for a name table the image size alone would let
/// grow to a quarter of a gigabyte. `ntdll.dll`, the largest of the reference
/// modules, has about 2,500 names.
pub const MAX_EXPORT_ENTRIES: u32 = 1_000_000;

/// The longest export or forwarder name the memory reader will read, in
/// bytes, NUL excluded. The longest in the four reference DLLs is under 80;
/// a hostile image's name that never ends is refused at this many bytes
/// naming the RVA rather than read to the end of the image.
pub const MAX_EXPORT_NAME_LENGTH: usize = 4096;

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

/// The export directory of the module **mapped in guest memory** at `base`,
/// as [`read_pe_exports`] would read it from the file: one [`PeExport`] per
/// address-table slot in slot order (a zero slot is `Address { rva: 0 }`, as
/// `object` reports it), ordinal `Base + index`, the name from the name
/// pointer table when one names the slot (the last one, when several do), a
/// slot whose RVA lies inside the directory a forwarder split at its last
/// `.`.
///
/// Refuses by name, never with a shorter list: headers that are not a PE's
/// or that the memory does not hold ([`mapped_headers`]); a directory
/// smaller than `IMAGE_EXPORT_DIRECTORY`; an ordinal `Base` above `u16`; a
/// `NumberOfFunctions` that puts an ordinal past `u16` or above
/// [`MAX_EXPORT_ENTRIES`], a `NumberOfNames` above [`MAX_EXPORT_ENTRIES`];
/// a table or string outside `SizeOfImage`; a name longer than
/// [`MAX_EXPORT_NAME_LENGTH`] or not UTF-8; an ordinal-table index past the
/// address table; `AddressOfNames` without `AddressOfNameOrdinals`; a
/// forwarder string with no `.` or nothing after it, or `#` followed by
/// anything but a `u16`. Every one of these is the rule `object` applies to
/// the file, so the two readers agree on what a well-formed table is. Two
/// places the two readers diverge, both by design: where `object` requires
/// the tables to lie *inside* the directory's declared extent, this reader
/// takes them from anywhere inside the image, because a mapped module's
/// directory size is the linker's word and its tables are wherever they are;
/// and where `object` reads a name of any length, this reader refuses one
/// over [`MAX_EXPORT_NAME_LENGTH`] bytes by name — an Itanium-mangled C++
/// export from a heavily templated MinGW or clang DLL can exceed 4096, and
/// on such an image the file reader answers and this one refuses the
/// directory, naming the RVA (task-7 review, L5; the number is the brief's).
pub fn read_pe_exports_from_memory(memory: &dyn MemoryTrait, base: u64) -> Result<Vec<PeExport>> {
    let headers = mapped_headers(memory, base)?;
    let Some((directory_rva, directory_size)) =
        directory_slot(memory, base, &headers, pe::IMAGE_DIRECTORY_ENTRY_EXPORT)?
    else {
        return Ok(Vec::new());
    };
    if directory_rva == 0 || directory_size == 0 {
        return Ok(Vec::new());
    }
    let who = format!("the module mapped at {base:#x}");
    let size_of_image = headers.size_of_image;

    // Bounds and a read, both in RVAs: every range is checked against
    // `SizeOfImage` before it is read, and every address is `base + rva`
    // with the sum checked.
    let inside = |what: &str, rva: u32, size: u32| -> Result<u64> {
        let end = rva.checked_add(size).ok_or_else(|| {
            anyhow::anyhow!(
                "{what} of {who} declares RVA {rva:#x} and size {size:#x}, which overflow a 32-bit RVA"
            )
        })?;
        if end > size_of_image {
            bail!(
                "{what} of {who} declares RVA {rva:#x} and size {size:#x}, ending at RVA {end:#x} past the image's SizeOfImage {size_of_image:#x}"
            );
        }
        base.checked_add(u64::from(rva)).ok_or_else(|| {
            anyhow::anyhow!("{what} of {who}: RVA {rva:#x} does not fit above the base")
        })
    };
    let read_u32s = |what: &str, rva: u32, count: u32| -> Result<Vec<u32>> {
        let size = count.checked_mul(4).ok_or_else(|| {
            anyhow::anyhow!("{what} of {who}: {count} four-byte entries overflow a 32-bit size")
        })?;
        let address = inside(what, rva, size)?;
        let mut bytes = vec![0u8; size as usize];
        memory
            .read(address, &mut bytes)
            .with_context(|| format!("reading {what} of {who} at RVA {rva:#x}"))?;
        Ok(bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|chunk| u32::from_le_bytes(*chunk))
            .collect())
    };
    let read_u16s = |what: &str, rva: u32, count: u32| -> Result<Vec<u16>> {
        let size = count.checked_mul(2).ok_or_else(|| {
            anyhow::anyhow!("{what} of {who}: {count} two-byte entries overflow a 32-bit size")
        })?;
        let address = inside(what, rva, size)?;
        let mut bytes = vec![0u8; size as usize];
        memory
            .read(address, &mut bytes)
            .with_context(|| format!("reading {what} of {who} at RVA {rva:#x}"))?;
        Ok(bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|chunk| u16::from_le_bytes(*chunk))
            .collect())
    };
    // A NUL-terminated string at `rva`, byte by byte so that a string that
    // ends on the last byte of a captured page is read and one that runs
    // into a page the memory does not hold is an error naming it.
    let read_name = |what: &str, rva: u32| -> Result<String> {
        let mut bytes = Vec::new();
        loop {
            let at = u32::try_from(bytes.len())
                .ok()
                .and_then(|len| rva.checked_add(len));
            let Some(at) = at.filter(|&at| at < size_of_image) else {
                bail!(
                    "{what} of {who} at RVA {rva:#x} runs past the image's SizeOfImage {size_of_image:#x} without a terminating NUL"
                );
            };
            let address = base.checked_add(u64::from(at)).ok_or_else(|| {
                anyhow::anyhow!("{what} of {who}: RVA {at:#x} does not fit above the base")
            })?;
            let mut byte = [0u8; 1];
            memory
                .read(address, &mut byte)
                .with_context(|| format!("reading {what} of {who} at RVA {rva:#x}"))?;
            if byte[0] == 0 {
                break;
            }
            if bytes.len() == MAX_EXPORT_NAME_LENGTH {
                bail!(
                    "{what} of {who} at RVA {rva:#x} is longer than the {MAX_EXPORT_NAME_LENGTH} bytes this reader will read (pe_exports::MAX_EXPORT_NAME_LENGTH)"
                );
            }
            bytes.push(byte[0]);
        }
        String::from_utf8(bytes).map_err(|error| {
            anyhow::anyhow!("{what} of {who} at RVA {rva:#x} is not UTF-8: {error}")
        })
    };

    if directory_size < EXPORT_DIRECTORY_SIZE {
        bail!(
            "the export directory of {who} at RVA {directory_rva:#x} declares size {directory_size:#x}, which is smaller than IMAGE_EXPORT_DIRECTORY"
        );
    }
    let directory = read_u32s(
        "the export directory",
        directory_rva,
        EXPORT_DIRECTORY_SIZE / 4,
    )?;
    let ordinal_base = directory[4];
    let number_of_functions = directory[5];
    let number_of_names = directory[6];
    let address_of_functions = directory[7];
    let address_of_names = directory[8];
    let address_of_name_ordinals = directory[9];

    let ordinal_base = u16::try_from(ordinal_base).map_err(|_| {
        anyhow::anyhow!(
            "the export directory of {who} declares an ordinal Base of {ordinal_base}, which does not fit the 16-bit ordinal a loader looks up"
        )
    })?;
    let addresses = if address_of_functions == 0 {
        Vec::new()
    } else {
        // Ordinals must fit in a u16, so this bounds every valid address
        // index too — `object`'s rule, applied first so the two readers
        // refuse the same table for the same reason.
        let max_count = u32::from(u16::MAX - ordinal_base) + 1;
        if number_of_functions > max_count {
            bail!(
                "the export directory of {who} declares NumberOfFunctions = {number_of_functions} with ordinal Base {ordinal_base}, so its last ordinal would not fit in 16 bits"
            );
        }
        if number_of_functions > MAX_EXPORT_ENTRIES {
            bail!(
                "the export directory of {who} declares NumberOfFunctions = {number_of_functions}, above the {MAX_EXPORT_ENTRIES} this reader will read (pe_exports::MAX_EXPORT_ENTRIES)"
            );
        }
        read_u32s(
            "the export address table",
            address_of_functions,
            number_of_functions,
        )?
    };

    let (name_pointers, name_ordinals) = if address_of_names == 0 {
        (Vec::new(), Vec::new())
    } else {
        if address_of_name_ordinals == 0 {
            bail!(
                "the export directory of {who} declares AddressOfNames {address_of_names:#x} and no AddressOfNameOrdinals: a name table with no ordinal table names nothing"
            );
        }
        if number_of_names > MAX_EXPORT_ENTRIES {
            bail!(
                "the export directory of {who} declares NumberOfNames = {number_of_names}, above the {MAX_EXPORT_ENTRIES} this reader will read (pe_exports::MAX_EXPORT_ENTRIES)"
            );
        }
        (
            read_u32s(
                "the export name pointer table",
                address_of_names,
                number_of_names,
            )?,
            read_u16s(
                "the export ordinal table",
                address_of_name_ordinals,
                number_of_names,
            )?,
        )
    };

    let forwarded = u64::from(directory_rva)..u64::from(directory_rva) + u64::from(directory_size);
    let mut out = Vec::with_capacity(addresses.len());
    for (index, &address) in addresses.iter().enumerate() {
        let ordinal =
            ordinal_base + u16::try_from(index).expect("bounded by u16::MAX - Base above");
        let target = if forwarded.contains(&u64::from(address)) {
            let forward = read_name(
                &format!("the forwarder string of export ordinal {ordinal}"),
                address,
            )?;
            let Some((library, symbol)) = forward.rsplit_once('.') else {
                bail!(
                    "export ordinal {ordinal} of {who} forwards to `{forward}`, which has no `.` separating the library from the symbol"
                );
            };
            match symbol.strip_prefix('#') {
                Some(digits) => PeExportTarget::ForwardByOrdinal {
                    library: library.to_owned(),
                    ordinal: parse_forwarded_ordinal(digits).ok_or_else(|| {
                        anyhow::anyhow!(
                            "export ordinal {ordinal} of {who} forwards to `{forward}`, whose ordinal is not a 16-bit decimal number"
                        )
                    })?,
                },
                None if symbol.is_empty() => bail!(
                    "export ordinal {ordinal} of {who} forwards to `{forward}`, which names no symbol after the `.`"
                ),
                None => PeExportTarget::ForwardByName {
                    library: library.to_owned(),
                    name: symbol.to_owned(),
                },
            }
        } else {
            PeExportTarget::Address { rva: address }
        };
        out.push(PeExport {
            ordinal,
            name: None,
            target,
        });
    }

    for (position, (&pointer, &index)) in name_pointers.iter().zip(&name_ordinals).enumerate() {
        let name = read_name(&format!("export name {position}"), pointer)?;
        let Some(export) = out.get_mut(usize::from(index)) else {
            bail!(
                "export name {position} (`{name}`) of {who} names address-table index {index}, and the table has {} entries",
                out.len()
            );
        };
        export.name = Some(name);
    }
    Ok(out)
}

/// The digits after `#` in a forwarder string, as `object` parses them:
/// decimal, at least one digit, no overflow.
fn parse_forwarded_ordinal(digits: &str) -> Option<u16> {
    if digits.is_empty() {
        return None;
    }
    let mut result: u16 = 0;
    for digit in digits.chars() {
        let value = u16::try_from(digit.to_digit(10)?).ok()?;
        result = result.checked_mul(10)?.checked_add(value)?;
    }
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forwarded_ordinals_parse_as_object_parses_them() {
        assert_eq!(parse_forwarded_ordinal("7"), Some(7));
        assert_eq!(parse_forwarded_ordinal("65535"), Some(65535));
        assert_eq!(parse_forwarded_ordinal("65536"), None);
        assert_eq!(parse_forwarded_ordinal(""), None);
        assert_eq!(parse_forwarded_ordinal("1a"), None);
        assert_eq!(parse_forwarded_ordinal("007"), Some(7));
    }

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
