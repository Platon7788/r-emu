//! First-class walk of the PE export directory — **one core, two backings**,
//! by the Windows loader's rule (hardening wave 5, task 8).
//!
//! [`read_pe_exports`] reads [`PeImage`]'s mapped bytes (RVA == offset into
//! [`PeImage::image`]); [`read_pe_exports_from_memory`] reads a module
//! **mapped in guest memory** — a dump's module, or one an engine holds —
//! through the crate's one PE header walk over guest memory
//! ([`crate::pe_image::mapped_headers`]). Both are [`walk_exports`] over an
//! [`RvaSource`], so they return the same [`PeExport`]s in the same order,
//! entry for entry, and can only diverge where the *backing* does — a
//! page-boundary read, `SizeOfImage` against the mapping's length — which
//! `tests/loader_parity_oracle.rs` compares over the whole corpus. Forwarded
//! exports stay as forwards; they are not followed into another DLL here.
//!
//! # The rule is the loader's, not `object`'s
//!
//! Until task 8 the file reader went through `object`'s `ExportTable`, which
//! resolves the three tables *relative to the directory's declared extent*
//! (`export.rs:107`, `wrapping_sub(virtual_address)` against the directory
//! slice). `ntdll`'s `LdrpGetProcedureAddress` reads them by RVA from
//! anywhere in the image, and `Engine.dll` keeps its tables two megabytes
//! below its directory. So the core reads by RVA and **names** the
//! leniency ([`LoadNote::ExportTableOutsideDirectory`], `PE1004`); the
//! whole catalogue is in [`crate::pe_load_note`], and every rule below was
//! measured against `GetProcAddress` on the host
//! (`tests/loader_parity_oracle.rs`, 2026-09-18):
//!
//! - `Name == 0` is accepted (`PE1005`).
//! - The tables may lie anywhere inside `SizeOfImage`; `NumberOfFunctions`
//!   is bounded by the 16-bit ordinal, `NumberOfNames` by
//!   [`MAX_EXPORT_ENTRIES`], both by what fits in the image from the
//!   table's RVA, and a table that runs past the image is refused by name.
//! - A forwarder is an entry whose RVA lies inside
//!   `[directory_rva, directory_rva + size)` — the loader's test.
//! - An entry at or past `SizeOfImage` is listed under its ordinal with a
//!   `PE1006` note, not refused: `GetProcAddress` answers `base + rva` for
//!   it, measured, with no bounds check.
//! - A name pointer at or past `SizeOfImage` drops the name with `PE1007`
//!   (the host faults inside `GetProcAddress` on such a name, measured).
//! - An ordinal-table index at or past `NumberOfFunctions` drops the name
//!   with `PE1010` (`GetProcAddress` answers `NULL`, `ERROR_PROC_NOT_FOUND`,
//!   measured).
//! - An unsorted name table is noted (`PE1008`); the list is still read in
//!   table order. `LdrpNameToOrdinal` binary-searches, and on the host a
//!   lookup by name on such a table faulted (measured) — the symbolizer's
//!   own lookup is not this reader's business, and the note is the hazard.
//!
//! What is still refused by name: a directory smaller than
//! `IMAGE_EXPORT_DIRECTORY`; an ordinal `Base` above `u16`; a
//! `NumberOfFunctions` that puts an ordinal past `u16`; `AddressOfNames`
//! without `AddressOfNameOrdinals`; a name or forwarder string that does not
//! end inside the image or within [`MAX_EXPORT_NAME_LENGTH`], or is not
//! UTF-8; a forwarder string with no `.`, nothing after it, or `#` followed
//! by anything but a `u16`.
//!
//! Consumer: VectRE (`rdex-requests-2026-09-18` item 1 and the Engine.dll
//! finding). The export parse inside [`crate::pe_symbolizer`] predates both
//! readers and feeds the symbol cache directly.

use core::fmt;

use anyhow::Result;
use object::pe;
use remu64::memory::MemoryTrait;

use crate::diagnostics::{self, Diagnostics, Refusal};
use crate::pe_image::{PeImage, directory_slot, mapped_headers};
use crate::pe_load_note::{ExportTable, LoadNote};

/// `sizeof(IMAGE_EXPORT_DIRECTORY)`.
const EXPORT_DIRECTORY_SIZE: u32 = 40;

/// Why an export directory was refused — one variant per refusal
/// [`walk_exports`] makes (wave 6 task 1, VectRE item 4; the conversion
/// route is `crate::diagnostics`'s). `Display` is the sentence the `anyhow`
/// door printed before, substring for substring. Since wave 5 task 8 an
/// unsorted name table and an entry or name past the image are **notes**
/// (`PE1008`, `PE1006`, `PE1007`), not refusals, so they are not here.
///
/// `image` in every variant is how the reader names what it read: `this
/// image` for a [`PeImage`], `the module mapped at 0x…` for guest memory.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeExportsError {
    /// The headers of a module in guest memory could not be read as a PE's,
    /// or its directory slot could not be read — [`mapped_headers`]'s
    /// sentence.
    Headers {
        /// The sentence.
        reason: String,
    },
    /// The directory declares a size below `sizeof(IMAGE_EXPORT_DIRECTORY)`.
    TooSmall {
        /// Which image.
        image: String,
        /// The directory's RVA.
        rva: u32,
        /// The declared size.
        size: u32,
        /// 40.
        minimum: u32,
    },
    /// A table's `rva + size` overflows a 32-bit RVA.
    TableOverflowsRva {
        /// Which image.
        image: String,
        /// `the export directory`, `the export address table`, …
        table: String,
        /// The table's RVA.
        rva: u32,
        /// Its size in bytes.
        size: u32,
    },
    /// A table's entry count times its entry width overflows a 32-bit size.
    CountOverflowsSize {
        /// Which image.
        image: String,
        /// Which table.
        table: String,
        /// The declared count.
        count: u32,
        /// Bytes per entry.
        entry_size: u32,
    },
    /// A table ends past `SizeOfImage`.
    OutsideImage {
        /// Which image.
        image: String,
        /// Which table.
        table: String,
        /// The table's RVA.
        rva: u32,
        /// Its size in bytes.
        size: u32,
        /// `SizeOfImage`.
        size_of_image: u32,
    },
    /// The backing does not hold the bytes — a page a dump did not capture.
    Unreadable {
        /// Which image.
        image: String,
        /// Which table or string.
        what: String,
        /// Where the read started.
        rva: u32,
        /// The backing's own sentence.
        reason: String,
    },
    /// The ordinal `Base` does not fit the 16-bit ordinal a loader looks up.
    OrdinalBaseAboveU16 {
        /// Which image.
        image: String,
        /// `Base` as declared.
        base: u32,
    },
    /// `Base + NumberOfFunctions - 1` does not fit in 16 bits.
    OrdinalsPastU16 {
        /// Which image.
        image: String,
        /// `NumberOfFunctions`.
        number_of_functions: u32,
        /// `Base`.
        ordinal_base: u16,
    },
    /// `AddressOfNames` without `AddressOfNameOrdinals`.
    NamesWithoutOrdinals {
        /// Which image.
        image: String,
        /// `AddressOfNames`.
        address_of_names: u32,
    },
    /// `NumberOfNames` above [`MAX_EXPORT_ENTRIES`].
    CountAboveCeiling {
        /// Which image.
        image: String,
        /// `NumberOfNames`.
        declared: u32,
        /// [`MAX_EXPORT_ENTRIES`].
        cap: u32,
    },
    /// A name or forwarder string longer than [`MAX_EXPORT_NAME_LENGTH`].
    NameTooLong {
        /// Which image.
        image: String,
        /// `export name N` or `the forwarder string of export ordinal N`.
        what: String,
        /// Where the string starts.
        rva: u32,
        /// [`MAX_EXPORT_NAME_LENGTH`].
        cap: usize,
    },
    /// A name or forwarder string that is not UTF-8.
    NameNotUtf8 {
        /// Which image.
        image: String,
        /// Which string.
        what: String,
        /// Where it starts.
        rva: u32,
        /// The decoder's sentence.
        reason: String,
    },
    /// A forwarder string reaches `SizeOfImage` without a NUL.
    ForwarderUnterminated {
        /// Which image.
        image: String,
        /// The export's ordinal.
        ordinal: u16,
        /// Where the string starts.
        rva: u32,
        /// `SizeOfImage`.
        size_of_image: u32,
    },
    /// A forwarder string with no `.` between library and symbol.
    ForwarderWithoutDot {
        /// Which image.
        image: String,
        /// The export's ordinal.
        ordinal: u16,
        /// The string.
        forward: String,
    },
    /// A forwarder string that names no symbol after the `.`.
    ForwarderWithoutSymbol {
        /// Which image.
        image: String,
        /// The export's ordinal.
        ordinal: u16,
        /// The string.
        forward: String,
    },
    /// A `#ordinal` forwarder whose digits are not a 16-bit decimal.
    ForwarderOrdinalNotU16 {
        /// Which image.
        image: String,
        /// The export's ordinal.
        ordinal: u16,
        /// The string.
        forward: String,
    },
}

impl fmt::Display for PeExportsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PeExportsError::Headers { reason } => f.write_str(reason),
            PeExportsError::TooSmall {
                image, rva, size, ..
            } => write!(
                f,
                "the export directory of {image} at RVA {rva:#x} declares size {size:#x}, which is smaller than IMAGE_EXPORT_DIRECTORY"
            ),
            PeExportsError::TableOverflowsRva {
                image,
                table,
                rva,
                size,
            } => write!(
                f,
                "{table} of {image} declares RVA {rva:#x} and size {size:#x}, which overflow a 32-bit RVA"
            ),
            PeExportsError::CountOverflowsSize {
                image,
                table,
                count,
                entry_size,
            } => write!(
                f,
                "{table} of {image}: {count} {}-byte entries overflow a 32-bit size",
                match entry_size {
                    4 => "four",
                    2 => "two",
                    _ => "N",
                }
            ),
            PeExportsError::OutsideImage {
                image,
                table,
                rva,
                size,
                size_of_image,
            } => write!(
                f,
                "{table} of {image} declares RVA {rva:#x} and size {size:#x}, ending at RVA {:#x} past the image's SizeOfImage {size_of_image:#x}",
                u64::from(*rva) + u64::from(*size)
            ),
            PeExportsError::Unreadable {
                image,
                what,
                rva,
                reason,
            } => write!(f, "reading {what} of {image} at RVA {rva:#x}: {reason}"),
            PeExportsError::OrdinalBaseAboveU16 { image, base } => write!(
                f,
                "the export directory of {image} declares an ordinal Base of {base}, which does not fit the 16-bit ordinal a loader looks up"
            ),
            PeExportsError::OrdinalsPastU16 {
                image,
                number_of_functions,
                ordinal_base,
            } => write!(
                f,
                "the export directory of {image} declares NumberOfFunctions = {number_of_functions} with ordinal Base {ordinal_base}, so its last ordinal would not fit in 16 bits"
            ),
            PeExportsError::NamesWithoutOrdinals {
                image,
                address_of_names,
            } => write!(
                f,
                "the export directory of {image} declares AddressOfNames {address_of_names:#x} and no AddressOfNameOrdinals: a name table with no ordinal table names nothing"
            ),
            PeExportsError::CountAboveCeiling {
                image,
                declared,
                cap,
            } => write!(
                f,
                "the export directory of {image} declares NumberOfNames = {declared}, above the {cap} this reader will read (pe_exports::MAX_EXPORT_ENTRIES)"
            ),
            PeExportsError::NameTooLong {
                image,
                what,
                rva,
                cap,
            } => write!(
                f,
                "{what} of {image} at RVA {rva:#x} is longer than the {cap} bytes this reader will read (pe_exports::MAX_EXPORT_NAME_LENGTH)"
            ),
            PeExportsError::NameNotUtf8 {
                image,
                what,
                rva,
                reason,
            } => write!(
                f,
                "{what} of {image} at RVA {rva:#x} is not UTF-8: {reason}"
            ),
            PeExportsError::ForwarderUnterminated {
                image,
                ordinal,
                rva,
                size_of_image,
            } => write!(
                f,
                "the forwarder string of export ordinal {ordinal} of {image} at RVA {rva:#x} runs past the image's SizeOfImage {size_of_image:#x} without a terminating NUL"
            ),
            PeExportsError::ForwarderWithoutDot {
                image,
                ordinal,
                forward,
            } => write!(
                f,
                "export ordinal {ordinal} of {image} forwards to `{forward}`, which has no `.` separating the library from the symbol"
            ),
            PeExportsError::ForwarderWithoutSymbol {
                image,
                ordinal,
                forward,
            } => write!(
                f,
                "export ordinal {ordinal} of {image} forwards to `{forward}`, which names no symbol after the `.`"
            ),
            PeExportsError::ForwarderOrdinalNotU16 {
                image,
                ordinal,
                forward,
            } => write!(
                f,
                "export ordinal {ordinal} of {image} forwards to `{forward}`, whose ordinal is not a 16-bit decimal number"
            ),
        }
    }
}

impl std::error::Error for PeExportsError {}

/// The most name-table entries either reader will read, and the longest
/// name either will read. Both live in the ceilings registry since wave 6
/// (D7); re-exported here because this is the path callers found them at.
pub use crate::limits::{MAX_EXPORT_ENTRIES, MAX_EXPORT_NAME_LENGTH};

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

/// An image the export core can read by RVA: the file image, or a module
/// in guest memory. Crate-private — the two backings are the two readers.
pub(crate) trait RvaSource {
    /// `SizeOfImage`: the bound every RVA is checked against.
    fn size_of_image(&self) -> u32;
    /// Fill `into` from `rva`; the caller has already checked the range
    /// lies inside `size_of_image`, so an error here is a backing that does
    /// not hold the bytes (a page a dump did not capture).
    fn read(&self, rva: u32, into: &mut [u8]) -> Result<()>;
    /// How to name this image in an error.
    fn who(&self) -> String;
    /// `(rva, length)` ranges that are zero because the file ended inside
    /// them ([`PeImage::truncated_ranges`]); a read overlapping one is
    /// reported as [`TaintedRead`]. Empty for a backing with no such range.
    fn truncated_ranges(&self) -> &[(u32, u32)] {
        &[]
    }
}

/// A read the walk made from a zeroed tail (fix round 1, L6): which table
/// or string, and where — what `PE0016` is built from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TaintedRead {
    /// `the export address table`, `export name 3`, …
    pub what: String,
    /// The read's RVA.
    pub rva: u32,
    /// Its length.
    pub size: u32,
    /// The zeroed range it overlaps, `(rva, length)`.
    pub range: (u32, u32),
}

/// What [`walk_exports`] produces: the exports, the leniencies, and the
/// reads that came from a zeroed tail.
pub(crate) type Walked = (Vec<PeExport>, Vec<LoadNote>, Vec<TaintedRead>);

impl RvaSource for PeImage {
    fn size_of_image(&self) -> u32 {
        u32::try_from(self.image().len()).unwrap_or(u32::MAX)
    }
    fn read(&self, rva: u32, into: &mut [u8]) -> Result<()> {
        let start = rva as usize;
        let end = start
            .checked_add(into.len())
            .filter(|&end| end <= self.image().len());
        let Some(end) = end else {
            anyhow::bail!(
                "RVA {rva:#x} with {} bytes runs past the mapped image ({:#x} bytes)",
                into.len(),
                self.image().len()
            );
        };
        into.copy_from_slice(&self.image()[start..end]);
        Ok(())
    }
    fn who(&self) -> String {
        "this image".to_string()
    }
    fn truncated_ranges(&self) -> &[(u32, u32)] {
        PeImage::truncated_ranges(self)
    }
}

/// The module mapped at `base` in guest memory, as an [`RvaSource`].
struct MappedModule<'a> {
    memory: &'a dyn MemoryTrait,
    base: u64,
    size_of_image: u32,
}

impl RvaSource for MappedModule<'_> {
    fn size_of_image(&self) -> u32 {
        self.size_of_image
    }
    fn read(&self, rva: u32, into: &mut [u8]) -> Result<()> {
        let address = self.base.checked_add(u64::from(rva)).ok_or_else(|| {
            anyhow::anyhow!("RVA {rva:#x} does not fit above the base {:#x}", self.base)
        })?;
        self.memory
            .read(address, into)
            .map_err(|error| anyhow::anyhow!("{error}"))
    }
    fn who(&self) -> String {
        format!("the module mapped at {:#x}", self.base)
    }
}

/// Walk the export directory of `image`.
///
/// An image with no export directory returns an empty `Vec`. A present but
/// unreadable directory is an error — silent empty would hide a corrupt PE.
/// The leniencies taken are named by [`read_pe_exports_with_notes`].
pub fn read_pe_exports(image: &PeImage) -> Result<Vec<PeExport>> {
    read_pe_exports_typed(image).map_err(anyhow::Error::from)
}

/// [`read_pe_exports`] with its refusal typed — the implementation the
/// `anyhow` door wraps (wave 6 task 1).
pub fn read_pe_exports_typed(
    image: &PeImage,
) -> std::result::Result<Vec<PeExport>, PeExportsError> {
    read_pe_exports_with_notes_typed(image).map(|(exports, _)| exports)
}

/// [`read_pe_exports`], with every leniency the walk took named.
pub fn read_pe_exports_with_notes(image: &PeImage) -> Result<(Vec<PeExport>, Vec<LoadNote>)> {
    read_pe_exports_with_notes_typed(image).map_err(anyhow::Error::from)
}

/// [`read_pe_exports_with_notes`] with its refusal typed.
pub fn read_pe_exports_with_notes_typed(
    image: &PeImage,
) -> std::result::Result<(Vec<PeExport>, Vec<LoadNote>), PeExportsError> {
    let Some(directory) = image.data_directory(pe::IMAGE_DIRECTORY_ENTRY_EXPORT) else {
        return Ok((Vec::new(), Vec::new()));
    };
    walk_exports(image, directory).map(|(exports, notes, _)| (exports, notes))
}

/// [`read_pe_exports_typed`] with everything the walk found as a
/// [`Diagnostics`] (fix round 1, L6): every leniency as a `Note` with its
/// `PE1nnn` code, and — over an image loaded under
/// `TruncatedFilePolicy::MapWhatIsThere` — one `Degraded` `PE0016` entry per
/// table or string the walk read from a zeroed tail
/// ([`PeImage::truncated_ranges`]), naming the range. The exports are
/// complete in shape either way; a `PE0016` entry says which of them came
/// from zeros rather than from the file. Nothing here reads
/// [`PeImage::diagnostics`]: the two lists are the image's and the read's.
pub fn read_pe_exports_with_diagnostics(
    image: &PeImage,
) -> std::result::Result<(Vec<PeExport>, Diagnostics), PeExportsError> {
    let Some(directory) = image.data_directory(pe::IMAGE_DIRECTORY_ENTRY_EXPORT) else {
        return Ok((Vec::new(), Diagnostics::new()));
    };
    let (exports, notes, tainted) = walk_exports(image, directory)?;
    let mut diagnostics = Diagnostics::new();
    for note in notes {
        diagnostics.push(Refusal::from(note));
    }
    for read in tainted {
        let (tail_rva, tail_len) = read.range;
        let section = image
            .sections()
            .iter()
            .find(|s| s.rva <= tail_rva && tail_rva < s.end_rva())
            .map(|s| s.name.clone())
            .unwrap_or_else(|| "no section".to_string());
        diagnostics.push(Refusal::degraded(
            format!("section {section}"),
            format!(
                "{} at RVA {:#x} ({:#x} bytes) overlaps RVA {tail_rva:#x}..{:#x} of section `{section}`, which is zero because the file ended inside it (PE0008): what was read there is zeros, not the file",
                read.what,
                read.rva,
                read.size,
                u64::from(tail_rva) + u64::from(tail_len)
            ),
            diagnostics::READ_FROM_TRUNCATED_TAIL,
        ));
    }
    Ok((exports, diagnostics))
}

/// The export directory of the module **mapped in guest memory** at `base`,
/// as [`read_pe_exports`] would read it from the file: the same core.
///
/// Refuses by name what [`mapped_headers`] refuses (headers that are not a
/// PE's, or that the memory does not hold) and what the core refuses; a
/// table or string on a page the memory does not hold is an error naming
/// the read. Where `object` read a name of any length, this reader refuses
/// one over [`MAX_EXPORT_NAME_LENGTH`] bytes by name — an Itanium-mangled
/// C++ export from a heavily templated MinGW or clang DLL can exceed 4096
/// (task-7 review, L5; the number is the brief's) — and since task 8 the
/// file reader applies the same bound, so the two readers refuse the same
/// name for the same reason.
pub fn read_pe_exports_from_memory(memory: &dyn MemoryTrait, base: u64) -> Result<Vec<PeExport>> {
    read_pe_exports_from_memory_typed(memory, base).map_err(anyhow::Error::from)
}

/// [`read_pe_exports_from_memory`] with its refusal typed.
pub fn read_pe_exports_from_memory_typed(
    memory: &dyn MemoryTrait,
    base: u64,
) -> std::result::Result<Vec<PeExport>, PeExportsError> {
    read_pe_exports_from_memory_with_notes_typed(memory, base).map(|(exports, _)| exports)
}

/// [`read_pe_exports_from_memory`], with every leniency the walk took named.
pub fn read_pe_exports_from_memory_with_notes(
    memory: &dyn MemoryTrait,
    base: u64,
) -> Result<(Vec<PeExport>, Vec<LoadNote>)> {
    read_pe_exports_from_memory_with_notes_typed(memory, base).map_err(anyhow::Error::from)
}

/// [`read_pe_exports_from_memory_with_notes`] with its refusal typed.
pub fn read_pe_exports_from_memory_with_notes_typed(
    memory: &dyn MemoryTrait,
    base: u64,
) -> std::result::Result<(Vec<PeExport>, Vec<LoadNote>), PeExportsError> {
    let headers = mapped_headers(memory, base).map_err(|error| PeExportsError::Headers {
        reason: format!("{error:#}"),
    })?;
    let Some((directory_rva, directory_size)) =
        directory_slot(memory, base, &headers, pe::IMAGE_DIRECTORY_ENTRY_EXPORT).map_err(
            |error| PeExportsError::Headers {
                reason: format!("{error:#}"),
            },
        )?
    else {
        return Ok((Vec::new(), Vec::new()));
    };
    if directory_rva == 0 || directory_size == 0 {
        return Ok((Vec::new(), Vec::new()));
    }
    let source = MappedModule {
        memory,
        base,
        size_of_image: headers.size_of_image,
    };
    walk_exports(&source, (directory_rva, directory_size))
        .map(|(exports, notes, _)| (exports, notes))
}

/// **The core.** The export directory at `directory` of `source`, one
/// [`PeExport`] per address-table slot in slot order (a zero slot is
/// `Address { rva: 0 }`), ordinal `Base + index`, the name from the name
/// pointer table when one names the slot (the last one, when several do).
pub(crate) fn walk_exports(
    source: &dyn RvaSource,
    directory: (u32, u32),
) -> std::result::Result<Walked, PeExportsError> {
    type Walk<T> = std::result::Result<T, PeExportsError>;
    let (directory_rva, directory_size) = directory;
    let who = source.who();
    let size_of_image = source.size_of_image();
    let mut notes = Vec::new();
    // Reads that overlapped a zeroed tail (fix round 1, L6), collected
    // from inside the read closures.
    let tainted: std::cell::RefCell<Vec<TaintedRead>> = std::cell::RefCell::new(Vec::new());
    let truncated = source.truncated_ranges();
    let taint = |what: &str, rva: u32, size: u32| {
        for &(tail_rva, tail_len) in truncated {
            let read_end = u64::from(rva) + u64::from(size);
            let tail_end = u64::from(tail_rva) + u64::from(tail_len);
            if u64::from(rva) < tail_end && u64::from(tail_rva) < read_end {
                tainted.borrow_mut().push(TaintedRead {
                    what: what.to_string(),
                    rva,
                    size,
                    range: (tail_rva, tail_len),
                });
            }
        }
    };

    // Bounds and a read, both in RVAs: every range is checked against
    // `SizeOfImage` before it is read.
    let inside = |what: &str, rva: u32, size: u32| -> Walk<()> {
        let end = rva
            .checked_add(size)
            .ok_or_else(|| PeExportsError::TableOverflowsRva {
                image: who.clone(),
                table: what.to_string(),
                rva,
                size,
            })?;
        if end > size_of_image {
            return Err(PeExportsError::OutsideImage {
                image: who.clone(),
                table: what.to_string(),
                rva,
                size,
                size_of_image,
            });
        }
        Ok(())
    };
    let unreadable = |what: &str, rva: u32, error: anyhow::Error| PeExportsError::Unreadable {
        image: who.clone(),
        what: what.to_string(),
        rva,
        reason: format!("{error:#}"),
    };
    let read_u32s = |what: &str, rva: u32, count: u32| -> Walk<Vec<u32>> {
        let size = count
            .checked_mul(4)
            .ok_or_else(|| PeExportsError::CountOverflowsSize {
                image: who.clone(),
                table: what.to_string(),
                count,
                entry_size: 4,
            })?;
        inside(what, rva, size)?;
        taint(what, rva, size);
        let mut bytes = vec![0u8; size as usize];
        source
            .read(rva, &mut bytes)
            .map_err(|error| unreadable(what, rva, error))?;
        Ok(bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|chunk| u32::from_le_bytes(*chunk))
            .collect())
    };
    let read_u16s = |what: &str, rva: u32, count: u32| -> Walk<Vec<u16>> {
        let size = count
            .checked_mul(2)
            .ok_or_else(|| PeExportsError::CountOverflowsSize {
                image: who.clone(),
                table: what.to_string(),
                count,
                entry_size: 2,
            })?;
        inside(what, rva, size)?;
        taint(what, rva, size);
        let mut bytes = vec![0u8; size as usize];
        source
            .read(rva, &mut bytes)
            .map_err(|error| unreadable(what, rva, error))?;
        Ok(bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|chunk| u16::from_le_bytes(*chunk))
            .collect())
    };
    // A NUL-terminated string at `rva`, byte by byte so that a string that
    // ends on the last byte of a captured page is read and one that runs
    // into a page the memory does not hold is an error naming it. `None`
    // when the string reaches `SizeOfImage` without a NUL: the caller
    // decides whether that is a dropped name (`PE1013`) or a refusal.
    let read_name = |what: &str, rva: u32| -> Walk<Option<String>> {
        let mut bytes = Vec::new();
        loop {
            let at = u32::try_from(bytes.len())
                .ok()
                .and_then(|len| rva.checked_add(len));
            let Some(at) = at.filter(|&at| at < size_of_image) else {
                return Ok(None);
            };
            let mut byte = [0u8; 1];
            source
                .read(at, &mut byte)
                .map_err(|error| unreadable(what, rva, error))?;
            if byte[0] == 0 {
                // The string's bytes, terminator included: a name that
                // *starts* in the zeroed tail is an empty string read from
                // zeros, which is the case that most needs naming.
                taint(
                    what,
                    rva,
                    u32::try_from(bytes.len())
                        .unwrap_or(u32::MAX)
                        .saturating_add(1),
                );
                break;
            }
            if bytes.len() == MAX_EXPORT_NAME_LENGTH {
                return Err(PeExportsError::NameTooLong {
                    image: who.clone(),
                    what: what.to_string(),
                    rva,
                    cap: MAX_EXPORT_NAME_LENGTH,
                });
            }
            bytes.push(byte[0]);
        }
        String::from_utf8(bytes)
            .map(Some)
            .map_err(|error| PeExportsError::NameNotUtf8 {
                image: who.clone(),
                what: what.to_string(),
                rva,
                reason: error.to_string(),
            })
    };

    if directory_size < EXPORT_DIRECTORY_SIZE {
        return Err(PeExportsError::TooSmall {
            image: who.clone(),
            rva: directory_rva,
            size: directory_size,
            minimum: EXPORT_DIRECTORY_SIZE,
        });
    }
    let directory = read_u32s(
        "the export directory",
        directory_rva,
        EXPORT_DIRECTORY_SIZE / 4,
    )?;
    let name_rva = directory[3];
    let ordinal_base = directory[4];
    let number_of_functions = directory[5];
    let number_of_names = directory[6];
    let address_of_functions = directory[7];
    let address_of_names = directory[8];
    let address_of_name_ordinals = directory[9];

    if name_rva == 0 {
        notes.push(LoadNote::ExportNameRvaZero);
    }
    let ordinal_base =
        u16::try_from(ordinal_base).map_err(|_| PeExportsError::OrdinalBaseAboveU16 {
            image: who.clone(),
            base: ordinal_base,
        })?;
    let directory_extent =
        u64::from(directory_rva)..u64::from(directory_rva) + u64::from(directory_size);
    let mut note_outside = |table: ExportTable, rva: u32| {
        if !directory_extent.contains(&u64::from(rva)) {
            notes.push(LoadNote::ExportTableOutsideDirectory {
                table,
                rva,
                directory: (directory_rva, directory_size),
            });
        }
    };

    let mut at_rva_zero = None;
    let addresses = if number_of_functions == 0 {
        Vec::new()
    } else {
        if address_of_functions == 0 {
            // The loader reads the table at RVA 0 — the DOS header — and
            // `GetProcAddress` by ordinal answers what it finds there
            // (measured, `functions_rva_zero`). Named, not refused. Pushed
            // once `note_outside` has let go of `notes`.
            at_rva_zero = Some(LoadNote::ExportAddressTableAtRvaZero {
                number_of_functions,
            });
        }
        // Ordinals must fit in a u16, so this bounds every valid address
        // index too — the loader's `Ordinal - Base` is a 16-bit subtraction.
        // It is also below `MAX_EXPORT_ENTRIES`, so the address table needs
        // no second ceiling (the 2026-09-19 mutation run found one here that
        // no input could reach).
        let max_count = u32::from(u16::MAX - ordinal_base) + 1;
        if number_of_functions > max_count {
            return Err(PeExportsError::OrdinalsPastU16 {
                image: who.clone(),
                number_of_functions,
                ordinal_base,
            });
        }
        note_outside(ExportTable::Functions, address_of_functions);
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
            return Err(PeExportsError::NamesWithoutOrdinals {
                image: who.clone(),
                address_of_names,
            });
        }
        if number_of_names > MAX_EXPORT_ENTRIES {
            return Err(PeExportsError::CountAboveCeiling {
                image: who.clone(),
                declared: number_of_names,
                cap: MAX_EXPORT_ENTRIES,
            });
        }
        note_outside(ExportTable::Names, address_of_names);
        note_outside(ExportTable::NameOrdinals, address_of_name_ordinals);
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

    // `note_outside` borrowed `notes` mutably until its last call above.
    notes.extend(at_rva_zero);
    let mut out = Vec::with_capacity(addresses.len());
    for (index, &address) in addresses.iter().enumerate() {
        let ordinal =
            ordinal_base + u16::try_from(index).expect("bounded by u16::MAX - Base above");
        let target = if directory_extent.contains(&u64::from(address)) {
            let Some(forward) = read_name(
                &format!("the forwarder string of export ordinal {ordinal}"),
                address,
            )?
            else {
                return Err(PeExportsError::ForwarderUnterminated {
                    image: who.clone(),
                    ordinal,
                    rva: address,
                    size_of_image,
                });
            };
            let Some((library, symbol)) = forward.rsplit_once('.') else {
                return Err(PeExportsError::ForwarderWithoutDot {
                    image: who.clone(),
                    ordinal,
                    forward,
                });
            };
            match symbol.strip_prefix('#') {
                Some(digits) => PeExportTarget::ForwardByOrdinal {
                    library: library.to_owned(),
                    ordinal: parse_forwarded_ordinal(digits).ok_or_else(|| {
                        PeExportsError::ForwarderOrdinalNotU16 {
                            image: who.clone(),
                            ordinal,
                            forward: forward.clone(),
                        }
                    })?,
                },
                None if symbol.is_empty() => {
                    return Err(PeExportsError::ForwarderWithoutSymbol {
                        image: who.clone(),
                        ordinal,
                        forward: forward.clone(),
                    });
                }
                None => PeExportTarget::ForwardByName {
                    library: library.to_owned(),
                    name: symbol.to_owned(),
                },
            }
        } else {
            if address >= size_of_image {
                notes.push(LoadNote::ExportEntryOutsideImage {
                    ordinal,
                    rva: address,
                });
            }
            PeExportTarget::Address { rva: address }
        };
        out.push(PeExport {
            ordinal,
            name: None,
            target,
        });
    }

    let mut previous: Option<String> = None;
    let mut unsorted_noted = false;
    for (position, (&pointer, &index)) in name_pointers.iter().zip(&name_ordinals).enumerate() {
        let position = u32::try_from(position).expect("bounded by MAX_EXPORT_ENTRIES");
        if pointer >= size_of_image {
            notes.push(LoadNote::ExportNameOutsideImage {
                ordinal: ordinal_base.wrapping_add(index),
                rva: pointer,
            });
            // Nothing to compare the next name against.
            previous = None;
            continue;
        }
        let Some(name) = read_name(&format!("export name {position}"), pointer)? else {
            // The host faults comparing such a name (measured,
            // `name_without_nul`), as it faults on a pointer past the image;
            // the slot keeps its ordinal, as for PE1007.
            notes.push(LoadNote::ExportNameUnterminated {
                ordinal: ordinal_base.wrapping_add(index),
                rva: pointer,
            });
            previous = None;
            continue;
        };
        if !unsorted_noted
            && let Some(previous) = &previous
            && name.as_bytes() < previous.as_bytes()
        {
            notes.push(LoadNote::ExportNamesNotSorted {
                first_unsorted_index: position,
            });
            unsorted_noted = true;
        }
        previous = Some(name.clone());
        let Some(export) = out.get_mut(usize::from(index)) else {
            notes.push(LoadNote::ExportNameIndexPastTable {
                name_index: position,
                address_index: index,
                number_of_functions: u32::try_from(out.len()).expect("bounded above"),
            });
            continue;
        };
        export.name = Some(name);
    }
    Ok((out, notes, tainted.into_inner()))
}

/// The digits after `#` in a forwarder string, as the loader parses them:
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

    /// An [`RvaSource`] that is zero everywhere but the export directory,
    /// with a `SizeOfImage` large enough to hold a name table at the
    /// ceiling — without allocating it.
    struct ZeroImage {
        directory: [u8; EXPORT_DIRECTORY_SIZE as usize],
    }

    const ZERO_IMAGE_DIRECTORY: u32 = 0x1000;
    const ZERO_IMAGE_SIZE: u32 = 0x80_0000;

    impl RvaSource for ZeroImage {
        fn size_of_image(&self) -> u32 {
            ZERO_IMAGE_SIZE
        }
        fn read(&self, rva: u32, into: &mut [u8]) -> Result<()> {
            let end = rva
                .checked_add(u32::try_from(into.len()).expect("test reads are small"))
                .filter(|&end| end <= ZERO_IMAGE_SIZE)
                .ok_or_else(|| anyhow::anyhow!("read past the zero image"))?;
            into.fill(0);
            let directory = ZERO_IMAGE_DIRECTORY..ZERO_IMAGE_DIRECTORY + EXPORT_DIRECTORY_SIZE;
            for at in rva.max(directory.start)..end.min(directory.end) {
                into[(at - rva) as usize] = self.directory[(at - directory.start) as usize];
            }
            Ok(())
        }
        fn who(&self) -> String {
            "the zero image".to_string()
        }
    }

    /// `NumberOfNames` may be exactly [`MAX_EXPORT_ENTRIES`]; one more is
    /// refused naming the constant. The 8 MB image the ceiling needs is a
    /// source that answers zeros, so the walk reads a million zero name
    /// pointers and a million zero ordinals rather than a fixture file.
    #[test]
    fn the_name_ceiling_is_inclusive() {
        let mut directory = [0u8; EXPORT_DIRECTORY_SIZE as usize];
        let put = |directory: &mut [u8], at: usize, value: u32| {
            directory[at..at + 4].copy_from_slice(&value.to_le_bytes());
        };
        put(&mut directory, 16, 1); // Base
        put(&mut directory, 20, 1); // NumberOfFunctions
        put(&mut directory, 24, MAX_EXPORT_ENTRIES); // NumberOfNames
        put(&mut directory, 28, 0x2000); // AddressOfFunctions
        put(&mut directory, 32, 0x3000); // AddressOfNames
        put(&mut directory, 36, 0x3000 + 4 * MAX_EXPORT_ENTRIES); // AddressOfNameOrdinals
        let source = ZeroImage { directory };
        let (exports, _, _) = walk_exports(&source, (ZERO_IMAGE_DIRECTORY, EXPORT_DIRECTORY_SIZE))
            .expect("a million names is the ceiling, not past it");
        assert_eq!(exports.len(), 1);

        put(&mut directory, 24, MAX_EXPORT_ENTRIES + 1);
        let source = ZeroImage { directory };
        let error = walk_exports(&source, (ZERO_IMAGE_DIRECTORY, EXPORT_DIRECTORY_SIZE))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("NumberOfNames = 1000001") && error.contains("MAX_EXPORT_ENTRIES"),
            "{error}"
        );
    }

    #[test]
    fn forwarded_ordinals_parse_as_the_loader_parses_them() {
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
        let (exports, notes) = read_pe_exports_with_notes(&image).expect("export directory parses");
        assert!(notes.is_empty(), "kernel32 takes no leniency: {notes:?}");
        assert!(!exports.is_empty(), "kernel32.dll should export something");
        let named: Vec<_> = exports.iter().filter(|e| e.name.is_some()).collect();
        assert!(!named.is_empty(), "kernel32.dll should have named exports");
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
