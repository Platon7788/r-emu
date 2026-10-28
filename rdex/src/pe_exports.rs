//! First-class walk of the PE export directory — **one body, two doors**,
//! by the Windows loader's rule (hardening wave 5, task 8).
//!
//! [`read_pe_exports`] reads a [`PeImage`]; [`read_pe_exports_from_memory`]
//! reads a module **mapped in guest memory** — a dump's module, or one an
//! engine holds — through the crate's one PE header walk over guest memory
//! ([`crate::pe_image::mapped_headers`]). Both are [`walk_exports`] over a
//! module source (`crate::module_source`; task ARCH-AUDIT-3b: until then each backing had its own
//! private byte abstraction, and the file's zero-filled a page an image read
//! back out of memory did not hold), so they return the same [`PeExport`]s
//! in the same order, entry for entry, and refuse a byte neither holds the
//! same way — which `tests/module_source_parity_oracle.rs` and
//! `tests/loader_parity_oracle.rs` compare over the samples. Forwarded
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

use crate::byte_source::{Chunk, Chunks};
use crate::diagnostics::{self, Diagnostics, Refusal};
use crate::module_source::{
    Hole, HoleKind, MappedModule, ModuleSource, RvaBytes, read_rva, unmapped_hole,
};
use crate::pe_image::PeImage;
use crate::pe_load_note::{ExportTable, LoadNote};

/// `sizeof(IMAGE_EXPORT_DIRECTORY)`.
pub(crate) const EXPORT_DIRECTORY_SIZE: u32 = 40;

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
    /// or its directory slot could not be read — [`mapped_headers`](crate::pe_image::mapped_headers)'s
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

/// One entry from the export address table (named or ordinal-only), with
/// every name the name pointer table gives it.
///
/// **Names (task R25.3).** A slot can be named by any number of name-table
/// entries: the loader's binary search answers the slot for each of them
/// (`GetProcAddress` measured on `names_share_a_slot` at both widths,
/// `loader_parity_oracle.rs`), and `dumpbin /exports` lists each. Until
/// R25.3 this kept one, the **last** in table order, so a lookup by any
/// other name found nothing. Now [`name`](Self::name) is the **first** in
/// name-table order — for a sorted table, the one a lookup meets first —
/// and [`aliases`](Self::aliases) the rest, in table order, duplicates
/// included, never repeating `name`'s entry. [`names`](Self::names) is all
/// of them, the primary first: key a by-name lookup on that, never on
/// `name` alone. The count is bounded by `MAX_EXPORT_ENTRIES`, as the name
/// table the walk already read is; the bytes held are the names the walk
/// already read.
///
/// `#[non_exhaustive]` since R25.3: only the export readers build one.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeExport {
    /// Export ordinal (`OrdinalBase + address-table index`).
    pub ordinal: u16,
    /// The first name the name pointer table gives this slot, in table
    /// order, when any does.
    pub name: Option<String>,
    /// Every later name the table gives this slot, in table order. Empty
    /// when `name` is `None`.
    pub aliases: Vec<String>,
    /// Local address or forwarder.
    pub target: PeExportTarget,
}

impl PeExport {
    /// True when this entry is a forwarder, not a local RVA.
    pub fn is_forward(&self) -> bool {
        !matches!(self.target, PeExportTarget::Address { .. })
    }

    /// Every name of this slot, [`name`](Self::name) first, then the
    /// [`aliases`](Self::aliases) in table order.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.name.iter().chain(&self.aliases).map(String::as_str)
    }

    /// Whether `name` is one of [`names`](Self::names).
    pub fn is_named(&self, name: &str) -> bool {
        self.names().any(|n| n == name)
    }

    /// A slot with no name, as the walk first builds it.
    pub(crate) fn unnamed(ordinal: u16, target: PeExportTarget) -> Self {
        PeExport {
            ordinal,
            name: None,
            aliases: Vec::new(),
            target,
        }
    }
}

/// The positions of a table of `count` entries of `width` bytes at `start`
/// whose entry lies wholly in zero fill — `Zero`, `Unmapped` or `Truncated`
/// space, which [`read_rva`] reads as zeros, or what a memory's
/// `stretch_at` calls zero fill ([`RvaBytes::zero_fill_end`]) — as
/// `[first, end)` runs in order. Empty when a byte of the table is one the
/// source does not hold (`Absent`, or a state a later source measures): the
/// table is then read whole, and the read refuses the hole (task
/// ARCH-AUDIT-3b — until then the file side asked `SparseImage::stretch_at`,
/// which answers an absent page of an image read back out of memory as zero
/// fill, so a name table over such a page was collapsed as zeros rather
/// than refused). The work is one [`RvaBytes::zero_fill_end`] and at most
/// one [`ByteSource::chunk_at`](crate::byte_source::ByteSource::chunk_at)
/// per piece of the table.
fn zero_positions<S: RvaBytes + ?Sized>(
    source: &S,
    start: u32,
    width: u32,
    count: u32,
) -> Vec<(u32, u32)> {
    let end = (u64::from(start) + u64::from(width) * u64::from(count)).min(source.byte_len());
    let mut runs: Vec<(u32, u32)> = Vec::new();
    let mut at = u64::from(start);
    while at < end {
        let next = match source.zero_fill_end(at) {
            Some(zero_end) => {
                let next = zero_end.min(end).max(at + 1);
                // Entries wholly inside `[at, next)`.
                let first = (at - u64::from(start)).div_ceil(u64::from(width));
                let last = (next - u64::from(start)) / u64::from(width);
                if first < last {
                    let (first, last) = (first as u32, last as u32);
                    match runs.last_mut() {
                        Some(run) if run.1 == first => run.1 = last,
                        _ => runs.push((first, last)),
                    }
                }
                next
            }
            None => match source.chunk_at(at, end - at) {
                Chunk::Held(held) => at + (held.len() as u64).clamp(1, end - at),
                _ => return Vec::new(),
            },
        };
        at = next;
    }
    runs
}

/// The positions in both `a` and `b`, two ordered lists of disjoint runs.
fn intersect_runs(a: &[(u32, u32)], b: &[(u32, u32)]) -> Vec<(u32, u32)> {
    let (mut i, mut j) = (0, 0);
    let mut out = Vec::new();
    while i < a.len() && j < b.len() {
        let start = a[i].0.max(b[j].0);
        let end = a[i].1.min(b[j].1);
        if start < end {
            out.push((start, end));
        }
        if a[i].1 < b[j].1 {
            i += 1;
        } else {
            j += 1;
        }
    }
    out
}

/// A read the walk made that [`read_rva`] answered in part with zeros the
/// source does not hold as bytes — `Unmapped` or `Truncated` space of a
/// [`PeImage`] — naming the table or string and where (task ARCH-AUDIT-3b;
/// the export and import walks both record them). A memory never answers
/// either state, so a walk over a memory records none. The file doors turn
/// the ones over a zeroed tail into `PE0016` entries
/// ([`tainted_by_truncation`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ZeroFilledRead {
    /// `the export address table`, `export name 3`, …
    pub what: String,
    /// The read's RVA.
    pub rva: u32,
    /// Its length.
    pub size: u32,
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

/// The zero-filled reads of a walk over `image` that overlap a range the
/// file ended inside ([`PeImage::truncated_ranges`]), one per read and
/// range, in read order — the `PE0016` list. A zero-filled read of space no
/// section claims overlaps none and is not here: that is what the walk read
/// before task ARCH-AUDIT-3b too, and `PE0016` names a zeroed tail.
pub(crate) fn tainted_by_truncation(image: &PeImage, reads: &[ZeroFilledRead]) -> Vec<TaintedRead> {
    let mut tainted = Vec::new();
    for read in reads {
        let read_end = u64::from(read.rva) + u64::from(read.size);
        for &(tail_rva, tail_len) in image.truncated_ranges() {
            let tail_end = u64::from(tail_rva) + u64::from(tail_len);
            if u64::from(read.rva) < tail_end && u64::from(tail_rva) < read_end {
                tainted.push(TaintedRead {
                    what: read.what.clone(),
                    rva: read.rva,
                    size: read.size,
                    range: (tail_rva, tail_len),
                });
            }
        }
    }
    tainted
}

/// What [`walk_exports`] produces: the exports, the leniencies, and the
/// reads answered in part with zero fill.
pub(crate) type Walked = (Vec<PeExport>, Vec<LoadNote>, Vec<ZeroFilledRead>);

/// The export directory of `source` by the slot rule
/// ([`ModuleSource::directory`]): none is no exports.
fn exports_of<S: ModuleSource + ?Sized>(source: &S) -> std::result::Result<Walked, PeExportsError> {
    let Some(directory) = source
        .directory(pe::IMAGE_DIRECTORY_ENTRY_EXPORT)
        .map_err(|error| PeExportsError::Headers {
            reason: format!("{error:#}"),
        })?
    else {
        return Ok((Vec::new(), Vec::new(), Vec::new()));
    };
    walk_exports(source, directory)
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
    #[cfg(test)]
    crate::parsed_image::reads::exports();
    exports_of(image).map(|(exports, notes, _)| (exports, notes))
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
    let (exports, notes, zero_filled) = exports_of(image)?;
    let mut diagnostics = Diagnostics::new();
    for note in notes {
        diagnostics.push(Refusal::from(note));
    }
    for read in tainted_by_truncation(image, &zero_filled) {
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
/// Refuses by name what [`mapped_headers`](crate::pe_image::mapped_headers)
/// refuses (headers that are not a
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
///
/// A memory answers no byte as zero fill it does not hold (`Unmapped`,
/// `Truncated`), so the walk records no zero-filled read here and the door
/// drops nothing by having no `PE0016` channel.
pub fn read_pe_exports_from_memory_with_notes_typed(
    memory: &dyn MemoryTrait,
    base: u64,
) -> std::result::Result<(Vec<PeExport>, Vec<LoadNote>), PeExportsError> {
    let module = MappedModule::new(memory, base).map_err(|error| PeExportsError::Headers {
        reason: format!("{error:#}"),
    })?;
    exports_of(&module).map(|(exports, notes, _)| (exports, notes))
}

/// **The core.** The export directory at `directory` of `source`, one
/// [`PeExport`] per address-table slot in slot order (a zero slot is
/// `Address { rva: 0 }`), ordinal `Base + index`, the name from the name
/// pointer table when one names the slot — the first in table order, and
/// every later one as an alias (task R25.3).
///
/// One body for both doors (task ARCH-AUDIT-3b): every byte is read through
/// [`read_rva`], so a byte the source does not hold — a page a dump did not
/// capture, through the memory or through the image read back out of it —
/// is the [`PeExportsError::Unreadable`] refusal, never zeros.
pub(crate) fn walk_exports<S: ModuleSource + ?Sized>(
    source: &S,
    directory: (u32, u32),
) -> std::result::Result<Walked, PeExportsError> {
    walk_exports_mode::<S, false>(source, directory, &mut |_| {})
}

/// Full and count-only export reads share header, table and string validation.
fn walk_exports_mode<S: ModuleSource + ?Sized, const COUNT: bool>(
    source: &S,
    directory: (u32, u32),
    wow64: &mut dyn FnMut(u32),
) -> std::result::Result<Walked, PeExportsError> {
    type Walk<T> = std::result::Result<T, PeExportsError>;
    let (directory_rva, directory_size) = directory;
    let who = source.who();
    let size_of_image = source.size_of_image();
    let mut notes = Vec::new();
    // Reads answered in part with zero fill (`Unmapped`, `Truncated`),
    // collected from inside the read closures; the file doors keep the ones
    // over a zeroed tail (fix round 1, L6).
    let zero_filled: std::cell::RefCell<Vec<ZeroFilledRead>> = std::cell::RefCell::new(Vec::new());
    let note_zero_filled = |what: &str, rva: u32, size: u32| {
        if !COUNT {
            zero_filled.borrow_mut().push(ZeroFilledRead {
                what: what.to_string(),
                rva,
                size,
            });
        }
    };

    // Bounds and a read, both in RVAs: every range is checked against
    // `SizeOfImage` before it is read.
    let inside = |what: &str, rva: u32, size: u32| -> Walk<()> {
        let end = rva
            .checked_add(size)
            .ok_or_else(|| PeExportsError::TableOverflowsRva {
                image: who.to_string(),
                table: what.to_string(),
                rva,
                size,
            })?;
        if end > size_of_image {
            return Err(PeExportsError::OutsideImage {
                image: who.to_string(),
                table: what.to_string(),
                rva,
                size,
                size_of_image,
            });
        }
        Ok(())
    };
    let unreadable = |what: &str, rva: u32, reason: String| PeExportsError::Unreadable {
        image: who.to_string(),
        what: what.to_string(),
        rva,
        reason,
    };
    // `count` entries of `N` bytes at `rva`, every byte through `read_rva`.
    let read_table = |what: &str, rva: u32, count: u32, width: u32| -> Walk<Vec<u8>> {
        let size = count
            .checked_mul(width)
            .ok_or_else(|| PeExportsError::CountOverflowsSize {
                image: who.to_string(),
                table: what.to_string(),
                count,
                entry_size: width,
            })?;
        inside(what, rva, size)?;
        // A page at a time: `count` is the directory's claim inside a
        // declared `SizeOfImage`, and reserving the table whole held 4 MB
        // for a module whose memory held its headers only (task FUZZ fix
        // round 1). `inside` has bounded `rva + size`, so no offset wraps.
        let mut filled = false;
        let bytes = crate::read_in_pieces::read_in_pieces(size as usize, |at, into| {
            let read = read_rva(source, rva + at as u32, into)?;
            filled |= read.zero_filled;
            Ok::<(), Hole>(())
        })
        .map_err(|hole| unreadable(what, rva, hole.reason))?;
        if filled {
            note_zero_filled(what, rva, size);
        }
        Ok(bytes)
    };
    let read_u32s = |what: &str, rva: u32, count: u32| -> Walk<Vec<u32>> {
        Ok(read_table(what, rva, count, 4)?
            .as_chunks::<4>()
            .0
            .iter()
            .map(|chunk| u32::from_le_bytes(*chunk))
            .collect())
    };
    let read_u16s = |what: &str, rva: u32, count: u32| -> Walk<Vec<u16>> {
        Ok(read_table(what, rva, count, 2)?
            .as_chunks::<2>()
            .0
            .iter()
            .map(|chunk| u16::from_le_bytes(*chunk))
            .collect())
    };
    // A NUL-terminated string at `rva`, stopping at its NUL so that a string
    // that ends on the last byte of a captured page is read and one that runs
    // into a page the source does not hold is an error naming it. `None`
    // when the string reaches `SizeOfImage` without a NUL: the caller
    // decides whether that is a dropped name (`PE1013`) or a refusal.
    // Into `bytes`, emptied first (C1e2: the count-only walk reuses one
    // buffer); false when unterminated.
    let read_name_into = |what: &str, rva: u32, bytes: &mut NameBuffer| -> Walk<bool> {
        bytes.clear();
        let filled = match name_bytes(source, rva, size_of_image, bytes) {
            NameBytes::Terminated { zero_filled } => zero_filled,
            NameBytes::Unterminated => return Ok(false),
            NameBytes::TooLong => {
                return Err(PeExportsError::NameTooLong {
                    image: who.to_string(),
                    what: what.to_string(),
                    rva,
                    cap: MAX_EXPORT_NAME_LENGTH,
                });
            }
            NameBytes::Hole(hole) => return Err(unreadable(what, rva, hole.reason)),
        };
        if filled {
            // The string's bytes, terminator included: a name that *starts*
            // in the zeroed tail is an empty string read from zeros, which
            // is the case that most needs naming.
            note_zero_filled(
                what,
                rva,
                u32::try_from(bytes.len())
                    .unwrap_or(u32::MAX)
                    .saturating_add(1),
            );
        }
        std::str::from_utf8(bytes)
            .map(|_| ())
            .map_err(|error| PeExportsError::NameNotUtf8 {
                image: who.to_string(),
                what: what.to_string(),
                rva,
                reason: error.to_string(),
            })?;
        Ok(true)
    };
    let read_name_bytes = |what: &str, rva: u32| -> Walk<Option<NameBuffer>> {
        let mut bytes = NameBuffer::new();
        Ok(read_name_into(what, rva, &mut bytes)?.then_some(bytes))
    };

    let read_name = |what: &str, rva: u32| -> Walk<Option<String>> {
        Ok(read_name_bytes(what, rva)?.map(|bytes| bytes.as_str().to_owned()))
    };

    if directory_size < EXPORT_DIRECTORY_SIZE {
        return Err(PeExportsError::TooSmall {
            image: who.to_string(),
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
            image: who.to_string(),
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
                image: who.to_string(),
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

    if COUNT {
        // One name buffer for every name and forwarder this walk reads
        // (C1e2), not a zeroed one per string.
        let mut name = NameBuffer::new();
        // Validate whole declared tables before following any names, just as
        // the full read does. Neither a declared count nor a name is reserved.
        let validate = |what: &str, rva: u32, count: u32, width: u32| -> Walk<()> {
            let size =
                count
                    .checked_mul(width)
                    .ok_or_else(|| PeExportsError::CountOverflowsSize {
                        image: who.to_string(),
                        table: what.to_owned(),
                        count,
                        entry_size: width,
                    })?;
            inside(what, rva, size)?;
            let mut scratch = [0u8; 4096];
            let mut at = 0;
            while at < size {
                let len = (size - at).min(scratch.len() as u32) as usize;
                read_rva(source, rva + at, &mut scratch[..len])
                    .map_err(|hole| unreadable(what, rva, hole.reason))?;
                at += len as u32;
            }
            Ok(())
        };
        if address_of_names != 0 {
            if address_of_name_ordinals == 0 {
                return Err(PeExportsError::NamesWithoutOrdinals {
                    image: who.to_string(),
                    address_of_names,
                });
            }
            if number_of_names > MAX_EXPORT_ENTRIES {
                return Err(PeExportsError::CountAboveCeiling {
                    image: who.to_string(),
                    declared: number_of_names,
                    cap: MAX_EXPORT_ENTRIES,
                });
            }
            if number_of_names != 0 {
                validate(
                    "the export name pointer table",
                    address_of_names,
                    number_of_names,
                    4,
                )?;
                validate(
                    "the export ordinal table",
                    address_of_name_ordinals,
                    number_of_names,
                    2,
                )?;
            }
        }
        // Every forwarder is validated even when no name matches. The local
        // address table has at most 65,536 rows (the ordinal check above).
        for (index, &address) in addresses.iter().enumerate() {
            if !directory_extent.contains(&u64::from(address)) {
                continue;
            }
            let ordinal = ordinal_base + index as u16;
            if !read_name_into("the forwarder string", address, &mut name)? {
                return Err(PeExportsError::ForwarderUnterminated {
                    image: who.to_string(),
                    ordinal,
                    rva: address,
                    size_of_image,
                });
            }
            let forward = name.as_str();
            let Some((_, symbol)) = forward.rsplit_once('.') else {
                return Err(PeExportsError::ForwarderWithoutDot {
                    image: who.to_string(),
                    ordinal,
                    forward: forward.to_owned(),
                });
            };
            if let Some(digits) = symbol.strip_prefix('#') {
                if parse_forwarded_ordinal(digits).is_none() {
                    return Err(PeExportsError::ForwarderOrdinalNotU16 {
                        image: who.to_string(),
                        ordinal,
                        forward: forward.to_owned(),
                    });
                }
            } else if symbol.is_empty() {
                return Err(PeExportsError::ForwarderWithoutSymbol {
                    image: who.to_string(),
                    ordinal,
                    forward: forward.to_owned(),
                });
            }
        }
        let mut named = [0u64; 1024];
        let mut last = None;
        for position in 0..if address_of_names == 0 {
            0
        } else {
            number_of_names
        } {
            let mut pointer = [0u8; 4];
            read_rva(source, address_of_names + 4 * position, &mut pointer).map_err(|hole| {
                unreadable(
                    "the export name pointer table",
                    address_of_names,
                    hole.reason,
                )
            })?;
            let pointer = u32::from_le_bytes(pointer);
            let mut index = [0u8; 2];
            read_rva(source, address_of_name_ordinals + 2 * position, &mut index).map_err(
                |hole| {
                    unreadable(
                        "the export ordinal table",
                        address_of_name_ordinals,
                        hole.reason,
                    )
                },
            )?;
            let index = u16::from_le_bytes(index) as usize;
            if last == Some((pointer, index)) {
                continue;
            }
            last = Some((pointer, index));
            if pointer >= size_of_image {
                continue;
            }
            if read_name_into("export name", pointer, &mut name)?
                && name.as_str() == "Wow64Transition"
                && index < addresses.len()
            {
                named[index / 64] |= 1 << (index % 64);
            }
        }
        for (index, &address) in addresses.iter().enumerate() {
            if named[index / 64] & (1 << (index % 64)) != 0
                && !directory_extent.contains(&u64::from(address))
            {
                wow64(address);
            }
        }
        return Ok((Vec::new(), Vec::new(), Vec::new()));
    }
    let (name_positions, name_pointers, name_ordinals, collapsed) = if address_of_names == 0 {
        (Vec::new(), Vec::new(), Vec::new(), Vec::new())
    } else {
        if address_of_name_ordinals == 0 {
            return Err(PeExportsError::NamesWithoutOrdinals {
                image: who.to_string(),
                address_of_names,
            });
        }
        if number_of_names > MAX_EXPORT_ENTRIES {
            return Err(PeExportsError::CountAboveCeiling {
                image: who.to_string(),
                declared: number_of_names,
                cap: MAX_EXPORT_ENTRIES,
            });
        }
        note_outside(ExportTable::Names, address_of_names);
        note_outside(ExportTable::NameOrdinals, address_of_name_ordinals);
        // A name whose two slots lie in the image's zero fill is pointer 0
        // and ordinal index 0 — the name at RVA 0 (the DOS header's `MZ`),
        // for the first slot — and every one after the first of a run of
        // such names is that same name again (task FUZZ-F1 round 1 for the
        // run that ends the tables, PE1014; task R25.4 for every other run,
        // PE1016): the first name of each run is read, as the loader reads
        // it, and the rest are counted rather than read, which leaves every
        // export and name as it was. A declared NumberOfNames over zero fill
        // held 18 MB, one note a name, for a file of 2 KB (FUZZ-F1); runs
        // inside the tables cost 243 ms and 39.5 MB for 983,384 names over
        // 12 KB mapped (R25.4). What is read now follows the bytes the
        // tables hold and the number of runs, not the declared count. A
        // source that cannot tell its zero fill (a dump's captured pages
        // are its bytes) is read whole, as before.
        let names_end = u32::try_from(u64::from(address_of_names) + 4 * u64::from(number_of_names));
        let ordinals_end =
            u32::try_from(u64::from(address_of_name_ordinals) + 2 * u64::from(number_of_names));
        let runs = match (names_end, ordinals_end) {
            (Ok(names_end), Ok(ordinals_end))
                if names_end <= size_of_image && ordinals_end <= size_of_image =>
            {
                intersect_runs(
                    &zero_positions(source, address_of_names, 4, number_of_names),
                    &zero_positions(source, address_of_name_ordinals, 2, number_of_names),
                )
            }
            _ => Vec::new(),
        };
        // The positions read: everything but the second and later names of
        // each run.
        let mut segments: Vec<(u32, u32)> = Vec::new();
        let mut collapsed: Vec<(u32, u32)> = Vec::new();
        let mut at = 0u32;
        for &(start, end) in &runs {
            segments.push((at, start + 1));
            at = end;
            if end > start + 1 {
                // Counted by the name walk below, with the repeats around
                // it, so a run is one note whether the source knew its
                // zero fill or held the zeros.
                collapsed.push((start + 1, end));
            }
        }
        if at < number_of_names {
            segments.push((at, number_of_names));
        }
        let mut positions = Vec::new();
        let mut pointers = Vec::new();
        let mut ordinals = Vec::new();
        for (start, end) in segments {
            if start >= end {
                continue;
            }
            let count = end - start;
            pointers.extend(read_u32s(
                "the export name pointer table",
                address_of_names + 4 * start,
                count,
            )?);
            ordinals.extend(read_u16s(
                "the export ordinal table",
                address_of_name_ordinals + 2 * start,
                count,
            )?);
            positions.extend(start..end);
        }
        (positions, pointers, ordinals, collapsed)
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
                    image: who.to_string(),
                    ordinal,
                    rva: address,
                    size_of_image,
                });
            };
            let Some((library, symbol)) = forward.rsplit_once('.') else {
                return Err(PeExportsError::ForwarderWithoutDot {
                    image: who.to_string(),
                    ordinal,
                    forward,
                });
            };
            match symbol.strip_prefix('#') {
                Some(digits) => PeExportTarget::ForwardByOrdinal {
                    library: library.to_owned(),
                    ordinal: parse_forwarded_ordinal(digits).ok_or_else(|| {
                        PeExportsError::ForwarderOrdinalNotU16 {
                            image: who.to_string(),
                            ordinal,
                            forward: forward.clone(),
                        }
                    })?,
                },
                None if symbol.is_empty() => {
                    return Err(PeExportsError::ForwarderWithoutSymbol {
                        image: who.to_string(),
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
        out.push(PeExport::unnamed(ordinal, target));
    }

    let mut previous: Option<String> = None;
    let mut unsorted_noted = false;
    // A name that repeats the one before it — the same pointer and the
    // same ordinal index, at the next position — changes nothing: the same
    // name for the same slot, and no order step. It is counted into one
    // PE1016 note a run rather than read, so a run of held zeros (a dump's
    // pages, which cannot say what is zero fill) is one alias of slot 0,
    // not one a position (task R25.4).
    let mut last: Option<(u32, u32, u16)> = None;
    let mut repeat: Option<(u32, u32)> = None;
    let flush = |repeat: &mut Option<(u32, u32)>, notes: &mut Vec<LoadNote>| {
        if let Some((first_index, count)) = repeat.take() {
            notes.push(LoadNote::ExportNamesRepeated { first_index, count });
        }
    };
    let mut collapsed = collapsed.into_iter().peekable();
    for ((&position, &pointer), &index) in name_positions
        .iter()
        .zip(&name_pointers)
        .zip(&name_ordinals)
    {
        // A run the table phase did not read: its first name was read just
        // before it (pointer 0, ordinal index 0), and every name in it
        // repeats that one.
        while let Some(&(first, end)) = collapsed.peek()
            && end <= position
        {
            collapsed.next();
            match &mut repeat {
                Some((_, count)) => *count += end - first,
                None => repeat = Some((first, end - first)),
            }
            if let Some(last) = &mut last {
                last.0 = end - 1;
            }
        }
        if let Some((at, last_pointer, last_index)) = last
            && at.checked_add(1) == Some(position)
            && last_pointer == pointer
            && last_index == index
        {
            last = Some((position, pointer, index));
            match &mut repeat {
                Some((_, count)) => *count += 1,
                None => repeat = Some((position, 1)),
            }
            continue;
        }
        flush(&mut repeat, &mut notes);
        last = Some((position, pointer, index));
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
        // The first name in table order is the primary; every later one is
        // an alias (task R25.3: this kept the last and dropped the rest).
        if export.name.is_none() {
            export.name = Some(name);
        } else {
            export.aliases.push(name);
        }
    }
    for (first, end) in collapsed {
        match &mut repeat {
            Some((_, count)) => *count += end - first,
            None => repeat = Some((first, end - first)),
        }
        if let Some(last) = &mut last {
            last.0 = end - 1;
        }
    }
    // A run of pointer 0 and ordinal index 0 that ends the tables is
    // PE1014 (FUZZ-F1), whether the source knew its zero fill or held the
    // zeros; any other run is PE1016.
    if let (Some((first, count)), Some((_, 0, 0))) = (repeat, last)
        && first + count == number_of_names
    {
        notes.push(LoadNote::ExportNamesInZeroFill {
            read: first,
            declared: number_of_names,
        });
        repeat = None;
    }
    flush(&mut repeat, &mut notes);
    Ok((out, notes, zero_filled.into_inner()))
}

/// One bounded string on the stack, shared by the full and count-only walks.
struct NameBuffer {
    bytes: [u8; MAX_EXPORT_NAME_LENGTH + 1],
    length: usize,
}
impl NameBuffer {
    fn new() -> Self {
        Self {
            bytes: [0; MAX_EXPORT_NAME_LENGTH + 1],
            length: 0,
        }
    }
    fn clear(&mut self) {
        self.length = 0;
    }
    fn extend_from_slice(&mut self, bytes: &[u8]) {
        self.bytes[self.length..][..bytes.len()].copy_from_slice(bytes);
        self.length += bytes.len();
    }
    fn push(&mut self, byte: u8) {
        self.extend_from_slice(&[byte]);
    }
    fn as_str(&self) -> &str {
        std::str::from_utf8(self).expect("validated name")
    }
}
impl std::ops::Deref for NameBuffer {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.bytes[..self.length]
    }
}

/// Validate every export while comparing the WoW64 name in place.
pub(crate) fn visit_wow64_exports(image: &PeImage, slot: &mut dyn FnMut(u32)) -> Result<()> {
    if let Some(directory) = image.data_directory(pe::IMAGE_DIRECTORY_ENTRY_EXPORT) {
        walk_exports_mode::<_, true>(image, directory, slot)?;
    }
    Ok(())
}

/// What [`name_bytes`] found at a string's RVA.
enum NameBytes {
    /// The bytes before the NUL, and whether any byte up to and including
    /// the NUL was zero fill the source does not hold (`Truncated`).
    Terminated { zero_filled: bool },
    /// `SizeOfImage` came before a NUL.
    Unterminated,
    /// More than [`MAX_EXPORT_NAME_LENGTH`] bytes and no NUL.
    TooLong,
    /// A byte the source does not hold came before a NUL.
    Hole(Hole),
}

/// The NUL-terminated name at `rva`, read as the byte-at-a-time read before
/// task ARCH-AUDIT-3b answered it — a byte at or past `SizeOfImage` ends it
/// unterminated, a byte the source does not hold is a hole (its sentence
/// the source's own for that one byte), a NUL ends it, and a byte past the
/// longest name is one too many — but one [`ByteSource::chunk_at`] per
/// piece of the string rather than one read per byte. A string whose
/// window runs past what the source spans (a module mapped where
/// `base + SizeOfImage` passes the top of the address space) is read byte
/// by byte through [`read_rva`], which names that hole.
fn name_bytes<S: RvaBytes + ?Sized>(
    source: &S,
    rva: u32,
    size_of_image: u32,
    bytes: &mut NameBuffer,
) -> NameBytes {
    let start = u64::from(rva);
    let end = (start + MAX_EXPORT_NAME_LENGTH as u64 + 1).min(u64::from(size_of_image));
    if start < end && end <= source.byte_len() {
        let mut at = start;
        for chunk in Chunks::new(source, start, end - start) {
            let len = chunk.len();
            match chunk {
                Chunk::Held(held) => {
                    if let Some(nul) = held.iter().position(|&byte| byte == 0) {
                        bytes.extend_from_slice(&held[..nul]);
                        return NameBytes::Terminated { zero_filled: false };
                    }
                    bytes.extend_from_slice(&held);
                }
                Chunk::Zero(_) => {
                    return NameBytes::Terminated { zero_filled: false };
                }
                Chunk::Truncated(_) => {
                    return NameBytes::Terminated { zero_filled: true };
                }
                // The read rule's answer for space the host maps nothing
                // in (task ARCH-AUDIT-2a0 fix round 1): a hole of its kind.
                Chunk::Unmapped(n) => {
                    return NameBytes::Hole(unmapped_hole(source, at, n));
                }
                _ => {
                    return NameBytes::Hole(Hole {
                        kind: HoleKind::Absent,
                        reason: source.hole_reason(at as u32, 1, at),
                    });
                }
            }
            at += len;
        }
    } else {
        for at in start..end {
            let mut byte = [0u8; 1];
            match read_rva(source, at as u32, &mut byte) {
                Err(hole) => return NameBytes::Hole(hole),
                Ok(read) if byte[0] == 0 => {
                    return NameBytes::Terminated {
                        zero_filled: read.zero_filled,
                    };
                }
                Ok(_) => bytes.push(byte[0]),
            }
        }
    }
    if bytes.len() > MAX_EXPORT_NAME_LENGTH {
        NameBytes::TooLong
    } else {
        NameBytes::Unterminated
    }
}

/// Every name of every export that names an address in the image, to its VA
/// at `base` — the aliases too (task R25.3): the by-name map the type
/// recovery keys `__cxxabiv1` vtables on. Forwarders are left out.
pub(crate) fn named_addresses(
    exports: &[PeExport],
    base: u64,
) -> std::collections::HashMap<String, u64> {
    exports
        .iter()
        .filter_map(|export| match export.target {
            PeExportTarget::Address { rva } => Some((export, base + u64::from(rva))),
            _ => None,
        })
        .flat_map(|(export, va)| export.names().map(move |name| (name.to_string(), va)))
        .collect()
}

// ===========================================================================
// Forwarders followed to the end (wave 6 task 7, VectRE item 15)
// ===========================================================================

/// Why a forwarder chain stopped short of an address.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwarderStop {
    /// The target handed in is [`PeExportTarget::Address`]: nothing to
    /// follow.
    NotAForwarder,
    /// The chain names a module the `modules` lookup does not have — not
    /// loaded in the process, or not in the dump.
    ModuleNotLoaded {
        /// The module as the lookup was asked for it (`ntdll.dll`).
        module: String,
    },
    /// The module is there and has no such export.
    NotExported {
        /// The module.
        module: String,
        /// The name, or `#ordinal`.
        symbol: String,
    },
    /// The chain names an API-set contract the map has no host for, or a
    /// contract with no map to ask.
    ContractWithoutHost {
        /// The contract as the forwarder spells it.
        contract: String,
    },
}

impl fmt::Display for ForwarderStop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ForwarderStop::NotAForwarder => {
                f.write_str("the target is an address, not a forwarder")
            }
            ForwarderStop::ModuleNotLoaded { module } => {
                write!(f, "the chain names `{module}`, which is not loaded")
            }
            ForwarderStop::NotExported { module, symbol } => {
                write!(f, "`{module}` does not export `{symbol}`")
            }
            ForwarderStop::ContractWithoutHost { contract } => write!(
                f,
                "the chain names the API-set contract `{contract}`, which the map resolves to no host (or there is no map)"
            ),
        }
    }
}

impl ForwarderStop {
    /// The diagnostics code a stop is reported under: `PE0053` for a
    /// contract the API set maps to no host, `PE0052` for a module that is
    /// not loaded or does not export the symbol — and **`None`** for
    /// [`NotAForwarder`](Self::NotAForwarder), which is not a finding at
    /// all: the caller handed in an address.
    ///
    /// `Option` rather than a default arm since fix round 1 (M4): the
    /// wildcard sent `NotAForwarder` to `forwarder-target-not-found`, which
    /// is not what that code means, and a match per variant is what the
    /// unit test can pin.
    pub fn code(&self) -> Option<&'static str> {
        match self {
            ForwarderStop::NotAForwarder => None,
            ForwarderStop::ModuleNotLoaded { .. } | ForwarderStop::NotExported { .. } => {
                Some(diagnostics::FORWARDER_TARGET_NOT_FOUND)
            }
            ForwarderStop::ContractWithoutHost { .. } => {
                Some(diagnostics::APISET_CONTRACT_WITHOUT_HOST)
            }
        }
    }
}

/// Where a forwarder chain ended: the module and the export that is not a
/// forwarder, with the hops it took.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedForwarder {
    /// The module the chain ended in, as the lookup was asked for it —
    /// lowercase, `.dll` appended when the forwarder string had no
    /// extension, an API-set contract replaced by its host.
    pub module: String,
    /// The export there: [`PeExportTarget::Address`] by construction.
    pub export: PeExport,
    /// Forwarders followed to get there — at least one.
    pub hops: usize,
    /// Every `(module, symbol)` the chain visited in order, the end last;
    /// `symbol` is the name or `#ordinal` as the forwarder spelled it.
    pub chain: Vec<(String, String)>,
}

impl ResolvedForwarder {
    /// The symbol at the end: the export's name, or `#ordinal` when it has
    /// none — what [`resolve_forwarder`]'s second string is.
    pub fn symbol(&self) -> String {
        symbol_of(&self.export)
    }
}

/// What [`resolve_forwarder_typed`] answers.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwarderResolution {
    /// The chain ended at an address.
    Resolved(ResolvedForwarder),
    /// The chain stopped short, and why.
    Stopped {
        /// The reason.
        reason: ForwarderStop,
        /// Forwarders followed before the stop.
        hops: usize,
        /// Every `(module, symbol)` visited, the one it stopped at last.
        chain: Vec<(String, String)>,
    },
}

/// Why a forwarder chain was refused rather than followed — `PE0051`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwarderError {
    /// Still forwarding after [`MAX_FORWARDER_DEPTH`] hops.
    ChainTooDeep {
        /// The chain as far as it was followed.
        chain: Vec<(String, String)>,
        /// The ceiling.
        max: usize,
    },
    /// The chain returned to a `(module, symbol)` it had already visited.
    Loop {
        /// The chain up to the revisit.
        chain: Vec<(String, String)>,
        /// The `(module, symbol)` seen twice.
        revisited: (String, String),
    },
}

impl fmt::Display for ForwarderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ForwarderError::ChainTooDeep { chain, max } => write!(
                f,
                "the forwarder chain {} is still forwarding after {max} hops (MAX_FORWARDER_DEPTH), so it is refused as a loop rather than followed further",
                chain_text(chain)
            ),
            ForwarderError::Loop { chain, revisited } => write!(
                f,
                "the forwarder chain {} returns to `{}!{}`, which it already visited",
                chain_text(chain),
                revisited.0,
                revisited.1
            ),
        }
    }
}

impl std::error::Error for ForwarderError {}

impl ForwarderError {
    /// The diagnostics code: `PE0051` for both.
    pub fn code(&self) -> &'static str {
        diagnostics::FORWARDER_CHAIN_TOO_DEEP
    }
}

/// `MAX_FORWARDER_DEPTH`, re-exported beside the function that enforces
/// it. The **canonical path is [`crate::limits::MAX_FORWARDER_DEPTH`]** —
/// the ceilings registry is where every `MAX_*` is declared and where the
/// census enumerates them (D7); this path and `rdex::MAX_FORWARDER_DEPTH`
/// are conveniences beside the reader, as `MAX_EXPORT_ENTRIES` already had
/// (fix round 1, L6).
pub use crate::limits::MAX_FORWARDER_DEPTH;

/// Follow `target` — a forwarder — to the export it ends at, through the
/// export tables `modules` hands back by module name and, when a hop names
/// an API-set contract, through `apiset` to the host.
///
/// `modules(name)` is asked for `ntdll.dll`-shaped names: lowercase, the
/// forwarder's module with `.dll` appended when it has no extension, a
/// contract (`api-ms-win-core-heap-l1-1-0`) replaced by the host the map
/// resolves it to. It answers `None` for a module it does not have.
///
/// `Ok(Some((module, symbol)))` is the end: the module as `modules` was
/// asked for it and the export's name, or `#ordinal` for a nameless one.
/// `Ok(None)` is a chain that stopped short (module not loaded, symbol not
/// exported, contract without a host, or a target that was never a
/// forwarder) — [`resolve_forwarder_typed`] says which. `Err` is a chain
/// still forwarding after [`MAX_FORWARDER_DEPTH`] hops, or one that
/// revisits a symbol: a loop, refused by name.
///
/// **The importer matters, and this signature has none** — measured
/// 2026-09-19: `kernel32!CreateRemoteThreadEx` forwards to
/// `api-ms-win-core-processthreads-l1-1-?`, whose *default* host is
/// `kernel32.dll` itself; the loader resolves the contract with the
/// importer (`kernel32.dll` → `kernelbase.dll`). This function is
/// [`resolve_forwarder_from`] with no importer: the first hop lands back
/// in `kernel32`, on the same forwarder, and the second — the chain's
/// importer is now `kernel32.dll` — ends in `kernelbase.dll` where the
/// loader ends in one hop. The same end, one hop and one chain link
/// longer, for the six contracts `kernel32` imports differently; a caller
/// that knows which module the forwarder came from passes it and gets the
/// loader's chain.
///
/// Measured (`tests/apiset_host_oracle.rs`, 2026-09-19): every forwarder
/// of `kernel32.dll`, `kernelbase.dll` and `advapi32.dll` on this host
/// ends where `GetProcAddress` ends — `GetProcAddress(kernel32, "HeapAlloc")
/// == GetProcAddress(ntdll, "RtlAllocateHeap")`, and the same equality for
/// each of the others.
pub fn resolve_forwarder(
    target: &PeExportTarget,
    modules: &dyn Fn(&str) -> Option<Vec<PeExport>>,
    apiset: Option<&crate::apiset::ApiSetMap>,
) -> Result<Option<(String, String)>> {
    resolve_forwarder_from(target, None, modules, apiset)
}

/// [`resolve_forwarder`] told which module `target` is an export of —
/// `importer`, the base name (`kernel32.dll`) — so that a hop into an
/// API-set contract resolves as the loader resolves it for that module.
/// After the first hop the importer is the module the chain is in.
pub fn resolve_forwarder_from(
    target: &PeExportTarget,
    importer: Option<&str>,
    modules: &dyn Fn(&str) -> Option<Vec<PeExport>>,
    apiset: Option<&crate::apiset::ApiSetMap>,
) -> Result<Option<(String, String)>> {
    match resolve_forwarder_from_typed(target, importer, modules, apiset)? {
        ForwarderResolution::Resolved(end) => Ok(Some((end.module.clone(), end.symbol()))),
        ForwarderResolution::Stopped { .. } => Ok(None),
    }
}

/// [`resolve_forwarder`] with the end, the stop and the refusal typed.
pub fn resolve_forwarder_typed(
    target: &PeExportTarget,
    modules: &dyn Fn(&str) -> Option<Vec<PeExport>>,
    apiset: Option<&crate::apiset::ApiSetMap>,
) -> std::result::Result<ForwarderResolution, ForwarderError> {
    resolve_forwarder_from_typed(target, None, modules, apiset)
}

/// [`resolve_forwarder_from`] with the end, the stop and the refusal typed.
pub fn resolve_forwarder_from_typed(
    target: &PeExportTarget,
    importer: Option<&str>,
    modules: &dyn Fn(&str) -> Option<Vec<PeExport>>,
    apiset: Option<&crate::apiset::ApiSetMap>,
) -> std::result::Result<ForwarderResolution, ForwarderError> {
    let mut chain: Vec<(String, String)> = Vec::new();
    let mut hops = 0usize;
    let mut current = target.clone();
    let mut importer: Option<String> = importer.map(str::to_string);
    loop {
        let (library, symbol) = match &current {
            PeExportTarget::Address { .. } => {
                return Ok(ForwarderResolution::Stopped {
                    reason: ForwarderStop::NotAForwarder,
                    hops,
                    chain,
                });
            }
            PeExportTarget::ForwardByName { library, name } => (library.clone(), name.clone()),
            PeExportTarget::ForwardByOrdinal { library, ordinal } => {
                (library.clone(), format!("#{ordinal}"))
            }
        };
        // Counted from zero: the sixteenth forwarder is followed, the
        // seventeenth is the refusal.
        if hops >= MAX_FORWARDER_DEPTH {
            return Err(ForwarderError::ChainTooDeep {
                chain,
                max: MAX_FORWARDER_DEPTH,
            });
        }
        hops += 1;

        // The module the hop names, as the lookup wants it — a contract
        // resolved for the module the chain is in.
        let module = match forwarder_module_name(&library, importer.as_deref(), apiset) {
            Some(module) => module,
            None => {
                chain.push((library.to_ascii_lowercase(), symbol));
                return Ok(ForwarderResolution::Stopped {
                    reason: ForwarderStop::ContractWithoutHost { contract: library },
                    hops,
                    chain,
                });
            }
        };
        let link = (module.clone(), symbol.clone());
        if chain.contains(&link) {
            return Err(ForwarderError::Loop {
                chain,
                revisited: link,
            });
        }
        chain.push(link);

        let Some(exports) = modules(&module) else {
            return Ok(ForwarderResolution::Stopped {
                reason: ForwarderStop::ModuleNotLoaded { module },
                hops,
                chain,
            });
        };
        let found = match &current {
            PeExportTarget::ForwardByName { name, .. } => {
                exports.into_iter().find(|export| export.is_named(name))
            }
            PeExportTarget::ForwardByOrdinal { ordinal, .. } => exports
                .into_iter()
                .find(|export| export.ordinal == *ordinal),
            PeExportTarget::Address { .. } => None,
        };
        let Some(export) = found else {
            return Ok(ForwarderResolution::Stopped {
                reason: ForwarderStop::NotExported { module, symbol },
                hops,
                chain,
            });
        };
        if matches!(export.target, PeExportTarget::Address { .. }) {
            return Ok(ForwarderResolution::Resolved(ResolvedForwarder {
                module,
                export,
                hops,
                chain,
            }));
        }
        current = export.target;
        importer = Some(module);
    }
}

/// `NTDLL` → `ntdll.dll`; `api-ms-win-core-heap-l1-1-0` → the map's host
/// for `importer` (lowercase), or `None` when it is a contract with no
/// host; anything else lowercase with `.dll` appended when it has no
/// extension.
fn forwarder_module_name(
    library: &str,
    importer: Option<&str>,
    apiset: Option<&crate::apiset::ApiSetMap>,
) -> Option<String> {
    if crate::apiset::ApiSetMap::is_contract_name(library) {
        let host = apiset?.resolve(library, importer)?;
        return Some(host.to_ascii_lowercase());
    }
    let lower = library.to_ascii_lowercase();
    if lower.contains('.') {
        Some(lower)
    } else {
        Some(format!("{lower}.dll"))
    }
}

/// An export's name, or `#ordinal`.
fn symbol_of(export: &PeExport) -> String {
    export
        .name
        .clone()
        .unwrap_or_else(|| format!("#{}", export.ordinal))
}

fn chain_text(chain: &[(String, String)]) -> String {
    chain
        .iter()
        .map(|(module, symbol)| format!("{module}!{symbol}"))
        .collect::<Vec<_>>()
        .join(" -> ")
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

    use crate::byte_source::ByteSource;

    /// A [`ModuleSource`] that holds zeros everywhere but the export
    /// directory — held, not zero fill, so the walk reads every name slot as
    /// a byte it was handed — with a `SizeOfImage` large enough to hold a
    /// name table at the ceiling, handed out a page at a time.
    struct ZeroImage {
        directory: [u8; EXPORT_DIRECTORY_SIZE as usize],
    }

    const ZERO_IMAGE_DIRECTORY: u32 = 0x1000;
    const ZERO_IMAGE_SIZE: u32 = 0x80_0000;

    impl ByteSource for ZeroImage {
        fn byte_len(&self) -> u64 {
            u64::from(ZERO_IMAGE_SIZE)
        }
        fn chunk_at(&self, at: u64, max: u64) -> Chunk<'_> {
            let directory = u64::from(ZERO_IMAGE_DIRECTORY)
                ..u64::from(ZERO_IMAGE_DIRECTORY + EXPORT_DIRECTORY_SIZE);
            if directory.contains(&at) {
                let from = (at - directory.start) as usize;
                let n = (directory.end - at).min(max) as usize;
                return Chunk::Held(std::borrow::Cow::Borrowed(&self.directory[from..from + n]));
            }
            let stop = if at < directory.start {
                directory.start
            } else {
                self.byte_len()
            };
            let n = (stop - at).min(max).clamp(1, 0x1000);
            Chunk::Held(std::borrow::Cow::Owned(vec![0; n as usize]))
        }
    }

    impl RvaBytes for ZeroImage {
        fn base(&self) -> u64 {
            0x1000_0000
        }
        fn who(&self) -> std::borrow::Cow<'_, str> {
            "the zero image".into()
        }
        fn hole_reason(&self, _rva: u32, _len: usize, _absent: u64) -> String {
            unreachable!("the zero image holds every byte")
        }
        fn address_of(&self, _rva: u32) -> Option<u64> {
            None
        }
    }

    impl ModuleSource for ZeroImage {
        fn size_of_image(&self) -> u32 {
            ZERO_IMAGE_SIZE
        }
        fn is_pe32_plus(&self) -> bool {
            true
        }
        fn machine(&self) -> Result<u16> {
            Ok(0x8664)
        }
        fn directory(&self, _index: usize) -> Result<Option<(u32, u32)>> {
            Ok(None)
        }
        fn directory_rva(&self, _index: usize) -> Result<Option<u32>> {
            Ok(None)
        }
        fn sections(&self) -> Result<std::borrow::Cow<'_, [crate::module_source::ModuleSection]>> {
            Ok(std::borrow::Cow::Owned(Vec::new()))
        }
        fn entry_rva(&self) -> u32 {
            0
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

    // -----------------------------------------------------------------------
    // resolve_forwarder (wave 6 task 7)
    // -----------------------------------------------------------------------

    fn export(ordinal: u16, name: Option<&str>, target: PeExportTarget) -> PeExport {
        PeExport {
            ordinal,
            name: name.map(str::to_string),
            aliases: Vec::new(),
            target,
        }
    }

    /// Type recovery's by-name map holds every alias (task R25.3).
    #[test]
    fn the_by_name_map_holds_every_alias_and_no_forwarder() {
        let mut aliased = export(1, Some("Alpha"), PeExportTarget::Address { rva: 0x10 });
        aliased.aliases.push("Gamma".to_string());
        let mut forwarded = export(2, Some("Fwd"), by_name("other", "Target"));
        forwarded.aliases.push("FwdAlias".to_string());
        let map = named_addresses(&[aliased, forwarded], 0x1000);
        let mut entries: Vec<_> = map.into_iter().collect();
        entries.sort();
        assert_eq!(
            entries,
            vec![("Alpha".to_string(), 0x1010), ("Gamma".to_string(), 0x1010)]
        );
    }

    fn by_name(library: &str, name: &str) -> PeExportTarget {
        PeExportTarget::ForwardByName {
            library: library.to_string(),
            name: name.to_string(),
        }
    }

    /// A chain of exactly `MAX_FORWARDER_DEPTH` forwarders resolves; one
    /// more is the refusal. Counted from zero, as the ceiling's doc says.
    #[test]
    fn a_chain_of_the_maximum_depth_resolves_and_one_more_is_refused() {
        // The brief's number, pinned (fix round 1, M3): the off-by-one
        // below is relative to the constant, so without this a mutation to
        // 64 leaves the whole suite green and "depth 16" is asserted
        // nowhere — the deepest chain this host has is two hops.
        assert_eq!(
            MAX_FORWARDER_DEPTH, 16,
            "the brief's forwarder depth; limits.rs carries the reason"
        );
        let chain = |length: usize| {
            move |module: &str| -> Option<Vec<PeExport>> {
                // `m0.dll` forwards to `m1.dll!f`, … `m<length-1>.dll` is
                // the end.
                let index: usize = module
                    .strip_prefix('m')?
                    .strip_suffix(".dll")?
                    .parse()
                    .ok()?;
                if index + 1 == length {
                    Some(vec![export(
                        1,
                        Some("f"),
                        PeExportTarget::Address { rva: 0x1000 },
                    )])
                } else if index < length {
                    Some(vec![export(
                        1,
                        Some("f"),
                        by_name(&format!("M{}", index + 1), "f"),
                    )])
                } else {
                    None
                }
            }
        };
        // The target is the forwarder in `m0`; the end is `m<MAX>`: MAX hops.
        let exact = chain(MAX_FORWARDER_DEPTH + 1);
        let end = resolve_forwarder(&by_name("M1", "f"), &exact, None)
            .unwrap()
            .expect("a chain of MAX_FORWARDER_DEPTH resolves");
        assert_eq!(
            end,
            (format!("m{MAX_FORWARDER_DEPTH}.dll"), "f".to_string())
        );
        match resolve_forwarder_typed(&by_name("M1", "f"), &exact, None).unwrap() {
            ForwarderResolution::Resolved(resolved) => {
                assert_eq!(resolved.hops, MAX_FORWARDER_DEPTH);
                assert_eq!(resolved.chain.len(), MAX_FORWARDER_DEPTH);
                assert_eq!(resolved.chain[0], ("m1.dll".to_string(), "f".to_string()));
            }
            other => panic!("{other:?}"),
        }
        let deeper = chain(MAX_FORWARDER_DEPTH + 2);
        let error = resolve_forwarder(&by_name("M1", "f"), &deeper, None).unwrap_err();
        let text = error.to_string();
        assert!(
            text.contains("MAX_FORWARDER_DEPTH") && text.contains("m1.dll!f"),
            "{text}"
        );
        assert_eq!(
            error
                .downcast_ref::<ForwarderError>()
                .map(ForwarderError::code),
            Some("PE0051")
        );
    }

    #[test]
    fn a_loop_is_refused_naming_the_symbol_it_returns_to() {
        let modules = |module: &str| -> Option<Vec<PeExport>> {
            match module {
                "a.dll" => Some(vec![export(1, Some("x"), by_name("B", "y"))]),
                "b.dll" => Some(vec![export(7, Some("y"), by_name("A", "x"))]),
                _ => None,
            }
        };
        let error = resolve_forwarder_typed(&by_name("A", "x"), &modules, None).unwrap_err();
        assert!(
            matches!(
                &error,
                ForwarderError::Loop { revisited, .. } if revisited == &("a.dll".to_string(), "x".to_string())
            ),
            "{error}"
        );
    }

    #[test]
    fn a_chain_that_stops_short_says_where_and_why() {
        let modules = |module: &str| -> Option<Vec<PeExport>> {
            match module {
                "a.dll" => Some(vec![
                    export(1, Some("gone"), by_name("nowhere", "z")),
                    export(2, Some("missing"), by_name("A", "absent")),
                    export(3, None, PeExportTarget::Address { rva: 0x30 }),
                    export(
                        4,
                        Some("byord"),
                        PeExportTarget::ForwardByOrdinal {
                            library: "A".to_string(),
                            ordinal: 3,
                        },
                    ),
                    export(
                        5,
                        Some("contract"),
                        by_name("api-ms-win-core-heap-l1-1-0", "HeapAlloc"),
                    ),
                ]),
                _ => None,
            }
        };
        let stop = |name: &str| match resolve_forwarder_typed(&by_name("A", name), &modules, None)
            .unwrap()
        {
            ForwarderResolution::Stopped { reason, .. } => reason,
            other => panic!("{other:?}"),
        };
        assert_eq!(
            match resolve_forwarder_typed(&by_name("A", "gone"), &modules, None).unwrap() {
                ForwarderResolution::Stopped {
                    reason,
                    hops,
                    chain,
                } => (reason, hops, chain),
                other => panic!("{other:?}"),
            },
            (
                ForwarderStop::ModuleNotLoaded {
                    module: "nowhere.dll".to_string()
                },
                2,
                vec![
                    ("a.dll".to_string(), "gone".to_string()),
                    ("nowhere.dll".to_string(), "z".to_string())
                ]
            )
        );
        assert_eq!(
            stop("missing"),
            ForwarderStop::NotExported {
                module: "a.dll".to_string(),
                symbol: "absent".to_string()
            }
        );
        assert_eq!(stop("missing").code(), Some("PE0052"));
        // A contract without a map to ask stops with PE0053.
        assert_eq!(
            stop("contract"),
            ForwarderStop::ContractWithoutHost {
                contract: "api-ms-win-core-heap-l1-1-0".to_string()
            }
        );
        assert_eq!(stop("contract").code(), Some("PE0053"));
        // A by-ordinal hop ends at a nameless export: the symbol is `#3`.
        assert_eq!(
            resolve_forwarder(&by_name("A", "byord"), &modules, None).unwrap(),
            Some(("a.dll".to_string(), "#3".to_string()))
        );
        // An address is not a forwarder.
        assert_eq!(
            resolve_forwarder(&PeExportTarget::Address { rva: 1 }, &modules, None).unwrap(),
            None
        );
    }

    /// M4: the code each refusal and each stop is reported under, one
    /// assertion per variant — the accessors had no caller anywhere in the
    /// crate, so the mapping was untested and the wildcard arm sent
    /// `NotAForwarder` to a code that means something else.
    #[test]
    fn every_forwarder_refusal_and_stop_names_its_own_code() {
        let link = || ("a.dll".to_string(), "x".to_string());
        assert_eq!(
            ForwarderError::ChainTooDeep {
                chain: vec![link()],
                max: MAX_FORWARDER_DEPTH,
            }
            .code(),
            "PE0051"
        );
        assert_eq!(
            ForwarderError::Loop {
                chain: vec![link()],
                revisited: link(),
            }
            .code(),
            "PE0051"
        );
        assert_eq!(ForwarderStop::NotAForwarder.code(), None);
        assert_eq!(
            ForwarderStop::ModuleNotLoaded {
                module: "a.dll".to_string()
            }
            .code(),
            Some("PE0052")
        );
        assert_eq!(
            ForwarderStop::NotExported {
                module: "a.dll".to_string(),
                symbol: "x".to_string(),
            }
            .code(),
            Some("PE0052")
        );
        assert_eq!(
            ForwarderStop::ContractWithoutHost {
                contract: "api-ms-win-core-heap-l1-1-0".to_string()
            }
            .code(),
            Some("PE0053")
        );
        // Every code is one the registry knows, and each says what it means.
        for code in ["PE0051", "PE0052", "PE0053"] {
            assert_eq!(crate::diagnostics::known_code(code), Some(code));
        }
    }
}
