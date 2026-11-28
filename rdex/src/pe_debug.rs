//! First-class walk of the PE debug directory — `IMAGE_DIRECTORY_ENTRY_DEBUG`,
//! the array of `IMAGE_DEBUG_DIRECTORY` entries a linker leaves behind to say
//! which PDB matches the image, how it was optimised, and which of the
//! compiler's features it was built with.
//!
//! [`read_pe_debug_directory`] reads it out of a [`PeImage`];
//! [`read_pe_debug_directory_from_memory`] out of a module mapped in guest
//! memory, through the one PE header walk this crate makes over guest memory
//! ([`crate::pe_image::mapped_headers`]). Since task ARCH-AUDIT-3a the two
//! are **one body** over a module source (`crate::module_source`), reading
//! every byte through its one rule for holes: a byte the source does not
//! hold — a page a dump did not capture, in memory or in an image read back
//! out of one — is a refusal, never zeros. Both return **every** entry, with
//! the payload each entry's `AddressOfRawData` names decoded by type:
//!
//! | `Type` | value | payload |
//! |---|---|---|
//! | `IMAGE_DEBUG_TYPE_CODEVIEW` | 2 | [`DebugPayload::CodeView`] — the `RSDS` record: GUID, age, PDB path — the [`PdbInfo`] `PeSymbolizer` reports; any other CodeView signature (`NB10`) stays raw |
//! | `IMAGE_DEBUG_TYPE_VC_FEATURE` | 12 | [`DebugPayload::VcFeature`] — the five counts (`Pre-VC++ 11.00`, `C/C++`, `/GS`, `/sdl`, `guardN`) |
//! | `IMAGE_DEBUG_TYPE_POGO` | 13 | [`DebugPayload::Pogo`] — `(rva, size, name)` per section the linker laid out, the signature dropped |
//! | `IMAGE_DEBUG_TYPE_REPRO` | 16 | [`DebugPayload::Repro`] — the reproducible-build hash the payload's leading length names |
//! | `IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS` | 20 | [`DebugPayload::ExDllCharacteristics`] — `IMAGE_DLLCHARACTERISTICS_EX_*` bits (CET compat, …) |
//! | anything else, or a payload of the wrong shape | | [`DebugPayload::Other`], the bytes as they are |
//! | any, with `AddressOfRawData == 0` and a non-zero `SizeOfData` | | [`DebugPayload::FileOnly`] — the payload is only in the file, not read |
//! | any, whose payload the reader could not read | | [`DebugPayload::NotRead`] — the refusal, typed and coded, for that entry alone |
//!
//! Consumer: VectRE (`rdex-requests-2026-09-18` item 6) matches a sidecar PDB
//! to an image by GUID and age rather than by file name, and prints the
//! "PDB File Name" line of a listing header; until hardening wave 5 task 7
//! the `RSDS` reader lived inside `PeSymbolizer`, private, and read nothing
//! else. `PeSymbolizer` now calls [`read_pe_debug_directory_from_memory`] —
//! one reader, so the two cannot disagree — and
//! `tests/pe_symbolizer_host_oracle.rs` compares every entry with the host's
//! `ImageDirectoryEntryToDataEx(IMAGE_DIRECTORY_ENTRY_DEBUG)` on the four
//! reference DLLs.
//!
//! # Ceilings, named, and the two levels a refusal is at
//!
//! Every number here came out of a file or a guest's memory. The directory
//! is a whole number of 28-byte entries or it is refused; at most
//! [`MAX_DEBUG_ENTRIES`] of them (a linker emits under ten); a payload is at
//! most [`MAX_DEBUG_PAYLOAD_SIZE`] bytes (an `RSDS` record is a path; a POGO
//! table is a few hundred bytes) and must lie inside the image. Each refusal
//! names the number and the entry.
//!
//! Since task R30.2 (VectRE request R30.2) a refusal is at one of two
//! levels:
//!
//! * **The directory** — headers that are not a PE's (`PE0236`), a size
//!   that is not whole entries (`PE0237`), more entries than the ceiling
//!   (`PE0238`), the directory's own range overflowing (`PE0239`) or past
//!   `SizeOfImage` (`PE0240`), and one entry's own 28 bytes above the top
//!   of the address space (`PE0242`) or unreadable (`PE0243`): the reader
//!   cannot say which entries there are, and the answer is the refusal,
//!   never a shorter list.
//! * **One payload** — `PE0239`..`PE0243` about the range one entry's
//!   `AddressOfRawData` and `SizeOfData` name ([`DebugRange::Payload`]):
//!   the entry is still reported, its header fields as they are, and its
//!   payload is [`DebugPayload::NotRead`] carrying that same
//!   [`PeDebugError`] and code. An intact `RSDS` beside an 80 KiB `FPO`
//!   table or an uncaptured `POGO` page is answered.
//!
//! A payload whose `AddressOfRawData` is zero and whose `SizeOfData` is not
//! — one the file holds at `PointerToRawData` but the loader does not map,
//! where old linkers put an `NB10` record — is [`DebugPayload::FileOnly`]:
//! neither door reads it. The memory door cannot (the bytes are not in the
//! address space), and the file door does not either, because a
//! [`PeImage`] keeps only the mapped image (task FUZZ-F1's sparse image of
//! the sections' raw data), not the file it was loaded from, so the bytes
//! are not there to read. An entry with `SizeOfData` zero is an empty
//! [`DebugPayload::Other`], as before.

use core::fmt;

use anyhow::Result;
use object::pe;
use remu64::memory::MemoryTrait;

use crate::diagnostics::{self, Refusal, Severity};
use crate::module_source::{HoleKind, MappedModule, ModuleSource, RvaBytes, read_rva};
use crate::pe_image::PeImage;

/// `sizeof(IMAGE_DEBUG_DIRECTORY)`.
const DEBUG_DIRECTORY_ENTRY_SIZE: usize = 28;

/// The most `IMAGE_DEBUG_DIRECTORY` entries a reader will read, and the
/// largest payload it will allocate for. Both live in the ceilings registry
/// since wave 6 (D7); re-exported here because this is the path callers
/// found them at.
pub use crate::limits::{MAX_DEBUG_ENTRIES, MAX_DEBUG_PAYLOAD_SIZE};

/// `IMAGE_DEBUG_TYPE_CODEVIEW`.
pub const IMAGE_DEBUG_TYPE_CODEVIEW: u32 = 2;
/// `IMAGE_DEBUG_TYPE_VC_FEATURE`.
pub const IMAGE_DEBUG_TYPE_VC_FEATURE: u32 = 12;
/// `IMAGE_DEBUG_TYPE_POGO`.
pub const IMAGE_DEBUG_TYPE_POGO: u32 = 13;
/// `IMAGE_DEBUG_TYPE_REPRO`.
pub const IMAGE_DEBUG_TYPE_REPRO: u32 = 16;
/// `IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS`.
pub const IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS: u32 = 20;

/// The `RSDS` debug-directory record identifying the PDB that matches an
/// image.
///
/// The three fields together are the symbol-server lookup key: a PDB is
/// accepted for an image only if the GUID *and* the age both match, which is
/// what stops a rebuild's symbols being applied to an older binary.
///
/// Read by [`read_pe_debug_directory`] and its memory sibling as
/// [`DebugPayload::CodeView`]; reported by `PeSymbolizer::get_pdb_info`
/// from the same reader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PdbInfo {
    /// The build's signature GUID, in the byte order the debug directory
    /// stores it — not the mixed-endian text form a symbol-server path uses.
    pub guid: [u8; 16],
    /// The rebuild counter. Bumped on every incremental link, so it
    /// distinguishes two PDBs that share a GUID.
    pub age: u32,
    /// The PDB path as the linker recorded it, which is a path on the *build*
    /// machine and usually does not exist locally.
    pub filename: String,
}

impl PdbInfo {
    /// Whether a PDB header belongs to this PE, independent of its path.
    /// Supply the GUID in RSDS (little-endian) byte order. The PDB
    /// information-stream age may advance after linking, but cannot predate
    /// the image. If the DBI stream records the linker's age, it must match
    /// exactly. Use `None` for an absent age, not for a DBI parse failure.
    pub fn matches_pdb_identity(
        &self,
        guid: [u8; 16],
        information_age: u32,
        linker_age: Option<u32>,
    ) -> bool {
        guid == self.guid
            && information_age >= self.age
            && linker_age.is_none_or(|age| age == self.age)
    }
}

/// What one debug directory entry's payload decodes to, by its `Type`.
///
/// `#[non_exhaustive]`, so a `match` in a consumer carries a wildcard arm;
/// task R30.2 added [`NotRead`](Self::NotRead) and
/// [`FileOnly`](Self::FileOnly) that way, without a break.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DebugPayload {
    /// `IMAGE_DEBUG_TYPE_CODEVIEW` with an `RSDS` signature: the PDB key.
    CodeView(PdbInfo),
    /// `IMAGE_DEBUG_TYPE_POGO`: `(rva, size, name)` for every range the
    /// linker's profile-guided layout recorded, in payload order. The
    /// leading signature (`LTCG`, `PGI`, `PGU`, …) is not kept.
    Pogo(Vec<(u32, u32, String)>),
    /// `IMAGE_DEBUG_TYPE_REPRO`: the reproducible-build hash — the bytes the
    /// payload's leading `u32` length names.
    Repro(Vec<u8>),
    /// `IMAGE_DEBUG_TYPE_VC_FEATURE`: the five counts as `link /verbose`
    /// prints them — `Pre-VC++ 11.00`, `C/C++`, `/GS`, `/sdl`, `guardN`.
    VcFeature([u32; 5]),
    /// `IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS`: the
    /// `IMAGE_DLLCHARACTERISTICS_EX_*` bits.
    ExDllCharacteristics(u32),
    /// Any other type, or a payload of one of the types above whose shape is
    /// not what that type promises (a CodeView record that is not `RSDS`, a
    /// `VC_FEATURE` that is not twenty bytes): the raw bytes, at most
    /// [`MAX_DEBUG_PAYLOAD_SIZE`] of them. Empty when the entry declares no
    /// payload (`SizeOfData == 0`).
    Other(Vec<u8>),
    /// The payload the entry names could not be read (task R30.2): above
    /// [`MAX_DEBUG_PAYLOAD_SIZE`] (`PE0241`), overflowing (`PE0239`), past
    /// `SizeOfImage` (`PE0240`), above the top of the address space
    /// (`PE0242`) or on pages the memory does not hold (`PE0243`). The other
    /// entries are read as if this one were not there.
    NotRead {
        /// The entry's `SizeOfData`, as declared.
        size: u32,
        /// Why, with its [`DebugRange::Payload`] and its code: the refusal
        /// the whole directory was refused with before R30.2.
        refusal: PeDebugError,
    },
    /// `AddressOfRawData == 0` with a non-zero `SizeOfData` (task R30.2):
    /// the payload is only in the file, at `PointerToRawData`, and the
    /// loader does not map it; old linkers put `NB10`/CodeView records
    /// there. Not read by either door: guest memory does not hold these
    /// bytes, and a [`PeImage`] keeps the mapped image, not the file.
    FileOnly {
        /// The entry's `SizeOfData`.
        size: u32,
        /// The entry's `PointerToRawData`: where the payload is in the file.
        file_offset: u32,
    },
}

/// One `IMAGE_DEBUG_DIRECTORY` entry, with its payload decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DebugEntry {
    /// `Type`: one of the `IMAGE_DEBUG_TYPE_*` values.
    pub kind: u32,
    /// `AddressOfRawData`: where the payload is in the mapped image, or zero
    /// when the payload is only in the file.
    pub rva: u32,
    /// `PointerToRawData`: where the payload is in the file.
    pub file_offset: u32,
    /// `SizeOfData`: the payload's length in bytes.
    pub size: u32,
    /// `TimeDateStamp`, as the linker wrote it — on a reproducible build a
    /// hash rather than a time.
    pub time_date_stamp: u32,
    /// The payload, decoded by `kind`.
    pub payload: DebugPayload,
}

/// Which bytes of a debug directory a [`PeDebugError`] is about.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DebugRange {
    /// The directory: the array of 28-byte entries the data directory names.
    Directory,
    /// One entry's 28 bytes.
    Entry {
        /// The entry's index in the directory.
        index: u32,
    },
    /// The payload one entry's `AddressOfRawData` and `SizeOfData` name.
    Payload {
        /// The entry's index in the directory.
        index: u32,
        /// The entry's `Type`.
        kind: u32,
    },
}

impl fmt::Display for DebugRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DebugRange::Directory => f.write_str("the debug directory"),
            DebugRange::Entry { index } => write!(f, "debug directory entry {index}"),
            DebugRange::Payload { index, kind } => write!(
                f,
                "the payload of debug directory entry {index} (type {kind})"
            ),
        }
    }
}

/// Why a debug directory, or one entry's payload, was refused — one variant
/// per refusal the two readers make, each with its own diagnostics code
/// ([`PeDebugError::code`], `PE0236`..`PE0243`; task FACTS20, VectRE request
/// R30). A refusal of the directory is the whole answer, never a shorter
/// list; a refusal of one payload ([`DebugRange::Payload`]) is that entry's
/// [`DebugPayload::NotRead`] since task R30.2 (the module doc says which is
/// which).
///
/// `Display` is the sentence the `anyhow` door printed before, substring for
/// substring (the conversion route of [`crate::diagnostics`]): the `anyhow`
/// doors are now `typed(..).map_err(anyhow::Error::from)`, and
/// `error.downcast_ref::<PeDebugError>()` gives the type back.
///
/// `image` is how the reader names what it read: `this image` for a
/// [`PeImage`], `the module mapped at 0x…` for guest memory.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeDebugError {
    /// `PE0236`: the headers of a module in guest memory could not be read as
    /// a PE's, or its debug directory slot could not be read —
    /// [`crate::pe_image::mapped_headers`]'s sentence.
    Headers {
        /// The module's base.
        base: u64,
        /// The sentence.
        reason: String,
    },
    /// `PE0237`: the directory's size is not a whole number of 28-byte
    /// entries.
    NotWholeEntries {
        /// Which image.
        image: String,
        /// The directory's RVA.
        rva: u32,
        /// Its declared size.
        size: u32,
    },
    /// `PE0238`: the directory declares more entries than
    /// [`MAX_DEBUG_ENTRIES`].
    TooManyEntries {
        /// Which image.
        image: String,
        /// The directory's RVA.
        rva: u32,
        /// The entries it declares.
        count: u32,
        /// [`MAX_DEBUG_ENTRIES`].
        cap: usize,
    },
    /// `PE0239`: `rva + size` of the directory or of a payload overflows a
    /// 32-bit RVA.
    OverflowsRva {
        /// Which image.
        image: String,
        /// The directory or the payload.
        range: DebugRange,
        /// Its RVA.
        rva: u32,
        /// Its size.
        size: u32,
    },
    /// `PE0240`: the directory or a payload ends past `SizeOfImage`.
    OutsideImage {
        /// Which image.
        image: String,
        /// The directory or the payload.
        range: DebugRange,
        /// Its RVA.
        rva: u32,
        /// Its size.
        size: u32,
        /// `SizeOfImage`.
        size_of_image: u32,
    },
    /// `PE0241`: a payload larger than [`MAX_DEBUG_PAYLOAD_SIZE`], refused
    /// before anything is allocated for it.
    PayloadAboveCeiling {
        /// Which image.
        image: String,
        /// The entry's index.
        index: u32,
        /// The entry's `Type`.
        kind: u32,
        /// The payload's RVA.
        rva: u32,
        /// The payload's declared size.
        size: u32,
        /// [`MAX_DEBUG_PAYLOAD_SIZE`].
        cap: u32,
    },
    /// `PE0242`: `base + rva` overflows a 64-bit address — a module mapped
    /// so close to the top of the address space that the range is above it.
    RvaAboveBase {
        /// Which image.
        image: String,
        /// The entry or the payload being read.
        range: DebugRange,
        /// The module's base.
        base: u64,
        /// The RVA.
        rva: u32,
    },
    /// `PE0243`: the bytes could not be read — pages a dump did not capture.
    Unreadable {
        /// Which image.
        image: String,
        /// The entry or the payload being read.
        range: DebugRange,
        /// Its RVA.
        rva: u32,
        /// The bytes asked for.
        size: u32,
        /// The memory's own sentence.
        reason: String,
    },
}

impl PeDebugError {
    /// The diagnostics code, one per variant: `PE0236`..`PE0243`.
    pub fn code(&self) -> &'static str {
        match self {
            PeDebugError::Headers { .. } => diagnostics::DEBUG_DIRECTORY_HEADERS_UNREADABLE,
            PeDebugError::NotWholeEntries { .. } => diagnostics::DEBUG_DIRECTORY_NOT_WHOLE_ENTRIES,
            PeDebugError::TooManyEntries { .. } => diagnostics::DEBUG_DIRECTORY_TOO_MANY_ENTRIES,
            PeDebugError::OverflowsRva { .. } => diagnostics::DEBUG_RANGE_OVERFLOWS_RVA,
            PeDebugError::OutsideImage { .. } => diagnostics::DEBUG_RANGE_PAST_IMAGE,
            PeDebugError::PayloadAboveCeiling { .. } => diagnostics::DEBUG_PAYLOAD_ABOVE_CEILING,
            PeDebugError::RvaAboveBase { .. } => diagnostics::DEBUG_RVA_ABOVE_BASE,
            PeDebugError::Unreadable { .. } => diagnostics::DEBUG_DIRECTORY_UNREADABLE,
        }
    }

    /// The refusal as a [`Refusal`]: `Refused`, subject `debug directory`,
    /// this sentence and [`code`](Self::code).
    pub fn to_refusal(&self) -> Refusal {
        Refusal::new(
            Severity::Refused,
            "debug directory",
            self.to_string(),
            self.code(),
        )
    }
}

impl fmt::Display for PeDebugError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PeDebugError::Headers { reason, .. } => f.write_str(reason),
            PeDebugError::NotWholeEntries { image, rva, size } => write!(
                f,
                "the debug directory of {image} at RVA {rva:#x} declares size {size:#x}, which is not a multiple of the 28-byte IMAGE_DEBUG_DIRECTORY"
            ),
            PeDebugError::TooManyEntries {
                image,
                rva,
                count,
                cap,
            } => write!(
                f,
                "the debug directory of {image} at RVA {rva:#x} declares {count} entries, above the {cap} this reader will read (pe_debug::MAX_DEBUG_ENTRIES)"
            ),
            PeDebugError::OverflowsRva {
                image,
                range,
                rva,
                size,
            } => write!(
                f,
                "{range} of {image} declares RVA {rva:#x} and size {size:#x}, which overflow a 32-bit RVA"
            ),
            PeDebugError::OutsideImage {
                image,
                range,
                rva,
                size,
                size_of_image,
            } => write!(
                f,
                "{range} of {image} declares RVA {rva:#x} and size {size:#x}, ending at RVA {:#x} past the image's SizeOfImage {size_of_image:#x}",
                u64::from(*rva) + u64::from(*size)
            ),
            PeDebugError::PayloadAboveCeiling {
                image,
                index,
                kind,
                rva,
                size,
                cap,
            } => write!(
                f,
                "debug directory entry {index} of {image} (type {kind}) declares a payload of {size:#x} bytes at RVA {rva:#x}, above the {cap:#x} this reader will allocate for (pe_debug::MAX_DEBUG_PAYLOAD_SIZE)"
            ),
            PeDebugError::RvaAboveBase {
                image,
                range,
                base,
                rva,
            } => write!(
                f,
                "reading {range} of {image}: RVA {rva:#x} does not fit above the base {base:#x}"
            ),
            PeDebugError::Unreadable {
                image,
                range,
                rva,
                size,
                reason,
            } => write!(
                f,
                "reading {range} of {image}: {size} bytes at RVA {rva:#x}: {reason}"
            ),
        }
    }
}

impl std::error::Error for PeDebugError {}

/// The debug directory of `image`, every entry with its payload decoded.
///
/// An image with no debug directory is an empty `Vec`. A directory that is
/// present but not a whole number of entries, declares more than
/// [`MAX_DEBUG_ENTRIES`] or runs past the image is an error naming the
/// number — never a shorter list. A payload larger than
/// [`MAX_DEBUG_PAYLOAD_SIZE`] or outside the image is that entry's
/// [`DebugPayload::NotRead`], beside every other entry. An image read back
/// out of a memory that did not hold some of its pages
/// ([`PeImage::from_mapped_memory`]) answers as the memory door does over
/// those pages: an entry's bytes it does not hold refuse the directory
/// (`PE0243`), a payload's are that entry's `NotRead` — never the zeros the
/// image stores there (task ARCH-AUDIT-3a, defect D3). The error downcasts
/// to [`PeDebugError`]; [`read_pe_debug_directory_typed`] answers it typed.
pub fn read_pe_debug_directory(image: &PeImage) -> Result<Vec<DebugEntry>> {
    read_pe_debug_directory_typed(image).map_err(anyhow::Error::from)
}

/// [`read_pe_debug_directory`] with its refusal typed.
pub fn read_pe_debug_directory_typed(
    image: &PeImage,
) -> std::result::Result<Vec<DebugEntry>, PeDebugError> {
    debug_directory_of(image)
}

/// The debug directory of the module **mapped in guest memory** at `base` —
/// [`read_pe_debug_directory`] for a module in a dump or in an engine.
///
/// The headers are [`crate::pe_image::mapped_headers`]'s, so headers that
/// are not a PE's, or that the memory does not hold, are that walk's error;
/// a module declaring no debug directory is an empty `Vec`; and every
/// payload is bounded to the image's `SizeOfImage` and to
/// [`MAX_DEBUG_PAYLOAD_SIZE`] before it is allocated. A payload the memory
/// does not hold — pages a dump did not capture — is that entry's
/// [`DebugPayload::NotRead`]; an entry's own 28 bytes the memory does not
/// hold refuse the directory. The error downcasts to [`PeDebugError`];
/// [`read_pe_debug_directory_from_memory_typed`] answers it typed.
pub fn read_pe_debug_directory_from_memory(
    memory: &dyn MemoryTrait,
    base: u64,
) -> Result<Vec<DebugEntry>> {
    read_pe_debug_directory_from_memory_typed(memory, base).map_err(anyhow::Error::from)
}

/// [`read_pe_debug_directory_from_memory`] with its refusal typed.
pub fn read_pe_debug_directory_from_memory_typed(
    memory: &dyn MemoryTrait,
    base: u64,
) -> std::result::Result<Vec<DebugEntry>, PeDebugError> {
    let module = MappedModule::new(memory, base).map_err(|error| PeDebugError::Headers {
        base,
        reason: format!("{error:#}"),
    })?;
    debug_directory_of(&module)
}

/// The one body both doors are (task ARCH-AUDIT-3a): the slot by the module
/// source's rule, then the walk. A slot the memory cannot read is the
/// `PE0236` header refusal it always was.
fn debug_directory_of<S: ModuleSource + ?Sized>(
    source: &S,
) -> std::result::Result<Vec<DebugEntry>, PeDebugError> {
    let Some((directory_rva, directory_size)) = source
        .directory(pe::IMAGE_DIRECTORY_ENTRY_DEBUG)
        .map_err(|error| PeDebugError::Headers {
        base: source.base(),
        reason: format!("{error:#}"),
    })?
    else {
        return Ok(Vec::new());
    };
    read_directory(
        source,
        directory_rva,
        directory_size,
        source.size_of_image(),
    )
}

/// One read of the walk, through the module source's one read rule
/// ([`read_rva`]), its hole named as the refusal of `range`. Bytes the
/// rule reads as zeros with a taint (`Unmapped`, `Truncated`: a file's)
/// are read as the zeros this reader always read them as: it has no
/// channel for the taint, and the image's own `PE0016` names it.
fn read_range<S: RvaBytes + ?Sized>(
    source: &S,
    range: DebugRange,
    rva: u32,
    into: &mut [u8],
) -> std::result::Result<(), PeDebugError> {
    let Err(hole) = read_rva(source, rva, into) else {
        return Ok(());
    };
    let image = source.who().into_owned();
    Err(match hole.kind {
        HoleKind::AboveBase => PeDebugError::RvaAboveBase {
            image,
            range,
            base: source.base(),
            rva,
        },
        HoleKind::Absent | HoleKind::End | HoleKind::Unmapped => PeDebugError::Unreadable {
            image,
            range,
            rva,
            size: u32::try_from(into.len()).unwrap_or(u32::MAX),
            // The memory body's sentence, kept: the address it read at, then
            // the memory's own reason.
            reason: match source.address_of(rva) {
                Some(address) => {
                    format!(
                        "the memory does not hold them at {address:#x}: {}",
                        hole.reason
                    )
                }
                None => hole.reason,
            },
        },
    })
}

/// The walk, over any module source. `size_of_image` bounds every range
/// before it is read; the source names the image in every refusal. A
/// refusal of the directory or of an entry's own bytes is the `Err`; a
/// refusal of one payload is that entry's [`DebugPayload::NotRead`] (see
/// the module doc). One pass over at most [`MAX_DEBUG_ENTRIES`] entries.
fn read_directory<S: RvaBytes + ?Sized>(
    source: &S,
    directory_rva: u32,
    directory_size: u32,
    size_of_image: u32,
) -> std::result::Result<Vec<DebugEntry>, PeDebugError> {
    let who = source.who();
    let who = who.as_ref();
    let entry_size = u32::try_from(DEBUG_DIRECTORY_ENTRY_SIZE).expect("28 fits");
    if !directory_size.is_multiple_of(entry_size) {
        return Err(PeDebugError::NotWholeEntries {
            image: who.to_string(),
            rva: directory_rva,
            size: directory_size,
        });
    }
    let count = directory_size / entry_size;
    if count as usize > MAX_DEBUG_ENTRIES {
        return Err(PeDebugError::TooManyEntries {
            image: who.to_string(),
            rva: directory_rva,
            count,
            cap: MAX_DEBUG_ENTRIES,
        });
    }
    check_inside(
        who,
        DebugRange::Directory,
        directory_rva,
        directory_size,
        size_of_image,
    )?;

    let mut entries = Vec::with_capacity(count as usize);
    for index in 0..count {
        // Inside the directory, which `check_inside` bounded below 2^32.
        let entry_rva = index
            .checked_mul(entry_size)
            .and_then(|offset| directory_rva.checked_add(offset))
            .ok_or_else(|| PeDebugError::OverflowsRva {
                image: who.to_string(),
                range: DebugRange::Directory,
                rva: directory_rva,
                size: directory_size,
            })?;
        let mut raw = [0u8; DEBUG_DIRECTORY_ENTRY_SIZE];
        read_range(source, DebugRange::Entry { index }, entry_rva, &mut raw)?;
        let field =
            |at: usize| u32::from_le_bytes([raw[at], raw[at + 1], raw[at + 2], raw[at + 3]]);
        let time_date_stamp = field(4);
        let kind = field(12);
        let size = field(16);
        let rva = field(20);
        let file_offset = field(24);

        let payload = if size == 0 {
            DebugPayload::Other(Vec::new())
        } else if rva == 0 {
            DebugPayload::FileOnly { size, file_offset }
        } else {
            let at = PayloadAt {
                index,
                kind,
                rva,
                size,
            };
            match read_payload(source, who, at, size_of_image) {
                Ok(bytes) => decode_payload(kind, bytes),
                Err(refusal) => DebugPayload::NotRead { size, refusal },
            }
        };
        entries.push(DebugEntry {
            kind,
            rva,
            file_offset,
            size,
            time_date_stamp,
            payload,
        });
    }
    Ok(entries)
}

/// Which payload [`read_payload`] reads: entry `index`'s, of type `kind`,
/// `size` bytes at `rva`, both non-zero.
#[derive(Clone, Copy)]
struct PayloadAt {
    index: u32,
    kind: u32,
    rva: u32,
    size: u32,
}

/// The bytes of one entry's payload, or the refusal of that payload alone:
/// the ceiling first, so nothing is allocated for a size above it, then the
/// image, then the read.
fn read_payload<S: RvaBytes + ?Sized>(
    source: &S,
    who: &str,
    at: PayloadAt,
    size_of_image: u32,
) -> std::result::Result<Vec<u8>, PeDebugError> {
    let PayloadAt {
        index,
        kind,
        rva,
        size,
    } = at;
    if size > MAX_DEBUG_PAYLOAD_SIZE {
        return Err(PeDebugError::PayloadAboveCeiling {
            image: who.to_string(),
            index,
            kind,
            rva,
            size,
            cap: MAX_DEBUG_PAYLOAD_SIZE,
        });
    }
    let range = DebugRange::Payload { index, kind };
    check_inside(who, range, rva, size, size_of_image)?;
    let mut bytes = vec![0u8; size as usize];
    read_range(source, range, rva, &mut bytes)?;
    Ok(bytes)
}

/// `rva + size` must not overflow and must end inside `size_of_image`.
fn check_inside(
    who: &str,
    range: DebugRange,
    rva: u32,
    size: u32,
    size_of_image: u32,
) -> std::result::Result<(), PeDebugError> {
    let end = rva
        .checked_add(size)
        .ok_or_else(|| PeDebugError::OverflowsRva {
            image: who.to_string(),
            range,
            rva,
            size,
        })?;
    if end > size_of_image {
        return Err(PeDebugError::OutsideImage {
            image: who.to_string(),
            range,
            rva,
            size,
            size_of_image,
        });
    }
    Ok(())
}

/// A payload, by the entry's type. A payload that is not the shape its type
/// promises is returned raw rather than refused: the entry is real and its
/// bytes are what they are, and a consumer that wants the PDB key does not
/// care that some other entry is odd.
fn decode_payload(kind: u32, bytes: Vec<u8>) -> DebugPayload {
    let u32_at = |at: usize| -> Option<u32> {
        let slice = bytes.get(at..at.checked_add(4)?)?;
        Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
    };
    match kind {
        IMAGE_DEBUG_TYPE_CODEVIEW if bytes.len() >= 24 && &bytes[..4] == b"RSDS" => {
            let mut guid = [0u8; 16];
            guid.copy_from_slice(&bytes[4..20]);
            let age = u32_at(20).expect("24 bytes hold offset 20");
            let path = &bytes[24..];
            let path = &path[..path.iter().position(|&b| b == 0).unwrap_or(path.len())];
            DebugPayload::CodeView(PdbInfo {
                guid,
                age,
                filename: String::from_utf8_lossy(path).into_owned(),
            })
        }
        IMAGE_DEBUG_TYPE_VC_FEATURE if bytes.len() == 20 => {
            let mut counts = [0u32; 5];
            for (index, count) in counts.iter_mut().enumerate() {
                *count = u32_at(index * 4).expect("20 bytes hold five u32s");
            }
            DebugPayload::VcFeature(counts)
        }
        IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS if bytes.len() == 4 => {
            DebugPayload::ExDllCharacteristics(u32_at(0).expect("four bytes"))
        }
        IMAGE_DEBUG_TYPE_REPRO => match u32_at(0) {
            Some(length) if bytes.len() >= 4 && bytes.len() - 4 == length as usize => {
                DebugPayload::Repro(bytes[4..].to_vec())
            }
            _ => DebugPayload::Other(bytes),
        },
        IMAGE_DEBUG_TYPE_POGO => match decode_pogo(&bytes) {
            Some(ranges) => DebugPayload::Pogo(ranges),
            None => DebugPayload::Other(bytes),
        },
        _ => DebugPayload::Other(bytes),
    }
}

/// A POGO payload: a `u32` signature, then `(rva: u32, size: u32, name:
/// NUL-terminated, padded to four)` until the bytes run out. `None` when an
/// entry is cut short — the table is then not one this reader can vouch for
/// and the caller keeps the bytes raw.
fn decode_pogo(bytes: &[u8]) -> Option<Vec<(u32, u32, String)>> {
    if bytes.len() < 4 {
        return None;
    }
    let mut ranges = Vec::new();
    let mut at = 4usize;
    while at < bytes.len() {
        let header = bytes.get(at..at.checked_add(8)?)?;
        let rva = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
        let size = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
        let name_start = at + 8;
        let name_end = name_start + bytes.get(name_start..)?.iter().position(|&b| b == 0)?;
        let name = String::from_utf8_lossy(&bytes[name_start..name_end]).into_owned();
        ranges.push((rva, size, name));
        at = name_end.checked_add(1)?.next_multiple_of(4);
    }
    Some(ranges)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rsds(guid: [u8; 16], age: u32, path: &str) -> Vec<u8> {
        let mut bytes = b"RSDS".to_vec();
        bytes.extend_from_slice(&guid);
        bytes.extend_from_slice(&age.to_le_bytes());
        bytes.extend_from_slice(path.as_bytes());
        bytes.push(0);
        bytes
    }

    #[test]
    fn an_rsds_record_decodes_to_its_guid_age_and_path() {
        let guid = [7u8; 16];
        let payload = decode_payload(IMAGE_DEBUG_TYPE_CODEVIEW, rsds(guid, 3, "D:\\a\\b.pdb"));
        assert_eq!(
            payload,
            DebugPayload::CodeView(PdbInfo {
                guid,
                age: 3,
                filename: "D:\\a\\b.pdb".into()
            })
        );
    }

    /// The age sits at offset 20, after the 16-byte GUID; the path from 24.
    #[test]
    fn the_age_is_the_fourth_word_not_the_first_of_the_guid() {
        let mut guid = [0u8; 16];
        guid[0..4].copy_from_slice(&0x1111_1111u32.to_le_bytes());
        let DebugPayload::CodeView(info) =
            decode_payload(IMAGE_DEBUG_TYPE_CODEVIEW, rsds(guid, 0x2222_2222, "x.pdb"))
        else {
            panic!("RSDS")
        };
        assert_eq!(info.age, 0x2222_2222);
        assert_eq!(info.guid, guid);
    }

    #[test]
    fn a_codeview_record_that_is_not_rsds_stays_raw() {
        let nb10 = b"NB10\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0".to_vec();
        assert_eq!(
            decode_payload(IMAGE_DEBUG_TYPE_CODEVIEW, nb10.clone()),
            DebugPayload::Other(nb10)
        );
        let short = b"RSDS\0\0".to_vec();
        assert_eq!(
            decode_payload(IMAGE_DEBUG_TYPE_CODEVIEW, short.clone()),
            DebugPayload::Other(short)
        );
    }

    #[test]
    fn a_pogo_table_decodes_range_by_range_with_names_padded_to_four() {
        let mut bytes = 0x4C54_4347u32.to_le_bytes().to_vec(); // "LTCG"
        bytes.extend_from_slice(&0x1000u32.to_le_bytes());
        bytes.extend_from_slice(&0x20u32.to_le_bytes());
        bytes.extend_from_slice(b".text$mn\0\0\0\0"); // 8 + 1 NUL, padded to 12
        bytes.extend_from_slice(&0x2000u32.to_le_bytes());
        bytes.extend_from_slice(&0x8u32.to_le_bytes());
        bytes.extend_from_slice(b".rdata\0\0"); // 6 + NUL, padded to 8
        assert_eq!(
            decode_payload(IMAGE_DEBUG_TYPE_POGO, bytes),
            DebugPayload::Pogo(vec![
                (0x1000, 0x20, ".text$mn".into()),
                (0x2000, 0x8, ".rdata".into())
            ])
        );
    }

    #[test]
    fn a_pogo_table_cut_inside_an_entry_stays_raw() {
        let mut bytes = 0x4C54_4347u32.to_le_bytes().to_vec();
        bytes.extend_from_slice(&0x1000u32.to_le_bytes());
        bytes.extend_from_slice(&0x20u32.to_le_bytes());
        bytes.extend_from_slice(b".text"); // no NUL
        assert_eq!(
            decode_payload(IMAGE_DEBUG_TYPE_POGO, bytes.clone()),
            DebugPayload::Other(bytes)
        );
    }

    #[test]
    fn the_small_fixed_payloads_decode_only_at_their_exact_size() {
        let mut vc = Vec::new();
        for value in [1u32, 2, 3, 4, 5] {
            vc.extend_from_slice(&value.to_le_bytes());
        }
        assert_eq!(
            decode_payload(IMAGE_DEBUG_TYPE_VC_FEATURE, vc.clone()),
            DebugPayload::VcFeature([1, 2, 3, 4, 5])
        );
        vc.push(0);
        assert_eq!(
            decode_payload(IMAGE_DEBUG_TYPE_VC_FEATURE, vc.clone()),
            DebugPayload::Other(vc)
        );
        assert_eq!(
            decode_payload(IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS, vec![0x81, 0, 0, 0]),
            DebugPayload::ExDllCharacteristics(0x81)
        );
        let mut repro = 3u32.to_le_bytes().to_vec();
        repro.extend_from_slice(&[9, 8, 7]);
        assert_eq!(
            decode_payload(IMAGE_DEBUG_TYPE_REPRO, repro),
            DebugPayload::Repro(vec![9, 8, 7])
        );
        let mut repro = 4u32.to_le_bytes().to_vec();
        repro.extend_from_slice(&[9, 8, 7]);
        assert_eq!(
            decode_payload(IMAGE_DEBUG_TYPE_REPRO, repro.clone()),
            DebugPayload::Other(repro)
        );
        assert_eq!(
            decode_payload(99, vec![1, 2]),
            DebugPayload::Other(vec![1, 2])
        );
    }
}
