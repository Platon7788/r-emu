//! Mapping a PE file from disk the way the Windows loader maps it: sections at
//! their virtual addresses, `.bss` zero-filled, base relocations applied.
//!
//! This is the file half of Phase 2. `rdex` could already run a function out of
//! a minidump, where something else — the real loader — had already done all of
//! this and the dump merely recorded the result. Nothing in the workspace could
//! take a `.exe` off disk and produce the same address space, and
//! [`PeImage`] is that step.
//!
//! # What it produces
//!
//! The image exactly as it would appear in a process — `SizeOfImage` bytes of
//! address space, held as a [`SparseImage`] that stores only the bytes present
//! (the headers, each section's raw data, what a relocation wrote into zero
//! fill) and reads everything else as zero — plus the section table reduced
//! to `(rva, size, permission)`. [`PeImage::map_into`] then hands that to any
//! [`MemoryTrait`], one mapping per section with that section's rights.
//!
//! Until task FUZZ-F1 the image was one flat buffer of `SizeOfImage` bytes: a
//! number the file declares, up to [`MAX_IMAGE_SIZE`], so a file of 1.5 KB
//! cost 1 GiB of commit charge (`benches/image_memory.recorded`). What an
//! image costs now follows the bytes the loader copies.
//!
//! Building the image first, and relocating *in it*, is deliberate. It
//! makes "the same image at two different bases" an image comparison
//! (`SparseImage`'s `==` is over the address space), which is
//! how `tests/pe_image_test.rs` checks that a rebase moves every relocated site
//! by exactly the delta and touches nothing else — a check that needs no
//! oracle, no host and no emulator.
//!
//! # Why `object` and not the reader this workspace already has
//!
//! `remu64-coverage/src/pe.rs` is a hand-rolled PE reader that already resolves
//! sections, the image base and all sixteen data directories at both widths.
//! It is not reused here, and the reason is written in its own module docs:
//! *"Everything here is deliberately lenient: a section table that runs off the
//! end of the file stops early rather than erroring, and an RVA that resolves
//! outside any section's raw data yields `None`."* That is the right contract
//! for sweeping a corpus of trusted system binaries, where a byte range nobody
//! can resolve contributes nothing to a percentage and must not abort the run.
//!
//! It is the wrong contract for a loader. A loader is handed files by an
//! analyst, which means it is handed *hostile* files, and every one of those
//! lenient answers becomes a silent one here: a section table that stops early
//! is an image with pieces missing, and an RVA that resolves nowhere is a
//! relocation applied to the wrong bytes. Making that parser strict would fork
//! it into two contracts inside one function — and `remu64-coverage` is a
//! `publish = false` crate, so `rdex` cannot depend on it in any case.
//!
//! So there are two PE parsers in this workspace on purpose, with opposite
//! requirements, and this comment is the record of that decision. `object` is
//! the third-party one because it is bounds-checked throughout, fuzzed, and
//! costs exactly one crate: `--no-default-features` with `read_core`, `pe` and
//! `std` resolves to `object -> memchr 2.8.3`, and `memchr 2.8.3` was already
//! in the workspace lock before this module existed.
//!
//! What `object` does **not** do is decide anything. Every judgement below —
//! which relocation types are honoured, what a section's characteristics mean
//! in terms of page rights, what is refused outright — is this module's, and
//! that is where the bugs in a loader live.
//!
//! # The rule is the Windows loader's (binding — hardening wave 5, task 8)
//!
//! For every PE structure `rdex` reads, the rule is **the Windows loader's**
//! — `ntdll`'s `LdrRelocateImageWithBias`, `LdrProcessRelocationBlockLongLong`,
//! `LdrpGetProcedureAddress` / `LdrpNameToOrdinal`,
//! `RtlImageDirectoryEntryToData` — *measured on the host*
//! (`rdex/tests/loader_parity_oracle.rs`), not `object`'s and not the
//! PE/COFF specification's. `object` keeps the container: the DOS and NT
//! headers and the section table. Where its rule is stricter than the
//! loader's, `rdex` reads the structure itself and **names** the leniency
//! with a [`LoadNote`] (the catalogue is `pe_load_note.rs`; this image's are
//! [`PeImage::load_notes`], and, since wave 6 task 1, every one of them is
//! also a `Note` in [`PeImage::diagnostics`] beside what a lenient policy
//! dropped — `crate::diagnostics` is the model and the code table). `object`
//! is never forked. The finding behind
//! this: the consumer's first real input, a packed game DLL, loads on
//! Windows and was refused here twice — once by `object`'s
//! `SizeOfBlock & 3 == 0` on the relocation blocks
//! (`crate::pe_relocations` is the loader's walk now) and once by `object`'s
//! export tables resolved relative to the directory's slice
//! (`crate::pe_exports` reads them by RVA now).
//!
//! # Divergence from Windows, stated up front
//!
//! Nothing here loads dependent DLLs, runs `DllMain`, runs TLS callbacks,
//! builds a PEB, or binds imports; import binding is
//! `bind_pe_imports` in a later step, because the emulated Windows
//! environment does not exist at load time. A .NET image is refused rather
//! than mapped, because its entry point is not machine code. `IMAGE_SCN_MEM_SHARED`
//! is ignored: there is one process here, so a shared section and a private one
//! behave identically.

use core::fmt;
use std::num::NonZeroUsize;
use std::ops::Range;

use anyhow::{Context, Result, anyhow, bail};
use minidump::format::MemoryProtection;
use object::LittleEndian as LE;
use object::pe;
use object::read::ReadRef;
use object::read::pe::{ImageNtHeaders, ImageOptionalHeader};
use remu64::memory::{MaterializedRun, MemoryRegionMut, MemoryRegionRef, MemoryTrait, Stretch};
use remu64::{AccessKind, EmulatorError, Permission};

use crate::cancel::{self, Checkpoint, ReadOptions};
use crate::diagnostics::{self, Diagnostics, Refusal, Severity};
use crate::minidump_memory::protection_to_permission;
use crate::pe_load_note::LoadNote;
use crate::pe_relocations;
use crate::sparse_image::Bytes;
pub use crate::sparse_image::SparseImage;
use std::sync::Arc;

/// `IMAGE_FILE_MACHINE_AMD64`.
pub const MACHINE_AMD64: u16 = 0x8664;
/// `IMAGE_FILE_MACHINE_I386`.
pub const MACHINE_I386: u16 = 0x14c;

/// The sector the memory manager maps a section's raw data in: a
/// `SizeOfRawData` that is not a multiple of it is mapped to the end of its
/// last sector (measured, see `PeImage::load` and `PE1011`).
pub const RAW_DATA_SECTOR: u32 = 512;

/// The largest `SizeOfImage` this loader will allocate for. Lives in the
/// ceilings registry since wave 6 (D7); re-exported here because this is the
/// path callers found it at.
pub use crate::limits::MAX_IMAGE_SIZE;

/// One section as it was mapped.
///
/// `#[non_exhaustive]` since task FACADE2 (a declared break, `rdex::facts`
/// version 8): only the loader builds one, which is what makes its fields
/// agree with each other — `permission` is what
/// [`characteristics_to_permission`] derives from `characteristics`, and
/// `rva + mapped_size` fits the image, so [`end_rva`](Self::end_rva) cannot
/// overflow. A section built outside this crate could hold neither, and a
/// field added later (the file offset of the raw data, say) is not a break.
#[non_exhaustive]
#[derive(Clone, Debug)]
pub struct MappedSection {
    /// The 8-byte name with its NUL padding stripped. Long names (`/4`) are
    /// left as written: they index a COFF string table that a linked image
    /// does not carry.
    pub name: String,
    /// Where the section starts, relative to the image base.
    pub rva: u32,
    /// Bytes of address space the section owns, rounded up to
    /// `SectionAlignment`. This is the extent that gets mapped, and it is what
    /// `VirtualSize` grows into when a section is `.bss`.
    pub mapped_size: u32,
    /// `VirtualSize` as the file declares it, before rounding.
    pub virtual_size: u32,
    /// `SizeOfRawData` as the file declares it. The bytes copied out of the
    /// file are this rounded up to the [`RAW_DATA_SECTOR`] (and capped at
    /// [`mapped_size`](Self::mapped_size)), as the host's mapping holds
    /// them — when the two differ the load carries a
    /// [`LoadNote::SectionRawDataRoundedToSector`]. Everything from the
    /// copied bytes to `mapped_size` is the zero fill.
    pub raw_size: u32,
    /// `Characteristics`, unmodified.
    pub characteristics: u32,
    /// The rights [`characteristics_to_permission`] derived from them.
    pub permission: Permission,
}

impl MappedSection {
    /// One past the last RVA the section owns.
    pub fn end_rva(&self) -> u32 {
        self.rva + self.mapped_size
    }
}

// Defined in `pe_relocations`, whose walk decodes it, below this module (task
// ARCH-AUDIT-1).
pub use crate::pe_relocations::RelocationKind;

/// One relocation the loader walked, recorded so that a rebase can be checked
/// site by site.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelocationSite {
    /// Where the fixup was applied, relative to the image base — so it is
    /// stable across rebases, unlike the address it names.
    pub rva: u32,
    /// The width the fixup was applied at, which is what says whether four or
    /// eight bytes at [`rva`](Self::rva) changed.
    pub kind: RelocationKind,
}

// ===========================================================================
// Typed refusals and the load options (wave 6, task 1 — VectRE items 3, 4)
// ===========================================================================

/// Why a load was refused. One variant per refusal the loader makes;
/// `Display` is the sentence the `anyhow` door printed before this enum
/// existed, substring for substring, and `code()` is the registry code
/// (`crate::diagnostics`). Converts into `anyhow::Error` through
/// `std::error::Error`, so `PeImage::load` / `load_at` keep their signatures
/// and their callers can `downcast_ref::<PeLoadError>()`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeLoadError {
    /// `PE0007`: no usable DOS header, PE signature, optional-header magic
    /// or section table. `reason` is the whole sentence.
    NotPe {
        /// The sentence, as `object` and this loader state it.
        reason: String,
    },
    /// `PE0010`: a `Machine` this emulator cannot run.
    UnsupportedMachine {
        /// `IMAGE_FILE_HEADER.Machine`.
        machine: u16,
    },
    /// `PE0011`: `Machine` says one width, the optional header the other.
    MachineWidthMismatch {
        /// `IMAGE_FILE_HEADER.Machine`.
        machine: u16,
        /// Whether the optional header is PE32+.
        header_is_64_bit: bool,
    },
    /// `PE0006`: a .NET/CLI image — refused under every policy.
    ManagedImage {
        /// The COM descriptor directory's RVA.
        metadata_rva: u32,
    },
    /// `PE0005`: `SizeOfImage` is zero or above [`MAX_IMAGE_SIZE`].
    ImageTooLarge {
        /// `SizeOfImage` as declared.
        size_of_image: u64,
        /// [`MAX_IMAGE_SIZE`].
        cap: u64,
    },
    /// `PE0003`: a section's mapped extent leaves `SizeOfImage`. Never
    /// lenient: a section is address space, not a directory.
    SectionPastImage {
        /// The section's name, or `section N` for a nameless one.
        name: String,
        /// Its RVA.
        rva: u32,
        /// Its extent once rounded to `SectionAlignment`.
        size: u32,
        /// `SizeOfImage`.
        size_of_image: u64,
    },
    /// `PE0008`: the file ends inside a section's declared raw range.
    /// Refused under [`TruncatedFilePolicy::Refuse`]; under
    /// [`TruncatedFilePolicy::MapWhatIsThere`] a `Degraded` entry instead.
    TruncatedFile {
        /// The section's name, or `section N`.
        section: String,
        /// `PointerToRawData`.
        offset: u32,
        /// The declared raw bytes (`SizeOfRawData`, clipped to the section's
        /// mapped size).
        declared: u32,
        /// How many of them the file does not hold.
        missing: u64,
        /// The file's length.
        file_len: u64,
    },
    /// `PE0004`: two sections share address space, or one starts inside the
    /// headers.
    SectionsOverlap {
        /// The lower section, or `the headers`.
        first: String,
        /// `first`'s `(rva, end)`; `(0, SizeOfHeaders)` for the headers.
        first_range: (u32, u32),
        /// The section that starts inside it.
        second: String,
        /// `second`'s `(rva, end)`.
        second_range: (u32, u32),
    },
    /// `PE0002`: a data directory (other than the certificate table) ends
    /// past `SizeOfImage`. Refused under [`DirectoryPolicy::Strict`];
    /// dropped whole and named under [`DirectoryPolicy::Lenient`].
    DirectoryPastImage {
        /// The directory's index (`12` is the IAT).
        index: usize,
        /// Its RVA.
        rva: u32,
        /// Its size.
        size: u32,
        /// `SizeOfImage`.
        size_of_image: u64,
    },
    /// `PE0012`: a data directory with a size and no RVA.
    DirectoryZeroRva {
        /// The directory's index.
        index: usize,
        /// Its size.
        size: u32,
    },
    /// `PE0009`: a base other than the preferred one was asked for and the
    /// image cannot move — no relocation directory, or `RELOCS_STRIPPED`.
    NotRelocatable {
        /// The base the image asked for.
        preferred_base: u64,
        /// The base the caller asked for.
        requested_base: u64,
        /// Which of the two reasons.
        reason: &'static str,
    },
    /// `PE0001`: a base relocation block or entry `ntdll` would refuse or
    /// fault on, found while rebasing. Never raised at the preferred base,
    /// where the table is not read (`PE1003`).
    MalformedRelocations {
        /// Which block of the chain, from zero; the blocks after it were not
        /// read.
        block_index: u32,
        /// The walker's sentence.
        reason: String,
    },
    /// `PE0013`: the header lies about its own geometry — `SizeOfHeaders`
    /// past the image or the file, a `FileAlignment` no loader can scatter
    /// by, a section or raw pointer off its alignment, a raw offset that
    /// overflows, an `ImageBase` field outside the headers. Corruption, each
    /// case with its old sentence.
    HeaderGeometry {
        /// The sentence.
        reason: String,
    },
    /// `PE0015`: `SectionAlignment` is below the emulator's page, or not a
    /// power of two. **A limitation of this loader, not corruption**: Windows
    /// maps such an image raw, with one protection for the whole thing, and
    /// this loader gives each section its own page rights (fix round 1, M3).
    SectionAlignmentBelowPage {
        /// `SectionAlignment` as declared.
        alignment: u32,
    },
}

impl PeLoadError {
    /// The registry code, `PE0001`-style.
    pub fn code(&self) -> &'static str {
        use crate::diagnostics as codes;
        match self {
            PeLoadError::NotPe { .. } => codes::NOT_PE,
            PeLoadError::UnsupportedMachine { .. } => codes::UNSUPPORTED_MACHINE,
            PeLoadError::MachineWidthMismatch { .. } => codes::MACHINE_WIDTH_MISMATCH,
            PeLoadError::ManagedImage { .. } => codes::MANAGED_IMAGE,
            PeLoadError::ImageTooLarge { .. } => codes::IMAGE_TOO_LARGE,
            PeLoadError::SectionPastImage { .. } => codes::SECTION_PAST_IMAGE,
            PeLoadError::TruncatedFile { .. } => codes::FILE_TRUNCATED,
            PeLoadError::SectionsOverlap { .. } => codes::SECTIONS_OVERLAP,
            PeLoadError::DirectoryPastImage { .. } => codes::DIRECTORY_PAST_IMAGE,
            PeLoadError::DirectoryZeroRva { .. } => codes::DIRECTORY_ZERO_RVA,
            PeLoadError::NotRelocatable { .. } => codes::NOT_RELOCATABLE,
            PeLoadError::MalformedRelocations { .. } => codes::RELOCATIONS_MALFORMED,
            PeLoadError::HeaderGeometry { .. } => codes::HEADER_GEOMETRY,
            PeLoadError::SectionAlignmentBelowPage { .. } => codes::SECTION_ALIGNMENT_BELOW_PAGE,
        }
    }

    /// What the refusal is about, as a [`Refusal`] subject.
    pub fn subject(&self) -> String {
        match self {
            PeLoadError::NotPe { .. } => "headers".to_string(),
            PeLoadError::UnsupportedMachine { .. } | PeLoadError::MachineWidthMismatch { .. } => {
                "machine".to_string()
            }
            PeLoadError::ManagedImage { .. } => "directory 14 (COM_DESCRIPTOR)".to_string(),
            PeLoadError::ImageTooLarge { .. } => "SizeOfImage".to_string(),
            PeLoadError::SectionPastImage { name, .. } => format!("section {name}"),
            PeLoadError::TruncatedFile { section, .. } => format!("section {section}"),
            PeLoadError::SectionsOverlap { first, second, .. } => {
                format!("sections {first} and {second}")
            }
            PeLoadError::DirectoryPastImage { index, .. }
            | PeLoadError::DirectoryZeroRva { index, .. } => {
                format!("directory {index} ({})", directory_name(*index))
            }
            PeLoadError::NotRelocatable { .. } | PeLoadError::MalformedRelocations { .. } => {
                "relocations".to_string()
            }
            PeLoadError::HeaderGeometry { .. } => "headers".to_string(),
            PeLoadError::SectionAlignmentBelowPage { .. } => "SectionAlignment".to_string(),
        }
    }

    /// This refusal as a [`Refusal`] of severity `Refused`.
    pub fn to_refusal(&self) -> Refusal {
        Refusal::new(
            Severity::Refused,
            self.subject(),
            self.to_string(),
            self.code(),
        )
    }

    /// The same finding as a `Degraded` entry — what a lenient policy
    /// records instead of refusing.
    fn to_degraded(&self) -> Refusal {
        Refusal::degraded(self.subject(), self.to_string(), self.code())
    }
}

impl fmt::Display for PeLoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PeLoadError::NotPe { reason } => f.write_str(reason),
            PeLoadError::UnsupportedMachine { machine } => write!(
                f,
                "this image is for machine {machine:#06x}, and this loader maps x86-64 ({MACHINE_AMD64:#06x}) and x86 ({MACHINE_I386:#06x}) images only. There is no emulator behind any other architecture here, so mapping it would produce an address space nothing could run"
            ),
            PeLoadError::MachineWidthMismatch {
                machine,
                header_is_64_bit,
            } => write!(
                f,
                "this image's file header says machine {machine:#06x} but its optional header is a {}-bit one. The two disagree about the image's architecture, and a loader that picked one of them would be guessing",
                if *header_is_64_bit { 64 } else { 32 }
            ),
            PeLoadError::ManagedImage { metadata_rva } => write!(
                f,
                "this is a .NET/CLI image: its COM descriptor directory is at RVA {metadata_rva:#x}. Its code is IL held in metadata, not the machine code this emulator runs, so it is refused rather than mapped"
            ),
            PeLoadError::ImageTooLarge { size_of_image, cap } => write!(
                f,
                "this image declares SizeOfImage = {size_of_image:#x}, which this loader will not allocate (the limit is {cap:#x}). Either the header is corrupt or the image is larger than anything this was built for; raise MAX_IMAGE_SIZE only after checking it is the second."
            ),
            PeLoadError::SectionPastImage {
                name,
                rva,
                size,
                size_of_image,
            } => write!(
                f,
                "{} runs from {rva:#x} to {:#x}, past the SizeOfImage of {size_of_image:#x} this image declares. A section outside the image is an image whose header and section table disagree",
                section_label(name),
                u64::from(*rva) + u64::from(*size)
            ),
            PeLoadError::TruncatedFile {
                section,
                offset,
                declared,
                missing,
                file_len,
            } => write!(
                f,
                "{} declares {declared:#x} bytes of raw data at file offset {offset:#x}, but the file is only {file_len:#x} bytes: it is truncated, or the section table points outside it ({missing:#x} of the declared bytes are not in the file)",
                section_label(section)
            ),
            PeLoadError::SectionsOverlap {
                first,
                first_range,
                second,
                second_range,
            } => {
                if first == "the headers" {
                    write!(
                        f,
                        "section `{second}` starts at RVA {:#x}, inside the {:#x} bytes of headers. A section that overlaps the headers would overwrite the very table it was read from",
                        second_range.0, first_range.1
                    )
                } else {
                    write!(
                        f,
                        "sections `{first}` ({:#x}..{:#x}) and `{second}` ({:#x}..{:#x}) overlap. Which bytes and which page rights the overlap ends up with would depend only on the order they were copied in",
                        first_range.0, first_range.1, second_range.0, second_range.1
                    )
                }
            }
            PeLoadError::DirectoryPastImage {
                index,
                rva,
                size,
                size_of_image,
            } => {
                if u64::from(*rva) >= *size_of_image {
                    write!(
                        f,
                        "data directory {index} ({}) starts at RVA {rva:#x}, outside this image's SizeOfImage {size_of_image:#x}",
                        directory_name(*index)
                    )
                } else {
                    write!(
                        f,
                        "data directory {index} ({}) at {rva:#x}+{size:#x} lies past SizeOfImage {size_of_image:#x} (it runs from {rva:#x} to {:#x}). A directory that does not fit in the image it describes cannot be trusted",
                        directory_name(*index),
                        u64::from(*rva) + u64::from(*size)
                    )
                }
            }
            PeLoadError::DirectoryZeroRva { index, size } => write!(
                f,
                "data directory {index} ({}) declares size {size:#x} with a zero RVA. That is not a usable directory; the header is corrupt or adversarially patched",
                directory_name(*index)
            ),
            PeLoadError::NotRelocatable {
                preferred_base,
                requested_base,
                reason,
            } => write!(
                f,
                "{reason}, so it can only be mapped at its preferred base {preferred_base:#x}; {requested_base:#x} was asked for. Load it at the preferred base, or use an image that carries relocations"
            ),
            PeLoadError::MalformedRelocations {
                block_index,
                reason,
            } => write!(
                f,
                "this image's base relocation table is malformed at block {block_index}: {reason}. The blocks are a chain, so nothing after the bad one can be trusted either"
            ),
            PeLoadError::HeaderGeometry { reason } => f.write_str(reason),
            PeLoadError::SectionAlignmentBelowPage { alignment } => write!(
                f,
                "this image declares SectionAlignment = {alignment:#x}. This loader needs a power-of-two alignment of at least the emulator's page size ({:#x}), because each section is mapped with its own page rights; an image packed below that granularity would need every section to share one protection, which is a different loader",
                remu64::DEFAULT_PAGE_SIZE
            ),
        }
    }
}

impl std::error::Error for PeLoadError {}

/// `section `.text`` for a named section, `section 3` for a nameless one
/// (whose name the loader records as `section 3`).
fn section_label(name: &str) -> String {
    if name.starts_with("section ") {
        name.to_string()
    } else {
        format!("section `{name}`")
    }
}

/// The name of data directory `index`, as `winnt.h` spells the
/// `IMAGE_DIRECTORY_ENTRY_*` constant's suffix.
pub fn directory_name(index: usize) -> &'static str {
    match index {
        pe::IMAGE_DIRECTORY_ENTRY_EXPORT => "EXPORT",
        pe::IMAGE_DIRECTORY_ENTRY_IMPORT => "IMPORT",
        pe::IMAGE_DIRECTORY_ENTRY_RESOURCE => "RESOURCE",
        pe::IMAGE_DIRECTORY_ENTRY_EXCEPTION => "EXCEPTION",
        pe::IMAGE_DIRECTORY_ENTRY_SECURITY => "SECURITY",
        pe::IMAGE_DIRECTORY_ENTRY_BASERELOC => "BASERELOC",
        pe::IMAGE_DIRECTORY_ENTRY_DEBUG => "DEBUG",
        pe::IMAGE_DIRECTORY_ENTRY_ARCHITECTURE => "ARCHITECTURE",
        pe::IMAGE_DIRECTORY_ENTRY_GLOBALPTR => "GLOBALPTR",
        pe::IMAGE_DIRECTORY_ENTRY_TLS => "TLS",
        pe::IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG => "LOAD_CONFIG",
        pe::IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT => "BOUND_IMPORT",
        pe::IMAGE_DIRECTORY_ENTRY_IAT => "IAT",
        pe::IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT => "DELAY_IMPORT",
        pe::IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR => "COM_DESCRIPTOR",
        15 => "RESERVED",
        _ => "beyond the sixteen",
    }
}

/// What to do with a data directory that lies past `SizeOfImage`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DirectoryPolicy {
    /// Refuse the load ([`PeLoadError::DirectoryPastImage`]). What
    /// [`PeImage::load`] does.
    #[default]
    Strict,
    /// Drop the directory **whole** — never a prefix of it (item 24) — record
    /// a `Degraded` entry naming it, and answer `None` from
    /// [`PeImage::data_directory`] for it. Measured 2026-09-19 on the
    /// `reloc_slot_past_image` / `iat_past_image` fixtures at both widths:
    /// the memory manager maps such a file as an image
    /// (`pe_image_host_oracle.rs`) and `ntdll` loads it with
    /// `DONT_RESOLVE_DLL_REFERENCES` (`loader_parity_oracle.rs`, leg 4) —
    /// neither reads the slot. So the loader maps it; [`Strict`](Self::Strict)
    /// is stricter than the loader **by choice** (a header that lies about a
    /// directory is refused up front, as `load` always has), and which slots
    /// a full load reads — and so which `load` should refuse by the loader's
    /// rule — is Task 9's per-directory oracle, which owns the flip.
    ///
    /// Three exceptions: the import and delay-import slots are judged by RVA
    /// alone and an oversize `Size` is a `Note` (`PE0017`), because Windows
    /// and `read_pe_imports` never read that size; the export slot is judged
    /// by RVA alone and an oversize `Size` kept and named (`PE0135`), because
    /// the loader answers such a file's exports and uses the size only to
    /// tell a forwarder (task R25.4); and the mapped header
    /// bytes keep the file's numbers, so a guest or [`mapped_data_directory`]
    /// over a memory this image was mapped into still sees the dropped slot
    /// and the memory-side readers refuse it by their own bounds —
    /// `data_directory` is the authority for file-image readers.
    Lenient,
}

/// What to do when the file ends inside a section's declared raw range.
///
/// Only the *declared* bytes are at issue: a sector's tail past the file's
/// end is zero under every policy, as the host maps it (`PE1011`).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TruncatedFilePolicy {
    /// Refuse the load ([`PeLoadError::TruncatedFile`]). What
    /// [`PeImage::load`] does.
    #[default]
    Refuse,
    /// Map the bytes the file holds, zero the rest, and record a `Degraded`
    /// entry naming the section, the missing byte count and the zeroed
    /// range (also [`PeImage::truncated_ranges`]). **Not the loader's
    /// rule**: measured 2026-09-19 on three cuts at both widths — mid-sector,
    /// exactly on a sector boundary, inside the last sector of the last
    /// section — the memory manager refuses each as an image
    /// (`LoadLibraryExW(LOAD_LIBRARY_AS_IMAGE_RESOURCE)` falls back to a flat
    /// datafile view) and `ntdll` refuses each with `ERROR_BAD_EXE_FORMAT`
    /// (`loader_parity_oracle.rs`, leg 4). So [`Refuse`](Self::Refuse) is
    /// what the loader does and this is an analysis leniency for a sample
    /// that is short on disk, named as such. **A reader cannot tell mapped
    /// zeros from file zeros**: consult `diagnostics().degraded()` or
    /// `truncated_ranges()` before trusting any reader over such an image;
    /// `read_pe_exports_with_diagnostics` does it for you (`PE0016`).
    MapWhatIsThere,
}

/// What to do about the load config's Dynamic Value Relocation Table
/// (retpoline / import-optimisation relocations; D9).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DynamicRelocsPolicy {
    /// Detect it and record a `Note` (`PE0014`) naming where it is. Nothing
    /// applies it: the kernel applies DVRT entries at map time for a
    /// retpoline-aware boot, and no analysis here depends on them.
    #[default]
    Note,
    /// Say nothing about it.
    Ignore,
}

/// How [`PeImage::load_with`] loads. `Default` is [`LoadOptions::strict`] —
/// exactly what [`PeImage::load`] does — so a caller who reaches for the
/// options and sets nothing gets the loader they already had.
///
/// `#[non_exhaustive]`: build one with [`LoadOptions::strict`] /
/// [`LoadOptions::lenient`] / `Default` and the builder methods; a later
/// task adds fields (`materialize`, task 9) without breaking a caller.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadOptions {
    /// The base to map at, or `None` for the image's preferred base.
    pub base: Option<u64>,
    /// Whether the image may be moved. `false` means *refuse any base but
    /// the preferred one* — at the preferred base the relocation table is
    /// not read (`PE1003`) whatever this says, as the loader does not read
    /// it there, so the field's one effect is that a `base` other than the
    /// preferred one is refused by name (`PeLoadError::NotRelocatable`, at
    /// load) rather than silently mapped unrelocated. Never "walk the table
    /// and ignore what it says".
    pub relocate: bool,
    /// What to do with a directory past the image.
    pub directories: DirectoryPolicy,
    /// What to do with a file that ends inside a section's raw range.
    pub truncated_file: TruncatedFilePolicy,
    /// Whether the DVRT is named.
    pub dynamic_relocs: DynamicRelocsPolicy,
}

impl Default for LoadOptions {
    fn default() -> Self {
        LoadOptions::strict()
    }
}

impl LoadOptions {
    /// What [`PeImage::load`] does: the preferred base, every directory
    /// inside the image or the load is refused, a truncated file refused,
    /// the DVRT noted.
    pub const fn strict() -> Self {
        LoadOptions {
            base: None,
            relocate: true,
            directories: DirectoryPolicy::Strict,
            truncated_file: TruncatedFilePolicy::Refuse,
            dynamic_relocs: DynamicRelocsPolicy::Note,
        }
    }

    /// What [`PeImage::load_lenient`] does: the preferred base and no other
    /// (`relocate: false`), [`DirectoryPolicy::Lenient`],
    /// [`TruncatedFilePolicy::MapWhatIsThere`], the DVRT noted.
    pub const fn lenient() -> Self {
        LoadOptions {
            base: None,
            relocate: false,
            directories: DirectoryPolicy::Lenient,
            truncated_file: TruncatedFilePolicy::MapWhatIsThere,
            dynamic_relocs: DynamicRelocsPolicy::Note,
        }
    }

    /// Map at `base`. Touches nothing else, so the builder is
    /// order-independent: whether the image is then relocated for the
    /// difference is [`relocate`](Self::relocate)'s say, and a `base` other
    /// than the preferred one with `relocate: false` is refused **at load**
    /// (`PeLoadError::NotRelocatable`), never mapped unrelocated (fix round
    /// 1, L4). `lenient().base(b)` therefore refuses, and
    /// `lenient().base(b).relocate(true)` relocates — in either order.
    pub const fn base(mut self, base: u64) -> Self {
        self.base = Some(base);
        self
    }

    /// Set [`relocate`](Self::relocate): `false` refuses any base but the
    /// preferred one.
    pub const fn relocate(mut self, relocate: bool) -> Self {
        self.relocate = relocate;
        self
    }

    /// Set [`directories`](Self::directories).
    pub const fn directories(mut self, policy: DirectoryPolicy) -> Self {
        self.directories = policy;
        self
    }

    /// Set [`truncated_file`](Self::truncated_file).
    pub const fn truncated_file(mut self, policy: TruncatedFilePolicy) -> Self {
        self.truncated_file = policy;
        self
    }

    /// Set [`dynamic_relocs`](Self::dynamic_relocs).
    pub const fn dynamic_relocs(mut self, policy: DynamicRelocsPolicy) -> Self {
        self.dynamic_relocs = policy;
        self
    }
}

/// Where a [`PeImage`]'s bytes came from — wave 6 task 8, VectRE item 19.
///
/// A consumer that shows a module's `.pdata` or exports needs to say
/// whether they are what the *process* held or what a file on this machine
/// says: a dump written `MiniDumpNormal` captures no module pages
/// (measured on this host: of `ntdll.dll` the normal dump
/// `tests/call_stack_host_oracle.rs` writes holds only a 256-byte
/// instruction window around each thread parked in it — no headers, no
/// `.pdata`), so the only
/// `.pdata` there is for a system DLL is the one on disk, and a hot-patched
/// or unpacked module is exactly where the two differ.
///
/// Carried on the image rather than returned beside it so that it cannot be
/// dropped on the way to the reader that cares. Added as a private field
/// with an accessor, so `PeImage`'s public shape is unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum ImageSource {
    /// The caller's own file bytes, through [`PeImage::load`] and its
    /// siblings. What every loader in this crate produces.
    File,
    /// Bytes a caller took out of a dump's captured memory and tagged with
    /// [`PeImage::with_source`]. No loader here produces this tag on its
    /// own; it is the consumer's to set when it rebuilds an image from a
    /// dump (VectRE's `vect-image` does).
    Dump,
    /// A file found on disk for a module a dump lists, by
    /// `MinidumpLoader::module_image_from_disk`: the recorded path or a
    /// symbol store, its identity checked against the dump's module record
    /// and mapped at the module's own base.
    Disk,
    /// A module read back out of guest memory — a dump's pages or an
    /// engine's — by [`PeImage::from_mapped_memory`] (wave 6 task 11): the
    /// bytes the process held, relocated for where they sit, with every page
    /// the memory did not hold zero and named (`PE0090`).
    Mapped,
}

/// A PE file mapped as the loader maps it, at a chosen base: its address
/// space held as a [`SparseImage`] of the bytes present.
#[derive(Clone, Debug)]
pub struct PeImage {
    base: u64,
    preferred_base: u64,
    machine: u16,
    entry_point_rva: u32,
    size_of_headers: u32,
    section_alignment: u32,
    file_characteristics: u16,
    /// COFF `TimeDateStamp` (seconds since 1970-01-01 UTC). Zero means unset.
    time_date_stamp: u32,
    /// `IMAGE_SUBSYSTEM_*` from the optional header.
    subsystem: u16,
    /// `DllCharacteristics` from the optional header.
    dll_characteristics: u16,
    /// Where `OptionalHeader.ImageBase` sits in the mapped image, and how wide
    /// it is. See [`PeImage::rewrite_mapped_image_base`].
    image_base_field: (usize, usize),
    /// The mapped image, only its present bytes stored (task FUZZ-F1).
    image: SparseImage,
    sections: Vec<MappedSection>,
    directories: Vec<(u32, u32)>,
    relocations: Vec<RelocationSite>,
    /// What the load accepted by the loader's rule rather than `object`'s.
    load_notes: Vec<LoadNote>,
    /// Everything the load found: every `load_notes` entry as a `Note`, plus
    /// what a lenient policy dropped or mapped short (`Degraded`) and what
    /// was detected (`PE0014`). See [`PeImage::diagnostics`].
    diagnostics: Diagnostics,
    /// How many relocation blocks the walk read — zero at the preferred
    /// base, where it reads none.
    relocation_blocks_walked: usize,
    /// How many relocation entries the walk may list: half the file, or
    /// half the bytes a mapped image holds (task FUZZ-F1).
    relocation_site_limit: usize,
    /// [`DirectoryPolicy::Lenient`] stops the walk at
    /// [`Self::relocation_site_limit`] and records `PE0134`. A strict load
    /// refuses [`crate::pe_relocations::RelocationRefusal::SitesPastFile`].
    relocation_sites_cut: bool,
    /// `(rva, length)` of every zeroed tail a section was mapped short by
    /// under `TruncatedFilePolicy::MapWhatIsThere`. See
    /// [`PeImage::truncated_ranges`].
    truncated: Vec<(u32, u32)>,
    /// `truncated`, ascending by RVA: what [`ByteSource`] searches (fix
    /// round 2, I2 — a walk that looked every tail up in turn cost the
    /// square of the section count, 62.8 s for 65,535).
    truncated_sorted: Vec<(u32, u32)>,
    /// `(rva, length)` of every range a module read back out of a memory
    /// did not find there, ascending and disjoint (`PE0090`): what
    /// [`ByteSource`] answers `Absent`, never `Zero` (fix round 2, I1).
    /// Empty for an image loaded from a file.
    absent: Vec<(u32, u32)>,
    /// [`PeImage::patch`] changed bytes.
    patched: bool,
    /// One bit per [`CODE_PAGE`]-byte page of the image, set when an
    /// executable section covers the page. Built once at load, read by
    /// [`PeImage::is_code_rva`] — wave 6, audit decision D4.
    code_pages: Vec<u64>,
    /// Where the bytes came from — see [`ImageSource`]. [`ImageSource::File`]
    /// from every loader here; `MinidumpLoader::module_image_from_disk` sets
    /// [`ImageSource::Disk`] (wave 6 task 8, item 19).
    source: ImageSource,
    /// The address space the headers and the sections claim, `(start, end)`
    /// ascending and disjoint: the headers' page (`SizeOfHeaders` rounded
    /// to a page) and each section's declared size rounded to a page, cut at
    /// its mapped extent (`claimed_spans`). What no span
    /// covers is [`Chunk::Unmapped`](crate::byte_source::Chunk::Unmapped) to
    /// [`ByteSource`] — task FUZZ-F1 fix round 1.
    spans: Vec<(u32, u32)>,
}

/// The page the code bitmap is kept at: 4 KiB, the x86 page. Sections are
/// mapped at `SectionAlignment`, which this loader requires to be at least a
/// page ([`PeLoadError::SectionAlignmentBelowPage`]), so no page is half
/// code.
pub const CODE_PAGE: u64 = 0x1000;

/// How much of a section the loader copies between two asks of a
/// cancellable load's checkpoint (task R8): a megabyte, about 0.2 ms into
/// fresh pages on the host `msedge.dll` was measured on.
const COPY_CHUNK: usize = 1 << 20;

/// What the loader reads a file from (task FUZZ-F1): a file's bytes
/// (`&[u8]`), or the pages [`PeImage::from_mapped_memory`] read out of guest
/// memory ([`PageFile`]), which hold only the pages that hold something.
/// `object` parses the headers through [`ReadRef`]; the section copy takes
/// [`pieces`](Self::pieces), so a stretch of absent pages is never copied
/// as zeros, and bytes already held are shared rather than copied.
trait LoadSource<'a>: ReadRef<'a> {
    /// The file's length in bytes.
    fn file_len(self) -> usize;
    /// How many relocation entries this source can list. One entry is two
    /// bytes, so a file lists at most half its length. A [`PageFile`] lists
    /// half the bytes it holds, not half of `SizeOfImage`: [`file_len`](Self::file_len)
    /// there is the declared image (task FUZZ-F1).
    fn relocation_site_limit(self) -> usize;
    /// The bytes of `range` the file holds, as `(offset, bytes)` in order
    /// and disjoint — every other byte of it is zero — each a range of
    /// bytes already held where it can be: of `shared`, the file copied
    /// once, for a file; of the pages read, for a [`PageFile`] (fix round 2,
    /// I3).
    fn pieces(self, range: Range<usize>, shared: Option<&Arc<Vec<u8>>>) -> Vec<(usize, Bytes)>;
    /// The file's first `end` bytes, copied once into a buffer the image's
    /// runs share (task FUZZ-F1 fix round 1, addendum 3), a [`COPY_CHUNK`]
    /// at a time with `checkpoint` asked before each; shorter when
    /// cancelled. `None` when the source's own bytes are shared already.
    fn share(self, end: usize, checkpoint: &Checkpoint<'_>) -> Option<Arc<Vec<u8>>>;
}

impl<'a> LoadSource<'a> for &'a [u8] {
    fn file_len(self) -> usize {
        self.len()
    }
    fn relocation_site_limit(self) -> usize {
        self.len() / 2
    }
    fn pieces(self, range: Range<usize>, shared: Option<&Arc<Vec<u8>>>) -> Vec<(usize, Bytes)> {
        let end = range.end.min(self.len());
        let start = range.start.min(end);
        match shared {
            // Clipped to what the copy holds: shorter only when cancelled.
            Some(shared) => {
                let end = end.min(shared.len());
                if start < end {
                    vec![(start, Bytes::shared(shared, start..end))]
                } else {
                    Vec::new()
                }
            }
            None if start < end => vec![(start, Bytes::Owned(self[start..end].to_vec()))],
            None => Vec::new(),
        }
    }
    fn share(self, end: usize, checkpoint: &Checkpoint<'_>) -> Option<Arc<Vec<u8>>> {
        let end = end.min(self.len());
        let mut buffer = Vec::with_capacity(end);
        for chunk in self[..end].chunks(COPY_CHUNK) {
            if checkpoint.poll() {
                break;
            }
            buffer.extend_from_slice(chunk);
        }
        Some(Arc::new(buffer))
    }
}

/// The pages of a module read out of guest memory, as the file the loader
/// maps (every section's raw data at its own RVA). `object` borrows the
/// headers from it: a read inside one run of pages, or wholly inside zero
/// fill, is answered; one that straddles a run's edge is refused as a file
/// too short would be. [`PeImage::from_pages`] keeps the span `object`
/// parses in one run.
#[derive(Clone, Copy)]
struct PageFile<'a>(&'a SparseImage);

impl<'a> ReadRef<'a> for PageFile<'a> {
    fn len(self) -> std::result::Result<u64, ()> {
        Ok(self.0.len() as u64)
    }

    fn read_bytes_at(self, offset: u64, size: u64) -> std::result::Result<&'a [u8], ()> {
        if size == 0 {
            return Ok(&[]);
        }
        let offset = usize::try_from(offset).map_err(|_| ())?;
        let size = usize::try_from(size).map_err(|_| ())?;
        let chunk = self.0.view_at(offset).ok_or(())?;
        chunk.get(..size).ok_or(())
    }

    fn read_bytes_at_until(
        self,
        range: Range<u64>,
        delimiter: u8,
    ) -> std::result::Result<&'a [u8], ()> {
        let start = usize::try_from(range.start).map_err(|_| ())?;
        let end = usize::try_from(range.end).map_err(|_| ())?;
        if start > end || end > self.0.len() {
            return Err(());
        }
        let chunk = self.0.view_at(start).ok_or(())?;
        let window = &chunk[..chunk.len().min(end - start)];
        let at = memchr::memchr(delimiter, window).ok_or(())?;
        Ok(&window[..at])
    }
}

impl<'a> LoadSource<'a> for PageFile<'a> {
    fn file_len(self) -> usize {
        self.0.len()
    }
    fn relocation_site_limit(self) -> usize {
        self.0.bytes_present() / 2
    }
    /// The pages' own runs, shared: a page read once is held once, by the
    /// pages and by the image loaded from them.
    fn pieces(self, range: Range<usize>, _shared: Option<&Arc<Vec<u8>>>) -> Vec<(usize, Bytes)> {
        self.0.share_range(range)
    }
    fn share(self, _end: usize, _checkpoint: &Checkpoint<'_>) -> Option<Arc<Vec<u8>>> {
        None
    }
}

/// Record one note of a load in both views, so the two cannot disagree:
/// `diagnostics` gets its [`Refusal`], and `load_notes` gets the note when it
/// is one of the loader's leniencies (a `PE1xxx` code). The relocation walk's
/// ceiling, [`LoadNote::RelocationSitesCapped`], is no leniency: its `PE0134`
/// goes to `diagnostics` alone, once, as the `Degraded` entry a lenient load
/// has recorded since task FUZZ-F1. The walk owns that report (task R26.1):
/// the load writes no `PE0134` of its own.
fn record_note(note: LoadNote, diagnostics: &mut Diagnostics, load_notes: &mut Vec<LoadNote>) {
    let leniency = !matches!(note, LoadNote::RelocationSitesCapped { .. });
    diagnostics.push(Refusal::from(note.clone()));
    if leniency {
        load_notes.push(note);
    }
}

/// The claims of a module's sections on the file (task FUZZ-F1 fix round 3,
/// IMP-2), read from the section table in `pages` — the owned runs of its
/// headers, `(rva, bytes)` ascending — for the page reader of
/// [`PeImage::from_mapped_memory`]. A field the pages do not hold, or a
/// table past `limit`, ends the list: a claim is only ever compared, so a
/// missing one costs a copy, never a wrong byte.
fn section_claims(
    pages: &[(u32, Vec<u8>)],
    optional: usize,
    count: u16,
    limit: usize,
) -> Vec<crate::sparse_image::Claim> {
    let read_u32 = |at: usize| -> Option<u32> {
        let index = pages.partition_point(|(rva, bytes)| *rva as usize + bytes.len() <= at);
        let (rva, bytes) = pages.get(index)?;
        let from = at.checked_sub(*rva as usize)?;
        Some(u32::from_le_bytes(
            bytes.get(from..from + 4)?.try_into().ok()?,
        ))
    };
    let Some(size_of_optional) = optional
        .checked_sub(4)
        .and_then(read_u32)
        .map(|field| field & 0xffff)
    else {
        return Vec::new();
    };
    let table = optional + size_of_optional as usize;
    (0..usize::from(count))
        .map(|index| table + 40 * index)
        .take_while(|&at| at + 40 <= limit)
        .map_while(|at| {
            Some(crate::sparse_image::Claim {
                rva: read_u32(at + 12)?,
                raw_len: read_u32(at + 16)?,
                file: read_u32(at + 20)?,
            })
        })
        .collect()
}

/// Place the bytes `file` holds of `range` in `pieces`, `range.start` at
/// `rva`, each a range of bytes already held ([`LoadSource::pieces`]):
/// nothing is copied but the few bytes an owned run or a written word holds,
/// so `checkpoint` is asked once (the copy of the file was cancellable as it
/// was made). Once cancelled nothing is pushed, and the caller's answer is
/// not the file's.
fn copy_runs<'a, S: LoadSource<'a>>(
    file: S,
    range: Range<usize>,
    rva: u32,
    shared: Option<&Arc<Vec<u8>>>,
    checkpoint: &Checkpoint<'_>,
    pieces: &mut Vec<(u32, Bytes)>,
) {
    if checkpoint.poll() {
        return;
    }
    for (offset, bytes) in file.pieces(range.clone(), shared) {
        pieces.push((rva + (offset - range.start) as u32, bytes));
    }
}

impl PeImage {
    /// Map `file` at the base the image asks for.
    ///
    /// **The preferred base is the default deliberately.** An analyst reading
    /// this image in a disassembler is looking at preferred-base addresses, and
    /// an emulator that silently relocated would print addresses that match
    /// nothing on their screen. Moving the image is [`load_at`](Self::load_at),
    /// which is an explicit request.
    ///
    /// This is [`load_with`](Self::load_with) under [`LoadOptions::strict`],
    /// the error converted to `anyhow` (it is a [`PeLoadError`] underneath;
    /// `downcast_ref` recovers it).
    pub fn load(file: &[u8]) -> Result<Self> {
        Self::load_with(file, LoadOptions::strict())
            .map(|(image, _)| image)
            .map_err(anyhow::Error::from)
    }

    /// Map `file` at `base`, applying base relocations for the difference from
    /// its preferred base.
    ///
    /// Fails, rather than mapping something wrong, if the image cannot be
    /// moved: an image whose relocations were stripped, or which has no
    /// relocation directory, is only correct where it asked to be.
    /// [`load_with`](Self::load_with) under `LoadOptions::strict().base(base)`
    /// (`strict()` has `relocate: true`).
    pub fn load_at(file: &[u8], base: u64) -> Result<Self> {
        Self::load_with(file, LoadOptions::strict().base(base))
            .map(|(image, _)| image)
            .map_err(anyhow::Error::from)
    }

    /// Map `file` for analysis rather than execution — wave 6 task 1, VectRE
    /// item 3: [`load_with`](Self::load_with) under [`LoadOptions::lenient`].
    ///
    /// At the preferred base, `relocate: false`: the relocation table is not
    /// read (`PE1003`), so a dump saved as a PE with a broken chain loads —
    /// the header surgery the consumer did to get there is retired. A data
    /// directory past `SizeOfImage` is dropped whole and named (`PE0002`,
    /// `Degraded`); [`data_directory`](Self::data_directory) answers `None`
    /// for it — except the import and delay-import slots, which Windows walks
    /// by RVA alone: kept, the size noted (`PE0017`). Both the memory manager
    /// and `ntdll` map such a file (measured at both widths, both oracles);
    /// strict `load` refuses it by choice. A file that ends inside a
    /// section's declared raw range is mapped as far as it goes, the rest
    /// zero, and named (`PE0008`, `Degraded`, the range in
    /// [`truncated_ranges`](Self::truncated_ranges)) — the one leniency here
    /// the Windows loader does not take (it refuses such a file, three cuts
    /// measured; see [`TruncatedFilePolicy`]).
    /// What is **not** lenient: a section past the image
    /// (address space, not a directory), overlapping sections, a .NET image,
    /// a machine with no emulator, `SizeOfImage` above the cap — refused by
    /// name under every policy.
    ///
    /// On every System32 sample and every leniency fixture the host maps,
    /// this and [`load`](Self::load) produce the same bytes and the same
    /// `Note`s and nothing else (`pe_image_host_oracle.rs`,
    /// `RDEX_REQUIRE_PE_LOAD_ORACLE`): leniency changes nothing about a
    /// well-formed file.
    pub fn load_lenient(file: &[u8]) -> std::result::Result<(Self, Diagnostics), PeLoadError> {
        Self::load_with(file, LoadOptions::lenient())
    }

    /// The module mapped at `base` in guest memory — a dump's module, or one
    /// an engine holds — as a `PeImage` every reader here can take (wave 6
    /// task 11: what lets [`crate::function_map::FunctionMap`] and the
    /// symbolizer read a dump's module through the same bounded readers a
    /// file goes through, rather than through a second walk of their own).
    ///
    /// The headers are read by [`mapped_headers`] (its refusals are this
    /// one's), then `SizeOfImage` bytes page by page. A page the memory does
    /// not hold is **zero** here and named — one `PE0090` `Degraded` entry
    /// per run of absent pages in [`diagnostics`](Self::diagnostics) — so a
    /// reader that finds a table there can be told it read zeros, not the
    /// module. The bytes are then handed to [`load_with`](Self::load_with)
    /// as a file whose every section's raw data is its own mapped range
    /// (`PointerToRawData = VirtualAddress`) under [`LoadOptions::lenient`]:
    /// the one loader, with every refusal it makes.
    ///
    /// **No relocation is applied.** Bytes read where a process holds them
    /// are already relocated for `base`, whatever the header says: the
    /// loader is told `base` and the relocation table is not walked. The
    /// served header's `ImageBase` is what the loader leaves at `base`, as
    /// [`load_at`](Self::load_at) serves it: `base` for a `DYNAMIC_BASE`
    /// image, the value the pages hold for a fixed-base one (task
    /// IMAGEBASE-FIXED-COLLISION fix round 1). The header is **not** evidence of the base the bytes are
    /// relocated for (fix round 1, I3): a kernel-relocated ASLR module
    /// carries its load address there (`kernel32.dll`, `ntdll.dll` on this
    /// host, 2026-09-22), but a DLL without `DYNAMIC_BASE` whose preferred
    /// base was taken is relocated in user mode and **keeps its preferred
    /// base in the mapped header** (measured on this host by
    /// `tests/function_map_host_oracle.rs::a_non_aslr_dll_relocated_by_the_loader_is_read_as_the_process_holds_it`);
    /// taking the header at its word there relocated every pointer a
    /// second time. A copy of a module moved away from where it was
    /// relocated is [`from_mapped_memory_moved`](Self::from_mapped_memory_moved).
    pub fn from_mapped_memory(memory: &dyn MemoryTrait, base: u64) -> Result<Self> {
        Self::from_pages(memory, base, None, &Checkpoint::never())
    }

    /// [`from_mapped_memory`](Self::from_mapped_memory) under `options`
    /// (task R8): the same image, or an error whose root is
    /// [`Cancelled`](crate::cancel::Cancelled) once the options' probe
    /// answers `true`. Reading `msedge.dll`'s 333 MB back out of a full dump
    /// took 274 ms: the page reads and the load's copy both ask.
    pub fn from_mapped_memory_with(
        memory: &dyn MemoryTrait,
        base: u64,
        options: &ReadOptions,
    ) -> Result<Self> {
        let checkpoint = options.checkpoint();
        let image = Self::from_pages(memory, base, None, &checkpoint);
        checkpoint.settle(image)
    }

    /// [`from_mapped_memory`](Self::from_mapped_memory) on a build's own
    /// checkpoint; the caller settles.
    pub(crate) fn from_mapped_memory_under(
        memory: &dyn MemoryTrait,
        base: u64,
        checkpoint: &Checkpoint<'_>,
    ) -> Result<Self> {
        Self::from_pages(memory, base, None, checkpoint)
    }

    /// A **copy** of a module whose bytes were relocated for
    /// `relocated_for`, placed at `base` in `memory` — a test's copy of a
    /// host module, a module a tool moved: the image is relocated by its
    /// own `.reloc` from `relocated_for` to `base` (refused by name when it
    /// has none and the two differ). The caller states where the bytes were
    /// relocated for; nothing in the pages can say it reliably (see
    /// [`from_mapped_memory`](Self::from_mapped_memory)). The served header's
    /// `ImageBase` is [`load_at`](Self::load_at)'s at `base`: `base` for a
    /// `DYNAMIC_BASE` image, the value the pages hold for a fixed-base one.
    pub fn from_mapped_memory_moved(
        memory: &dyn MemoryTrait,
        base: u64,
        relocated_for: u64,
    ) -> Result<Self> {
        Self::from_pages(memory, base, Some(relocated_for), &Checkpoint::never())
    }

    fn from_pages(
        memory: &dyn MemoryTrait,
        base: u64,
        relocated_for: Option<u64>,
        checkpoint: &Checkpoint<'_>,
    ) -> Result<Self> {
        let headers = mapped_headers(memory, base)?;
        // `mapped_headers` holds SizeOfImage to MAX_IMAGE_SIZE.
        let size = headers.size_of_image as usize;
        let optional = headers.optional_header_rva as usize;
        // The pages the memory holds, and only those that hold something
        // (task FUZZ-F1): a page of zeros is the zero fill it reads as, so
        // what this costs is the module's non-zero pages, whatever its
        // header declares. The one exception is the header span `object`
        // parses — the NT headers through the last section header — whose
        // zero pages are kept so that the span stays one run the parser can
        // borrow: at most `SizeOfOptionalHeader` (a u16) and 65,535 section
        // headers of 40 bytes, 2.6 MB, whatever the file says.
        let parsed_span = optional.saturating_sub(24)
            ..optional
                .saturating_add(0xFFFF)
                .saturating_add(40 * usize::from(headers.section_count))
                .min(size);
        // The parsed span, one owned run; every page after it that holds
        // something through a `PageReader`, which holds the file bytes the
        // sections claim once however many sections claim them (fix round 3,
        // IMP-2) — built from the section table in the parsed span once the
        // walk leaves it.
        let mut pages: Vec<(u32, Vec<u8>)> = Vec::new();
        let parsed_end = parsed_span.end.next_multiple_of(CODE_PAGE as usize);
        let mut reader: Option<crate::sparse_image::PageReader> = None;
        let mut absent: Vec<(u32, u32)> = Vec::new();
        let page = CODE_PAGE as usize;
        let mut buffer = [0u8; CODE_PAGE as usize];
        let mut offset = 0usize;
        // A page read out of guest memory: about 2 µs from a dump's mapping
        // (task R8), so the checkpoint is asked every `PER_READ` pages.
        let mut stride = checkpoint.stride(cancel::PER_READ);
        while offset < size {
            if stride.tick() {
                // Freeing a third of a gigabyte of pages is 11 ms (task R8).
                checkpoint.bury((pages, reader));
                bail!(cancel::Cancelled);
            }
            let len = page.min(size - offset);
            let address = base.checked_add(offset as u64).ok_or_else(|| {
                anyhow!(
                    "the module mapped at {base:#x} runs past the end of the address space at offset {offset:#x}"
                )
            })?;
            // Both fit in u32: `size` is at most MAX_IMAGE_SIZE.
            let rva = offset as u32;
            // What the memory knows without a read (task FUZZ-F1 round 1):
            // whole pages it does not map, or maps as zeros, are stepped
            // over in one move, so this walk's work follows the pages the
            // memory holds and not the SizeOfImage the header declares (a
            // second of page reads for a header declaring 1 GiB). The
            // parsed span is read, so that it stays one run.
            let skip = |end: u64| {
                let stop = (end.saturating_sub(base).min(size as u64) as usize) & !(page - 1);
                (stop > offset).then_some(stop)
            };
            match memory.stretch_at(address) {
                Stretch::Absent { end } => {
                    if let Some(stop) = skip(end) {
                        let len = (stop - offset) as u32;
                        match absent.last_mut() {
                            Some((start, length)) if *start + *length == rva => *length += len,
                            _ => absent.push((rva, len)),
                        }
                        offset = stop;
                        continue;
                    }
                }
                Stretch::Zero { end } => {
                    let outside = offset >= parsed_span.end;
                    let before = parsed_span.start.max(offset);
                    let stop = skip(end).map(|stop| {
                        if outside {
                            stop
                        } else {
                            stop.min(before & !(page - 1))
                        }
                    });
                    if let Some(stop) = stop.filter(|&stop| stop > offset) {
                        offset = stop;
                        continue;
                    }
                }
                _ => {}
            }
            let chunk = &mut buffer[..len];
            if memory.read(address, chunk).is_err() {
                match absent.last_mut() {
                    Some((start, length)) if *start + *length == rva => *length += len as u32,
                    _ => absent.push((rva, len as u32)),
                }
            } else {
                let parsed = offset < parsed_span.end && offset + len > parsed_span.start;
                if parsed {
                    match pages.last_mut() {
                        Some((start, bytes)) if *start as usize + bytes.len() == offset => {
                            bytes.extend_from_slice(chunk);
                        }
                        _ => pages.push((rva, chunk.to_vec())),
                    }
                } else if chunk.iter().any(|&b| b != 0) {
                    let reader = reader.get_or_insert_with(|| {
                        crate::sparse_image::PageReader::new(section_claims(
                            &pages,
                            optional,
                            headers.section_count,
                            parsed_end,
                        ))
                    });
                    reader.push(rva, chunk);
                }
            }
            offset += len;
        }
        let mut pieces: Vec<(u32, Bytes)> = pages
            .into_iter()
            .map(|(rva, bytes)| (rva, Bytes::Owned(bytes)))
            .collect();
        if let Some(reader) = reader {
            pieces.extend(reader.into_pieces());
        }
        let mut file = SparseImage::from_runs(size, pieces);

        // Every section's raw data is its own mapped range.
        let size_of_optional = optional
            .checked_sub(4)
            .and_then(|at| file.read_u16(at))
            .ok_or_else(|| {
                anyhow!("the module mapped at {base:#x} has no SizeOfOptionalHeader field")
            })?;
        let section_alignment = file.read_u32(optional + 32).ok_or_else(|| {
            anyhow!("the module mapped at {base:#x} has no SectionAlignment field")
        })?;
        let table = optional + usize::from(size_of_optional);
        // The parsed span was kept whole while `SizeOfOptionalHeader` was
        // unknown; now that the section table's end is known, the pages of
        // zeros past it are zero fill again (task FUZZ-F1 fix round 1, M9:
        // a section within 64 KiB of the headers was read back as held
        // zeros where `load` maps zero fill, and a chunked reader saw `Held`
        // where it should see `Zero`).
        let table_end = table
            .saturating_add(40 * usize::from(headers.section_count))
            .next_multiple_of(page);
        file.forget_zero_pages(table_end..parsed_span.end.next_multiple_of(page), page);
        for index in 0..usize::from(headers.section_count) {
            let at = table + 40 * index;
            if at + 40 > size {
                // A section table that does not fit: the loader names it.
                break;
            }
            let (Some(virtual_size), Some(rva), Some(raw_size)) = (
                file.read_u32(at + 8),
                file.read_u32(at + 12),
                file.read_u32(at + 16),
            ) else {
                break;
            };
            let declared = if virtual_size == 0 {
                raw_size
            } else {
                virtual_size
            };
            let mapped = declared
                .checked_next_multiple_of(section_alignment.max(1))
                .unwrap_or(u32::MAX)
                .min(headers.size_of_image.saturating_sub(rva));
            let pointer = if mapped == 0 { 0 } else { rva };
            file.write(at + 16, &mapped.to_le_bytes());
            file.write(at + 20, &pointer.to_le_bytes());
        }

        // The base the bytes are relocated for, written into the header the
        // loader reads: `base` itself (in place, nothing to walk), or the
        // caller's statement for a moved copy.
        let bytes_are_for = relocated_for.unwrap_or(base);
        let no_image_base = || anyhow!("the module mapped at {base:#x} has no ImageBase field");
        // What the pages hold there, before it is overwritten: a fixed-base
        // image is served with it (below).
        let image_base_at = optional + if headers.is_64_bit { 24 } else { 28 };
        let image_base_width = if headers.is_64_bit { 8 } else { 4 };
        let held_image_base = file
            .get(image_base_at..image_base_at + image_base_width)
            .map(|bytes| bytes.into_owned())
            .ok_or_else(no_image_base)?;
        if headers.is_64_bit {
            if !file.write(optional + 24, &bytes_are_for.to_le_bytes()) {
                return Err(no_image_base());
            }
        } else {
            let narrow = u32::try_from(bytes_are_for).map_err(|_| {
                anyhow!(
                    "the PE32 module mapped at {base:#x} cannot have been relocated for {bytes_are_for:#x}, which does not fit its 32-bit ImageBase"
                )
            })?;
            if !file.write(optional + 28, &narrow.to_le_bytes()) {
                return Err(no_image_base());
            }
        }
        let options = LoadOptions::lenient()
            .base(base)
            .relocate(bytes_are_for != base);
        let loaded = Self::load_source(PageFile(&file), options, checkpoint);
        if checkpoint.was_cancelled() {
            checkpoint.bury(file);
            if let Ok(loaded) = loaded {
                checkpoint.bury(loaded);
            }
            bail!(cancel::Cancelled);
        }
        // The page copy was only the loader's input: a third of a gigabyte
        // for `msedge.dll`, whose free was 31–52 ms in one piece on a loaded
        // host — freed off the caller's thread when the call can be
        // cancelled (fix round 4, measured).
        checkpoint.release(file);
        let (mut image, _) = loaded.map_err(|error| {
            anyhow!("the module mapped at {base:#x} could not be loaded from its pages: {error}")
        })?;
        // The served header is what the loader would leave at `base`, as
        // `load_at` serves it (task IMAGEBASE-FIXED-COLLISION fix round 1,
        // M3). The `ImageBase` written above was only the loader's input. A
        // `DYNAMIC_BASE` image already says `base`: in place the input said
        // it, and a moved copy's load rewrote it. A fixed-base image keeps
        // the value its pages hold, which is the file's: no loader rewrites
        // it (measured, `tests/pe_image_host_oracle.rs::image_base`).
        if image.dll_characteristics & pe::IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE.0 == 0
            && !image.image.write(image_base_at, &held_image_base)
        {
            return Err(no_image_base());
        }
        image.source = ImageSource::Mapped;
        image.absent = absent.clone();
        for (rva, len) in absent {
            image.diagnostics.push(Refusal::degraded(
                format!("RVA {rva:#x}"),
                format!(
                    "RVA {rva:#x}..{:#x} of the module mapped at {base:#x} is not in the memory it was read from; the image's ByteSource answers it Absent, and a reader of its SparseImage — a table read there — read zeros, not the module",
                    u64::from(rva) + u64::from(len)
                ),
                diagnostics::MAPPED_PAGE_ABSENT,
            ));
        }
        Ok(image)
    }

    /// Map `file` under `options` — the one loader; [`load`](Self::load),
    /// [`load_at`](Self::load_at) and [`load_lenient`](Self::load_lenient) are
    /// three settings of it. The [`Diagnostics`] returned is the same the
    /// image keeps ([`diagnostics`](Self::diagnostics)): every leniency the
    /// load took, everything a lenient policy dropped, everything detected.
    pub fn load_with(
        file: &[u8],
        options: LoadOptions,
    ) -> std::result::Result<(Self, Diagnostics), PeLoadError> {
        Self::load_under(file, options, &Checkpoint::never())
    }

    /// [`load_with`](Self::load_with) asking `checkpoint` between megabytes
    /// of the section copy (task R8: mapping `msedge.dll`'s 348 MB took
    /// 83 ms, most of it this copy). Once cancelled the copy stops and what
    /// comes back — an image or a refusal — is not the file's: every caller
    /// asks the checkpoint first and answers `Cancelled` instead.
    pub(crate) fn load_under(
        file: &[u8],
        options: LoadOptions,
        checkpoint: &Checkpoint<'_>,
    ) -> std::result::Result<(Self, Diagnostics), PeLoadError> {
        Self::load_source(file, options, checkpoint)
    }

    /// [`load_under`](Self::load_under) over any [`LoadSource`]: a file's
    /// bytes, or the pages [`from_mapped_memory`](Self::from_mapped_memory)
    /// read (task FUZZ-F1).
    fn load_source<'a, S: LoadSource<'a>>(
        file: S,
        options: LoadOptions,
        checkpoint: &Checkpoint<'_>,
    ) -> std::result::Result<(Self, Diagnostics), PeLoadError> {
        let image = match optional_magic(file)? {
            pe::IMAGE_NT_OPTIONAL_HDR32_MAGIC => {
                Self::load_typed::<pe::ImageNtHeaders32, S>(file, options, checkpoint)?
            }
            pe::IMAGE_NT_OPTIONAL_HDR64_MAGIC => {
                Self::load_typed::<pe::ImageNtHeaders64, S>(file, options, checkpoint)?
            }
            other => return Err(unsupported_magic(other)),
        };
        let diagnostics = image.diagnostics.clone();
        Ok((image, diagnostics))
    }

    fn load_typed<'a, Nt: ImageNtHeaders, S: LoadSource<'a>>(
        file: S,
        options: LoadOptions,
        checkpoint: &Checkpoint<'_>,
    ) -> std::result::Result<Self, PeLoadError> {
        let (dos, nt, directories, section_table) = parse_headers::<Nt, S>(file)?;

        let optional = nt.optional_header();
        let file_header = nt.file_header();
        let machine = file_header.machine.get(LE).0;
        let file_characteristics = file_header.characteristics.get(LE).0;
        let time_date_stamp = file_header.time_date_stamp.get(LE);
        let subsystem = optional.subsystem().0;
        let dll_characteristics = optional.dll_characteristics().0;

        check_machine(machine, nt.is_type_64())?;
        check_not_managed(&directories)?;

        let preferred_base = optional.image_base();
        let base = options.base.unwrap_or(preferred_base);
        if !options.relocate && base != preferred_base {
            return Err(PeLoadError::NotRelocatable {
                preferred_base,
                requested_base: base,
                reason: "LoadOptions::relocate is false, which maps the image where it asked to be",
            });
        }
        let file_len = file.file_len();
        let size_of_image = u64::from(optional.size_of_image());
        let size_of_headers = optional.size_of_headers();
        let section_alignment = optional.section_alignment();
        let file_alignment = optional.file_alignment();

        // Every refusal the headers alone decide, in one function the
        // header-only probe calls too (task R25.1). The sections come back
        // as the loader maps them.
        let checked = check_header_geometry(
            base,
            size_of_image,
            size_of_headers,
            section_alignment,
            file_alignment,
            &section_table,
            file_len,
        )?;

        // The image's present bytes, `(rva, bytes)`: the headers, then each
        // section's raw data as it is copied. Everything else is zero fill
        // and costs nothing (task FUZZ-F1: this was one buffer of
        // SizeOfImage bytes, which a file of 1.5 KB may declare as 1 GiB).
        //
        // What is copied is decided section by section below, as the file
        // ranges `copies` holds (`(file range, rva)`), and copied only once
        // every section has passed the checks above, the overlap check
        // among them: a table whose sections overlap is refused before
        // anything is copied for it (fix round 1, addendum 3: 4,096 sections
        // at one RVA of a dump's pages were 4,096 copies of them, 68 MB,
        // before the refusal). A section table may still map one
        // raw range of the file into any number of sections at their own
        // RVAs: the file up to the last byte a section copies is held once,
        // and each piece is a range of that copy — what the image holds
        // follows the file, not the section count. The file past that end
        // (an overlay, a signature) is not held.
        let mut copies: Vec<(Range<usize>, u32)> = vec![(0..size_of_headers as usize, 0)];
        let mut load_notes = Vec::new();
        let mut diagnostics = Diagnostics::new();
        let mut truncated: Vec<(u32, u32)> = Vec::new();

        for (index, (header, section)) in section_table.iter().zip(&checked).enumerate() {
            let name = &section.name;
            // The name a refusal carries: `section 3` for a nameless one.
            let named = if name.is_empty() {
                format!("section {index}")
            } else {
                name.clone()
            };
            let rva = section.rva;
            let raw_size = section.raw_size;
            let raw_ptr = header.pointer_to_raw_data.get(LE);
            let mapped_size = section.mapped_size;

            // Copy what the file holds, clipped to the address space the
            // section owns. `SizeOfRawData` is rounded up to `FileAlignment`
            // and routinely exceeds `VirtualSize` by a few hundred bytes; a
            // *hostile* one can exceed it by megabytes and would otherwise
            // overwrite whatever section comes next.
            //
            // A `SizeOfRawData` that is not a multiple of the 512-byte
            // sector — which the format forbids and a protector ships
            // (`bb.dll`, WinLicense: `.reloc` declares `0x10`) — is copied
            // to the end of its sector, because that is what the host's
            // mapping holds (measured 2026-09-18: the image-resource view
            // matched the file through `+0x1ff` and was zero from `+0x200`),
            // and the leniency is named (`PE1011`). Only the *declared* bytes
            // have to be in the file: the sector's tail past the file's end
            // reads as zeros in the host's mapping (measured 2026-09-19,
            // `raw_size_truncated_file`, both widths), so it is zero here
            // too. A file that ends inside the declared bytes is refused as
            // truncation under `TruncatedFilePolicy::Refuse` (`load`), and
            // mapped as far as it goes, the rest zero, with a `Degraded`
            // entry naming the section and the missing count under
            // `MapWhatIsThere` (`load_lenient`; wave 6 task 1). (Fix round 1,
            // B1: the first cut required the whole sector and refused a file
            // the old loader accepted.) `checked`: a hostile SizeOfRawData
            // near u32::MAX must not round past it (found by
            // `tests/pe_parsers_never_panic.rs`).
            let declared = raw_size.min(mapped_size) as usize;
            let sector_rounded = raw_size
                .checked_next_multiple_of(RAW_DATA_SECTOR)
                .unwrap_or(u32::MAX)
                .min(mapped_size);
            if sector_rounded as usize != declared {
                let note = LoadNote::SectionRawDataRoundedToSector {
                    section: name.clone(),
                    size_of_raw_data: raw_size,
                    copied: sector_rounded,
                };
                diagnostics.push(Refusal::from(note.clone()));
                load_notes.push(note);
            }
            if declared > 0 {
                let start = raw_ptr as usize;
                // `check_header_geometry` refused a raw range that overflows.
                let stop = start + declared;
                if stop > file_len {
                    let held = file_len.saturating_sub(start);
                    let fault = PeLoadError::TruncatedFile {
                        section: named.clone(),
                        offset: raw_ptr,
                        declared: declared as u32,
                        missing: (declared - held) as u64,
                        file_len: file_len as u64,
                    };
                    match options.truncated_file {
                        TruncatedFilePolicy::Refuse => return Err(fault),
                        TruncatedFilePolicy::MapWhatIsThere => {
                            // The zeroed tail, as `(rva, length)`: what a
                            // reader over this image has to be told about
                            // (fix round 1, L6).
                            let tail_rva = rva + held as u32;
                            let tail_len = (declared - held) as u32;
                            // One entry a section for the first few; the
                            // rest are counted in one (fix round 2: a
                            // kilobyte a section, 70 MB for 65,535).
                            if truncated.len() < MAX_TRUNCATED_ENTRIES {
                                let mut entry = fault.to_degraded();
                                entry.message = format!(
                                    "{}; the bytes the file holds were mapped and RVA {tail_rva:#x}..{:#x} is zero — a reader over that range reads zeros, not the file",
                                    entry.message,
                                    u64::from(tail_rva) + u64::from(tail_len)
                                );
                                diagnostics.push(entry);
                            }
                            truncated.push((tail_rva, tail_len));
                        }
                    }
                }
                // The sector's tail: what the file holds of it, zeros after
                // — and, under `MapWhatIsThere`, what the file holds of the
                // declared bytes too.
                let stop = (start + sector_rounded as usize).min(file_len);
                if stop > start {
                    copies.push((start..stop, rva));
                }
            }
            // Everything from what was copied to `mapped_size` is zero fill,
            // which the image does not store and reads as zero. That is the
            // `.bss` fill, and it is by construction rather than by a second
            // pass, so it cannot be forgotten for one section and done for
            // another.
        }
        let sections = checked;

        if truncated.len() > MAX_TRUNCATED_ENTRIES {
            diagnostics.push(Refusal::degraded(
                "the section table",
                format!(
                    "{} more sections declare raw data past the end of the file, mapped short as the ones before: PeImage::truncated_ranges lists every one",
                    truncated.len() - MAX_TRUNCATED_ENTRIES
                ),
                diagnostics::FILE_TRUNCATED,
            ));
        }
        let copied_end = copies.iter().map(|(range, _)| range.end).max().unwrap_or(0);
        let shared = file.share(copied_end, checkpoint);
        let mut pieces: Vec<(u32, Bytes)> = Vec::new();
        for (range, rva) in copies {
            copy_runs(file, range, rva, shared.as_ref(), checkpoint, &mut pieces);
        }
        let image = SparseImage::from_runs(size_of_image as usize, pieces);

        let mut loaded = PeImage {
            base,
            preferred_base,
            machine,
            entry_point_rva: optional.address_of_entry_point(),
            size_of_headers,
            section_alignment,
            file_characteristics,
            time_date_stamp,
            subsystem,
            dll_characteristics,
            // The optional header follows the 4-byte PE signature and the
            // 20-byte COFF header; `ImageBase` is at +24 in a PE32+ optional
            // header and at +28, four bytes wide, in a PE32 one.
            image_base_field: {
                let optional_at = dos.nt_headers_offset() as usize + 4 + 20;
                if nt.is_type_64() {
                    (optional_at + 24, 8)
                } else {
                    (optional_at + 28, 4)
                }
            },
            image,
            sections,
            directories: directories
                .iter()
                .map(|dir| (dir.virtual_address.get(LE), dir.size.get(LE)))
                .collect(),
            relocations: Vec::new(),
            load_notes,
            diagnostics,
            relocation_blocks_walked: 0,
            relocation_site_limit: file.relocation_site_limit(),
            relocation_sites_cut: options.directories == DirectoryPolicy::Lenient,
            truncated_sorted: {
                let mut sorted = truncated.clone();
                sorted.sort_unstable();
                sorted
            },
            truncated,
            absent: Vec::new(),
            patched: false,
            code_pages: Vec::new(),
            source: ImageSource::File,
            spans: Vec::new(),
        };
        loaded.spans = claimed_spans(&loaded.sections, size_of_headers);
        loaded.code_pages = code_page_bitmap(&loaded.sections, loaded.image.len());
        let dropped =
            check_directories(&mut loaded.directories, size_of_image, options.directories)?;
        for refusal in dropped {
            loaded.diagnostics.push(refusal);
        }
        loaded.relocate()?;
        loaded.rewrite_mapped_image_base()?;
        loaded.zero_raw_pointers_of_empty_sections(
            dos.nt_headers_offset() as usize
                + 24
                + usize::from(file_header.size_of_optional_header.get(LE)),
            &section_table,
        );
        if options.dynamic_relocs == DynamicRelocsPolicy::Note {
            loaded.note_dynamic_value_relocation_table();
        }
        Ok(loaded)
    }

    /// `PE0014`: the load config's Dynamic Value Relocation Table, when the
    /// structure's own `Size` reaches the fields that name it and either the
    /// modern `(Offset, Section)` pair or the older VA is non-zero. Read
    /// directly rather than through `read_pe_load_config` (which does not
    /// carry the fields, and refuses a structure past the image — a refusal
    /// this note has no business raising): a directory that does not lie in
    /// the image, or a `Size` that stops short, is simply no note.
    fn note_dynamic_value_relocation_table(&mut self) {
        use core::mem::offset_of;
        let Some((rva, _)) = self.data_directory(pe::IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG) else {
            return;
        };
        let at = rva as usize;
        let read_u32 =
            |offset: usize| -> Option<u32> { self.image.read_u32(at.checked_add(offset)?) };
        let read_u16 =
            |offset: usize| -> Option<u16> { self.image.read_u16(at.checked_add(offset)?) };
        let read_ptr = |offset: usize| -> Option<u64> {
            if self.is_64_bit() {
                self.image.read_u64(at.checked_add(offset)?)
            } else {
                read_u32(offset).map(u64::from)
            }
        };
        let Some(size) = read_u32(0) else {
            return;
        };
        let size = size as usize;
        let (table_va_at, pointer, offset_at, section_at) = if self.is_64_bit() {
            (
                offset_of!(pe::ImageLoadConfigDirectory64, dynamic_value_reloc_table),
                8,
                offset_of!(
                    pe::ImageLoadConfigDirectory64,
                    dynamic_value_reloc_table_offset
                ),
                offset_of!(
                    pe::ImageLoadConfigDirectory64,
                    dynamic_value_reloc_table_section
                ),
            )
        } else {
            (
                offset_of!(pe::ImageLoadConfigDirectory32, dynamic_value_reloc_table),
                4,
                offset_of!(
                    pe::ImageLoadConfigDirectory32,
                    dynamic_value_reloc_table_offset
                ),
                offset_of!(
                    pe::ImageLoadConfigDirectory32,
                    dynamic_value_reloc_table_section
                ),
            )
        };
        let table_va = if size >= table_va_at + pointer {
            read_ptr(table_va_at).unwrap_or(0)
        } else {
            0
        };
        let (offset, section) = if size >= section_at + 2 {
            (
                read_u32(offset_at).unwrap_or(0),
                read_u16(section_at).unwrap_or(0),
            )
        } else {
            (0, 0)
        };
        if table_va == 0 && offset == 0 && section == 0 {
            return;
        }
        let message = if section != 0 || offset != 0 {
            format!(
                "the load config declares a Dynamic Value Relocation Table at offset {offset:#x} of section {section} (DynamicValueRelocTableOffset / DynamicValueRelocTableSection): retpoline and import-optimisation relocations the kernel applies at map time; detected and named, applied by nobody here"
            )
        } else {
            format!(
                "the load config declares a Dynamic Value Relocation Table at VA {table_va:#x} (DynamicValueRelocTable): retpoline and import-optimisation relocations the kernel applies at map time; detected and named, applied by nobody here"
            )
        };
        self.diagnostics.push(Refusal::note(
            "directory 10 (LOAD_CONFIG)",
            message,
            diagnostics::DYNAMIC_VALUE_RELOCATION_TABLE,
        ));
    }

    /// Put the base the image was actually mapped at into the mapped copy of
    /// `OptionalHeader.ImageBase` — **for a `DYNAMIC_BASE` image only**.
    ///
    /// **This is what Windows does, and it was found by comparing against it.**
    /// `LoadLibraryExW` with `LOAD_LIBRARY_AS_IMAGE_RESOURCE` on a DLL this
    /// process has not loaded hands back a view whose header says
    /// `ImageBase = 0x7ff8_85de_0000` where the file on disk says
    /// `0x1_8000_0000` — the kernel rewrites the field as part of relocating
    /// an ASLR image, so such a module's own header agrees with where it
    /// ended up.
    ///
    /// **An image without `IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE` keeps the
    /// file's `ImageBase` wherever it lands** (task IMAGEBASE-FIXED-COLLISION,
    /// measured on this host 2026-10-19 by `tests/pe_image_host_oracle.rs`'s
    /// `image_base` module, PE32+ in this process and PE32 in a WoW64 child,
    /// each with the bare bit and with a realistic flag set): relocated by
    /// `ntdll` because its preferred base was taken, and equally when
    /// Mandatory ASLR (`FORCE_RELOCATE_IMAGES_ALWAYS_ON`) moved it off a free
    /// preferred base. Only bit `0x40` decides: `0x8100` and `0x8120` keep the
    /// file's value, `0x8160` says the load base. A vex0r capture of a WoW64
    /// process agrees in the direction it can show (2a2 design E12, one
    /// folder, 17_05_49: 9 non-`DYNAMIC_BASE` modules whose header differs
    /// from the load base; every `DYNAMIC_BASE` one equal). So the header
    /// alone decides: `DYNAMIC_BASE` set, the load base; not set, the file's
    /// value. Before this, a fixed-base module moved by a collision was served
    /// with a header the process never held.
    ///
    /// It matters beyond fidelity. Guest code reads this field: position-
    /// independent shellcode and packers recover their own base from it, and
    /// [`crate::pe_symbolizer`] parses these same headers back out of guest
    /// memory. The answer handed out must be the one the process holds.
    ///
    /// The header lives at RVA 0 and is copied verbatim, so this is the only
    /// byte range in the mapped image that differs from the file for a reason
    /// other than a base relocation. The two refusals below stand for every
    /// relocated image, written to or not, as they did before the rule.
    fn rewrite_mapped_image_base(&mut self) -> std::result::Result<(), PeLoadError> {
        if self.base == self.preferred_base {
            return Ok(());
        }
        let written = self.dll_characteristics & pe::IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE.0 != 0;
        let (at, width) = self.image_base_field;
        if at + width > self.size_of_headers as usize {
            return Err(PeLoadError::HeaderGeometry {
                reason: format!(
                    "this image's OptionalHeader.ImageBase would sit at file offset {at:#x}, outside the {:#x} bytes of headers it declares: the DOS header's e_lfanew and SizeOfHeaders disagree",
                    self.size_of_headers
                ),
            });
        }
        match width {
            8 => {
                if written {
                    self.image.write(at, &self.base.to_le_bytes());
                }
            }
            _ => {
                let narrowed = u32::try_from(self.base).map_err(|_| {
                    PeLoadError::HeaderGeometry {
                reason: format!(
                        "a 32-bit image cannot be mapped at {:#x}: the address does not fit in the 32-bit OptionalHeader.ImageBase, and a guest reading its own header would be told a truncated one",
                        self.base
                    ),
            }
                })?;
                if written {
                    self.image.write(at, &narrowed.to_le_bytes());
                }
            }
        }
        Ok(())
    }

    /// Zero `PointerToRawData` in the mapped header of every section whose
    /// `SizeOfRawData` is zero.
    ///
    /// **This is what Windows does, and it was found by comparing against
    /// it** (hardening wave 5, task 8): the image-resource mappings of
    /// `Engine.dll`, `Core.dll`, `NWindow.dll` (nProtect, `.ncg1`: virtual
    /// size `0x1000`, raw size 0, raw pointer `0x840000`) and `bb.dll`
    /// (WinLicense, `.winlice`) each differed from the file in exactly the
    /// bytes of that field, host `0`, file the linker's number; the
    /// `empty_raw_section` fixture pins it on the host at both widths. The
    /// memory manager rewrites the field as it maps the section, so a
    /// module's own header says the section is backed by nothing — and a
    /// guest, or [`crate::pe_symbolizer`], reading the header out of guest
    /// memory sees the same bytes a real process would. With the
    /// `ImageBase` rewrite above, these are the only header bytes that
    /// differ from the file.
    fn zero_raw_pointers_of_empty_sections(
        &mut self,
        section_table_offset: usize,
        section_table: &object::read::pe::SectionTable<'_>,
    ) {
        // A raw pointer that is zero already is left alone (fix round 3, M2):
        // the write would store nothing, and says so by not being made. The
        // rest are one batch (fix round 3: an insertion into the patch table
        // each was quadratic in the section count).
        let fields: Vec<(usize, Vec<u8>)> = section_table
            .iter()
            .enumerate()
            .filter(|(_, header)| header.size_of_raw_data.get(LE) == 0)
            .map(|(index, _)| section_table_offset + index * 40 + 20)
            .filter(|&field| {
                field + 4 <= self.size_of_headers as usize
                    && self
                        .image
                        .read_u32(field)
                        .is_some_and(|pointer| pointer != 0)
            })
            .map(|field| (field, vec![0u8; 4]))
            .collect();
        self.image.write_all(&fields);
    }

    /// Walk the base relocation directory by the loader's rule and apply
    /// each entry — `crate::pe_relocations`, which is `ntdll`'s walk.
    ///
    /// # The table is not read at the preferred base
    ///
    /// `LdrRelocateImageWithBias` runs only when the image is not where it
    /// asked to be, so at the preferred base the loader never reads the
    /// table, and neither does this — noted as `PE1003`
    /// ([`LoadNote::RelocationsNotWalked`]). Until hardening wave 5 task 8
    /// the walk ran at every base "so the refusal does not depend on which
    /// base a caller happened to choose"; that made `rdex` refuse, at the
    /// preferred base, images Windows runs every day — packers leave
    /// relocation tables the loader never reads. A malformed table is now
    /// found on the first rebase, as on Windows, and [`Self::relocations`]
    /// is empty at the preferred base.
    ///
    /// # Why an unknown type is an error and never a skip
    ///
    /// A skipped relocation is a pointer left at its unrelocated value.
    /// Nothing notices at load time; the guest reads it thousands of
    /// instructions later and jumps, or dereferences, into whatever now
    /// lives at that address. `ntdll` returns `NULL` from the block for a
    /// type it does not apply and the load fails `STATUS_INVALID_IMAGE_FORMAT`
    /// (measured: `ERROR_BAD_EXE_FORMAT` on a type-`0xb` fixture); this
    /// refuses the same set by name. `HIGH`, `LOW` and `HIGHADJ` are applied
    /// with the loader's arithmetic, measured against its bytes.
    ///
    /// # A directory longer than the file
    ///
    /// One entry is two bytes of the file. The walk lists at most half the
    /// file — half the bytes a mapped image holds. Past that a strict load
    /// refuses [`RelocationRefusal::SitesPastFile`](crate::pe_relocations::RelocationRefusal::SitesPastFile);
    /// a lenient load applies what it listed and records `PE0134`.
    fn relocate(&mut self) -> std::result::Result<(), PeLoadError> {
        let delta = self.base.wrapping_sub(self.preferred_base);
        let has_directory = self
            .data_directory(pe::IMAGE_DIRECTORY_ENTRY_BASERELOC)
            .is_some();
        if delta == 0 {
            if has_directory {
                self.push_note(LoadNote::RelocationsNotWalked {
                    reason: "the image is mapped at its preferred base",
                });
            }
            return Ok(());
        }
        if !has_directory {
            return Err(PeLoadError::NotRelocatable {
                preferred_base: self.preferred_base,
                requested_base: self.base,
                reason: "this image has no base relocation directory",
            });
        }
        if self.relocations_are_stripped() {
            return Err(PeLoadError::NotRelocatable {
                preferred_base: self.preferred_base,
                requested_base: self.base,
                reason: "this image's file header sets IMAGE_FILE_RELOCS_STRIPPED",
            });
        }

        let (blocks, notes) = pe_relocations::relocation_blocks_walk(self).map_err(|error| {
            PeLoadError::MalformedRelocations {
                block_index: error.block_index,
                reason: error.reason,
            }
        })?;
        // A lenient cut is the walk's last note, `PE0134` (task R26.1): the
        // walk owns the report, and `push_note` records it here once, as
        // the `Degraded` entry it has been since FUZZ-F1.
        for note in notes {
            self.push_note(note);
        }
        // A site in zero fill is written like any other — the loader writes
        // it — and stored as the few bytes it is: every such site is made
        // present in one pass before the walk writes any (task FUZZ-F1). The
        // widest site is eight bytes; a site past the image is left to the
        // walk, which refuses it by name.
        //
        // Every site's words become patches first, in one pass (fix round 2,
        // C1): a site in a shared run or in zero fill is stored as the word
        // it is, twelve bytes, and no run is cut; a site a run of its own
        // buffer holds is written in place.
        let len = self.image.len();
        let sites: usize = blocks.iter().map(|block| block.entries.len()).sum();
        self.image.patch_words_by(sites, |push| {
            for block in &blocks {
                for &(typ, offset) in &block.entries {
                    let Some(width) = RelocationKind::from_type(typ).map(RelocationKind::width)
                    else {
                        continue;
                    };
                    let Some(rva) = block.page_rva.checked_add(u32::from(offset)) else {
                        continue;
                    };
                    let (start, end) = (rva as usize, rva as usize + width);
                    if width == 0 || end > len {
                        continue;
                    }
                    push((start & !7) as u32);
                    if (end - 1) & !7 != start & !7 {
                        push(((end - 1) & !7) as u32);
                    }
                }
            }
        });
        let mut writer = crate::sparse_image::Writer::new(&mut self.image);
        let (sites, notes) = pe_relocations::apply_relocations_walk(&mut writer, &blocks, delta)
            .map_err(|error| PeLoadError::MalformedRelocations {
                block_index: error.block_index,
                reason: error.reason,
            })?;
        for note in notes {
            self.push_note(note);
        }
        self.relocations = sites
            .into_iter()
            .map(|site| RelocationSite {
                rva: site.rva,
                kind: site.kind,
            })
            .collect();
        self.relocation_blocks_walked = blocks.len();
        Ok(())
    }

    /// Record a walk's or a reader's note: [`record_note`].
    fn push_note(&mut self, note: LoadNote) {
        record_note(note, &mut self.diagnostics, &mut self.load_notes);
    }

    /// Map the image into `memory`: the headers read-only, then one mapping per
    /// section with that section's rights.
    ///
    /// The bytes go in through [`MemoryTrait::write_code`], which bypasses the
    /// permission check — a `.text` section is mapped without `WRITE`, and it
    /// still has to be written once, at load.
    ///
    /// Address space the image declares but no section claims is left
    /// **unmapped**. A guest that touches it faults naming the address, which
    /// is a finding; zero-filling it would answer a question this loader cannot
    /// answer.
    pub fn map_into<const PS: u64, M: MemoryTrait<PS>>(&self, memory: &mut M) -> Result<()> {
        // The headers really are mapped in a real process — `pe_symbolizer`
        // reads the export directory back out of guest memory, and
        // `GetModuleHandle` semantics depend on the `MZ` being there.
        let header_span = self
            .sections
            .iter()
            .map(|section| section.rva)
            .min()
            .unwrap_or_else(|| round_up_u32(self.size_of_headers, self.section_alignment));
        if header_span > 0 {
            self.map_span(memory, 0, header_span, Permission::READ, "the PE headers")?;
        }

        for section in &self.sections {
            let label = format!("section `{}`", section.name);
            self.map_span(
                memory,
                section.rva,
                section.mapped_size,
                section.permission,
                &label,
            )?;
        }
        Ok(())
    }

    fn map_span<const PS: u64, M: MemoryTrait<PS>>(
        &self,
        memory: &mut M,
        rva: u32,
        size: u32,
        permission: Permission,
        label: &str,
    ) -> Result<()> {
        let address = self.base + u64::from(rva);
        let size = (u64::from(size)).next_multiple_of(PS) as usize;
        memory
            .map(address, size, permission)
            .with_context(|| format!("mapping {label} at {address:#x} for {size:#x} bytes"))?;
        // Only what the image holds is written: the rest of the span is the
        // zero fill a fresh mapping already is (task FUZZ-F1).
        let start = rva as usize;
        for (at, bytes) in self.image.runs(start..start + size) {
            let address = self.base + at as u64;
            memory
                .write_code(address, bytes)
                .with_context(|| format!("writing {label} at {address:#x}"))?;
        }
        Ok(())
    }

    /// The base this image was mapped at.
    pub fn base(&self) -> u64 {
        self.base
    }

    /// Where the bytes came from — [`ImageSource::File`] unless something
    /// said otherwise (wave 6 task 8).
    pub fn source(&self) -> ImageSource {
        self.source
    }

    /// The same image, tagged as having come from `source`. A tag, not a
    /// transformation: the bytes are untouched.
    pub fn with_source(mut self, source: ImageSource) -> Self {
        self.source = source;
        self
    }

    /// The base the image asked for.
    pub fn preferred_base(&self) -> u64 {
        self.preferred_base
    }

    /// `base - preferred_base`, the amount every relocated site moved.
    pub fn relocation_delta(&self) -> u64 {
        self.base.wrapping_sub(self.preferred_base)
    }

    /// `IMAGE_FILE_MACHINE_*` from the file header.
    pub fn machine(&self) -> u16 {
        self.machine
    }

    /// Whether this is a 64-bit image.
    pub fn is_64_bit(&self) -> bool {
        self.machine == MACHINE_AMD64
    }

    /// `AddressOfEntryPoint` as the header states it — an RVA — or `None`
    /// when it is zero. What [`entry_point`](Self::entry_point) adds the base
    /// to; a reader that works in RVAs asks this and does no address
    /// arithmetic on a number from the file (wave 6 task 11).
    pub fn entry_point_rva(&self) -> Option<u32> {
        (self.entry_point_rva != 0).then_some(self.entry_point_rva)
    }

    /// The entry point as an absolute address, or `None` for an image that
    /// declares none.
    ///
    /// Zero is "no entry point", never "the image base": a DLL with no
    /// `DllMain` writes zero there, and treating that as an address would hand
    /// a caller the `MZ` header to execute.
    pub fn entry_point(&self) -> Option<u64> {
        (self.entry_point_rva != 0).then(|| self.base + u64::from(self.entry_point_rva))
    }

    /// Bytes of address space the image occupies — its `SizeOfImage`.
    pub fn size_of_image(&self) -> u64 {
        self.image.len() as u64
    }

    /// COFF `TimeDateStamp`. `0` means the field was unset in the header.
    pub fn time_date_stamp(&self) -> u32 {
        self.time_date_stamp
    }

    /// `IMAGE_SUBSYSTEM_*` value from the optional header.
    pub fn subsystem(&self) -> u16 {
        self.subsystem
    }

    /// `DllCharacteristics` from the optional header.
    pub fn dll_characteristics(&self) -> u16 {
        self.dll_characteristics
    }

    /// The mapped image, RVA-indexed: `SizeOfImage` bytes of address space
    /// of which only the present bytes are stored — the headers, each
    /// section's raw data, and what relocations wrote into zero fill; every
    /// other byte reads as zero. See [`SparseImage`] for how to read it.
    ///
    /// Until task FUZZ-F1 this was one flat `&[u8]` of `SizeOfImage` bytes,
    /// which a file of 1.5 KB could declare as 1 GiB.
    /// [`SparseImage::to_flat`] is that buffer, at that cost.
    pub fn image(&self) -> &SparseImage {
        &self.image
    }

    /// Overwrite the bytes at `va`, as a user's patch does.
    ///
    /// Everything that reads the image's bytes sees the new ones. What the load
    /// worked out from the headers (sections, directories, the entry point, the
    /// relocation sites) stays as it was. Refused whole when the range leaves the
    /// image or touches bytes the image never had
    /// ([`truncated_ranges`](Self::truncated_ranges)).
    pub fn patch(&mut self, va: u64, bytes: &[u8]) -> Result<()> {
        let rva = va
            .checked_sub(self.base)
            .ok_or_else(|| anyhow!("{va:#x} is below the image's base {:#x}", self.base))?;
        let end = rva.saturating_add(bytes.len() as u64);
        let missing = self
            .missing_ranges()
            .find(|range| rva < range.end && range.start < end);
        if let Some(range) = missing {
            bail!(
                "the image holds nothing at RVA {:#x}..{:#x}",
                range.start,
                range.end
            );
        }
        self.write_at_rva(rva, bytes)?;
        self.patched |= !bytes.is_empty();
        Ok(())
    }

    /// Whether [`patch`](Self::patch) changed this image.
    #[cfg(feature = "emulate")]
    pub(crate) fn is_patched(&self) -> bool {
        self.patched
    }

    /// The RVAs whose bytes neither the file nor the memory read back held.
    pub(crate) fn missing_ranges(&self) -> impl Iterator<Item = std::ops::Range<u64>> + '_ {
        let ranges = self.truncated.iter().chain(&self.absent);
        ranges.map(|&(rva, length)| u64::from(rva)..u64::from(rva) + u64::from(length))
    }

    /// Overwrite `bytes.len()` bytes of the mapped image at `rva`.
    ///
    /// Crate-private, and used by exactly one caller: [`crate::PeProcess`]
    /// initialising the `/GS` security cookie, which is the one thing the
    /// Windows loader writes into an image at load that is neither a base
    /// relocation nor the `ImageBase` rewrite above. It goes into the image
    /// rather than into a memory the process hands out for the same
    /// reason relocations do — see the header of [`crate::pe_process`]: the
    /// buffer is the *base* of the copy-on-write memory an executor runs
    /// against, so a value written here survives `reset_for_reuse`, and a
    /// value written into the overlay would not.
    ///
    /// Refuses a range that leaves the image rather than truncating it.
    pub(crate) fn write_at_rva(&mut self, rva: u64, bytes: &[u8]) -> Result<()> {
        let start = usize::try_from(rva)
            .ok()
            .filter(|&start| start <= self.image.len())
            .ok_or_else(|| {
                anyhow!(
                    "RVA {rva:#x} is outside the mapped image ({:#x} bytes)",
                    self.image.len()
                )
            })?;
        // Into the sparse image (task FUZZ-F1): in place, or — for a cookie
        // in zero fill — as the few bytes it is.
        if !self.image.write(start, bytes) {
            bail!(
                "{} bytes at RVA {rva:#x} run past the mapped image ({:#x} bytes)",
                bytes.len(),
                self.image.len()
            );
        }
        Ok(())
    }

    /// Where `OptionalHeader.ImageBase` sits in the mapped image, as
    /// `(rva, width)`.
    ///
    /// Public because it is the one range of a relocated image that differs
    /// from the file for a reason that is not a base relocation — see
    /// `rewrite_mapped_image_base` — and a
    /// test comparing two bases has to know that.
    pub fn image_base_field(&self) -> (usize, usize) {
        self.image_base_field
    }

    /// The section table, in file order.
    pub fn sections(&self) -> &[MappedSection] {
        &self.sections
    }

    #[cfg(test)]
    pub(crate) fn mark_code_page_for_test(&mut self, rva: u32) {
        let page = u64::from(rva) / CODE_PAGE;
        if let Some(word) = self.code_pages.get_mut((page / 64) as usize) {
            *word |= 1 << (page % 64);
        }
    }

    /// Whether `rva` lies in an **executable** section — one bit test on the
    /// page bitmap built at load, so a sweep over thousands of pointer slots
    /// or table entries asks this without a section search per slot (wave 6,
    /// audit decision D4). Executable means what the loader maps executable:
    /// [`characteristics_to_permission`] says `EXEC` iff `IMAGE_SCN_MEM_EXECUTE`,
    /// so a section marked `IMAGE_SCN_CNT_CODE` without `MEM_EXECUTE` is not
    /// code here either, and a writable executable section (a packer's) is.
    /// The headers are never code; an RVA past `SizeOfImage` is not code.
    pub fn is_code_rva(&self, rva: u32) -> bool {
        let page = u64::from(rva) / CODE_PAGE;
        let word = page / 64;
        let bit = page % 64;
        self.code_pages
            .get(word as usize)
            .is_some_and(|bits| bits & (1u64 << bit) != 0)
    }

    /// This image as read-only guest memory at its base — see
    /// [`ImageMemory`].
    pub fn as_memory(&self) -> ImageMemory<'_> {
        ImageMemory::new(self)
    }

    /// The TLS callback array — every callback VA in order, the null
    /// terminator dropped — or an empty list for an image with no TLS
    /// directory or a null `AddressOfCallBacks`. The same walk as
    /// [`tls_directory`](Self::tls_directory), bounded by
    /// [`MAX_TLS_CALLBACKS`], read at the image's own pointer width;
    /// **nothing runs**. Every entry lies inside the image or the read is
    /// refused naming the entry (the walk's rule since production item X6);
    /// `pe_seeds::entry_points` additionally holds each to an executable
    /// section.
    pub fn tls_callbacks(&self) -> Result<Vec<u64>> {
        Ok(self
            .tls_directory()?
            .map(|directory| directory.callbacks)
            .unwrap_or_default())
    }

    /// `OptionalHeader.SizeOfHeaders` — how many bytes of the file are copied
    /// verbatim to RVA 0.
    ///
    /// Public because it is the boundary between the header bytes the file
    /// supplies and the zero fill up to the first section, and a comparison
    /// against a Windows mapping that commits only the file-backed pages has to
    /// know where that boundary is. See
    /// `rdex/tests/pe_process_host_oracle.rs`.
    pub fn size_of_headers(&self) -> u32 {
        self.size_of_headers
    }

    /// Data directory `index` as `(rva, size)`, or `None` when the image
    /// declares fewer directories, leaves the slot empty, or declares a zero
    /// size for it.
    ///
    /// Prefer [`Self::data_directory_rva`] for directories Windows walks by RVA
    /// alone (notably imports): a zero *size* with a non-zero RVA is still a
    /// present directory there.
    ///
    /// **This is the authority for every reader over a file image.** After a
    /// [`DirectoryPolicy::Lenient`] drop the slot answers `None` here while
    /// the mapped header bytes still carry the file's numbers, so
    /// [`mapped_data_directory`] over a memory this image was mapped into
    /// answers the file's slot — by design: the header page is the file's,
    /// byte for byte as the host maps it, and the memory-side readers bound
    /// what they read by their own rules (fix round 1, L5).
    ///
    /// One slot keeps a number that is not to be read: an import or
    /// delay-import directory whose declared *size* runs past `SizeOfImage`
    /// under `Lenient` is kept as the file spelled it (`PE0017` names it),
    /// because the loader and `read_pe_imports` walk those by RVA to the null
    /// descriptor and never read the size — a caller that bounds a read by
    /// this size must check [`Self::diagnostics`] for `PE0017` first, or use
    /// [`Self::data_directory_rva`] (task-1 re-review, N1). Since task R25.4
    /// the export slot is the same (`PE0135`): kept with a size past
    /// `SizeOfImage`, which is no extent.
    pub fn data_directory(&self, index: usize) -> Option<(u32, u32)> {
        match self.directories.get(index) {
            Some(&(rva, size)) if rva != 0 && size != 0 => Some((rva, size)),
            _ => None,
        }
    }

    /// Data-directory RVA when present, even if the declared size is zero.
    ///
    /// Windows ignores the size field for the import directory and walks the
    /// descriptor chain to a null terminator. Using only [`Self::data_directory`]
    /// would treat those images as importing nothing.
    pub fn data_directory_rva(&self, index: usize) -> Option<u32> {
        match self.directories.get(index) {
            Some(&(rva, _)) if rva != 0 => Some(rva),
            _ => None,
        }
    }

    /// Every relocation site the loader walked, including the `ABSOLUTE`
    /// padding entries.
    ///
    /// Recorded so a rebase can be checked against them: load the same file at
    /// two bases, and every byte that differs must belong to one of these and
    /// differ by exactly the delta. That check needs no oracle, and it is the
    /// one this component most needs, because a wrong relocation is invisible
    /// until it is fatal.
    pub fn relocations(&self) -> &[RelocationSite] {
        &self.relocations
    }

    /// Every leniency the load took by the Windows loader's rule rather than
    /// `object`'s, by code — see `pe_load_note.rs` for the catalogue — plus
    /// `PE1003`, which is not a leniency but a statement of what was *not*
    /// read: a load at the preferred base carries it whenever the image has
    /// a relocation directory, because the loader does not walk the table
    /// there and neither does this (the brief mandates the note). Apart from
    /// that one, empty for an image nothing unusual was accepted on; never
    /// silent otherwise.
    pub fn load_notes(&self) -> &[LoadNote] {
        &self.load_notes
    }

    /// Everything the load found, by code and severity — wave 6 task 1,
    /// VectRE item 28. Every [`load_notes`](Self::load_notes) entry is here
    /// as a `Note` with its `PE1nnn` code; a lenient policy's drops
    /// (`PE0002`, `PE0012`) and short mappings (`PE0008`) are `Degraded`;
    /// the DVRT finding (`PE0014`) is a `Note`. Never a `Refused` entry: a
    /// refusal is the `Err` of [`load_with`](Self::load_with), not a
    /// property of an image that loaded. Empty for a file nothing was said
    /// about — which, at the preferred base, means a file with no relocation
    /// directory and no load config DVRT, since `PE1003` and `PE0014` are
    /// statements rather than leniencies.
    pub fn diagnostics(&self) -> &Diagnostics {
        &self.diagnostics
    }

    /// How many relocation blocks the load walked: zero at the preferred
    /// base. The corpus oracle records the largest count it sees against
    /// [`crate::pe_relocations::MAX_RELOCATION_BLOCKS`].
    pub fn relocation_blocks_walked(&self) -> usize {
        self.relocation_blocks_walked
    }

    /// [`crate::pe_relocations::DirectoryBytes::site_limit`] for this image.
    pub(crate) fn relocation_site_limit(&self) -> usize {
        self.relocation_site_limit
    }

    /// [`crate::pe_relocations::DirectoryBytes::cut_sites`] for this image.
    pub(crate) fn relocation_sites_cut(&self) -> bool {
        self.relocation_sites_cut
    }

    /// `(rva, length)` of every range of the image that is zero because the
    /// **file ended inside the section's declared raw bytes** and the load
    /// ran under [`TruncatedFilePolicy::MapWhatIsThere`] — one per `PE0008`
    /// entry, in section order; empty under [`TruncatedFilePolicy::Refuse`]
    /// (`load`), where such a file is refused. A reader cannot tell mapped
    /// zeros from file zeros, so a reader over this image asks here before
    /// trusting a table that overlaps one of these ranges
    /// (`read_pe_exports_with_diagnostics` does, `PE0016`); the never-panic
    /// harness and the consumer's own readers get the same list (fix round
    /// 1, L6). A sector's tail past the declared size is not here: that is
    /// zero under every policy, as the host maps it (`PE1011`).
    pub fn truncated_ranges(&self) -> &[(u32, u32)] {
        &self.truncated
    }

    /// Whether the file header says the relocations were stripped.
    pub fn relocations_are_stripped(&self) -> bool {
        self.file_characteristics & pe::IMAGE_FILE_RELOCS_STRIPPED.0 != 0
    }

    /// `IMAGE_FILE_HEADER.Characteristics`, unmodified.
    pub fn file_characteristics(&self) -> u16 {
        self.file_characteristics
    }

    /// Whether the file header says this is a DLL (`IMAGE_FILE_DLL`) — the
    /// entry point is then `DllMain`'s CRT wrapper, called by the loader with
    /// a reason, not a program's start.
    pub fn is_dll(&self) -> bool {
        self.file_characteristics & pe::IMAGE_FILE_DLL.0 != 0
    }

    /// Whether this image carries base relocations, and can therefore be moved.
    pub fn is_relocatable(&self) -> bool {
        !self.relocations_are_stripped()
            && self
                .data_directory(pe::IMAGE_DIRECTORY_ENTRY_BASERELOC)
                .is_some()
    }

    /// The image's TLS directory, **at this image's own pointer width**, or
    /// `None` for an image that declares none.
    ///
    /// # Why this is here at all, and why the width is the whole point
    ///
    /// Stage 5's non-goals say no TLS callback runs automatically, *"they are
    /// parsed and exposed, so a caller may run one deliberately"*. Nothing
    /// parsed them, at either width, until production item **X6** — and X6's
    /// last bullet is that `IMAGE_TLS_DIRECTORY` is a **different structure**
    /// at 32 bits, so the moment a PE32 image is accepted, a reader written
    /// for the 64-bit shape does not fail. It reads `AddressOfCallBacks` out
    /// of the four bytes that hold the top half of `EndAddressOfRawData` and
    /// the bottom half of `AddressOfIndex`, and hands back a plausible pointer
    /// into the image. That is "exposes garbage" in the exact sense the bullet
    /// meant, and it is the reason this is `40`/`24` rather than `40`.
    ///
    /// | field | PE32+ offset | PE32 offset |
    /// |---|---|---|
    /// | `StartAddressOfRawData` | 0, 8 bytes | 0, 4 bytes |
    /// | `EndAddressOfRawData` | 8 | 4 |
    /// | `AddressOfIndex` | 16 | 8 |
    /// | `AddressOfCallBacks` | 24 | 12 |
    /// | `SizeOfZeroFill` | 32, 4 bytes | 16, 4 bytes |
    /// | `Characteristics` | 36, 4 bytes | 20, 4 bytes |
    ///
    /// # These are virtual addresses, and they are already relocated
    ///
    /// Every field above the last two is a **VA**, not an RVA — the one place
    /// in the PE format where the directory holds absolute addresses — which is
    /// why an image with a TLS directory always carries base relocations for
    /// them. This runs after `relocate`, so the values read
    /// here are relative to [`base`](Self::base) and not to
    /// [`preferred_base`](Self::preferred_base). The conversions below subtract
    /// `base` for exactly that reason, and refuse a value that does not land
    /// inside the image rather than returning an RVA computed from the wrong
    /// origin.
    ///
    /// **Nothing runs.** [`TlsDirectory::callbacks`] is a list of addresses a
    /// caller may `call_function` deliberately; this loader does not, and the
    /// non-goal is unchanged.
    pub fn tls_directory(&self) -> Result<Option<TlsDirectory>> {
        let Some((rva, declared_size)) = self.data_directory(pe::IMAGE_DIRECTORY_ENTRY_TLS) else {
            return Ok(None);
        };
        let pointer = if self.is_64_bit() { 8usize } else { 4 };
        let needed = pointer * 4 + 8;
        if u64::from(rva) + needed as u64 > self.size_of_image() {
            bail!(
                "this image's TLS directory at RVA {rva:#x} needs {needed:#x} bytes at its \
                 {}-bit layout and the image is only {:#x} bytes",
                pointer * 8,
                self.size_of_image()
            );
        }
        if (declared_size as usize) < needed {
            bail!(
                "this image declares a {declared_size:#x}-byte TLS directory, too small for the \
                 {needed:#x}-byte IMAGE_TLS_DIRECTORY{} its optional header's width calls for. \
                 Reading it anyway would take AddressOfCallBacks from whatever follows",
                pointer * 8
            );
        }

        let at = rva as usize;
        let field = |index: usize| -> u64 {
            let start = at + index * pointer;
            match pointer {
                8 => self.image.read_u64(start).expect("inside the image"),
                _ => u64::from(self.image.read_u32(start).expect("inside the image")),
            }
        };
        let tail = at + pointer * 4;
        let size_of_zero_fill = self.image.read_u32(tail).expect("inside the image");
        let characteristics = self.image.read_u32(tail + 4).expect("inside the image");

        let callbacks_va = field(3);
        let callbacks = self.read_tls_callbacks(callbacks_va, pointer)?;

        Ok(Some(TlsDirectory {
            raw_data_start: field(0),
            raw_data_end: field(1),
            index_address: field(2),
            callbacks_address: callbacks_va,
            size_of_zero_fill,
            characteristics,
            callbacks,
        }))
    }

    /// The null-terminated array of callback VAs at `va`, read at `pointer`
    /// bytes a step.
    ///
    /// A **null** `AddressOfCallBacks` is the ordinary case — an image with
    /// `__declspec(thread)` data and no `TlsCallback` writes zero — and means
    /// no callbacks, not a malformed directory. A non-null one that does not
    /// point inside the image is an error, because the alternative is handing a
    /// caller a list of addresses to call that came from reading the wrong
    /// bytes.
    fn read_tls_callbacks(&self, va: u64, pointer: usize) -> Result<Vec<u64>> {
        if va == 0 {
            return Ok(Vec::new());
        }
        let mut callbacks = Vec::new();
        let mut cursor = va;
        loop {
            let Some(rva) = cursor.checked_sub(self.base).filter(|rva| {
                rva.checked_add(pointer as u64)
                    .is_some_and(|end| end <= self.size_of_image())
            }) else {
                bail!(
                    "this image's TLS callback array runs to {cursor:#x}, outside the {:#x} bytes \
                     mapped at {:#x}. The array is null-terminated and these are virtual \
                     addresses, so either the terminator is missing or the directory was read at \
                     the wrong width",
                    self.size_of_image(),
                    self.base
                );
            };
            let start = rva as usize;
            let entry = match pointer {
                8 => self.image.read_u64(start).expect("inside the image"),
                _ => u64::from(self.image.read_u32(start).expect("inside the image")),
            };
            if entry == 0 {
                return Ok(callbacks);
            }
            // Every entry is checked, not just the cursor. The whole point of
            // exposing this list is that a caller may deliberately *call* one
            // of these addresses, and an address that is not inside the image
            // is the "exposes garbage" outcome X6's bullet names — most likely
            // because the directory was read at the wrong width, since the
            // 32-bit structure's tail is where the 64-bit one's
            // `AddressOfCallBacks` lives. Measured over the 19 real 32-bit
            // system DLLs that carry a TLS directory: every callback is inside
            // its own image.
            if entry < self.base || entry >= self.base + self.size_of_image() {
                bail!(
                    "this image's TLS callback array at {va:#x} holds {entry:#x}, which is not \
                     inside the {:#x} bytes mapped at {:#x}. A callback address outside the image \
                     is not something to hand a caller to run",
                    self.size_of_image(),
                    self.base
                );
            }
            // A bound: an image claiming more TLS callbacks than this has a
            // corrupt array, and walking it to the end of the image to find out
            // is how a parser becomes a denial of service.
            if callbacks.len() >= MAX_TLS_CALLBACKS {
                bail!(
                    "this image's TLS callback array at {va:#x} has more than \
                     {MAX_TLS_CALLBACKS} entries without a null terminator"
                );
            }
            callbacks.push(entry);
            cursor += pointer as u64;
        }
    }
}

// The most TLS callbacks `PeImage::tls_directory` will walk before calling
// the array malformed — see the ceilings registry.
use crate::limits::{MAX_TLS_CALLBACKS, MAX_TRUNCATED_ENTRIES};

/// An image's TLS directory, read at the image's own pointer width.
///
/// Every address here is a **virtual address at the base the image was mapped
/// at**, not an RVA — see [`PeImage::tls_directory`] for why, and for the two
/// different structures this one type is read out of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsDirectory {
    /// `StartAddressOfRawData`: where the template for each thread's TLS block
    /// begins.
    pub raw_data_start: u64,
    /// `EndAddressOfRawData`.
    pub raw_data_end: u64,
    /// `AddressOfIndex`: where the loader stores the TLS index it assigned.
    /// Nothing here assigns one — no thread is created — so this is exposed
    /// rather than written.
    pub index_address: u64,
    /// `AddressOfCallBacks`, or `0` for an image with TLS data and no
    /// callbacks.
    pub callbacks_address: u64,
    /// `SizeOfZeroFill`: bytes past the raw template that are zeroed.
    pub size_of_zero_fill: u32,
    /// `Characteristics`, whose only defined content is the alignment in bits
    /// 20-23.
    pub characteristics: u32,
    /// Every callback address in the array, in order, with the null terminator
    /// dropped. **Empty is the common case.** Nothing runs these; Stage 5's
    /// non-goal is that they are parsed and exposed so a caller can run one
    /// deliberately.
    pub callbacks: Vec<u64>,
}

impl TlsDirectory {
    /// Bytes of the per-thread TLS template, raw plus zero fill.
    ///
    /// `None` when `EndAddressOfRawData` is below `StartAddressOfRawData`,
    /// which is a malformed directory rather than an empty one — reported as
    /// an absence here because this is a query and not a load.
    pub fn template_size(&self) -> Option<u64> {
        self.raw_data_end
            .checked_sub(self.raw_data_start)?
            .checked_add(u64::from(self.size_of_zero_fill))
    }
}

// ===========================================================================
// The image as guest memory, read-only
// ===========================================================================

/// A read-only [`MemoryTrait`] view of a [`PeImage`]: the mapped image at
/// its base, readable, nothing else mapped, nothing writable. What lets the
/// guest-memory readers — [`crate::pe_exception::read_unwind_info`],
/// [`crate::pe_exception::scope_table_of`],
/// [`crate::pe_exception::chain_parent`], task 3's `FuncInfo` readers —
/// run over a file without mapping it into an engine first. `map`, `unmap`
/// and `protect` are refused, and `find_region_mut` answers `None`: the
/// image is borrowed. [`PeImage::as_memory`] is the constructor most callers
/// want.
pub struct ImageMemory<'a> {
    image: &'a PeImage,
}

impl<'a> ImageMemory<'a> {
    /// The view over `image`.
    pub fn new(image: &'a PeImage) -> Self {
        ImageMemory { image }
    }

    fn contains(&self, addr: u64) -> bool {
        addr >= self.image.base() && addr - self.image.base() < self.image.size_of_image()
    }

    /// Of the image read back out of a memory, the range holding `rva` the
    /// memory did not hold: `Err(end)`; else `Ok(next)`, where the next
    /// such range starts (`u64::MAX` when none). Empty for a file image
    /// (task ARCH-AUDIT-2a1, O3).
    fn absent(&self, rva: u64) -> Result<u64, u64> {
        let absent = &self.image.absent;
        let index = absent.partition_point(|&(from, len)| u64::from(from) + u64::from(len) <= rva);
        match absent.get(index) {
            Some(&(from, len)) if u64::from(from) <= rva => Err(u64::from(from) + u64::from(len)),
            Some(&(from, _)) => Ok(u64::from(from)),
            None => Ok(u64::MAX),
        }
    }
}

impl MemoryTrait for ImageMemory<'_> {
    fn find_region(&self, addr: u64) -> Option<MemoryRegionRef<'_>> {
        // The run of present bytes holding `addr`, or a view of the zero
        // fill it lies in (task FUZZ-F1): regions from `addr` on, so a read
        // walks the image run by run and never copies zero fill it does
        // not return.
        if !self.contains(addr) {
            return None;
        }
        // A page the memory an image was read back from did not hold is no
        // region: a read of it fails as unmapped, naming the address (task
        // ARCH-AUDIT-2a1, O3; it lent zeros before), and a region stops
        // where the next such page starts.
        let next_absent = self.absent(addr - self.image.base()).ok()?;
        let rva = usize::try_from(addr - self.image.base()).ok()?;
        let chunk = self.image.image().view_at(rva)?;
        let chunk = &chunk[..chunk
            .len()
            .min(usize::try_from(next_absent - rva as u64).unwrap_or(usize::MAX))];
        // A region ends at or below the top of the address space: an image
        // mapped where `base + SizeOfImage` passes it (the lenient loader
        // maps one) answers up to the last address, and not past it — a
        // region whose end wraps is one the region arithmetic panics on
        // (found by the pe_image fuzz oracle of task FUZZ-F1; the flat image
        // had the same region, from the base).
        let room = usize::try_from(u64::MAX - addr).unwrap_or(usize::MAX);
        if room == 0 {
            return None;
        }
        Some(MemoryRegionRef {
            address: addr,
            data: &chunk[..chunk.len().min(room)],
            permissions: Permission::READ,
        })
    }

    fn find_region_mut(&mut self, _addr: u64) -> Option<MemoryRegionMut<'_>> {
        None
    }

    /// Below the image and above it nothing is mapped; inside it, a run of
    /// the image's present bytes is held and its zero fill reads as zero
    /// (task FUZZ-F1 round 1).
    fn stretch_at(&self, addr: u64) -> Stretch {
        let base = self.image.base();
        let top = base.saturating_add(self.image.size_of_image());
        if addr < base {
            return Stretch::Absent { end: base };
        }
        if addr >= top {
            return Stretch::Absent { end: u64::MAX };
        }
        let next_absent = match self.absent(addr - base) {
            Err(end) => {
                return Stretch::Absent {
                    end: base.saturating_add(end),
                };
            }
            Ok(next) => base.saturating_add(next),
        };
        let Some((held, end)) = usize::try_from(addr - base)
            .ok()
            .and_then(|rva| self.image.image().stretch_at(rva))
        else {
            return Stretch::Unknown;
        };
        let end = base.saturating_add(end as u64).min(next_absent);
        if held {
            Stretch::Held { end }
        } else {
            Stretch::Zero { end }
        }
    }

    fn materialize_run(&self, addr: u64, dst: &mut [u8]) -> remu64::Result<MaterializedRun> {
        let (end, mapped) = match self.stretch_at(addr) {
            Stretch::Held { end } | Stretch::Zero { end } => (end, true),
            Stretch::Absent { end } => (end, false),
            _ => return Ok(MaterializedRun::Unsupported),
        };
        let max = usize::try_from(end.saturating_sub(addr)).unwrap_or(usize::MAX);
        let Some(len) = NonZeroUsize::new(dst.len().min(max)) else {
            return Ok(MaterializedRun::Unsupported);
        };
        if !mapped {
            return Ok(MaterializedRun::Unmapped { len });
        }
        // The static image's only mapped permission is READ, independently
        // of whether its selected region holds bytes or backed zero fill.
        self.read(addr, &mut dst[..len.get()])?;
        Ok(MaterializedRun::Mapped {
            len,
            permissions: Permission::READ,
        })
    }

    fn permissions(&self, addr: u64) -> remu64::Result<Permission> {
        if self.contains(addr) && self.absent(addr - self.image.base()).is_ok() {
            Ok(Permission::READ)
        } else {
            Err(EmulatorError::UnmappedMemory {
                address: addr,
                size: 1,
                kind: AccessKind::Read,
            })
        }
    }

    fn map(&mut self, _addr: u64, _size: usize, _perms: Permission) -> remu64::Result<()> {
        Err(EmulatorError::InvalidArgument(
            "ImageMemory is a read-only view of a PeImage; nothing can be mapped into it".into(),
        ))
    }

    fn unmap(&mut self, _addr: u64, _size: usize) -> remu64::Result<()> {
        Err(EmulatorError::InvalidArgument(
            "ImageMemory is a read-only view of a PeImage; nothing can be unmapped from it".into(),
        ))
    }

    fn protect(&mut self, _addr: u64, _size: usize, _perms: Permission) -> remu64::Result<()> {
        Err(EmulatorError::InvalidArgument(
            "ImageMemory is a read-only view of a PeImage; its pages cannot be re-protected".into(),
        ))
    }
}

// ===========================================================================
// The headers of a module mapped in guest memory
// ===========================================================================

/// `IMAGE_DOS_HEADER.e_magic`, `"MZ"`.
pub(crate) const DOS_MAGIC: u16 = 0x5A4D;
/// `IMAGE_DOS_HEADER.e_lfanew`.
const E_LFANEW_OFFSET: u64 = 0x3c;
/// `IMAGE_NT_HEADERS.Signature`, `"PE\0\0"`.
pub(crate) const PE_SIGNATURE: u32 = 0x0000_4550;
/// `IMAGE_FILE_HEADER.NumberOfSections`, from the signature.
const NUMBER_OF_SECTIONS_OFFSET: u64 = 6;
/// `IMAGE_FILE_HEADER.Characteristics`, from the signature.
const FILE_CHARACTERISTICS_OFFSET: u64 = 22;
/// The optional header follows the 4-byte signature and the 20-byte
/// `IMAGE_FILE_HEADER`.
const OPTIONAL_HEADER_OFFSET: u64 = 0x18;
/// `IMAGE_NT_OPTIONAL_HDR32_MAGIC`.
pub(crate) const PE32_MAGIC: u16 = 0x10b;
/// `IMAGE_NT_OPTIONAL_HDR64_MAGIC`.
pub(crate) const PE32PLUS_MAGIC: u16 = 0x20b;
/// `AddressOfEntryPoint`, at the same offset in both optional headers.
const ENTRY_POINT_OFFSET: u64 = 0x10;
/// `SizeOfImage`, at the same offset in both optional headers.
const SIZE_OF_IMAGE_OFFSET: u64 = 0x38;
/// `IMAGE_OPTIONAL_HEADER32.NumberOfRvaAndSizes`.
const NUMBER_OF_RVA_AND_SIZES_OFFSET_32: u64 = 0x5c;
/// `IMAGE_OPTIONAL_HEADER64.NumberOfRvaAndSizes`.
const NUMBER_OF_RVA_AND_SIZES_OFFSET_64: u64 = 0x6c;
/// `IMAGE_OPTIONAL_HEADER32.DataDirectory[0]`.
const DATA_DIRECTORY_OFFSET_32: u64 = 0x60;
/// `IMAGE_OPTIONAL_HEADER64.DataDirectory[0]`.
const DATA_DIRECTORY_OFFSET_64: u64 = 0x70;
/// `sizeof(IMAGE_DATA_DIRECTORY)`.
const DATA_DIRECTORY_ENTRY_SIZE: u64 = 8;
/// `IMAGE_NUMBEROF_DIRECTORY_ENTRIES`: the most directory slots an optional
/// header has, whatever `NumberOfRvaAndSizes` declares.
pub const IMAGE_NUMBEROF_DIRECTORY_ENTRIES: u32 = 16;
/// `SizeOfHeaders`, at the same offset in both optional headers.
const SIZE_OF_HEADERS_OFFSET: u64 = 0x3c;

/// What the headers of a module **mapped in guest memory** say, read at its
/// base by [`mapped_headers`] — the fields a consumer that has a dump and a
/// module base needs before it can ask for any directory.
///
/// Every field is a number the guest's memory held; nothing here has been
/// checked against anything but the refusals `mapped_headers` names (six, listed
/// there) and the 16-slot cap on `number_of_directories`.
/// Consumer: `vect-image/src/minidump.rs` (VectRE's `mapped_headers`, which
/// this replaces) and the entry point of a dump's module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MappedHeaders {
    /// Whether the optional header is PE32+ (`0x20b`) rather than PE32.
    pub is_64_bit: bool,
    /// `AddressOfEntryPoint`; zero means the image declares none.
    pub entry_rva: u32,
    /// `SizeOfImage`, at most [`MAX_IMAGE_SIZE`].
    pub size_of_image: u32,
    /// `NumberOfRvaAndSizes`: how many directory slots the optional header
    /// declares. A slot at or past this does not exist, whatever bytes sit
    /// where it would be.
    pub number_of_directories: u32,
    /// The RVA of the optional header — `e_lfanew + 0x18` — so a consumer
    /// can reach a field this struct does not carry.
    pub optional_header_rva: u32,
    /// `IMAGE_FILE_HEADER.NumberOfSections`.
    pub section_count: u16,
    /// `IMAGE_FILE_HEADER.Characteristics` (`IMAGE_FILE_DLL`,
    /// `IMAGE_FILE_EXECUTABLE_IMAGE`, …).
    pub characteristics: u16,
}

impl MappedHeaders {
    /// The RVA of data directory slot `index`, or `None` when the optional
    /// header declares fewer slots than that — the one place the directory
    /// array's arithmetic is done, so [`mapped_data_directory`] and every
    /// walker that goes through it agree on where a slot is.
    ///
    /// The declared count is capped at [`IMAGE_NUMBEROF_DIRECTORY_ENTRIES`]
    /// (16): the loader ignores a larger `NumberOfRvaAndSizes`, and without
    /// the cap slot 16 of an image declaring 0x20 would be the first section
    /// header's bytes handed back as `(rva, size)`.
    pub fn directory_slot_rva(&self, index: usize) -> Option<u32> {
        let index = u64::try_from(index).ok()?;
        if index
            >= u64::from(
                self.number_of_directories
                    .min(IMAGE_NUMBEROF_DIRECTORY_ENTRIES),
            )
        {
            return None;
        }
        let array = if self.is_64_bit {
            DATA_DIRECTORY_OFFSET_64
        } else {
            DATA_DIRECTORY_OFFSET_32
        };
        let slot = u64::from(self.optional_header_rva)
            .checked_add(array)?
            .checked_add(index.checked_mul(DATA_DIRECTORY_ENTRY_SIZE)?)?;
        u32::try_from(slot).ok()
    }
}

/// The headers of the module mapped at `base` in guest memory — the one PE
/// header walk this crate makes over guest memory.
/// [`crate::pe_exception::mapped_exception_directory`], the `FindResource`
/// shims and `PeSymbolizer` all go through it (hardening wave 5, task 7: until
/// then each restated the walk), so what a PE header *is* to a memory reader
/// is decided here once.
///
/// Refuses by name: no `MZ` at `base`, no `PE\0\0` at `e_lfanew`, an
/// optional-header magic that is neither PE32 nor PE32+, a `SizeOfImage`
/// above [`MAX_IMAGE_SIZE`] — the bound every directory reader applies before
/// it allocates, so it is applied to the header once rather than by each
/// caller — and headers that do not lie inside the module's own
/// `SizeOfHeaders` (itself inside `SizeOfImage`), so an `e_lfanew` pointing
/// into whatever is mapped after the module is refused rather than
/// followed. A read that fails — for a minidump, headers the dump did not
/// capture — is an error naming what was being read. "This module has no
/// such directory" is never an error here; that is [`mapped_data_directory`]'s
/// `None`.
///
/// Every address is `base + something` where `base` and `e_lfanew` are the
/// guest's numbers: each sum is `checked_add`ed and an overflow is refused
/// naming the field, never wrapped.
pub fn mapped_headers(memory: &dyn MemoryTrait, base: u64) -> Result<MappedHeaders> {
    let context = |what: &str| format!("reading the {what} of the module mapped at {base:#x}");
    let field = |at: u64, offset: u64, what: &str| {
        at.checked_add(offset).ok_or_else(|| {
            anyhow!(
                "the module mapped at {base:#x} is too close to the end of the address space to hold its {what} at offset {offset:#x} from {at:#x}"
            )
        })
    };

    let dos_magic = memory
        .read_u16(base)
        .with_context(|| context("DOS header"))?;
    if dos_magic != DOS_MAGIC {
        bail!("the module mapped at {base:#x} does not begin with `MZ` ({dos_magic:#06x})");
    }
    let e_lfanew = memory
        .read_u32(field(base, E_LFANEW_OFFSET, "e_lfanew")?)
        .with_context(|| context("DOS header's e_lfanew"))?;
    let nt_headers = field(base, u64::from(e_lfanew), "PE signature")?;
    let signature = memory
        .read_u32(nt_headers)
        .with_context(|| context("PE signature"))?;
    if signature != PE_SIGNATURE {
        bail!(
            "the module mapped at {base:#x} has no `PE\\0\\0` at e_lfanew {e_lfanew:#x} ({signature:#010x})"
        );
    }
    let section_count = memory
        .read_u16(field(
            nt_headers,
            NUMBER_OF_SECTIONS_OFFSET,
            "NumberOfSections",
        )?)
        .with_context(|| context("NumberOfSections"))?;
    let characteristics = memory
        .read_u16(field(
            nt_headers,
            FILE_CHARACTERISTICS_OFFSET,
            "Characteristics",
        )?)
        .with_context(|| context("file header Characteristics"))?;

    let optional_header = field(nt_headers, OPTIONAL_HEADER_OFFSET, "optional header")?;
    let optional_header_rva = u32::try_from(optional_header - base).map_err(|_| {
        anyhow!(
            "the module mapped at {base:#x} declares e_lfanew {e_lfanew:#x}, which puts its optional header more than 4 GiB above the base"
        )
    })?;
    let magic = memory
        .read_u16(optional_header)
        .with_context(|| context("optional header magic"))?;
    let (is_64_bit, directories_offset) = match magic {
        PE32PLUS_MAGIC => (true, NUMBER_OF_RVA_AND_SIZES_OFFSET_64),
        PE32_MAGIC => (false, NUMBER_OF_RVA_AND_SIZES_OFFSET_32),
        other => bail!(
            "the module mapped at {base:#x} has an optional-header magic of {other:#06x}, which is neither PE32 ({PE32_MAGIC:#x}) nor PE32+ ({PE32PLUS_MAGIC:#x})"
        ),
    };
    let entry_rva = memory
        .read_u32(field(
            optional_header,
            ENTRY_POINT_OFFSET,
            "AddressOfEntryPoint",
        )?)
        .with_context(|| context("AddressOfEntryPoint"))?;
    let size_of_image = memory
        .read_u32(field(optional_header, SIZE_OF_IMAGE_OFFSET, "SizeOfImage")?)
        .with_context(|| context("SizeOfImage"))?;
    if u64::from(size_of_image) > MAX_IMAGE_SIZE {
        bail!(
            "the module mapped at {base:#x} declares SizeOfImage = {size_of_image:#x}, above the {MAX_IMAGE_SIZE:#x} this loader will map (pe_image::MAX_IMAGE_SIZE); nothing its directories declare is trusted either"
        );
    }
    let number_of_directories = memory
        .read_u32(field(
            optional_header,
            directories_offset,
            "NumberOfRvaAndSizes",
        )?)
        .with_context(|| context("NumberOfRvaAndSizes"))?;

    // The headers must lie where the loader maps headers: inside
    // `SizeOfHeaders`, which is inside `SizeOfImage`. Without this, an
    // `e_lfanew` patched to point past the module's own pages — into the
    // next module mapped behind it, say — reads that module's optional
    // header and directories as this one's, and every number above came
    // from the wrong image with nothing refused (task-7 review, L3; the
    // three walkers this replaced all had the gap). Windows refuses such an
    // `e_lfanew` at load, so a legitimate dump never carries one; a tampered
    // dump is exactly the input this must not follow. The extent is the
    // optional header through its last declared directory slot — the bytes
    // this walk and `directory_slot` read.
    let size_of_headers = memory
        .read_u32(field(
            optional_header,
            SIZE_OF_HEADERS_OFFSET,
            "SizeOfHeaders",
        )?)
        .with_context(|| context("SizeOfHeaders"))?;
    if size_of_headers > size_of_image {
        bail!(
            "the module mapped at {base:#x} declares SizeOfHeaders = {size_of_headers:#x} inside a SizeOfImage of {size_of_image:#x}: the headers do not fit in the image they describe"
        );
    }
    let directory_array = directories_offset + 4;
    let headers_end = u64::from(optional_header_rva)
        + directory_array
        + u64::from(number_of_directories.min(IMAGE_NUMBEROF_DIRECTORY_ENTRIES))
            * DATA_DIRECTORY_ENTRY_SIZE;
    if headers_end > u64::from(size_of_headers) {
        bail!(
            "the module mapped at {base:#x} declares e_lfanew {e_lfanew:#x}, which puts its optional header and {number_of_directories} directory slots at RVA {optional_header_rva:#x}..{headers_end:#x}, past its own SizeOfHeaders {size_of_headers:#x}; the bytes there are not this module's headers"
        );
    }

    Ok(MappedHeaders {
        is_64_bit,
        entry_rva,
        size_of_image,
        number_of_directories,
        optional_header_rva,
        section_count,
        characteristics,
    })
}

/// Why [`mapped_sections`] gave no section table (task FACADE4, VectRE R20).
/// One variant per refusal; [`code`](Self::code) is the registry code.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MappedSectionsError {
    /// `PE0326`: [`mapped_headers`] refused the headers at `base`, or an
    /// optional-header field the table needs (`SizeOfOptionalHeader`,
    /// `SectionAlignment`, `FileAlignment`, `SizeOfHeaders`) could not be
    /// read.
    Headers {
        /// The module's base.
        base: u64,
        /// The sentence, with its causes.
        reason: String,
    },
    /// `PE0327`: the section table runs past `SizeOfHeaders`. The memory
    /// manager maps a module's headers as its first `SizeOfHeaders` bytes
    /// and the sections after them, so bytes past that are section data, not
    /// section headers.
    TableOutsideHeaders {
        /// The module's base.
        base: u64,
        /// The table's RVA: the optional header's plus
        /// `SizeOfOptionalHeader`.
        table_rva: u64,
        /// `NumberOfSections`.
        count: u16,
        /// `SizeOfHeaders`.
        size_of_headers: u32,
    },
    /// `PE0328`: the memory does not hold section header `index`, inside
    /// `SizeOfHeaders` — a dump that did not capture the page, or a header
    /// page shorter than its `SizeOfHeaders`.
    Unreadable {
        /// The module's base.
        base: u64,
        /// The header's index.
        index: usize,
        /// Its address.
        address: u64,
        /// The memory's own sentence.
        reason: String,
    },
    /// A section the loader would refuse to map, with the loader's own
    /// refusal and code: a section past `SizeOfImage` (`PE0003`), two that
    /// overlap or one inside the headers (`PE0004`), a section or raw pointer
    /// off its alignment and the other header-geometry faults (`PE0013`), a
    /// `SectionAlignment` below the page (`PE0015`).
    Geometry {
        /// The module's base.
        base: u64,
        /// The loader's refusal.
        error: PeLoadError,
    },
}

impl MappedSectionsError {
    /// The registry code: `PE0326`..`PE0328`, or the loader's for
    /// [`Geometry`](Self::Geometry).
    pub fn code(&self) -> &'static str {
        use crate::diagnostics as codes;
        match self {
            MappedSectionsError::Headers { .. } => codes::MAPPED_SECTIONS_HEADERS,
            MappedSectionsError::TableOutsideHeaders { .. } => {
                codes::MAPPED_SECTIONS_TABLE_OUTSIDE_HEADERS
            }
            MappedSectionsError::Unreadable { .. } => codes::MAPPED_SECTIONS_UNREADABLE,
            MappedSectionsError::Geometry { error, .. } => error.code(),
        }
    }
}

impl fmt::Display for MappedSectionsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MappedSectionsError::Headers { base, reason } => write!(
                f,
                "the section table of the module mapped at {base:#x} is not read: {reason}"
            ),
            MappedSectionsError::TableOutsideHeaders {
                base,
                table_rva,
                count,
                size_of_headers,
            } => write!(
                f,
                "the section table of the module mapped at {base:#x} is {count} headers at RVA {table_rva:#x}, ending at RVA {:#x}, past its SizeOfHeaders {size_of_headers:#x}: past the mapped headers the bytes are section data, not section headers",
                table_rva + u64::from(*count) * SECTION_HEADER_SIZE as u64
            ),
            MappedSectionsError::Unreadable {
                base,
                index,
                address,
                reason,
            } => write!(
                f,
                "section header {index} of the module mapped at {base:#x}, at {address:#x}, could not be read: {reason}"
            ),
            MappedSectionsError::Geometry { base, error } => write!(
                f,
                "the section table of the module mapped at {base:#x}: {error}"
            ),
        }
    }
}

impl std::error::Error for MappedSectionsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            MappedSectionsError::Geometry { error, .. } => Some(error),
            _ => None,
        }
    }
}

/// `IMAGE_OPTIONAL_HEADER.SectionAlignment`, at the same offset in both.
const SECTION_ALIGNMENT_OFFSET: u64 = 0x20;
/// `IMAGE_OPTIONAL_HEADER.FileAlignment`, at the same offset in both.
const FILE_ALIGNMENT_OFFSET: u64 = 0x24;

/// The section table of the module mapped at `base` in guest memory, read
/// out of its headers alone — **without** copying `SizeOfImage` the way
/// [`PeImage::from_mapped_memory`] does (task FACADE4, VectRE R20: a third of
/// a gigabyte for `msedge.dll`, to read 40 bytes a section).
///
/// The headers are [`mapped_headers`]'s, refused as it refuses them
/// ([`MappedSectionsError::Headers`]). The table is `NumberOfSections`
/// 40-byte headers at the optional header plus `SizeOfOptionalHeader`, and
/// must lie inside `SizeOfHeaders` ([`MappedSectionsError::TableOutsideHeaders`]):
/// in a mapped module the bytes past the headers are its first section's.
/// Each header is read on its own (a stack buffer, nothing reserved from
/// the declared count), so the cost is the table's, at most 65,535 reads of
/// 40 bytes inside a `SizeOfHeaders` the module bounds; a header the memory
/// does not hold is [`MappedSectionsError::Unreadable`], never zeros.
///
/// Each section is mapped by the loader's own rule — the one body
/// [`PeImage::load`] maps a file's table with, alignment checks and overlap
/// check included — so the answer equals [`PeImage::sections`] of the file
/// the module was mapped from (pinned over System32 and SysWOW64 in
/// `tests/mapped_sections_host_oracle.rs`), and a table the loader would
/// refuse is refused with the loader's refusal and code
/// ([`MappedSectionsError::Geometry`]). **One carve-out** (fix round 1,
/// review M6): a table that runs past `SizeOfHeaders` is refused here
/// ([`MappedSectionsError::TableOutsideHeaders`], `PE0327`) while the file
/// loader reads it out of the file and maps the image; in memory the bytes
/// past the headers are the first section's, not the table's. Whether
/// Windows maps such an image at all has not been measured.
pub fn mapped_sections(
    memory: &dyn MemoryTrait,
    base: u64,
) -> std::result::Result<Vec<MappedSection>, MappedSectionsError> {
    let headers = mapped_headers(memory, base).map_err(|error| MappedSectionsError::Headers {
        base,
        reason: format!("{error:#}"),
    })?;
    // `mapped_headers` read the optional header at `base + rva` and its
    // fields past it, so these sums are addresses it already formed; each is
    // checked anyway rather than trusted from another function's body.
    let field_at = |offset: u64, what: &str| -> std::result::Result<u64, MappedSectionsError> {
        (base + u64::from(headers.optional_header_rva))
            .checked_add(offset)
            .ok_or_else(|| MappedSectionsError::Headers {
                base,
                reason: format!("the address of its {what} does not fit in 64 bits"),
            })
    };
    let read_u32 = |offset: u64, what: &str| -> std::result::Result<u32, MappedSectionsError> {
        let at = field_at(offset, what)?;
        memory
            .read_u32(at)
            .map_err(|error| MappedSectionsError::Headers {
                base,
                reason: format!("reading its {what} at {at:#x}: {error}"),
            })
    };
    let section_alignment = read_u32(SECTION_ALIGNMENT_OFFSET, "SectionAlignment")?;
    let file_alignment = read_u32(FILE_ALIGNMENT_OFFSET, "FileAlignment")?;
    let size_of_headers = read_u32(SIZE_OF_HEADERS_OFFSET, "SizeOfHeaders")?;
    // `SizeOfOptionalHeader` is the file header's last field but one, the
    // four bytes before the optional header (`mapped_headers` read the
    // fields around it).
    let size_of_optional_at = (base + u64::from(headers.optional_header_rva))
        .checked_sub(4)
        .ok_or_else(|| MappedSectionsError::Headers {
            base,
            reason: "its optional header begins less than four bytes into the address space"
                .to_string(),
        })?;
    let size_of_optional =
        memory
            .read_u16(size_of_optional_at)
            .map_err(|error| MappedSectionsError::Headers {
                base,
                reason: format!(
                    "reading its SizeOfOptionalHeader at {size_of_optional_at:#x}: {error}"
                ),
            })?;
    check_alignments(section_alignment, file_alignment)
        .map_err(|error| MappedSectionsError::Geometry { base, error })?;

    let count = headers.section_count;
    let table_rva = u64::from(headers.optional_header_rva) + u64::from(size_of_optional);
    let table_end = table_rva + u64::from(count) * SECTION_HEADER_SIZE as u64;
    if table_end > u64::from(size_of_headers) {
        return Err(MappedSectionsError::TableOutsideHeaders {
            base,
            table_rva,
            count,
            size_of_headers,
        });
    }
    let size_of_image = u64::from(headers.size_of_image);
    let mut sections = Vec::new();
    for index in 0..usize::from(count) {
        // Inside SizeOfHeaders, which `mapped_headers` held inside a
        // SizeOfImage the module reached: `base + table_end` was not
        // checked to be an address, so each sum is.
        let rva = table_rva + (index * SECTION_HEADER_SIZE) as u64;
        let Some(address) = base.checked_add(rva) else {
            return Err(MappedSectionsError::Unreadable {
                base,
                index,
                address: rva,
                reason: "the header's address does not fit in 64 bits".to_string(),
            });
        };
        let mut bytes = [0u8; SECTION_HEADER_SIZE];
        memory
            .read(address, &mut bytes)
            .map_err(|error| MappedSectionsError::Unreadable {
                base,
                index,
                address,
                reason: error.to_string(),
            })?;
        let section = map_section_header(
            index,
            &SectionHeaderFields::from_bytes(&bytes),
            size_of_image,
            section_alignment,
            file_alignment,
        )
        .map_err(|error| MappedSectionsError::Geometry { base, error })?;
        sections.push(section);
    }
    check_no_overlap(&sections, size_of_headers)
        .map_err(|error| MappedSectionsError::Geometry { base, error })?;
    Ok(sections)
}

/// Data directory `index` of the module mapped at `base`, as `(rva, size)`
/// exactly as the slot holds them, or `None` when the optional header
/// declares fewer than `index + 1` slots or the slot is `(0, 0)`.
///
/// A slot with one zero half is returned as it is: the import directory is
/// walked by RVA with a zero size on some linkers' output, and a caller that
/// wants "present and sized" filters as [`PeImage::data_directory`] does.
/// Nothing here bounds the slot to the image — the slot is a number, and
/// what bounds it is whoever is about to read `size` bytes at `rva`
/// (`mapped_exception_directory` does, before it allocates).
///
/// Errors are [`mapped_headers`]'s: headers that are not a PE's, or that the
/// memory does not hold. Consumer: `vect-image/src/minidump.rs`
/// (`mapped_data_directory`, which this replaces).
///
/// Over a memory a `PeImage` loaded under [`DirectoryPolicy::Lenient`] was
/// mapped into, this answers the **file's** slot for a directory the load
/// dropped — the header page is the file's bytes — where
/// [`PeImage::data_directory`] answers `None`. They disagree by design; for a
/// file image `data_directory` is the authority, and a memory-side reader
/// that follows this slot refuses the range by its own bounds (fix round 1,
/// L5).
pub fn mapped_data_directory(
    memory: &dyn MemoryTrait,
    base: u64,
    index: usize,
) -> Result<Option<(u32, u32)>> {
    let headers = mapped_headers(memory, base)?;
    directory_slot(memory, base, &headers, index)
}

/// [`mapped_data_directory`] for a caller that already holds the headers, so
/// a reader that needs `SizeOfImage` beside the slot walks the headers once.
pub(crate) fn directory_slot(
    memory: &dyn MemoryTrait,
    base: u64,
    headers: &MappedHeaders,
    index: usize,
) -> Result<Option<(u32, u32)>> {
    let Some(slot_rva) = headers.directory_slot_rva(index) else {
        return Ok(None);
    };
    let slot = base.checked_add(u64::from(slot_rva)).ok_or_else(|| {
        anyhow!(
            "the module mapped at {base:#x} is too close to the end of the address space to hold data directory slot {index} at RVA {slot_rva:#x}"
        )
    })?;
    let context = |what: &str| {
        format!("reading the {what} of data directory {index} of the module mapped at {base:#x}")
    };
    let rva = memory.read_u32(slot).with_context(|| context("RVA"))?;
    let size = memory
        .read_u32(slot.checked_add(4).ok_or_else(|| {
            anyhow!(
                "data directory slot {index} of the module mapped at {base:#x} straddles the end of the address space"
            )
        })?)
        .with_context(|| context("size"))?;
    Ok((rva != 0 || size != 0).then_some((rva, size)))
}

/// The page rights a section's `Characteristics` describe.
///
/// # `IMAGE_SCN_MEM_EXECUTE` without `IMAGE_SCN_MEM_READ` is `READ | EXEC`
///
/// Not a concession, and not this emulator being lenient. The Windows loader
/// maps such a section `PAGE_EXECUTE`, and on x86-64 `PAGE_EXECUTE` *is*
/// readable: paging has no execute-only bit without EPT/MBEC. The same fact is
/// already recorded one layer down in
/// [`protection_to_permission`],
/// which is why this function goes through the `PAGE_*` table rather than
/// mapping the three characteristic bits onto the three permission bits
/// directly: there is then exactly one place in the crate that decides what
/// `PAGE_EXECUTE` means, and it is the one measured against the host in
/// `rdex/tests/winapi_host_oracle.rs`.
///
/// A write-only section is the same story in the other direction: Windows maps
/// it `PAGE_WRITECOPY`, which is readable too.
pub fn characteristics_to_permission(characteristics: u32) -> Permission {
    protection_to_permission(characteristics_to_protection(characteristics))
}

/// The `PAGE_*` constant the Windows loader derives from a section's
/// `Characteristics`. This is the loader's own eight-way table, and the
/// `WRITECOPY` entries are what it really uses for a writable section of a
/// mapped image.
pub fn characteristics_to_protection(characteristics: u32) -> u32 {
    let exec = characteristics & pe::IMAGE_SCN_MEM_EXECUTE.0 != 0;
    let read = characteristics & pe::IMAGE_SCN_MEM_READ.0 != 0;
    let write = characteristics & pe::IMAGE_SCN_MEM_WRITE.0 != 0;
    match (exec, read, write) {
        (false, false, false) => MemoryProtection::PAGE_NOACCESS.bits(),
        (false, false, true) => MemoryProtection::PAGE_WRITECOPY.bits(),
        (false, true, false) => MemoryProtection::PAGE_READONLY.bits(),
        (false, true, true) => MemoryProtection::PAGE_READWRITE.bits(),
        (true, false, false) => MemoryProtection::PAGE_EXECUTE.bits(),
        (true, false, true) => MemoryProtection::PAGE_EXECUTE_WRITECOPY.bits(),
        (true, true, false) => MemoryProtection::PAGE_EXECUTE_READ.bits(),
        (true, true, true) => MemoryProtection::PAGE_EXECUTE_READWRITE.bits(),
    }
}

/// Refuse a machine this loader cannot map, and refuse a `Machine` that
/// disagrees with the optional header's width.
///
/// The disagreement matters on its own: an image claiming `I386` in a PE32+
/// header is not a 32-bit image with a typo, it is an image whose two
/// statements about its own architecture do not match, and every later decision
/// — which relocation type is expected, which ABI to call it with — would be
/// made from whichever field was read first.
pub(crate) fn check_machine(
    machine: u16,
    header_is_64_bit: bool,
) -> std::result::Result<(), PeLoadError> {
    let expected_64_bit = match machine {
        MACHINE_AMD64 => true,
        MACHINE_I386 => false,
        machine => return Err(PeLoadError::UnsupportedMachine { machine }),
    };
    if expected_64_bit != header_is_64_bit {
        return Err(PeLoadError::MachineWidthMismatch {
            machine,
            header_is_64_bit,
        });
    }
    Ok(())
}

/// Refuse a .NET image.
///
/// The COM descriptor directory means the entry point is a CLI token rather
/// than machine code, and the image's real behaviour lives in metadata this
/// emulator has no reader for. Mapping it would succeed and then execute the
/// x86 stub that only exists to hand control to the runtime.
pub(crate) fn check_not_managed(
    directories: &object::read::pe::DataDirectories<'_>,
) -> std::result::Result<(), PeLoadError> {
    if let Some(dir) = directories.get(pe::IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR)
        && dir.virtual_address.get(LE) != 0
    {
        return Err(PeLoadError::ManagedImage {
            metadata_rva: dir.virtual_address.get(LE),
        });
    }
    Ok(())
}

/// The optional-header magic of `file`, or `PE0007` naming why there is
/// none — one sentence for [`PeImage::load`] and
/// [`crate::PeInspect::from_bytes`].
pub(crate) fn optional_magic<'data, R: object::ReadRef<'data>>(
    file: R,
) -> std::result::Result<u16, PeLoadError> {
    object::read::pe::optional_header_magic(file).map_err(|error| PeLoadError::NotPe {
        reason: format!("this file is not a PE image: {error}"),
    })
}

/// The refusal for an optional-header magic that is neither PE32 nor PE32+
/// — one sentence for [`PeImage::load`] and [`crate::PeInspect::from_bytes`].
pub(crate) fn unsupported_magic(magic: u16) -> PeLoadError {
    PeLoadError::NotPe {
        reason: format!(
            "unsupported PE optional-header magic {magic:#06x}: this loader maps PE32 ({:#06x}) and PE32+ ({:#06x}) images only, and {magic:#06x} is neither — a ROM image or a corrupted header",
            pe::IMAGE_NT_OPTIONAL_HDR32_MAGIC,
            pe::IMAGE_NT_OPTIONAL_HDR64_MAGIC,
        ),
    }
}

/// The DOS header, the NT headers, the data directories and the section
/// table of `file`, each refused by the same sentence (`PE0007`) whichever
/// of [`PeImage::load`] and [`crate::PeInspect::from_bytes`] asks.
pub(crate) type ParsedHeaders<'data, Nt> = (
    &'data pe::ImageDosHeader,
    &'data Nt,
    object::read::pe::DataDirectories<'data>,
    object::read::pe::SectionTable<'data>,
);

/// See [`ParsedHeaders`].
pub(crate) fn parse_headers<'data, Nt: ImageNtHeaders, R: object::ReadRef<'data>>(
    file: R,
) -> std::result::Result<ParsedHeaders<'data, Nt>, PeLoadError> {
    let not_pe = |reason: String| PeLoadError::NotPe { reason };
    let dos = pe::ImageDosHeader::parse(file)
        .map_err(|error| not_pe(format!("this file has no usable DOS header: {error}")))?;
    let mut offset = u64::from(dos.nt_headers_offset());
    let (nt, directories) = Nt::parse(file, &mut offset)
        .map_err(|error| not_pe(format!("this file has no usable PE headers: {error}")))?;
    let section_table = nt
        .sections(file, offset)
        .map_err(|error| not_pe(format!("this file has no usable section table: {error}")))?;
    Ok((dos, nt, directories, section_table))
}

/// Every refusal the loader makes from the headers alone, under every
/// policy, in the order it makes them — the one check [`PeImage::load`] and
/// [`crate::PeInspect::load_refusal`] share (`from_bytes` runs it once and
/// keeps the answer; task R25.1: before it the probe
/// described an image whose end runs past 2^64, and the refusal came at
/// load; VectRE kept a copy of this rule in its probe).
///
/// In order: `SizeOfImage` zero or over the cap (`PE0005`); the image's end
/// at `base` past the address space, `SizeOfHeaders` past the image or past
/// the file, a `FileAlignment` no loader scatters by (`PE0013`); a
/// sub-page `SectionAlignment` (`PE0015`); then, section by section, an
/// extent past `SizeOfImage` (`PE0003`), an RVA off `SectionAlignment`, a
/// raw pointer off `FileAlignment`, a raw range that overflows a file
/// offset (`PE0013`); then sections that overlap each other or the headers
/// (`PE0004`). What it does **not** decide is what is not a fact of the
/// headers: whether the file holds each section's raw bytes (`PE0008`,
/// policy), the data directories (`PE0002`/`PE0012`, policy), relocations,
/// and a .NET image (`PE0006`, which [`crate::PeInspect`] describes on
/// purpose). `file_len` is the length of the bytes the headers were read
/// from; only the `SizeOfHeaders` check reads it.
///
/// Answers the sections as the loader maps them.
pub(crate) fn check_header_geometry(
    base: u64,
    size_of_image: u64,
    size_of_headers: u32,
    section_alignment: u32,
    file_alignment: u32,
    section_table: &object::read::pe::SectionTable<'_>,
    file_len: usize,
) -> std::result::Result<Vec<MappedSection>, PeLoadError> {
    if size_of_image == 0 || size_of_image > MAX_IMAGE_SIZE {
        return Err(PeLoadError::ImageTooLarge {
            size_of_image,
            cap: MAX_IMAGE_SIZE,
        });
    }
    // The image's end must be an address: every reader here computes
    // `base + rva` with plain arithmetic, and an image that runs past the
    // top of the address space is one no loader can map (the pe_image
    // fuzz oracle of task FUZZ-F1 found `ImageBase` 0xffff_ffff_ffff_ff7f
    // with a SizeOfImage of 0x5000 overflowing a region's end, then the
    // RTTI scan's addresses, under the lenient load).
    if base.checked_add(size_of_image).is_none() {
        return Err(PeLoadError::HeaderGeometry {
            reason: format!(
                "this image is mapped at {base:#x} with a SizeOfImage of {size_of_image:#x}, which runs past the end of the address space"
            ),
        });
    }
    if u64::from(size_of_headers) > size_of_image {
        return Err(PeLoadError::HeaderGeometry {
            reason: format!(
                "this image declares SizeOfHeaders = {size_of_headers:#x} inside a SizeOfImage of {size_of_image:#x}: the headers do not fit in the image they describe"
            ),
        });
    }
    if size_of_headers as usize > file_len {
        return Err(PeLoadError::HeaderGeometry {
            reason: format!(
                "this image declares SizeOfHeaders = {size_of_headers:#x} but the file is only {file_len:#x} bytes: it is truncated"
            ),
        });
    }
    check_alignments(section_alignment, file_alignment)?;

    let mut sections = Vec::with_capacity(section_table.len());
    for (index, header) in section_table.iter().enumerate() {
        sections.push(map_section_header(
            index,
            &SectionHeaderFields {
                name: header.name,
                virtual_size: header.virtual_size.get(LE),
                rva: header.virtual_address.get(LE),
                raw_size: header.size_of_raw_data.get(LE),
                raw_ptr: header.pointer_to_raw_data.get(LE),
                characteristics: header.characteristics.get(LE).0,
            },
            size_of_image,
            section_alignment,
            file_alignment,
        )?);
    }
    check_no_overlap(&sections, size_of_headers)?;
    Ok(sections)
}

/// The loader's two alignment rules, applied before any section is mapped
/// — one body for the file loader and [`mapped_sections`] (task FACADE4).
fn check_alignments(
    section_alignment: u32,
    file_alignment: u32,
) -> std::result::Result<(), PeLoadError> {
    // Every section gets its own mapping, and a mapping is page-granular.
    // An image built with a sub-page SectionAlignment is mapped raw by
    // Windows, with one protection for the whole thing, and pretending
    // otherwise here would hand out rights no page really has.
    let page = remu64::DEFAULT_PAGE_SIZE as u32;
    if section_alignment < page || !section_alignment.is_power_of_two() {
        return Err(PeLoadError::SectionAlignmentBelowPage {
            alignment: section_alignment,
        });
    }
    if file_alignment == 0
        || !file_alignment.is_power_of_two()
        || (file_alignment < 512 && file_alignment != section_alignment)
        || file_alignment > section_alignment
    {
        return Err(PeLoadError::HeaderGeometry {
            reason: format!(
                "this image declares FileAlignment = {file_alignment:#x} with SectionAlignment {section_alignment:#x}. A PE loader that scatters raw bytes by PointerToRawData needs a power-of-two FileAlignment that does not exceed SectionAlignment (and is at least 512 unless the image is raw-mapped with FileAlignment == SectionAlignment)"
            ),
        });
    }
    Ok(())
}

/// The fields of one 40-byte `IMAGE_SECTION_HEADER` the loader reads.
struct SectionHeaderFields {
    name: [u8; 8],
    virtual_size: u32,
    rva: u32,
    raw_size: u32,
    raw_ptr: u32,
    characteristics: u32,
}

impl SectionHeaderFields {
    /// The fields out of the header's 40 bytes, little-endian.
    fn from_bytes(bytes: &[u8; SECTION_HEADER_SIZE]) -> Self {
        let field = |at: usize| {
            u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
        };
        let mut name = [0u8; 8];
        name.copy_from_slice(&bytes[..8]);
        SectionHeaderFields {
            name,
            virtual_size: field(8),
            rva: field(12),
            raw_size: field(16),
            raw_ptr: field(20),
            characteristics: field(36),
        }
    }
}

/// `sizeof(IMAGE_SECTION_HEADER)`.
const SECTION_HEADER_SIZE: usize = 40;

/// Section `index` as the loader maps it, or the refusal it is mapped with
/// — one body for the file loader and [`mapped_sections`] (task FACADE4),
/// so a section table answers the same out of a file and out of memory.
fn map_section_header(
    index: usize,
    header: &SectionHeaderFields,
    size_of_image: u64,
    section_alignment: u32,
    file_alignment: u32,
) -> std::result::Result<MappedSection, PeLoadError> {
    let name = String::from_utf8_lossy(&header.name)
        .trim_end_matches('\0')
        .to_string();
    // The name a refusal carries: `section 3` for a nameless one.
    let named = if name.is_empty() {
        format!("section {index}")
    } else {
        name.clone()
    };
    let label = section_label(&named);

    let rva = header.rva;
    let virtual_size = header.virtual_size;
    let raw_size = header.raw_size;
    let raw_ptr = header.raw_ptr;
    let characteristics = header.characteristics;

    // A section with no VirtualSize occupies its raw data. That is what
    // an object-file-style section table means by zero, and several
    // linkers still emit it.
    let declared = if virtual_size == 0 {
        raw_size
    } else {
        virtual_size
    };
    let mapped_size = declared
        .checked_next_multiple_of(section_alignment)
        .ok_or_else(|| PeLoadError::SectionPastImage {
            name: named.clone(),
            rva,
            size: declared,
            size_of_image,
        })?;
    let end = u64::from(rva) + u64::from(mapped_size);
    if end > size_of_image {
        return Err(PeLoadError::SectionPastImage {
            name: named,
            rva,
            size: mapped_size,
            size_of_image,
        });
    }
    if !rva.is_multiple_of(section_alignment) {
        return Err(PeLoadError::HeaderGeometry {
            reason: format!(
                "{label} starts at RVA {rva:#x}, which is not a multiple of SectionAlignment {section_alignment:#x}. Sections that do not start on an alignment boundary cannot be given independent page rights"
            ),
        });
    }
    if raw_size > 0 && raw_ptr != 0 && !raw_ptr.is_multiple_of(file_alignment) {
        return Err(PeLoadError::HeaderGeometry {
            reason: format!(
                "{label} has PointerToRawData {raw_ptr:#x}, which is not a multiple of FileAlignment {file_alignment:#x}. Misaligned raw pointers are how a hostile table slides file bytes onto the wrong RVAs"
            ),
        });
    }
    let copied = raw_size.min(mapped_size) as usize;
    if copied > 0 && (raw_ptr as usize).checked_add(copied).is_none() {
        return Err(PeLoadError::HeaderGeometry {
            reason: format!(
                "{label} declares raw data at file offset {raw_ptr:#x} for {copied:#x} bytes, which overflows a file offset"
            ),
        });
    }
    Ok(MappedSection {
        name,
        rva,
        mapped_size,
        virtual_size,
        raw_size,
        characteristics,
        permission: characteristics_to_permission(characteristics),
    })
}

/// Refuse — or, under [`DirectoryPolicy::Lenient`], drop whole and name —
/// data directories that point outside `SizeOfImage`.
///
/// A zero RVA with a non-zero size is treated the same way: that combination
/// is not a coherent directory and usually means a corrupt or adversarially
/// patched header. A dropped slot is written back as `(0, 0)`, so
/// [`PeImage::data_directory`] and [`PeImage::data_directory_rva`] answer
/// `None` for it and no reader can be handed a prefix of it (item 24). The
/// `Degraded` entries returned name each drop.
///
/// **Security directory exception.** `IMAGE_DIRECTORY_ENTRY_SECURITY` (index 4)
/// is a *file offset*, not an RVA — Windows attribute certificates live past
/// `SizeOfImage` in the file. Validating it as an RVA would refuse every
/// Authenticode-signed system DLL. It is skipped here; file-bounds checks for
/// it belong with whoever reads the certificate table.
///
/// **Import and delay-import exception under `Lenient`.** Windows walks
/// those two by RVA to a null descriptor and never reads the slot's `Size`,
/// and so does `pe_imports.rs` (through [`PeImage::data_directory_rva`]).
/// A `Size` that would run past the image is therefore not a reason to drop
/// a directory the loader would bind: under `Lenient` the slot is judged by
/// its RVA alone and the oversize `Size` is a `Note` (`PE0017`); under
/// `Strict` it is refused as before (fix round 1, M2).
fn check_directories(
    directories: &mut [(u32, u32)],
    size_of_image: u64,
    policy: DirectoryPolicy,
) -> std::result::Result<Vec<Refusal>, PeLoadError> {
    let mut dropped = Vec::new();
    for (index, slot) in directories.iter_mut().enumerate() {
        let (rva, size) = *slot;
        if index == pe::IMAGE_DIRECTORY_ENTRY_SECURITY {
            continue;
        }
        if rva == 0 && size == 0 {
            continue;
        }
        let walked_by_rva = matches!(
            index,
            pe::IMAGE_DIRECTORY_ENTRY_IMPORT | pe::IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT
        );
        let fault = if rva == 0 {
            Some(PeLoadError::DirectoryZeroRva { index, size })
        } else if u64::from(rva) >= size_of_image {
            Some(PeLoadError::DirectoryPastImage {
                index,
                rva,
                size,
                size_of_image,
            })
        } else if u64::from(rva) + u64::from(size) > size_of_image {
            if walked_by_rva && policy == DirectoryPolicy::Lenient {
                dropped.push(Refusal::note(
                    format!("directory {index} ({})", directory_name(index)),
                    format!(
                        "data directory {index} ({}) at RVA {rva:#x} declares size {size:#x}, which would run past SizeOfImage {size_of_image:#x}; the loader walks this directory by RVA to its null descriptor and never reads the size, and so does read_pe_imports — the slot is kept and the size ignored",
                        directory_name(index)
                    ),
                    diagnostics::IMPORT_SIZE_IGNORED,
                ));
                None
            } else if index == pe::IMAGE_DIRECTORY_ENTRY_EXPORT
                && policy == DirectoryPolicy::Lenient
            {
                // The loader reads the export tables by their own RVAs and
                // uses the size only to tell a forwarder string from an
                // address: `GetProcAddress` answers every name and ordinal
                // of such a file at both widths (task R25.4). Dropping the
                // slot made this image's file reader answer no exports while
                // its memory reader, which reads the header's numbers, and
                // the host answered them all.
                dropped.push(Refusal::note(
                    format!("directory {index} ({})", directory_name(index)),
                    format!(
                        "data directory {index} ({}) at RVA {rva:#x} declares size {size:#x}, which would run past SizeOfImage {size_of_image:#x}; the loader reads the export tables by their own RVAs and uses the size only to tell a forwarder from an address — the slot is kept as the file spells it",
                        directory_name(index)
                    ),
                    diagnostics::EXPORT_SIZE_PAST_IMAGE,
                ));
                None
            } else {
                Some(PeLoadError::DirectoryPastImage {
                    index,
                    rva,
                    size,
                    size_of_image,
                })
            }
        } else {
            None
        };
        let Some(fault) = fault else {
            continue;
        };
        match policy {
            DirectoryPolicy::Strict => return Err(fault),
            DirectoryPolicy::Lenient => {
                *slot = (0, 0);
                dropped.push(fault.to_degraded());
            }
        }
    }
    Ok(dropped)
}

/// The page bitmap behind [`PeImage::is_code_rva`]: one bit per
/// [`CODE_PAGE`] of `image_len` bytes, set for every page an executable
/// section (`IMAGE_SCN_MEM_EXECUTE`) covers, over the section's *mapped*
/// extent — the zero fill past `VirtualSize` is still executable address
/// space to the loader.
fn code_page_bitmap(sections: &[MappedSection], image_len: usize) -> Vec<u64> {
    let pages = (image_len as u64).div_ceil(CODE_PAGE);
    let mut bits = vec![0u64; pages.div_ceil(64) as usize];
    for section in sections {
        // One rule for "executable" in this crate: the loader's.
        if !characteristics_to_permission(section.characteristics).contains(Permission::EXEC) {
            continue;
        }
        let first = u64::from(section.rva) / CODE_PAGE;
        let end = (u64::from(section.rva) + u64::from(section.mapped_size))
            .min(image_len as u64)
            .div_ceil(CODE_PAGE);
        for page in first..end {
            bits[(page / 64) as usize] |= 1u64 << (page % 64);
        }
    }
    bits
}

/// The address space the host commits for the headers and the sections,
/// ascending: the headers' page — `SizeOfHeaders` rounded to a page, cut at
/// the first section — and each section's declared size (`VirtualSize`, or
/// `SizeOfRawData` when that is zero) rounded to a page and cut at its
/// mapped extent (task FUZZ-F1 fix round 1; rounded to a page rather than
/// to `SectionAlignment` since task ARCH-AUDIT-2a0 fix round 1). With an
/// alignment above a page the rest of an extent is reserved and unreadable
/// on the host — measured on `SysWOW64\kernel32.dll`'s 64 KiB, the six
/// sections' slack and the headers' — so it is not claimed: it is
/// `Unmapped`, like the space past the last section. Sections do not
/// overlap each other or the headers here: the loader refused that before.
fn claimed_spans(sections: &[MappedSection], size_of_headers: u32) -> Vec<(u32, u32)> {
    let page = CODE_PAGE as u32;
    let first = sections.iter().map(|s| s.rva).min().unwrap_or(u32::MAX);
    let headers = size_of_headers
        .checked_next_multiple_of(page)
        .unwrap_or(u32::MAX)
        .min(first);
    let mut spans: Vec<(u32, u32)> = sections
        .iter()
        .filter(|s| s.mapped_size > 0)
        .map(|s| {
            let declared = if s.virtual_size == 0 {
                s.raw_size
            } else {
                s.virtual_size
            };
            let committed = declared
                .checked_next_multiple_of(page)
                .unwrap_or(u32::MAX)
                .min(s.mapped_size);
            (s.rva, s.rva + committed)
        })
        .collect();
    if headers > 0 {
        spans.push((0, headers));
    }
    spans.sort_unstable();
    spans
}

// Here rather than in `pe_relocations`, whose walk sits below this module
// (task ARCH-AUDIT-1).
impl crate::pe_relocations::DirectoryBytes for PeImage {
    fn directory(&self) -> Option<(u32, u32)> {
        self.data_directory(object::pe::IMAGE_DIRECTORY_ENTRY_BASERELOC)
    }
    fn image_len(&self) -> usize {
        self.image().len()
    }
    fn read_into(&self, rva: usize, into: &mut [u8]) {
        let read = self.image().copy_into(rva, into);
        debug_assert!(read, "inside the image");
    }
    fn stretch(&self, rva: usize) -> Option<(bool, usize)> {
        self.image().stretch_at(rva)
    }
    fn site_limit(&self) -> usize {
        self.relocation_site_limit()
    }
    fn cut_sites(&self) -> bool {
        self.relocation_sites_cut()
    }
}

// Here rather than in `byte_source`, which sits below the PE readers.
impl<'m> crate::byte_source::ModuleBytes<'m> {
    /// The module whose headers are at `base`: its `SizeOfImage` from them.
    pub fn of(memory: &'m dyn MemoryTrait, base: u64) -> anyhow::Result<Self> {
        let headers = mapped_headers(memory, base)?;
        Ok(Self::new(memory, base, u64::from(headers.size_of_image)))
    }
}

impl crate::byte_source::ByteSource for PeImage {
    fn byte_len(&self) -> u64 {
        self.size_of_image()
    }

    /// Held where the image stores bytes; inside a claimed span, `Truncated`
    /// over a section's raw data past the end of a short file, `Zero`
    /// elsewhere; `Unmapped` where no span is. `Absent`, in a span or not,
    /// over a range the memory an image was read back from did not hold
    /// (task ARCH-AUDIT-3b, O2). See
    /// [`crate::byte_source`] for the host measurements behind each.
    fn chunk_at(&self, at: u64, max: u64) -> crate::byte_source::Chunk<'_> {
        use crate::byte_source::Chunk;
        let len = self.size_of_image();
        let max = max.min(len.saturating_sub(at)).max(1);
        let Ok(rva) = u32::try_from(at) else {
            return Chunk::Unmapped(max);
        };
        let index = self.spans.partition_point(|&(_, end)| end <= rva);
        let span = self.spans.get(index).copied();
        let Some((start, end)) = span.filter(|&(start, _)| start <= rva) else {
            let next = span.map_or(len, |(start, _)| u64::from(start));
            let n = next.saturating_sub(at).clamp(1, max);
            // A range the memory an image was read back from did not hold
            // is absent wherever it lies — outside every section too (task
            // ARCH-AUDIT-3b, O2: it was `Unmapped` here, read as zeros by a
            // reader that the memory itself refused).
            let index = self
                .absent
                .partition_point(|&(from, len)| u64::from(from) + u64::from(len) <= at);
            if let Some(&(from, absent_len)) = self.absent.get(index) {
                let (from, to) = (u64::from(from), u64::from(from) + u64::from(absent_len));
                if from <= at {
                    return Chunk::Absent((to - at).min(n));
                }
                if from < at + n {
                    return Chunk::Unmapped(from - at);
                }
            }
            return Chunk::Unmapped(n);
        };
        let _ = start;
        let max = max.min(u64::from(end) - at);
        match self.image.chunk(at, max) {
            Chunk::Zero(n) => {
                // Zero fill, unless it is raw data the file was too short
                // to hold (truncated), or a range the memory an image was
                // read back from did not hold (absent) — each to its end,
                // found by one search.
                let mut n = n;
                for (ranges, inside) in [
                    (
                        &self.truncated_sorted,
                        Chunk::Truncated as fn(u64) -> Chunk<'static>,
                    ),
                    (&self.absent, Chunk::Absent),
                ] {
                    let index = ranges
                        .partition_point(|&(from, len)| u64::from(from) + u64::from(len) <= at);
                    if let Some(&(from, len)) = ranges.get(index) {
                        let (from, to) = (u64::from(from), u64::from(from) + u64::from(len));
                        if from <= at {
                            return inside((to - at).min(n));
                        }
                        if from < at + n {
                            n = from - at;
                        }
                    }
                }
                Chunk::Zero(n)
            }
            held => held,
        }
    }

    /// A range that holds a word written after the load — a relocation site
    /// of a moved image — is a [`GapKind::Relocated`](crate::byte_source::GapKind::Relocated)
    /// gap at its first byte (fix round 2, C1): those words are stored
    /// apart, and read with `read_into` or through `chunks`.
    fn slice(&self, at: u64, len: u64) -> Result<&[u8], crate::byte_source::SliceGap> {
        self.image.slice_unpatched(self, at, len)
    }
}

/// Refuse an image whose sections overlap each other or the headers.
///
/// Overlapping sections make the mapped bytes depend on the order the loader
/// happened to copy them in, and the two sections normally carry different page
/// rights — so "which permission does this page have" has no answer either.
/// Packers produce these; so do hand-built images meant to confuse a parser.
fn check_no_overlap(
    sections: &[MappedSection],
    size_of_headers: u32,
) -> std::result::Result<(), PeLoadError> {
    let mut ordered: Vec<&MappedSection> = sections.iter().collect();
    ordered.sort_by_key(|section| section.rva);
    let mut previous: Option<&MappedSection> = None;
    for section in ordered {
        if section.rva < size_of_headers {
            return Err(PeLoadError::SectionsOverlap {
                first: "the headers".to_string(),
                first_range: (0, size_of_headers),
                second: section.name.clone(),
                second_range: (section.rva, section.end_rva()),
            });
        }
        if let Some(previous) = previous
            && section.rva < previous.end_rva()
        {
            return Err(PeLoadError::SectionsOverlap {
                first: previous.name.clone(),
                first_range: (previous.rva, previous.end_rva()),
                second: section.name.clone(),
                second_range: (section.rva, section.end_rva()),
            });
        }
        previous = Some(section);
    }
    Ok(())
}

fn round_up_u32(value: u32, alignment: u32) -> u32 {
    value.next_multiple_of(alignment)
}

// ===========================================================================
// The file past its sections, and the header checksum — wave 6 task 4
// (VectRE item 17). Free functions over the file's bytes, like
// `pe_certificates::read_pe_certificates`, because both are questions about
// the file as shipped rather than about the mapped image.
// ===========================================================================

/// The overlay: the bytes of `file` after the last section's raw data, as
/// `(file offset, length)`, or `None` when the file ends where its sections
/// do.
///
/// The end of the sections is the largest `PointerToRawData + SizeOfRawData`
/// over the sections that have raw data — or `SizeOfHeaders` for an image
/// with none — measured on the **file**, never on virtual sizes: a section's
/// `VirtualSize` says how much address space it takes, not how many bytes
/// the file holds for it, and an overlay measured from a virtual end would
/// be wrong by the zero fill. Installers, self-extractors and packers keep
/// their payload there; so does Authenticode: the attribute certificate
/// table (`IMAGE_DIRECTORY_ENTRY_SECURITY`, a file offset) lies **inside the
/// overlay by construction**, because the linker writes the sections, then
/// `signtool` appends the table after them and points the directory at it.
/// `tests/pe_provenance_host_oracle.rs` pins that on every signed sample:
/// the table's `[offset, offset + size)` lies within the overlay exactly.
/// A caller that wants "the overlay minus the signature" subtracts the
/// certificate directory's range from this one.
///
/// A section whose raw range runs past the end of the file is a truncated
/// image, and the overlay of a truncated image is not a number: that is an
/// error naming the section and the two sizes, not `None` (which would
/// claim the file ends where its sections do) and not a negative length.
pub fn overlay(file: &[u8]) -> Result<Option<(u64, u64)>> {
    overlay_typed(file).map_err(anyhow::Error::from)
}

/// [`overlay`] with its refusal typed (fix round 1, M1).
pub fn overlay_typed(
    file: &[u8],
) -> std::result::Result<Option<(u64, u64)>, crate::pe_provenance::PeProvenanceError> {
    let view = crate::pe_file::FileView::parse(file)?;
    let file_len = file.len() as u64;
    for (index, section) in view.sections.iter().enumerate() {
        if section.raw_size == 0 {
            continue;
        }
        let end = section.raw_end().map(u64::from);
        if end.is_none_or(|end| end > file_len) {
            return Err(
                crate::pe_provenance::PeProvenanceError::OverlaySectionPastFile {
                    index,
                    raw_offset: section.raw_offset,
                    raw_size: section.raw_size,
                    file_len,
                },
            );
        }
    }
    let end = view
        .raw_end()
        .expect("every raw end fit a u32 above, so the maximum does");
    // `then`, not `then_some`: the subtraction must wait for the test.
    Ok((file_len > end).then(|| (end, file_len - end)))
}

/// The PE header checksum of `file`, computed the way `imagehlp`'s
/// `CheckSumMappedFile` computes it.
///
/// The rule: sum every 16-bit little-endian word of the file into a
/// one's-complement accumulator (fold the carry back in whenever the sum
/// exceeds 16 bits; an odd trailing byte is a word with a zero high byte),
/// subtract the two words of the header's own `CheckSum` field — so the
/// field's current value does not influence the result, which is what lets
/// the same rule both compute and verify — fold once more, and add the
/// file's length in bytes. The subtraction is done as `imagehlp` does it,
/// word by word with a borrow, rather than by zeroing the field, so the two
/// agree even for an `e_lfanew` that leaves the field straddling word
/// boundaries.
///
/// `file` must be a PE32/PE32+ image: the field's position comes from
/// `e_lfanew`, and a checksum of something that has no such field is not a
/// number this function will invent. The host oracle compares the result
/// with `CheckSumMappedFile` on every System32 sample and on fixtures.
pub fn checksum(file: &[u8]) -> Result<u32> {
    checksum_typed(file).map_err(anyhow::Error::from)
}

/// [`checksum`] with its refusal typed (fix round 1, M1).
pub fn checksum_typed(
    file: &[u8],
) -> std::result::Result<u32, crate::pe_provenance::PeProvenanceError> {
    checksum_under(file, &Checkpoint::never())
}

/// [`checksum`] under `options` (task R8): the same number, or an error
/// whose root is [`Cancelled`](crate::cancel::Cancelled) once the options'
/// probe answers `true` — the sum reads every byte of the file, 185 ms for
/// `msedge.dll`'s 348 MB.
pub fn checksum_with(file: &[u8], options: &ReadOptions) -> Result<u32> {
    let checkpoint = options.checkpoint();
    let sum = checksum_under(file, &checkpoint).map_err(anyhow::Error::from);
    checkpoint.settle(sum)
}

/// [`checksum_matches`] under `options` (task R8) — see [`checksum_with`].
pub fn checksum_matches_with(file: &[u8], options: &ReadOptions) -> Result<Option<bool>> {
    let checkpoint = options.checkpoint();
    let matches = checksum_matches_under(file, &checkpoint).map_err(anyhow::Error::from);
    checkpoint.settle(matches)
}

/// How many bytes the checksum sums between two asks of a cancellable
/// call's checkpoint: a megabyte, about half a millisecond (task R8).
const CHECKSUM_CHUNK: usize = 1 << 20;

/// The body of the checksum doors; once `checkpoint` says the call is
/// cancelled, the number is not the file's and the caller settles.
fn checksum_under(
    file: &[u8],
    checkpoint: &Checkpoint<'_>,
) -> std::result::Result<u32, crate::pe_provenance::PeProvenanceError> {
    let view = crate::pe_file::FileView::parse(file)?;
    let field = view.checksum_field_offset();
    if field + 4 > file.len() {
        return Err(
            crate::pe_provenance::PeProvenanceError::ChecksumFieldPastFile {
                offset: field,
                file_len: file.len() as u64,
            },
        );
    }
    let mut sum: u32 = 0;
    let fold = |sum: &mut u32, word: u32| {
        *sum += word;
        if *sum > 0xFFFF {
            *sum = (*sum & 0xFFFF) + (*sum >> 16);
        }
    };
    let (words, remainder) = file.as_chunks::<2>();
    for piece in words.chunks(CHECKSUM_CHUNK / 2) {
        if checkpoint.poll() {
            break;
        }
        for word in piece {
            fold(&mut sum, u32::from(u16::from_le_bytes(*word)));
        }
    }
    if let [last] = remainder {
        fold(&mut sum, u32::from(*last));
    }
    // `CheckSumMappedFile`'s subtraction of the header's field, with its
    // borrow rule: `if (LOWORD(sum) >= word) sum -= word; else sum =
    // ((LOWORD(sum) - word) & 0xFFFF) - 1;`.
    let header = view.checksum;
    for word in [header & 0xFFFF, header >> 16] {
        let low = sum & 0xFFFF;
        sum = if low >= word {
            sum - word
        } else {
            (low.wrapping_sub(word) & 0xFFFF).wrapping_sub(1)
        };
    }
    let sum = (sum & 0xFFFF) + (sum >> 16);
    let sum = (sum & 0xFFFF) + (sum >> 16);
    Ok((sum & 0xFFFF).wrapping_add(file.len() as u32))
}

/// Whether the header's `CheckSum` field matches [`checksum`]: `Some(true)`
/// or `Some(false)` when the field is non-zero, `None` when it is zero —
/// the linker writes zero unless asked for a checksum (`/RELEASE`), and a
/// zero field is "not stated", not "wrong". The loader verifies the field
/// only for drivers and for images loaded into a session with
/// `MmVerifyImageIsOkForMpUse`-class checks; for a user-mode DLL a mismatch
/// is a fact about the file's history (patched after linking, or never
/// checksummed by a tool that wrote a non-zero value), not a refusal.
pub fn checksum_matches(file: &[u8]) -> Result<Option<bool>> {
    checksum_matches_typed(file).map_err(anyhow::Error::from)
}

/// [`checksum_matches`] with its refusal typed (fix round 1, M1).
pub fn checksum_matches_typed(
    file: &[u8],
) -> std::result::Result<Option<bool>, crate::pe_provenance::PeProvenanceError> {
    checksum_matches_under(file, &Checkpoint::never())
}

fn checksum_matches_under(
    file: &[u8],
    checkpoint: &Checkpoint<'_>,
) -> std::result::Result<Option<bool>, crate::pe_provenance::PeProvenanceError> {
    let view = crate::pe_file::FileView::parse(file)?;
    if view.checksum == 0 {
        return Ok(None);
    }
    Ok(Some(checksum_under(file, checkpoint)? == view.checksum))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_memory_materializes_real_bytes_and_backed_zero_fill() {
        use crate::parsed_image::pe_fixture::{Fixture, Section, TEXT_RVA};

        let file = Fixture::x64()
            .section(Section::text(vec![0x5a; 0x200]))
            .build();
        let image = PeImage::load(&file).unwrap();
        let view = image.as_memory();
        let body = image.base() + u64::from(TEXT_RVA);
        let mut bytes = [0xcc; 4];
        for (at, expected) in [(body + 0x10, [0x5a; 4]), (body + 0x300, [0; 4])] {
            assert!(matches!(view.materialize_run(at, &mut bytes).unwrap(),
                MaterializedRun::Mapped { len, permissions }
                    if len.get() == 4 && permissions.bits() == Permission::READ.bits()));
            assert_eq!(bytes, expected);
        }
        assert!(
            matches!(view.materialize_run(image.base() - 1, &mut bytes).unwrap(),
            MaterializedRun::Unmapped { len } if len.get() == 1)
        );
        assert_eq!(bytes, [0; 4]);
    }

    /// `IMAGE_SCN_MEM_EXECUTE` alone is `READ | EXEC`, and the reason is a fact
    /// about x86-64 paging rather than a convenience — see
    /// [`characteristics_to_permission`].
    #[test]
    fn an_execute_only_section_is_readable() {
        let permission = characteristics_to_permission(pe::IMAGE_SCN_MEM_EXECUTE.0);
        assert!(permission.contains(Permission::EXEC));
        assert!(
            permission.contains(Permission::READ),
            "PAGE_EXECUTE is readable on x86-64, so an execute-only section must be too; \
             otherwise the section is unfetchable in this emulator"
        );
        assert!(!permission.contains(Permission::WRITE));
    }

    /// A write-only section is `PAGE_WRITECOPY` on Windows, which is readable.
    #[test]
    fn a_write_only_section_is_readable() {
        let permission = characteristics_to_permission(pe::IMAGE_SCN_MEM_WRITE.0);
        assert!(permission.contains(Permission::READ));
        assert!(permission.contains(Permission::WRITE));
        assert!(!permission.contains(Permission::EXEC));
    }

    /// The relocation walk's notes as a moved load records them (task
    /// R26.1): the cut, which the walk now returns as its last note, is one
    /// `Degraded` `PE0134` in the diagnostics and nothing in `load_notes`;
    /// a leniency beside it is in both, as before.
    #[test]
    fn a_walks_cut_is_recorded_once_and_is_no_load_note() {
        let mut diagnostics = Diagnostics::new();
        let mut load_notes = Vec::new();
        let unaligned = LoadNote::UnalignedRelocationBlock {
            page_rva: 0x1000,
            size_of_block: 0xa,
        };
        let cut = LoadNote::RelocationSitesCapped {
            limit: 4,
            kept: 4,
            omitted: 6,
        };
        for note in [unaligned.clone(), cut.clone()] {
            record_note(note, &mut diagnostics, &mut load_notes);
        }
        assert_eq!(load_notes, [unaligned]);
        let capped = diagnostics.by_code(diagnostics::RELOCATION_SITES_CAPPED);
        assert_eq!(capped.len(), 1, "{diagnostics}");
        assert_eq!(capped[0].severity, Severity::Degraded);
        assert_eq!(capped[0].subject, "relocations");
        assert_eq!(capped[0].to_string(), cut.to_string());
        assert_eq!(
            capped[0].message,
            "the base relocation walk stopped at 4 entries (two bytes of the file each, 0x8 bytes): 4 were kept, 6 entries of the block it stopped in were not decoded, and no later block was",
            "the sentence a lenient load recorded before task R26.1"
        );
        assert_eq!(diagnostics.notes().len(), 1);
    }

    /// Half the bytes the source holds, not the image it declares. A mapped
    /// image's `file_len` is `SizeOfImage`; the ceiling is the pages it holds.
    #[test]
    fn the_relocation_ceiling_is_half_the_bytes_the_source_holds() {
        let file = [0u8; 100];
        assert_eq!(file.as_slice().relocation_site_limit(), 50);
        let image = crate::sparse_image::SparseImage::from_runs(
            10_000,
            vec![(0, crate::sparse_image::Bytes::Owned(vec![0u8; 40]))],
        );
        assert_eq!(image.bytes_present(), 40);
        assert_eq!(image.len(), 10_000);
        assert_eq!(PageFile(&image).relocation_site_limit(), 20);
    }

    /// The ordinary three, so the table is pinned at the values every real
    /// image uses.
    #[test]
    fn the_usual_sections_get_the_usual_rights() {
        let text =
            characteristics_to_permission((pe::IMAGE_SCN_MEM_EXECUTE | pe::IMAGE_SCN_MEM_READ).0);
        assert_eq!(text.bits(), (Permission::READ | Permission::EXEC).bits());

        let rdata = characteristics_to_permission(pe::IMAGE_SCN_MEM_READ.0);
        assert_eq!(rdata.bits(), Permission::READ.bits());

        let data =
            characteristics_to_permission((pe::IMAGE_SCN_MEM_READ | pe::IMAGE_SCN_MEM_WRITE).0);
        assert_eq!(data.bits(), (Permission::READ | Permission::WRITE).bits());
    }

    /// A section with none of the three access bits gets no access, rather than
    /// a default that would let a guest read bytes the image said it may not.
    #[test]
    fn a_section_with_no_access_bits_is_inaccessible() {
        assert_eq!(
            characteristics_to_permission(pe::IMAGE_SCN_CNT_INITIALIZED_DATA.0).bits(),
            Permission::NONE.bits()
        );
    }

    /// The cache and content flags carry no rights and must not add any.
    #[test]
    fn the_content_flags_do_not_grant_rights() {
        let noisy = (pe::IMAGE_SCN_MEM_READ
            | pe::IMAGE_SCN_CNT_CODE
            | pe::IMAGE_SCN_CNT_INITIALIZED_DATA
            | pe::IMAGE_SCN_CNT_UNINITIALIZED_DATA
            | pe::IMAGE_SCN_MEM_SHARED
            | pe::IMAGE_SCN_MEM_DISCARDABLE)
            .0;
        assert_eq!(
            characteristics_to_permission(noisy).bits(),
            Permission::READ.bits()
        );
    }

    #[test]
    fn a_machine_this_emulator_cannot_run_is_refused_by_number() {
        let error = check_machine(0xaa64, true).expect_err("ARM64 has no emulator here");
        assert!(
            error.to_string().contains("0xaa64"),
            "the refusal must name the machine, but said: {error}"
        );
    }

    /// The two architecture statements in a PE must agree; picking one would be
    /// guessing.
    #[test]
    fn a_machine_that_disagrees_with_the_optional_header_width_is_refused() {
        assert!(check_machine(MACHINE_AMD64, false).is_err());
        assert!(check_machine(MACHINE_I386, true).is_err());
        assert!(check_machine(MACHINE_AMD64, true).is_ok());
        assert!(check_machine(MACHINE_I386, false).is_ok());
    }

    fn section(name: &str, rva: u32, mapped_size: u32) -> MappedSection {
        MappedSection {
            name: name.to_string(),
            rva,
            mapped_size,
            virtual_size: mapped_size,
            raw_size: mapped_size,
            characteristics: pe::IMAGE_SCN_MEM_READ.0,
            permission: Permission::READ,
        }
    }

    #[test]
    fn overlapping_sections_are_refused_naming_both() {
        let sections = vec![
            section(".text", 0x1000, 0x2000),
            section(".data", 0x2000, 0x1000),
        ];
        let error = check_no_overlap(&sections, 0x400).expect_err("these sections overlap");
        let message = error.to_string();
        assert!(
            message.contains(".text") && message.contains(".data"),
            "{message}"
        );
    }

    #[test]
    fn a_section_inside_the_headers_is_refused() {
        let sections = vec![section(".text", 0x200, 0x1000)];
        let error = check_no_overlap(&sections, 0x400).expect_err("this section eats the headers");
        assert!(error.to_string().contains(".text"), "{error}");
    }

    #[test]
    fn sections_that_merely_touch_are_accepted() {
        let sections = vec![
            section(".text", 0x1000, 0x1000),
            section(".data", 0x2000, 0x1000),
        ];
        assert!(check_no_overlap(&sections, 0x400).is_ok());
    }

    #[test]
    fn check_directories_accepts_empty_and_rva_only() {
        let mut slots = [(0, 0), (0x1000, 0)];
        let dropped = check_directories(&mut slots, 0x2000, DirectoryPolicy::Strict).unwrap();
        assert!(dropped.is_empty());
        assert_eq!(slots, [(0, 0), (0x1000, 0)]);
    }

    #[test]
    fn check_directories_refuses_zero_rva_with_size() {
        let err = check_directories(&mut [(0, 0x100)], 0x2000, DirectoryPolicy::Strict)
            .expect_err("zero rva");
        let msg = err.to_string();
        assert!(msg.contains("zero RVA"), "{msg}");
        assert_eq!(err.code(), "PE0012");
    }

    #[test]
    fn check_directories_refuses_range_past_image() {
        let err = check_directories(&mut [(0x1800, 0x1000)], 0x2000, DirectoryPolicy::Strict)
            .expect_err("past end");
        let msg = err.to_string();
        assert!(msg.contains("past SizeOfImage"), "{msg}");
        assert!(
            matches!(
                err,
                PeLoadError::DirectoryPastImage {
                    index: 0,
                    rva: 0x1800,
                    size: 0x1000,
                    size_of_image: 0x2000
                }
            ),
            "{err:?}"
        );
    }

    /// Under `Lenient` the slot is zeroed — dropped whole, never clipped to
    /// the part inside the image (item 24) — and a `Degraded` entry names it
    /// by index and `winnt.h` name.
    #[test]
    fn check_directories_lenient_drops_the_whole_directory_and_names_it() {
        let mut slots = [(0u32, 0u32); 16];
        slots[pe::IMAGE_DIRECTORY_ENTRY_IAT] = (0x1800, 0x1000);
        slots[pe::IMAGE_DIRECTORY_ENTRY_EXPORT] = (0x1000, 0x40);
        slots[pe::IMAGE_DIRECTORY_ENTRY_TLS] = (0, 0x28);
        let dropped = check_directories(&mut slots, 0x2000, DirectoryPolicy::Lenient).unwrap();
        assert_eq!(slots[pe::IMAGE_DIRECTORY_ENTRY_IAT], (0, 0));
        assert_eq!(slots[pe::IMAGE_DIRECTORY_ENTRY_TLS], (0, 0));
        assert_eq!(slots[pe::IMAGE_DIRECTORY_ENTRY_EXPORT], (0x1000, 0x40));
        assert_eq!(dropped.len(), 2, "{dropped:?}");
        assert_eq!(dropped[0].code, "PE0012");
        assert_eq!(dropped[0].subject, "directory 9 (TLS)");
        assert_eq!(dropped[1].code, "PE0002");
        assert_eq!(dropped[1].severity, Severity::Degraded);
        assert_eq!(dropped[1].subject, "directory 12 (IAT)");
        assert_eq!(
            dropped[1].to_string(),
            "PE0002: data directory 12 (IAT) at 0x1800+0x1000 lies past SizeOfImage 0x2000 (it runs from 0x1800 to 0x2800). A directory that does not fit in the image it describes cannot be trusted"
        );
    }

    /// The security directory is a file offset, and Authenticode certificates
    /// sit past `SizeOfImage` in every signed system DLL. Refusing it as an
    /// RVA would refuse `kernel32.dll`; the same numbers one slot over are
    /// refused, so the exemption is the index and not the check going soft.
    #[test]
    fn check_directories_skips_the_security_directory_and_only_that_one() {
        let mut directories = [(0u32, 0u32); 16];
        directories[pe::IMAGE_DIRECTORY_ENTRY_SECURITY] = (0x9_0000, 0x2000);
        check_directories(&mut directories, 0x2000, DirectoryPolicy::Strict)
            .expect("a certificate table past the image");

        let mut directories = [(0u32, 0u32); 16];
        directories[pe::IMAGE_DIRECTORY_ENTRY_BASERELOC] = (0x9_0000, 0x2000);
        let err = check_directories(&mut directories, 0x2000, DirectoryPolicy::Strict)
            .expect_err("an RVA past the image");
        assert!(err.to_string().contains("outside this image"), "{err}");
    }

    /// Every type this loader applies has a name, and so do the ones it
    /// refuses — an error saying only "type 4" is an error a reader has to go
    /// and look up. The names live with the walk now.
    #[test]
    fn the_relocation_types_are_named() {
        use crate::pe_relocations::relocation_type_name;
        assert_eq!(relocation_type_name(3), "IMAGE_REL_BASED_HIGHLOW");
        assert_eq!(relocation_type_name(10), "IMAGE_REL_BASED_DIR64");
        assert!(relocation_type_name(4).contains("HIGHADJ"));
        assert_eq!(relocation_type_name(0xfff), "an unnamed type");
        for typ in [0, 1, 2, 3, 4, 10] {
            let _ = RelocationKind::from_type(typ);
        }
        assert_eq!(RelocationKind::HighAdj.width(), 2);
        assert_eq!(RelocationKind::Dir64.width(), 8);
    }

    // -----------------------------------------------------------------------
    // mapped_headers / mapped_data_directory
    // -----------------------------------------------------------------------

    /// The smallest header a memory walk can run over, at either width: `MZ`,
    /// `e_lfanew`, `PE\0\0`, the file header's two counted fields, the
    /// optional-header magic, the entry point, `SizeOfImage`,
    /// `NumberOfRvaAndSizes` and the directory slots given, each at the
    /// offset **its** width puts it at.
    fn headers(
        magic: u16,
        size_of_image: u32,
        directories: u32,
        slots: &[(usize, u32, u32)],
    ) -> Vec<u8> {
        let mut bytes = vec![0u8; 0x400];
        bytes[0..2].copy_from_slice(&DOS_MAGIC.to_le_bytes());
        let e_lfanew = 0x80u32;
        bytes[0x3c..0x40].copy_from_slice(&e_lfanew.to_le_bytes());
        let nt = e_lfanew as usize;
        bytes[nt..nt + 4].copy_from_slice(&PE_SIGNATURE.to_le_bytes());
        bytes[nt + 6..nt + 8].copy_from_slice(&3u16.to_le_bytes());
        bytes[nt + 22..nt + 24].copy_from_slice(&0x2022u16.to_le_bytes());
        let optional = nt + 0x18;
        bytes[optional..optional + 2].copy_from_slice(&magic.to_le_bytes());
        bytes[optional + 0x10..optional + 0x14].copy_from_slice(&0x1234u32.to_le_bytes());
        bytes[optional + 0x38..optional + 0x3c].copy_from_slice(&size_of_image.to_le_bytes());
        bytes[optional + 0x3c..optional + 0x40].copy_from_slice(&0x400u32.to_le_bytes());
        let (count_at, array_at) = if magic == PE32PLUS_MAGIC {
            (0x6c, 0x70)
        } else {
            (0x5c, 0x60)
        };
        bytes[optional + count_at..optional + count_at + 4]
            .copy_from_slice(&directories.to_le_bytes());
        for &(index, rva, size) in slots {
            let at = optional + array_at + index * 8;
            bytes[at..at + 4].copy_from_slice(&rva.to_le_bytes());
            bytes[at + 4..at + 8].copy_from_slice(&size.to_le_bytes());
        }
        bytes
    }

    fn mapped(base: u64, bytes: &[u8]) -> remu64::memory::OwnedMemory {
        let mut memory = remu64::memory::OwnedMemory::new();
        memory
            .map(base, 0x1000, Permission::READ | Permission::WRITE)
            .expect("map");
        memory.write(base, bytes).expect("write");
        memory
    }

    #[test]
    fn mapped_headers_reads_every_field_at_both_widths() {
        let base = 0x1_0000_0000u64;
        for (magic, is_64_bit) in [(PE32PLUS_MAGIC, true), (PE32_MAGIC, false)] {
            let memory = mapped(base, &headers(magic, 0x6000, 16, &[(3, 0x1000, 24)]));
            assert_eq!(
                mapped_headers(&memory, base).unwrap(),
                MappedHeaders {
                    is_64_bit,
                    entry_rva: 0x1234,
                    size_of_image: 0x6000,
                    number_of_directories: 16,
                    optional_header_rva: 0x98,
                    section_count: 3,
                    characteristics: 0x2022,
                },
                "magic {magic:#x}"
            );
            assert_eq!(
                mapped_data_directory(&memory, base, 3).unwrap(),
                Some((0x1000, 24)),
                "magic {magic:#x}: slot 3 sits at a different offset at each width"
            );
            assert_eq!(mapped_data_directory(&memory, base, 2).unwrap(), None);
            assert_eq!(mapped_data_directory(&memory, base, 16).unwrap(), None);
        }
    }

    /// `NumberOfRvaAndSizes` is honoured: a slot the header does not declare
    /// is `None` even when the bytes where it would sit are non-zero.
    #[test]
    fn a_slot_past_number_of_rva_and_sizes_does_not_exist() {
        let base = 0x40_0000u64;
        let memory = mapped(
            base,
            &headers(PE32PLUS_MAGIC, 0x6000, 8, &[(7, 0x2000, 8), (9, 0x3000, 8)]),
        );
        assert_eq!(
            mapped_data_directory(&memory, base, 7).unwrap(),
            Some((0x2000, 8))
        );
        assert_eq!(
            mapped_data_directory(&memory, base, 9).unwrap(),
            None,
            "slot 9 of an 8-slot array is whatever follows the array, not a directory"
        );
        let headers = mapped_headers(&memory, base).unwrap();
        assert_eq!(headers.directory_slot_rva(7), Some(0x98 + 0x70 + 7 * 8));
        assert_eq!(headers.directory_slot_rva(8), None);
    }

    /// A slot with one zero half is returned as the slot holds it; only
    /// `(0, 0)` is absent.
    #[test]
    fn a_half_zero_slot_is_returned_as_it_is() {
        let base = 0x40_0000u64;
        let memory = mapped(
            base,
            &headers(PE32PLUS_MAGIC, 0x6000, 16, &[(1, 0x2000, 0), (12, 0, 0x40)]),
        );
        assert_eq!(
            mapped_data_directory(&memory, base, 1).unwrap(),
            Some((0x2000, 0))
        );
        assert_eq!(
            mapped_data_directory(&memory, base, 12).unwrap(),
            Some((0, 0x40))
        );
        assert_eq!(mapped_data_directory(&memory, base, 0).unwrap(), None);
    }

    #[test]
    fn the_four_refusals_are_named() {
        let base = 0x1_0000_0000u64;
        let error = mapped_headers(&mapped(base, &[0u8; 0x100]), base)
            .unwrap_err()
            .to_string();
        assert!(error.contains("MZ"), "{error}");

        let mut bytes = headers(PE32PLUS_MAGIC, 0x6000, 16, &[]);
        bytes[0x80..0x84].copy_from_slice(b"XX\0\0");
        let error = mapped_headers(&mapped(base, &bytes), base)
            .unwrap_err()
            .to_string();
        assert!(error.contains("PE") && error.contains("0x80"), "{error}");

        let error = mapped_headers(&mapped(base, &headers(0x107, 0x6000, 16, &[])), base)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("0x0107") && error.contains("neither PE32"),
            "{error}"
        );

        let error = mapped_headers(
            &mapped(base, &headers(PE32PLUS_MAGIC, u32::MAX, 16, &[])),
            base,
        )
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("SizeOfImage = 0xffffffff") && error.contains("MAX_IMAGE_SIZE"),
            "{error}"
        );
    }

    /// `NumberOfRvaAndSizes` above 16 is the loader's 16: slot 16 of an image
    /// declaring 0x20 is the first section header, not a directory.
    #[test]
    fn number_of_rva_and_sizes_is_capped_at_sixteen() {
        let base = 0x40_0000u64;
        let mut bytes = headers(PE32PLUS_MAGIC, 0x6000, 0x20, &[(15, 0x2000, 8)]);
        // Where slot 16 would sit: the first section header's bytes.
        let slot_16 = 0x98 + 0x70 + 16 * 8;
        bytes[slot_16..slot_16 + 8].copy_from_slice(b".text\0\0\0");
        let memory = mapped(base, &bytes);
        let headers = mapped_headers(&memory, base).unwrap();
        assert_eq!(headers.number_of_directories, 0x20, "reported as declared");
        assert_eq!(
            mapped_data_directory(&memory, base, 15).unwrap(),
            Some((0x2000, 8))
        );
        assert_eq!(
            mapped_data_directory(&memory, base, 16).unwrap(),
            None,
            "slot 16 does not exist whatever NumberOfRvaAndSizes declares"
        );
        assert_eq!(headers.directory_slot_rva(16), None);
    }

    /// Two modules mapped back to back; A's `e_lfanew` patched to point into
    /// B's `PE\0\0`. Every field B's headers hold would be reported as A's
    /// with nothing refused, unless the headers are held inside A's own
    /// `SizeOfHeaders`.
    #[test]
    fn an_e_lfanew_pointing_into_the_next_module_is_refused_by_name() {
        let base = 0x1_0000_0000u64;
        let mut memory = remu64::memory::OwnedMemory::new();
        memory
            .map(base, 0x2000, Permission::READ | Permission::WRITE)
            .expect("map");
        let a = headers(PE32PLUS_MAGIC, 0x1000, 16, &[(3, 0x200, 24)]);
        let b = headers(PE32PLUS_MAGIC, 0x1000, 16, &[(3, 0x800, 48)]);
        memory.write(base, &a).expect("write A");
        memory.write(base + 0x1000, &b).expect("write B");
        assert_eq!(
            mapped_data_directory(&memory, base, 3).unwrap(),
            Some((0x200, 24)),
            "A reads as A before the patch"
        );

        // Point A's e_lfanew at B's PE signature, 0x1000 further.
        memory
            .write(base + 0x3c, &0x1080u32.to_le_bytes())
            .expect("patch");
        let error = mapped_headers(&memory, base).unwrap_err().to_string();
        assert!(
            error.contains("e_lfanew 0x1080")
                && error.contains("SizeOfHeaders 0x400")
                && error.contains("not this module's headers"),
            "{error}"
        );
        assert!(
            mapped_data_directory(&memory, base, 3).is_err(),
            "B's slot 3 must not be handed back as A's"
        );

        // `SizeOfHeaders` cannot lift the bound past the image either.
        let mut c = headers(PE32PLUS_MAGIC, 0x1000, 16, &[]);
        c[0x98 + 0x3c..0x98 + 0x40].copy_from_slice(&0x2000u32.to_le_bytes());
        let error = mapped_headers(&mapped(base, &c), base)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("SizeOfHeaders = 0x2000") && error.contains("SizeOfImage of 0x1000"),
            "{error}"
        );
    }

    /// Headers the memory does not hold are an error naming the read, not a
    /// module with no directories.
    #[test]
    fn unreadable_headers_are_an_error_naming_the_read() {
        let memory = remu64::memory::OwnedMemory::new();
        let error = mapped_headers(&memory, 0x40_0000).unwrap_err().to_string();
        assert!(
            error.contains("DOS header") && error.contains("0x400000"),
            "{error}"
        );
    }

    /// The slot arithmetic is checked: a slot index whose byte offset does
    /// not fit is `None`, never a wrapped RVA.
    #[test]
    fn a_slot_index_that_overflows_the_rva_is_none() {
        let headers = MappedHeaders {
            is_64_bit: true,
            entry_rva: 0,
            size_of_image: 0x1000,
            number_of_directories: u32::MAX,
            optional_header_rva: 0xffff_ff00,
            section_count: 0,
            characteristics: 0,
        };
        assert_eq!(headers.directory_slot_rva(0), Some(0xffff_ff70));
        assert_eq!(headers.directory_slot_rva(0x20), None);
        assert_eq!(headers.directory_slot_rva(usize::MAX), None);
    }
}
