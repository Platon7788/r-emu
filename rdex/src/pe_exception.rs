//! First-class walk of the PE exception directory — the x64 `.pdata` table.
//!
//! [`read_pe_exception_directory`] reads [`PeImage`]'s mapped bytes (RVA ==
//! offset into [`PeImage::image`]) as the array of `RUNTIME_FUNCTION` entries
//! that `IMAGE_DIRECTORY_ENTRY_EXCEPTION` points at, and
//! [`lookup_runtime_function`] answers the one question a guest that unwinds
//! asks of it: which entry, if any, contains this address.
//!
//! The entries are returned **as the file stores them**: three RVAs, nothing
//! interpreted. In particular `unwind_info` is not followed by the table
//! readers — a chained `UNWIND_INFO`, the `RUNTIME_FUNCTION_INDIRECT` low
//! bit, the prologue codes and the handler are all the business of whoever
//! consumes the table. What this module proves, against the host's own
//! `RtlLookupFunctionTable` and `RtlLookupFunctionEntry` in
//! `tests/pe_exception_host_oracle.rs`, is that the table we read is the
//! table the host unwinds with and that our search of it agrees with the
//! host's. The consumer that does follow it is [`read_unwind_info`], below:
//! the `UNWIND_INFO` decoder that [`crate::unwind`] — the x64 unwinder,
//! hardening wave 5 — replays, compared with the host's `RtlVirtualUnwind`
//! in `tests/virtual_unwind_host_oracle.rs`. [`chain_parent`], after it,
//! answers the one question about a chained entry the table alone cannot:
//! which entry is the primary it is a fragment of.
//!
//! [`read_pe_exception_directory_from_memory`] is the same walk over a module
//! that is **mapped in guest memory** rather than held as a file: it reads
//! the headers at the module's base — a minidump and [`PeImage::map_into`]
//! both map them — down to data directory 3 and the table it names. That is
//! what the `RtlLookupFunctionEntry` shim (`crate::winapi::unwind`) runs on,
//! and `tests/unwind_host_oracle.rs` compares the shim's answers with the
//! host's. That shim interprets exactly one bit of `unwind_info` —
//! `RUNTIME_FUNCTION_INDIRECT` — because the host's `RtlLookupFunctionEntry`
//! does; the rest of it is [`read_unwind_info`]'s.
//!
//! Since task ARCH-AUDIT-3a the file reader and the memory reader are **one
//! body** over a module source (`crate::module_source`): the same slot rule
//! (a PE32+ AMD64 module's slot 3; any other machine refused), the same bounds, the same ceiling
//! ([`MAX_EXCEPTION_DIRECTORY_SIZE`] on both doors), the same decoder, and
//! one rule for a byte nobody holds — a refusal, never zeros, through
//! either door. `tests/module_source_parity_oracle.rs` holds the doors to
//! each other over the coverage samples, whole and with a page removed.
//!
//! This is the file-side counterpart of [`crate::pe_exports`]: same directory
//! bounds rules, same error shape, an absent directory is an empty `Vec` and a
//! present but malformed one is an error rather than a silent empty.

use core::fmt;

use anyhow::{Context, Result, bail};
use object::pe;
use remu64::memory::MemoryTrait;

use crate::module_source::{
    HoleKind, MappedModule, MemoryBytes, ModuleSource, RvaBytes, first_absent, read_rva,
};
use crate::pe_image::{MACHINE_AMD64, PeImage};

/// `sizeof(RUNTIME_FUNCTION)` on x64: three `u32` RVAs.
pub(crate) const RUNTIME_FUNCTION_SIZE: usize = 12;

/// Why an exception directory (the `.pdata` table) was refused — one variant
/// per refusal the two table readers make (wave 6 task 1, VectRE item 4; the
/// conversion route is `crate::diagnostics`'s). `Display` is the sentence the
/// `anyhow` door printed before, substring for substring. The `UNWIND_INFO`
/// decoder ([`read_unwind_info`]) and [`chain_parent`] keep their `anyhow`
/// errors: they are per-entry readers the unwinder drives, not the
/// directory readers the consumer's `Image::diagnostics()` quotes.
///
/// `image` is how the reader names what it read: `this image` for a
/// [`PeImage`], `the module mapped at 0x…` for guest memory.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeExceptionError {
    /// The headers of a module in guest memory could not be read as a PE's,
    /// or its directory slot could not be read — [`crate::pe_image::mapped_headers`]'s
    /// sentence.
    Headers {
        /// The sentence.
        reason: String,
    },
    /// The directory's size is not a whole number of 12-byte entries.
    NotWholeEntries {
        /// The directory's RVA.
        rva: u32,
        /// Its declared size.
        size: u32,
        /// 12.
        entry_size: u32,
    },
    /// `rva + size` overflows a 32-bit RVA.
    OverflowsRva {
        /// Which image.
        image: String,
        /// The directory's RVA.
        rva: u32,
        /// Its size.
        size: u32,
    },
    /// The directory ends past `SizeOfImage`.
    OutsideImage {
        /// Which image.
        image: String,
        /// The directory's RVA.
        rva: u32,
        /// Its size.
        size: u32,
        /// `SizeOfImage`.
        size_of_image: u32,
    },
    /// The directory's size is above [`MAX_EXCEPTION_DIRECTORY_SIZE`] (the
    /// readers' ceiling, both doors since task ARCH-AUDIT-3a).
    AboveCeiling {
        /// Which image.
        image: String,
        /// The declared size.
        size: u32,
        /// [`MAX_EXCEPTION_DIRECTORY_SIZE`].
        cap: u32,
    },
    /// `base + rva` overflows a 64-bit address.
    RvaAboveBase {
        /// The module's base.
        base: u64,
        /// The directory's RVA.
        rva: u32,
    },
    /// The memory does not hold the directory — pages a dump did not capture.
    Unreadable {
        /// The module's base.
        base: u64,
        /// The directory's RVA.
        rva: u32,
        /// Its size.
        size: u32,
        /// `base + rva`.
        address: u64,
        /// The memory's own sentence.
        reason: String,
    },
    /// The table is not sorted by `BeginAddress`, so it cannot be
    /// binary-searched.
    NotSorted {
        /// The directory's RVA.
        rva: u32,
        /// The first entry whose `begin` is not above the previous one's.
        first_unsorted: usize,
        /// That entry's `begin`.
        begin: u32,
        /// The previous entry's `begin`.
        previous_begin: u32,
    },
    /// The module is PE32+ and declares an exception directory, but its
    /// `IMAGE_FILE_HEADER.Machine` is not `IMAGE_FILE_MACHINE_AMD64`
    /// (task ARCH-AUDIT-3a fix round 1). The x64 `RUNTIME_FUNCTION` is
    /// AMD64's layout — an ARM64 `.pdata` entry is 8 bytes — and no loaded
    /// image carries `Machine` 0, so the table is refused rather than read
    /// in a format guessed from the optional header's width.
    UnsupportedMachine {
        /// Which image.
        image: String,
        /// The `Machine` field.
        machine: u16,
    },
}

impl fmt::Display for PeExceptionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PeExceptionError::Headers { reason } => f.write_str(reason),
            PeExceptionError::NotWholeEntries { rva, size, .. } => write!(
                f,
                "this image's exception directory at RVA {rva:#x} declares size {size:#x}, which is not a multiple of the 12-byte RUNTIME_FUNCTION"
            ),
            PeExceptionError::OverflowsRva { image, rva, size } => write!(
                f,
                "the exception directory of {image} declares RVA {rva:#x} and size {size:#x}, which overflow a 32-bit RVA"
            ),
            PeExceptionError::OutsideImage {
                image,
                rva,
                size,
                size_of_image,
            } => write!(
                f,
                "the exception directory of {image} declares RVA {rva:#x} and size {size:#x}, ending at RVA {:#x} past the image's SizeOfImage {size_of_image:#x}",
                u64::from(*rva) + u64::from(*size)
            ),
            PeExceptionError::AboveCeiling { image, size, cap } => write!(
                f,
                "the exception directory of {image} declares size {size:#x}, above the {cap:#x} this reader will allocate for (pe_exception::MAX_EXCEPTION_DIRECTORY_SIZE)"
            ),
            PeExceptionError::RvaAboveBase { base, rva } => write!(
                f,
                "the exception directory of the module mapped at {base:#x} is at RVA {rva:#x}, which does not fit above the base"
            ),
            PeExceptionError::Unreadable {
                base,
                rva,
                size,
                address,
                reason,
            } => write!(
                f,
                "reading the exception directory of the module mapped at {base:#x}: RVA {rva:#x}, {size:#x} bytes at {address:#x}: {reason}"
            ),
            PeExceptionError::NotSorted {
                rva,
                first_unsorted,
                begin,
                previous_begin,
            } => write!(
                f,
                "this image's exception directory at RVA {rva:#x} is not sorted by BeginAddress: entry {first_unsorted} begins at RVA {begin:#x}, not after entry {}'s {previous_begin:#x}. RtlLookupFunctionEntry binary-searches this table, so an unsorted one cannot be looked up, only refused",
                first_unsorted.saturating_sub(1)
            ),
            PeExceptionError::UnsupportedMachine { image, machine } => write!(
                f,
                "the exception directory of {image} is not read: its Machine is {machine:#06x}, not IMAGE_FILE_MACHINE_AMD64 (0x8664), and the x64 RUNTIME_FUNCTION layout is AMD64's (an ARM64 .pdata entry is 8 bytes); a table in a guessed format is refused, not read"
            ),
        }
    }
}

impl std::error::Error for PeExceptionError {}

/// One `RUNTIME_FUNCTION` of the x64 `.pdata` table: RVAs, as the file stores them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeRuntimeFunction {
    /// `BeginAddress`: RVA of the first byte of the function.
    pub begin: u32,
    /// `EndAddress`: RVA one past the last byte of the function.
    pub end: u32,
    /// `UnwindInfoAddress`: RVA of the `UNWIND_INFO`, uninterpreted — the
    /// `RUNTIME_FUNCTION_INDIRECT` low bit, if set, is left set.
    pub unwind_info: u32,
}

impl PeRuntimeFunction {
    /// Decode one entry from its twelve little-endian bytes. The one decoder
    /// for the shape: the unwinder and the `RtlLookupFunctionEntry` shim read
    /// their entries through it too, so a byte order or width here is stated once.
    pub fn from_bytes(bytes: &[u8; RUNTIME_FUNCTION_SIZE]) -> Self {
        let field = |at: usize| {
            u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
        };
        PeRuntimeFunction {
            begin: field(0),
            end: field(4),
            unwind_info: field(8),
        }
    }
}

/// The `IMAGE_DIRECTORY_ENTRY_EXCEPTION` table of a PE32+ image, in file order.
///
/// A PE32 image has no such table (x86 unwinds through the stack, not `.pdata`):
/// `Ok(Vec::new())`, as for an absent directory. A present directory whose size
/// is not a multiple of 12, or above [`MAX_EXCEPTION_DIRECTORY_SIZE`], is an
/// error.
///
/// The table is checked to be sorted by `begin`, strictly — every linker emits
/// it that way, `RtlLookupFunctionEntry` binary-searches it on that assumption,
/// and so does [`lookup_runtime_function`]. A table that is not is refused
/// here, naming the first out-of-order index, so that the lookup can never
/// return a wrong entry from a table it was never allowed to see.
///
/// Since task ARCH-AUDIT-3a this and
/// [`read_pe_exception_directory_from_memory`] are one body over a module
/// source: an image read back out of a memory that did not hold a page of
/// the table ([`PeImage::from_mapped_memory`]) refuses it as `Unreadable`, as
/// the memory door does — never the zeros the image stores there.
pub fn read_pe_exception_directory(image: &PeImage) -> Result<Vec<PeRuntimeFunction>> {
    read_pe_exception_directory_typed(image).map_err(anyhow::Error::from)
}

/// [`read_pe_exception_directory`] with its refusal typed — the
/// implementation the `anyhow` door wraps (wave 6 task 1).
pub fn read_pe_exception_directory_typed(
    image: &PeImage,
) -> std::result::Result<Vec<PeRuntimeFunction>, PeExceptionError> {
    #[cfg(test)]
    crate::parsed_image::reads::exception_directory();
    let Some(directory) = exception_slot(image)? else {
        return Ok(Vec::new());
    };
    read_table(image, directory)
}

/// The `IMAGE_DIRECTORY_ENTRY_EXCEPTION` slot of a module **mapped in guest
/// memory**, as `(rva, size)`, read out of the headers at `base`.
///
/// `None` when the module has no such table: a PE32 image (x86 unwinds
/// through the stack, not `.pdata`), an optional header too short to have
/// slot 3, or a slot with a zero RVA or size. A PE32+ module that declares
/// the slot and whose `Machine` is not AMD64 — ARM64, `0`, anything else —
/// is refused naming the value (`UnsupportedMachine`, fix round 1): the
/// 12-byte entry is AMD64's, and the width alone is not evidence of it. An
/// error when the headers at `base` are not a PE's —
/// no `MZ`, no `PE\0\0`, an optional-header magic that is neither PE32 nor
/// PE32+ — or cannot be read, which for a minidump means the dump did not
/// capture them. The distinction matters to the caller: "this module has no
/// table" is an answer, "this module's headers are not here" is not, and the
/// `RtlLookupFunctionEntry` shim returns `NULL` for the first and fails
/// naming the module for the second.
///
/// The walk is [`crate::pe_image::mapped_headers`]'s — the one PE header
/// walk over guest memory this crate makes (hardening wave 5, task 7) — and
/// the slot is read by the module source's one slot rule
/// (`crate::module_source`), which honours `NumberOfRvaAndSizes`: an
/// optional header declaring fewer than four directories has no slot 3 to
/// read, and reading past the declared array would hand back whatever
/// section header happens to follow it.
///
/// A slot that is present is **bounded before it is returned**: `SizeOfImage`
/// must be one `PeImage::load` would map (`MAX_IMAGE_SIZE`, refused by
/// `mapped_headers`), `rva + size` must not overflow, and the directory must
/// end inside `SizeOfImage`. Each violation is an error naming the numbers.
/// These are the file side's `check_directories` rules applied to headers
/// that came out of guest memory — where nothing has checked them yet, and
/// where the next thing done with `size` is to allocate it.
pub fn mapped_exception_directory(
    memory: &dyn MemoryTrait,
    base: u64,
) -> Result<Option<(u32, u32)>> {
    mapped_exception_directory_typed(memory, base).map_err(anyhow::Error::from)
}

/// [`mapped_exception_directory`] with its refusal typed.
pub fn mapped_exception_directory_typed(
    memory: &dyn MemoryTrait,
    base: u64,
) -> std::result::Result<Option<(u32, u32)>, PeExceptionError> {
    exception_slot(&mapped_module(memory, base)?)
}

/// The module at `base`, or its headers' refusal.
fn mapped_module(
    memory: &dyn MemoryTrait,
    base: u64,
) -> std::result::Result<MappedModule<'_>, PeExceptionError> {
    MappedModule::new(memory, base).map_err(|error| PeExceptionError::Headers {
        reason: format!("{error:#}"),
    })
}

/// The slot both doors read the table at, by one rule (task ARCH-AUDIT-3a):
/// a PE32+ module's slot 3 by the module source's slot rule, refused for a
/// `Machine` other than AMD64 (fix round 1), bounded
/// to `SizeOfImage`. For a file image the loader has already refused or
/// dropped a slot past the image, so the bounds can only refuse a memory's.
fn exception_slot<S: ModuleSource + ?Sized>(
    source: &S,
) -> std::result::Result<Option<(u32, u32)>, PeExceptionError> {
    let headers = |error: anyhow::Error| PeExceptionError::Headers {
        reason: format!("{error:#}"),
    };
    if !source.is_pe32_plus() {
        return Ok(None);
    }
    let Some((rva, size)) = source
        .directory(pe::IMAGE_DIRECTORY_ENTRY_EXCEPTION)
        .map_err(headers)?
    else {
        return Ok(None);
    };
    // The 12-byte entry is AMD64's; a table is read only for that machine
    // (fix round 1). A module that declares no table is no table, whatever
    // its machine.
    let machine = source.machine().map_err(headers)?;
    if machine != MACHINE_AMD64 {
        return Err(PeExceptionError::UnsupportedMachine {
            image: source.who().into_owned(),
            machine,
        });
    }
    // Every number so far may have come out of guest memory, and the two
    // just read are what the reader will allocate and read by. Bound them
    // **before** either happens, the way `PeImage::load` bounds
    // `SizeOfImage` before its own `vec!`: a hostile or corrupt image
    // declaring a 4 GiB directory must be an `Err` naming the number.
    let size_of_image = source.size_of_image();
    let end = rva
        .checked_add(size)
        .ok_or_else(|| PeExceptionError::OverflowsRva {
            image: source.who().into_owned(),
            rva,
            size,
        })?;
    if end > size_of_image {
        return Err(PeExceptionError::OutsideImage {
            image: source.who().into_owned(),
            rva,
            size,
            size_of_image,
        });
    }
    Ok(Some((rva, size)))
}

/// The largest exception directory either door will read. Lives in the
/// ceilings registry since wave 6 (D7); re-exported here because this is the
/// path callers found it at. Until task ARCH-AUDIT-3a only the memory door
/// applied it (E1).
pub use crate::limits::MAX_EXCEPTION_DIRECTORY_SIZE;

/// The `IMAGE_DIRECTORY_ENTRY_EXCEPTION` table of a module **mapped in guest
/// memory** at `base`, in file order — [`read_pe_exception_directory`] for a
/// module that is in a dump or in an engine rather than in a file.
///
/// Same contract, the same body: a module with no table (PE32, or no
/// directory) is `Ok(Vec::new())`; a PE32+ module of a `Machine` other than
/// AMD64 that declares one is refused naming it; a table whose size is not a
/// multiple of 12, above [`MAX_EXCEPTION_DIRECTORY_SIZE`], or not sorted by
/// `begin` is an error naming the fault; and a table that is not *readable*
/// — the directory names pages the dump did not capture — is an error
/// naming the range, never a shorter table. Headers that are not a PE's are
/// an error too; see [`mapped_exception_directory`] for why that is not
/// `None`.
pub fn read_pe_exception_directory_from_memory(
    memory: &dyn MemoryTrait,
    base: u64,
) -> Result<Vec<PeRuntimeFunction>> {
    read_pe_exception_directory_from_memory_typed(memory, base).map_err(anyhow::Error::from)
}

/// [`read_pe_exception_directory_from_memory`] with its refusal typed.
pub fn read_pe_exception_directory_from_memory_typed(
    memory: &dyn MemoryTrait,
    base: u64,
) -> std::result::Result<Vec<PeRuntimeFunction>, PeExceptionError> {
    let module = mapped_module(memory, base)?;
    let Some(directory) = exception_slot(&module)? else {
        return Ok(Vec::new());
    };
    read_table(&module, directory)
}

/// The table a directory slot names, out of guest memory — the second half of
/// [`read_pe_exception_directory_from_memory`], split so a caller that has
/// already asked [`mapped_exception_directory`] for the slot (the
/// `RtlLookupFunctionEntry` shim keeps the RVA beside the entries) reads the
/// table without walking the headers a second time.
///
/// `directory` must be what `mapped_exception_directory` returned for the
/// same `memory` and `base`: that is where the slot was bounded to the image.
pub(crate) fn read_mapped_table(
    memory: &dyn MemoryTrait,
    base: u64,
    directory: (u32, u32),
) -> std::result::Result<Vec<PeRuntimeFunction>, PeExceptionError> {
    let end = u64::from(directory.0) + u64::from(directory.1);
    read_table(&MemoryBytes::new(memory, base, end), directory)
}

/// How many bytes of the table one read takes when the table is not one
/// borrowed piece: the most whole entries a 4 KiB buffer holds (341, 4,092
/// bytes). The two bodies used 340 (file) and 341 (memory); neither number
/// changes an answer — the entries and the refusals are the same at any
/// piece size, which the parity oracle compares — so the one kept is the
/// memory body's, whose piece is the read a memory's sentence names.
const PIECE: usize = RUNTIME_FUNCTION_SIZE * 341;

/// The one body of the table (task ARCH-AUDIT-3a), over any source:
///
/// 1. the size is whole entries (`NotWholeEntries`), then at most
///    [`MAX_EXCEPTION_DIRECTORY_SIZE`] (`AboveCeiling`, E1: both doors), then
///    `base + rva` fits (`RvaAboveBase`);
/// 2. a table the source lends as one piece — every real image's, and a
///    memory's that holds it in one region — is decoded in place;
/// 3. otherwise it is read [`PIECE`] bytes at a time through the one read
///    rule, each piece decoded as it is read, so nothing is held but the
///    entries decoded before a refusal: a declared size over zero fill
///    holds two entries (two zero entries are never in order), not
///    megabytes.
///
/// **Which refusal wins** when the table is both unsorted and has a byte
/// the source does not hold: the hole, wherever it lies. Once an entry is
/// out of order the answer is decided unless a later byte is absent, so the
/// rest is walked by chunk without copying a byte (`first_absent`) — a
/// stretch of zero fill is one step. The file body stopped at the first
/// unsorted entry and the memory body preferred the hole; the hole wins
/// because it is the answer that does not depend on where in the table the
/// sort broke: "this table was not all there" is true of the module whatever
/// its order, and "not sorted" is a statement about bytes of which some were
/// never seen. It is also the memory body's answer, the door the unwinder's
/// shim reads through.
fn read_table<S: RvaBytes + ?Sized>(
    source: &S,
    (directory_rva, directory_size): (u32, u32),
) -> std::result::Result<Vec<PeRuntimeFunction>, PeExceptionError> {
    check_directory_size(directory_rva, directory_size)?;
    if directory_size > MAX_EXCEPTION_DIRECTORY_SIZE {
        return Err(PeExceptionError::AboveCeiling {
            image: source.who().into_owned(),
            size: directory_size,
            cap: MAX_EXCEPTION_DIRECTORY_SIZE,
        });
    }
    let base = source.base();
    let start =
        base.checked_add(u64::from(directory_rva))
            .ok_or(PeExceptionError::RvaAboveBase {
                base,
                rva: directory_rva,
            })?;
    if directory_rva.checked_add(directory_size).is_none() {
        return Err(PeExceptionError::OverflowsRva {
            image: source.who().into_owned(),
            rva: directory_rva,
            size: directory_size,
        });
    }
    let unreadable = |reason: String| PeExceptionError::Unreadable {
        base,
        rva: directory_rva,
        size: directory_size,
        address: start,
        reason,
    };

    let mut table: Vec<PeRuntimeFunction> = Vec::new();
    if let Ok(bytes) = source.slice(u64::from(directory_rva), u64::from(directory_size)) {
        return match decode_entries(bytes, &mut table, directory_rva) {
            Some(unsorted) => Err(unsorted),
            None => Ok(table),
        };
    }

    let mut piece = [0u8; PIECE];
    let size = directory_size as usize;
    let mut at = 0usize;
    while at < size {
        let len = PIECE.min(size - at);
        // Below `directory_rva + directory_size`, which fits a u32.
        let piece_rva = directory_rva + at as u32;
        read_rva(source, piece_rva, &mut piece[..len]).map_err(|hole| match hole.kind {
            HoleKind::AboveBase => PeExceptionError::RvaAboveBase {
                base,
                rva: directory_rva,
            },
            HoleKind::Absent | HoleKind::End | HoleKind::Unmapped => unreadable(hole.reason),
        })?;
        if let Some(unsorted) = decode_entries(&piece[..len], &mut table, directory_rva) {
            let rest = (size - at - len) as u64;
            if let Some(absent) = first_absent(source, piece_rva + len as u32, rest) {
                // The memory's sentence for the piece that holds the hole,
                // as the read of that piece would have printed it.
                let offset = (absent - u64::from(directory_rva)) as usize;
                let piece_at = offset / PIECE * PIECE;
                let piece_len = PIECE.min(size - piece_at);
                return Err(unreadable(source.hole_reason(
                    directory_rva + piece_at as u32,
                    piece_len,
                    absent,
                )));
            }
            return Err(unsorted);
        }
        at += len;
    }
    Ok(table)
}

/// The size rule: a directory is a whole number of entries.
fn check_directory_size(
    directory_rva: u32,
    directory_size: u32,
) -> std::result::Result<(), PeExceptionError> {
    if !(directory_size as usize).is_multiple_of(RUNTIME_FUNCTION_SIZE) {
        return Err(PeExceptionError::NotWholeEntries {
            rva: directory_rva,
            size: directory_size,
            entry_size: RUNTIME_FUNCTION_SIZE as u32,
        });
    }
    Ok(())
}

/// Decode `bytes` — whole entries, continuing a table already holding
/// `table` — onto `table`, and stop at the first entry whose `begin` is not
/// above the one before it: that refusal, naming its index in the whole
/// table. The one decoder of a well-formed table for both doors and for
/// both of [`read_table`]'s paths (until task ARCH-AUDIT-3a its doc said it
/// was shared by the two readers while only the file reader called it).
///
/// `bytes.len()` is a multiple of the entry size ([`check_directory_size`],
/// and [`PIECE`] is whole entries), so the remainder `as_chunks` leaves is
/// empty by construction.
fn decode_entries(
    bytes: &[u8],
    table: &mut Vec<PeRuntimeFunction>,
    directory_rva: u32,
) -> Option<PeExceptionError> {
    // Every entry `bytes` holds — bytes the source holds, not a size the
    // file declares — appended in one exact-size step (the file body's
    // `collect`), then the order checked across the seam with what was
    // there; entries after the first out of order are dropped again.
    let from = table.len().max(1);
    table.extend(
        bytes
            .as_chunks::<RUNTIME_FUNCTION_SIZE>()
            .0
            .iter()
            .map(PeRuntimeFunction::from_bytes),
    );
    let index = (from..table.len()).find(|&index| table[index].begin <= table[index - 1].begin)?;
    let unsorted = PeExceptionError::NotSorted {
        rva: directory_rva,
        first_unsorted: index,
        begin: table[index].begin,
        previous_begin: table[index - 1].begin,
    };
    table.truncate(index);
    Some(unsorted)
}

/// The entry whose `[begin, end)` contains `rva`, by binary search — the table is
/// sorted by `begin` on every linker's output; if it is not, `None`, never a wrong entry
/// (check sortedness once in `read_…` and refuse an unsorted table with an error).
///
/// `table` is what [`read_pe_exception_directory`] or
/// [`read_pe_exception_directory_from_memory`] returned, which are the only
/// ways to obtain one that has passed the sortedness check.
pub fn lookup_runtime_function(
    table: &[PeRuntimeFunction],
    rva: u32,
) -> Option<&PeRuntimeFunction> {
    table.get(lookup_runtime_function_index(table, rva)?)
}

/// [`lookup_runtime_function`]'s answer as an **index** into `table`, for a
/// caller that needs where the entry sits rather than what it says.
///
/// The `RtlLookupFunctionEntry` shim is that caller: what it returns to the
/// guest is the address of the entry inside the mapped `.pdata` — the
/// directory's RVA plus twelve times this — not a copy of it, and Windows'
/// own answer is a pointer into the table for the same reason.
pub fn lookup_runtime_function_index(table: &[PeRuntimeFunction], rva: u32) -> Option<usize> {
    // The last entry whose `begin` is at or below `rva` is the only one that
    // can contain it; then `end` decides.
    let after = table.partition_point(|entry| entry.begin <= rva);
    let index = after.checked_sub(1)?;
    (rva < table.get(index)?.end).then_some(index)
}

// ===========================================================================
// UNWIND_INFO — what an entry's third RVA points at
// ===========================================================================

/// `UNW_FLAG_EHANDLER`: the function has an exception handler.
pub const UNW_FLAG_EHANDLER: u8 = 1;
/// `UNW_FLAG_UHANDLER`: the function has a termination (unwind) handler.
pub const UNW_FLAG_UHANDLER: u8 = 2;
/// `UNW_FLAG_CHAININFO`: this `UNWIND_INFO` is a fragment's, and the
/// `RUNTIME_FUNCTION` after its codes names the primary.
pub const UNW_FLAG_CHAININFO: u8 = 4;

/// `RUNTIME_FUNCTION_INDIRECT`, bit 0 of `UnwindInfoAddress`: the entry's
/// `UnwindInfoAddress` names another `RUNTIME_FUNCTION` to unwind with, not
/// an `UNWIND_INFO`. Defined here, once, for every reader of the table (the
/// unwinder and the `RtlLookupFunctionEntry` shim import it).
pub const RUNTIME_FUNCTION_INDIRECT: u32 = 1;

/// `sizeof(UNWIND_INFO)`'s fixed part: version/flags, `SizeOfProlog`,
/// `CountOfCodes`, frame register/offset.
const UNWIND_INFO_HEADER_SIZE: u64 = 4;
/// `sizeof(UNWIND_CODE)`.
const UNWIND_CODE_SIZE: u64 = 2;

/// The unwind op codes, as `winnt.h` numbers them. Ops 6 and 7 are not in
/// the public documentation: 6 is `UWOP_EPILOG`, the version-2 epilogue
/// descriptor, and 7 is `UWOP_SPARE_CODE`, which no compiler emits.
const UWOP_PUSH_NONVOL: u8 = 0;
const UWOP_ALLOC_LARGE: u8 = 1;
const UWOP_ALLOC_SMALL: u8 = 2;
const UWOP_SET_FPREG: u8 = 3;
const UWOP_SAVE_NONVOL: u8 = 4;
const UWOP_SAVE_NONVOL_FAR: u8 = 5;
const UWOP_EPILOG: u8 = 6;
const UWOP_SPARE_CODE: u8 = 7;
const UWOP_SAVE_XMM128: u8 = 8;
const UWOP_SAVE_XMM128_FAR: u8 = 9;
const UWOP_PUSH_MACHFRAME: u8 = 10;

/// One decoded unwind code — one prologue instruction's effect, with the
/// `CodeOffset` at which that instruction is complete.
///
/// The `_FAR` forms fold into their near siblings: `SaveNonvol` and
/// `SaveXmm128` carry the displacement **in bytes** whichever encoding the
/// file used (the near forms scale theirs by 8 and 16 on the way in), so a
/// consumer replays one variant and cannot forget the scale. Which form the
/// file used is not recorded; the op census in
/// `tests/virtual_unwind_host_oracle.rs` counts it from the bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnwindCode {
    /// `UWOP_PUSH_NONVOL`: `push reg`; undone by popping `reg`.
    PushNonvol {
        /// `CodeOffset`.
        offset: u8,
        /// The register, in encoding order (RAX = 0 … R15 = 15).
        reg: u8,
    },
    /// `UWOP_ALLOC_LARGE`: `sub rsp, size` for a size the small form cannot
    /// carry; `size` is in bytes for both of its encodings.
    AllocLarge {
        /// `CodeOffset`.
        offset: u8,
        /// Bytes.
        size: u32,
    },
    /// `UWOP_ALLOC_SMALL`: `sub rsp, size` for 8 ≤ size ≤ 128, in bytes.
    AllocSmall {
        /// `CodeOffset`.
        offset: u8,
        /// Bytes.
        size: u32,
    },
    /// `UWOP_SET_FPREG`: the frame register was set to
    /// `rsp + 16 * FrameOffset`; undone by setting `rsp` from it.
    SetFpreg {
        /// `CodeOffset`.
        offset: u8,
    },
    /// `UWOP_SAVE_NONVOL` / `_FAR`: `mov [frame + disp], reg`.
    SaveNonvol {
        /// `CodeOffset`.
        offset: u8,
        /// The register, in encoding order.
        reg: u8,
        /// Bytes above the frame base.
        disp: u32,
    },
    /// `UWOP_SAVE_XMM128` / `_FAR`: `movaps [frame + disp], xmmN`.
    SaveXmm128 {
        /// `CodeOffset`.
        offset: u8,
        /// The XMM register number.
        reg: u8,
        /// Bytes above the frame base.
        disp: u32,
    },
    /// `UWOP_PUSH_MACHFRAME`: the CPU pushed a machine frame (SS, RSP,
    /// EFLAGS, CS, RIP, and an error code first when `error_code`) — an
    /// interrupt or exception handler's entry.
    PushMachframe {
        /// `CodeOffset`.
        offset: u8,
        /// Whether an error code sits below the return address.
        error_code: bool,
    },
    /// `UWOP_EPILOG`, version 2 only: not a prologue effect but an epilogue
    /// descriptor, **two slots** (the host's slot table says so, measured:
    /// read as one slot, the host's replay swallowed the next code's header
    /// and executed its operand as a `PUSH_NONVOL`), kept raw. Read off
    /// seven shipped functions of `wintrust.dll` (2026-09-18): `offset` is
    /// the epilogue's size in bytes — its pops and its `ret`, not the stack
    /// adjustment before them — bit 0 of `info` says one such epilogue ends
    /// the function, and `operand`, the second slot, names another one as
    /// `(OpInfo << 8 | CodeOffset)` = its distance from the function's end,
    /// with the op nibble 6 again and zero meaning none. The unwinder
    /// replays nothing for it; see `rdex::unwind` for what the host does
    /// with it.
    Epilog {
        /// `CodeOffset`, raw: the epilogue size.
        offset: u8,
        /// `OpInfo`, raw: bit 0 is the at-end flag.
        info: u8,
        /// The second slot, raw: another epilogue's distance from the end.
        operand: u16,
    },
}

impl UnwindCode {
    /// The `CodeOffset` this code applies from — the offset into the
    /// function at which its instruction is complete.
    pub fn offset(&self) -> u8 {
        match *self {
            UnwindCode::PushNonvol { offset, .. }
            | UnwindCode::AllocLarge { offset, .. }
            | UnwindCode::AllocSmall { offset, .. }
            | UnwindCode::SetFpreg { offset }
            | UnwindCode::SaveNonvol { offset, .. }
            | UnwindCode::SaveXmm128 { offset, .. }
            | UnwindCode::PushMachframe { offset, .. }
            | UnwindCode::Epilog { offset, .. } => offset,
        }
    }
}

/// One `UNWIND_INFO`, decoded: the header, the codes in file order (the last
/// prologue instruction's first), and whichever of a handler or a chain
/// follows the codes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnwindInfo {
    /// `Version`: 1, or 2 when [`UnwindCode::Epilog`] codes may be present.
    pub version: u8,
    /// `Flags`: some of [`UNW_FLAG_EHANDLER`], [`UNW_FLAG_UHANDLER`],
    /// [`UNW_FLAG_CHAININFO`].
    pub flags: u8,
    /// `SizeOfProlog`: bytes of prologue; a pc at or past `begin + this` has
    /// every code's effect in force.
    pub size_of_prolog: u8,
    /// `(FrameRegister, FrameOffset)` when the function uses a frame
    /// pointer: the register (encoding order) and the **unscaled** offset,
    /// so the frame base is `reg - 16 * offset`. `None` when
    /// `FrameRegister` is zero.
    pub frame_register: Option<(u8, u8)>,
    /// The codes, in file order.
    pub codes: Vec<UnwindCode>,
    /// `ExceptionHandler`, when either handler flag is set. Whether it is
    /// *the* handler for a given request depends on which flag the
    /// caller asks about; see `rdex::unwind::HandlerType`.
    pub handler_rva: Option<u32>,
    /// The primary's `RUNTIME_FUNCTION`, when [`UNW_FLAG_CHAININFO`] is set.
    pub chained: Option<PeRuntimeFunction>,
    /// Where the language-specific data starts — the four bytes after
    /// `ExceptionHandler` — when a handler is present.
    pub language_data_rva: Option<u32>,
}

/// Which part of an `UNWIND_INFO` a [`UnwindInfoError`] is about.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UnwindInfoPart {
    /// The four header bytes: version and flags, `SizeOfProlog`,
    /// `CountOfCodes`, frame register and offset.
    Header,
    /// The `CountOfCodes` unwind-code slots after the header.
    Codes {
        /// `CountOfCodes`.
        count: u8,
    },
    /// What follows the codes at an even slot: a handler RVA or a chained
    /// `RUNTIME_FUNCTION`.
    Trailer,
    /// The chained `RUNTIME_FUNCTION` of a `UNW_FLAG_CHAININFO` info.
    ChainedFunction,
    /// The `ExceptionHandler` RVA of an info with a handler flag.
    ExceptionHandler,
    /// The language-specific data after `ExceptionHandler`.
    LanguageData,
}

impl UnwindInfoPart {
    /// The part's name in a sentence.
    fn describe(self) -> String {
        match self {
            UnwindInfoPart::Header => "header".to_string(),
            UnwindInfoPart::Codes { count } => format!("{count} unwind codes"),
            UnwindInfoPart::Trailer => "trailer".to_string(),
            UnwindInfoPart::ChainedFunction => "chained RUNTIME_FUNCTION".to_string(),
            UnwindInfoPart::ExceptionHandler => "ExceptionHandler".to_string(),
            UnwindInfoPart::LanguageData => "language-specific data".to_string(),
        }
    }
}

/// Why [`read_unwind_info_typed`] refused an `UNWIND_INFO` (task FACADE4,
/// VectRE R19′): one variant per refusal the reader makes, each with its
/// registry code ([`code`](Self::code), `PE0310`..`PE0316`). `Display` is
/// the sentence the `anyhow` door [`read_unwind_info`] printed before this
/// enum existed, with the memory's own sentence after it for a read that
/// failed; the `anyhow` door's error downcasts to this.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnwindInfoError {
    /// `PE0310`: the RVA carries [`RUNTIME_FUNCTION_INDIRECT`]. It names a
    /// `RUNTIME_FUNCTION` to unwind with instead, which the lookup follows
    /// (`RtlLookupFunctionEntry`); read as an info, the entry's bytes would
    /// be taken for a header.
    Indirect {
        /// The module's base.
        base: u64,
        /// The RVA as handed in, the bit set.
        rva: u32,
    },
    /// `PE0311`: the address of a part does not fit in 64 bits, or an RVA
    /// the info implies does not fit in 32.
    AddressOverflow {
        /// The module's base.
        base: u64,
        /// The info's RVA.
        rva: u32,
        /// Which part's address.
        part: UnwindInfoPart,
    },
    /// `PE0312`: the memory did not hold a part — for a dump, a page it did
    /// not capture; for any memory, an info that runs off its last page.
    Unreadable {
        /// The module's base.
        base: u64,
        /// The info's RVA.
        rva: u32,
        /// Which part.
        part: UnwindInfoPart,
        /// Where the read was made.
        address: u64,
        /// The memory's own sentence.
        reason: String,
    },
    /// `PE0313`: `Version` is neither 1 nor 2.
    Version {
        /// The module's base.
        base: u64,
        /// The info's RVA.
        rva: u32,
        /// The version declared.
        version: u8,
    },
    /// `PE0314`: a code's operand slots run past `CountOfCodes`.
    CodesPastCount {
        /// The module's base.
        base: u64,
        /// The info's RVA.
        rva: u32,
        /// The slot the code starts at.
        slot: usize,
        /// Its op.
        op: u8,
        /// How many slots it needs.
        needs: usize,
        /// `CountOfCodes`.
        count: u8,
    },
    /// `PE0315`: a code is `UWOP_SPARE_CODE` (7), which no compiler emits
    /// and whose effect on the host has not been measured.
    SpareCode {
        /// The module's base.
        base: u64,
        /// The info's RVA.
        rva: u32,
        /// The slot.
        slot: usize,
    },
    /// `PE0316`: a code's op is above `UWOP_PUSH_MACHFRAME` (10).
    UnknownOp {
        /// The module's base.
        base: u64,
        /// The info's RVA.
        rva: u32,
        /// The slot.
        slot: usize,
        /// The op.
        op: u8,
    },
}

impl UnwindInfoError {
    /// The registry code (`crate::diagnostics`), `PE0310`..`PE0316`.
    pub fn code(&self) -> &'static str {
        use crate::diagnostics as codes;
        match self {
            UnwindInfoError::Indirect { .. } => codes::UNWIND_INFO_INDIRECT,
            UnwindInfoError::AddressOverflow { .. } => codes::UNWIND_INFO_ADDRESS_OVERFLOW,
            UnwindInfoError::Unreadable { .. } => codes::UNWIND_INFO_UNREADABLE,
            UnwindInfoError::Version { .. } => codes::UNWIND_INFO_VERSION,
            UnwindInfoError::CodesPastCount { .. } => codes::UNWIND_CODES_PAST_COUNT,
            UnwindInfoError::SpareCode { .. } => codes::UNWIND_SPARE_CODE,
            UnwindInfoError::UnknownOp { .. } => codes::UNWIND_UNKNOWN_OP,
        }
    }
}

impl fmt::Display for UnwindInfoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UnwindInfoError::Indirect { base, rva } => write!(
                f,
                "UNWIND_INFO RVA {rva:#x} of the module at {base:#x} carries RUNTIME_FUNCTION_INDIRECT: it names a RUNTIME_FUNCTION at RVA {:#x} to unwind with instead, which is the lookup's job to follow, not the reader's",
                rva & !RUNTIME_FUNCTION_INDIRECT
            ),
            UnwindInfoError::AddressOverflow {
                base,
                rva,
                part: UnwindInfoPart::Trailer,
            } => write!(
                f,
                "UNWIND_INFO at RVA {rva:#x} of the module at {base:#x}: its trailer is more than 4 GiB above the base, or its address does not fit in 64 bits"
            ),
            UnwindInfoError::AddressOverflow {
                base,
                rva,
                part: UnwindInfoPart::LanguageData,
            } => write!(
                f,
                "UNWIND_INFO at RVA {rva:#x} of the module at {base:#x}: its language-specific data would start past RVA 0xffffffff"
            ),
            UnwindInfoError::AddressOverflow { base, rva, part } => write!(
                f,
                "UNWIND_INFO at RVA {rva:#x} of the module at {base:#x}: the address of its {} does not fit in 64 bits",
                part.describe()
            ),
            UnwindInfoError::Unreadable {
                base,
                rva,
                part,
                address,
                reason,
            } => write!(
                f,
                "reading the {} of UNWIND_INFO at RVA {rva:#x} of the module at {base:#x} (at {address:#x}): {reason}",
                part.describe()
            ),
            UnwindInfoError::Version { base, rva, version } => write!(
                f,
                "UNWIND_INFO at RVA {rva:#x} of the module at {base:#x} declares version {version}; the x64 unwinder knows versions 1 and 2"
            ),
            UnwindInfoError::CodesPastCount {
                base,
                rva,
                slot,
                op,
                needs,
                count,
            } => write!(
                f,
                "UNWIND_INFO at RVA {rva:#x} of the module at {base:#x}: the code at slot {slot} (op {op}) needs {needs} slots and CountOfCodes is {count}"
            ),
            UnwindInfoError::SpareCode { base, rva, slot } => write!(
                f,
                "UNWIND_INFO at RVA {rva:#x} of the module at {base:#x}: the code at slot {slot} is UWOP_SPARE_CODE (7), which no compiler emits and whose effect on the host has not been measured"
            ),
            UnwindInfoError::UnknownOp {
                base,
                rva,
                slot,
                op,
            } => write!(
                f,
                "UNWIND_INFO at RVA {rva:#x} of the module at {base:#x}: the code at slot {slot} has op {op}, above UWOP_PUSH_MACHFRAME (10), the last op the x64 unwinder knows"
            ),
        }
    }
}

impl std::error::Error for UnwindInfoError {}

/// The `UNWIND_INFO` at `base + unwind_info_rva` in guest memory.
///
/// Every number that comes out of the guest — the RVA, `CountOfCodes`, the
/// operands — is bounded or checked before it is used: the RVA must not
/// carry `RUNTIME_FUNCTION_INDIRECT` (that bit names a `RUNTIME_FUNCTION`
/// to use instead, and the caller — `RtlLookupFunctionEntry` — is the one
/// that resolves it; unwinding through an unresolved one would read the
/// entry's bytes as a header), every address is `checked_add`ed and named
/// on overflow, `Version` must be 1 or 2, the op nibble must be one the
/// table has (7, `UWOP_SPARE_CODE`, is refused too: no compiler emits it
/// and nothing has measured what the host does with one), and a code whose
/// operand slots run past `CountOfCodes` is an error naming the slot
/// rather than a short read. `CountOfCodes` is a byte, so the one
/// allocation here is at most 510 bytes and needs no cap.
///
/// The error downcasts to [`UnwindInfoError`]; [`read_unwind_info_typed`]
/// is the same reader with it typed.
pub fn read_unwind_info(
    memory: &dyn MemoryTrait,
    base: u64,
    unwind_info_rva: u32,
) -> Result<UnwindInfo> {
    read_unwind_info_typed(memory, base, unwind_info_rva).map_err(anyhow::Error::from)
}

/// [`read_unwind_info`] with its refusal typed and coded (task FACADE4):
/// the one decoder of the `UWOP_*` slots, the anyhow door's body.
pub fn read_unwind_info_typed(
    memory: &dyn MemoryTrait,
    base: u64,
    unwind_info_rva: u32,
) -> std::result::Result<UnwindInfo, UnwindInfoError> {
    let rva = unwind_info_rva;
    if unwind_info_rva & RUNTIME_FUNCTION_INDIRECT != 0 {
        return Err(UnwindInfoError::Indirect { base, rva });
    }
    let overflow = |part: UnwindInfoPart| UnwindInfoError::AddressOverflow { base, rva, part };
    let unreadable = |part: UnwindInfoPart, address: u64, error: remu64::error::EmulatorError| {
        UnwindInfoError::Unreadable {
            base,
            rva,
            part,
            address,
            reason: error.to_string(),
        }
    };
    let start = base
        .checked_add(u64::from(unwind_info_rva))
        .ok_or(overflow(UnwindInfoPart::Header))?;

    let mut header = [0u8; UNWIND_INFO_HEADER_SIZE as usize];
    memory
        .read(start, &mut header)
        .map_err(|error| unreadable(UnwindInfoPart::Header, start, error))?;
    let version = header[0] & 7;
    let flags = header[0] >> 3;
    let size_of_prolog = header[1];
    let count = header[2];
    let frame_register = header[3] & 0xf;
    let frame_offset = header[3] >> 4;
    if version != 1 && version != 2 {
        return Err(UnwindInfoError::Version { base, rva, version });
    }

    let codes_part = UnwindInfoPart::Codes { count };
    let codes_start = start
        .checked_add(UNWIND_INFO_HEADER_SIZE)
        .ok_or(overflow(codes_part))?;
    // At most 255 codes: the slots fit on the stack, and the codes' vector
    // is sized once (task R39: the reader runs for every `.pdata` entry,
    // more than once per map build, and its two allocations per entry
    // showed in the build's profile).
    let mut buffer = [0u8; 255 * UNWIND_CODE_SIZE as usize];
    let slots = &mut buffer[..usize::from(count) * UNWIND_CODE_SIZE as usize];
    memory
        .read(codes_start, slots)
        .map_err(|error| unreadable(codes_part, codes_start, error))?;
    let slots = &*slots;
    let slot =
        |index: usize| -> u16 { u16::from_le_bytes([slots[index * 2], slots[index * 2 + 1]]) };

    let mut codes = Vec::with_capacity(usize::from(count));
    let mut index = 0usize;
    while index < usize::from(count) {
        let offset = slots[index * 2];
        let op = slots[index * 2 + 1] & 0xf;
        let info = slots[index * 2 + 1] >> 4;
        let operand = |slots_used: usize| -> std::result::Result<u32, UnwindInfoError> {
            let last = index + slots_used - 1;
            if last >= usize::from(count) {
                return Err(UnwindInfoError::CodesPastCount {
                    base,
                    rva,
                    slot: index,
                    op,
                    needs: slots_used,
                    count,
                });
            }
            Ok(match slots_used {
                1 => 0,
                2 => u32::from(slot(index + 1)),
                _ => u32::from(slot(index + 1)) | (u32::from(slot(index + 2)) << 16),
            })
        };
        let (code, width) = match op {
            UWOP_PUSH_NONVOL => (UnwindCode::PushNonvol { offset, reg: info }, 1),
            UWOP_ALLOC_LARGE if info == 0 => (
                UnwindCode::AllocLarge {
                    offset,
                    // The operand is the size in 8-byte units; 0xffff * 8
                    // fits a u32 comfortably.
                    size: operand(2)? * 8,
                },
                2,
            ),
            UWOP_ALLOC_LARGE => (
                UnwindCode::AllocLarge {
                    offset,
                    size: operand(3)?,
                },
                3,
            ),
            UWOP_ALLOC_SMALL => (
                UnwindCode::AllocSmall {
                    offset,
                    size: u32::from(info) * 8 + 8,
                },
                1,
            ),
            UWOP_SET_FPREG => (UnwindCode::SetFpreg { offset }, 1),
            UWOP_SAVE_NONVOL => (
                UnwindCode::SaveNonvol {
                    offset,
                    reg: info,
                    disp: operand(2)? * 8,
                },
                2,
            ),
            UWOP_SAVE_NONVOL_FAR => (
                UnwindCode::SaveNonvol {
                    offset,
                    reg: info,
                    disp: operand(3)?,
                },
                3,
            ),
            UWOP_EPILOG => (
                UnwindCode::Epilog {
                    offset,
                    info,
                    operand: u16::try_from(operand(2)?).expect("two slots read one u16"),
                },
                2,
            ),
            UWOP_SAVE_XMM128 => (
                UnwindCode::SaveXmm128 {
                    offset,
                    reg: info,
                    disp: operand(2)? * 16,
                },
                2,
            ),
            UWOP_SAVE_XMM128_FAR => (
                UnwindCode::SaveXmm128 {
                    offset,
                    reg: info,
                    disp: operand(3)?,
                },
                3,
            ),
            UWOP_PUSH_MACHFRAME => (
                UnwindCode::PushMachframe {
                    offset,
                    error_code: info != 0,
                },
                1,
            ),
            UWOP_SPARE_CODE => {
                return Err(UnwindInfoError::SpareCode {
                    base,
                    rva,
                    slot: index,
                });
            }
            other => {
                return Err(UnwindInfoError::UnknownOp {
                    base,
                    rva,
                    slot: index,
                    op: other,
                });
            }
        };
        codes.push(code);
        index += width;
    }

    // The trailer sits after the codes at an even slot index.
    let trailer = codes_start
        .checked_add(u64::from(count).next_multiple_of(2) * UNWIND_CODE_SIZE)
        .ok_or(overflow(UnwindInfoPart::Trailer))?;
    let trailer_rva =
        u32::try_from(trailer - base).map_err(|_| overflow(UnwindInfoPart::Trailer))?;
    let mut info = UnwindInfo {
        version,
        flags,
        size_of_prolog,
        frame_register: (frame_register != 0).then_some((frame_register, frame_offset)),
        codes,
        handler_rva: None,
        chained: None,
        language_data_rva: None,
    };
    if flags & UNW_FLAG_CHAININFO != 0 {
        let mut bytes = [0u8; RUNTIME_FUNCTION_SIZE];
        memory
            .read(trailer, &mut bytes)
            .map_err(|error| unreadable(UnwindInfoPart::ChainedFunction, trailer, error))?;
        info.chained = Some(PeRuntimeFunction::from_bytes(&bytes));
    } else if flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER) != 0 {
        let handler = memory
            .read_u32(trailer)
            .map_err(|error| unreadable(UnwindInfoPart::ExceptionHandler, trailer, error))?;
        info.handler_rva = Some(handler);
        info.language_data_rva = Some(
            trailer_rva
                .checked_add(4)
                .ok_or(overflow(UnwindInfoPart::LanguageData))?,
        );
    }
    Ok(info)
}

/// The positions in [`UnwindInfo::codes`] of the `UNWIND_INFO` at
/// `unwind_info_rva` that the file wrote as `UWOP_SAVE_NONVOL_FAR`. The reader
/// folds that op into [`UnwindCode::SaveNonvol`], and the host's
/// `ContextPointers` is the one place the form shows: this is for that, and
/// reads what [`read_unwind_info_typed`] has already accepted.
pub(crate) fn far_integer_save_codes(
    memory: &dyn MemoryTrait,
    base: u64,
    unwind_info_rva: u32,
) -> Result<Vec<usize>> {
    let start = base
        .checked_add(u64::from(unwind_info_rva))
        .and_then(|start| start.checked_add(UNWIND_INFO_HEADER_SIZE))
        .ok_or_else(|| {
            anyhow::anyhow!("the UNWIND_INFO at RVA {unwind_info_rva:#x} is not an address")
        })?;
    let count = usize::from(memory.read_u8(start - 2)?);
    let mut slots = [0u8; 255 * UNWIND_CODE_SIZE as usize];
    let slots = &mut slots[..count * UNWIND_CODE_SIZE as usize];
    memory.read(start, slots)?;
    let mut far = Vec::new();
    let (mut index, mut position) = (0usize, 0usize);
    while index < count {
        let (op, info) = (slots[index * 2 + 1] & 0xf, slots[index * 2 + 1] >> 4);
        if op == UWOP_SAVE_NONVOL_FAR {
            far.push(position);
        }
        index += match op {
            UWOP_ALLOC_LARGE if info == 0 => 2,
            UWOP_ALLOC_LARGE | UWOP_SAVE_NONVOL_FAR | UWOP_SAVE_XMM128_FAR => 3,
            UWOP_SAVE_NONVOL | UWOP_EPILOG | UWOP_SAVE_XMM128 => 2,
            _ => 1,
        };
        position += 1;
    }
    Ok(far)
}

/// How deep a chain of `UNW_FLAG_CHAININFO` fragments is followed before it
/// is called a loop: the unwinder's own bound, [`crate::unwind::MAX_CHAIN_DEPTH`],
/// so the two walks over the same chain cannot disagree about when it is a
/// loop. Every real chain is one or two long.
use crate::limits::MAX_CHAIN_DEPTH as CHAIN_DEPTH_LIMIT;

/// The index in `table` of the **primary** the entry at `index` is a fragment
/// of, following `UNW_FLAG_CHAININFO` through [`read_unwind_info`] to the
/// end of the chain; `None` when the entry is a primary itself — its own
/// `UNWIND_INFO` is not chained.
///
/// A fragment is a chunk of its primary's function (a hot/cold split, a
/// separated epilogue), not a function: IDA counts it as part of the parent
/// and so should a decompiler, which is what VectRE (item 11 of
/// `rdex-requests-2026-09-18`) asks this for — its `discover_functions`
/// counts every `RUNTIME_FUNCTION` as a function until it can tell.
///
/// The chain is **data, not lookup**: the host's `RtlLookupFunctionEntry` on
/// a fragment's `begin` answers the fragment, and only the unwinder follows
/// the chain to the primary's codes (`tests/pe_exception_host_oracle.rs`
/// pins both on every chained entry of the four sample DLLs). So this is the
/// only way to ask "whose chunk is this".
///
/// The chained `RUNTIME_FUNCTION` a fragment's info carries is a *copy* of
/// the primary's entry, and the answer is the index of the table entry that
/// copy names: the entry containing `begin` is found by
/// [`lookup_runtime_function_index`], and it must equal the copy field for
/// field — a copy that names no table entry, or a different one, is refused
/// naming both, because "the primary is at index *i*" would then be a guess.
/// An entry whose `UnwindInfoAddress` carries `RUNTIME_FUNCTION_INDIRECT` —
/// the fragment itself, or a primary a chain names — is resolved the way
/// `RtlLookupFunctionEntry` resolves it to find the info to read, while the
/// entry compared with the table stays as the table spells it, bit included;
/// the four sample DLLs carry none, so both paths are pinned by fixture
/// only. That resolution is what a *lookup* would do, and it is an
/// inference about a shape no host has been asked about: the unwinder
/// ([`crate::unwind::virtual_unwind`]) refuses a chained parent that carries
/// the bit, unmeasured, rather than read through it — so a chain whose
/// parent is indirect has a primary here and no unwind there until a
/// fixture registered with `RtlAddFunctionTable` measures which the host
/// does. A chain deeper than [`crate::unwind::MAX_CHAIN_DEPTH`] is refused
/// as a loop naming the depth; an `index` outside `table` is an error naming
/// both.
pub fn chain_parent(
    table: &[PeRuntimeFunction],
    memory: &dyn MemoryTrait,
    base: u64,
    index: usize,
) -> Result<Option<usize>> {
    let Some(entry) = table.get(index) else {
        bail!(
            "chain_parent: index {index} is outside a table of {} RUNTIME_FUNCTIONs",
            table.len()
        );
    };
    // `current` is always the entry **as the table (or a chained copy of a
    // table entry) spells it**, indirect bit included: that is what the
    // equality with a table entry below is made on. The indirect bit is
    // resolved only to find the info to read, never kept — a primary whose
    // own `.pdata` entry is `RUNTIME_FUNCTION_INDIRECT` is still the entry
    // the chained copy names (task-7 review, L2).
    let mut current = *entry;
    let mut depth = 0usize;
    loop {
        let read_from = resolve_indirect(memory, base, current)?;
        let info = read_unwind_info(memory, base, read_from.unwind_info).with_context(|| {
            format!(
                "chain_parent: following the chain of RUNTIME_FUNCTION {index} {entry:?} of the module at {base:#x} at depth {depth}"
            )
        })?;
        let Some(parent) = info.chained else {
            break;
        };
        if depth == CHAIN_DEPTH_LIMIT {
            bail!(
                "RUNTIME_FUNCTION {index} {entry:?} of the module at {base:#x}: its UNWIND_INFO chain is more than {CHAIN_DEPTH_LIMIT} deep (the entry at depth {CHAIN_DEPTH_LIMIT} chains to {parent:?}), which is a loop, not a function"
            );
        }
        current = parent;
        depth += 1;
    }
    if depth == 0 {
        return Ok(None);
    }
    let primary = lookup_runtime_function_index(table, current.begin)
        .filter(|&found| table[found] == current)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "RUNTIME_FUNCTION {index} {} of the module at {base:#x} chains ({depth} deep) to {}, which is not an entry of the table: the copy in its UNWIND_INFO names no primary the table holds{}",
                describe(entry),
                describe(&current),
                match lookup_runtime_function_index(table, current.begin) {
                    Some(found) => format!(
                        " (the entry containing its begin is {found} {})",
                        describe(&table[found])
                    ),
                    None => String::new(),
                }
            )
        })?;
    Ok(Some(primary))
}

/// A `RUNTIME_FUNCTION`'s three RVAs in hex, for a message a reader
/// compares with a disassembly.
fn describe(entry: &PeRuntimeFunction) -> String {
    format!(
        "(begin {:#x}, end {:#x}, unwind_info {:#x})",
        entry.begin, entry.end, entry.unwind_info
    )
}

/// The `RUNTIME_FUNCTION` an entry with `RUNTIME_FUNCTION_INDIRECT` points
/// at, read from guest memory, or the entry itself when the bit is clear —
/// `RtlLookupFunctionEntry`'s one translation, applied before an entry's
/// info is read. Crate-wide: the unwinder's epilogue decision
/// (`unwind.rs::primary_of`'s caller) resolves its jump target through this
/// same function rather than a second decode.
pub(crate) fn resolve_indirect(
    memory: &dyn MemoryTrait,
    base: u64,
    entry: PeRuntimeFunction,
) -> Result<PeRuntimeFunction> {
    if entry.unwind_info & RUNTIME_FUNCTION_INDIRECT == 0 {
        return Ok(entry);
    }
    let target_rva = entry.unwind_info & !RUNTIME_FUNCTION_INDIRECT;
    let address = base.checked_add(u64::from(target_rva)).ok_or_else(|| {
        anyhow::anyhow!(
            "RUNTIME_FUNCTION {entry:?} of the module at {base:#x} indirects to RVA {target_rva:#x}, which does not fit above the base"
        )
    })?;
    let mut bytes = [0u8; RUNTIME_FUNCTION_SIZE];
    memory.read(address, &mut bytes).with_context(|| {
        format!(
            "reading the RUNTIME_FUNCTION that {entry:?} of the module at {base:#x} indirects to at {address:#x}"
        )
    })?;
    Ok(PeRuntimeFunction::from_bytes(&bytes))
}

// ===========================================================================
// Handler kinds, scope tables and the /GS handler data — wave 6, task 2
// (VectRE item 10a; audit decisions D8, D9)
// ===========================================================================

/// Which language-specific handler an `UNWIND_INFO` names, resolved from
/// the handler's **name** — the caller's resolver answers it: VectRE has one,
/// this crate's environment has one, and [`handler_name_in_image`] is the
/// one that reads a file image. The name decides the shape of the data
/// after `ExceptionHandler`, which is why this is a table rather than a
/// string comparison at each reader (D8):
///
/// | kind | handler data |
/// |---|---|
/// | [`CSpecificHandler`](Self::CSpecificHandler) | `SCOPE_TABLE_AMD64` |
/// | [`GsHandlerCheck`](Self::GsHandlerCheck) | `GS_HANDLER_DATA` alone (a leaf with a `/GS` cookie and no `__try`) |
/// | [`GsHandlerCheckSeh`](Self::GsHandlerCheckSeh) | `SCOPE_TABLE_AMD64`, **then** `GS_HANDLER_DATA` |
/// | [`GsHandlerCheckEh`](Self::GsHandlerCheckEh) / [`GsHandlerCheckEh4`](Self::GsHandlerCheckEh4) | the `FuncInfo` RVA, then `GS_HANDLER_DATA` (task 3 reads the `FuncInfo`) |
/// | [`CxxFrameHandler3`](Self::CxxFrameHandler3) / [`CxxFrameHandler4`](Self::CxxFrameHandler4) | the `FuncInfo` RVA (task 3) |
/// | [`Other`](Self::Other) | unknown, except for the exact C and GS/SEH noexcept metadata layouts |
///
/// **The GS data is a suffix, not a prefix.** The wave-6 brief said
/// `scope_table_of` skips an 8-byte GS prefix before the scope table;
/// measured 2026-09-19 on `seh.c`'s `seh_with_gs_buffer` (handler
/// `__GSHandlerCheck_SEH`, `cl.exe` 14.51 x64 `/GS /guard:cf /Od`), the
/// handler data is `Count = 1`, one scope record, and *then* `0x61` — the
/// cookie offset `0x60` with the `EHandler` bit — which is what
/// `gshandlerseh.c` reads at `&ScopeTable->ScopeRecord[ScopeTable->Count]`.
/// The host wins: the scope table is read first and
/// [`gs_handler_data_of`] reads what follows it.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HandlerKind {
    /// `__C_specific_handler`: `__try`/`__except`/`__finally` in C, or a
    /// C++ function without a `/GS` buffer.
    CSpecificHandler,
    /// `__GSHandlerCheck`: a `/GS` cookie check on a function with no
    /// `__try` and no C++ EH.
    GsHandlerCheck,
    /// `__GSHandlerCheck_SEH`: the cookie check and then
    /// `__C_specific_handler`'s search.
    GsHandlerCheckSeh,
    /// `__GSHandlerCheck_EH`: the cookie check and then `__CxxFrameHandler3`.
    GsHandlerCheckEh,
    /// `__GSHandlerCheck_EH4`: the cookie check and then `__CxxFrameHandler4`.
    GsHandlerCheckEh4,
    /// `__CxxFrameHandler3`: C++ EH, the uncompressed `FuncInfo`.
    CxxFrameHandler3,
    /// `__CxxFrameHandler4`: C++ EH, the compressed `FuncInfo` (VS 2019+).
    CxxFrameHandler4,
    /// Any other name — a hand-written handler, `_C_specific_handler`
    /// spelled by an unfamiliar toolchain, a runtime's own.
    Other(String),
}

fn handler_symbol_leaf(name: &str) -> &str {
    let bare = name.rsplit('!').next().unwrap_or(name);
    bare.strip_prefix("__imp_").unwrap_or(bare)
}

fn has_handler_symbol(name: &str) -> bool {
    !handler_symbol_leaf(name).trim().is_empty()
}

impl HandlerKind {
    /// The kind a handler *name* means — the bare name, an `__imp_` slot
    /// name, or a name the resolver decorated with a module prefix
    /// (`ntdll!__C_specific_handler`, `vcruntime140.dll!__C_specific_handler`)
    /// all resolve the same way; anything else is [`Other`](Self::Other)
    /// with the name kept.
    pub fn from_name(name: &str) -> HandlerKind {
        match handler_symbol_leaf(name) {
            "__C_specific_handler" => HandlerKind::CSpecificHandler,
            "__GSHandlerCheck" => HandlerKind::GsHandlerCheck,
            "__GSHandlerCheck_SEH" => HandlerKind::GsHandlerCheckSeh,
            "__GSHandlerCheck_EH" => HandlerKind::GsHandlerCheckEh,
            "__GSHandlerCheck_EH4" => HandlerKind::GsHandlerCheckEh4,
            "__CxxFrameHandler3" => HandlerKind::CxxFrameHandler3,
            "__CxxFrameHandler4" => HandlerKind::CxxFrameHandler4,
            other => HandlerKind::Other(other.to_string()),
        }
    }

    /// The kind of the handler `info` names, through `handler_names`; `None`
    /// when `info` has no handler or the resolver has no name for it.
    pub fn of(
        base: u64,
        info: &UnwindInfo,
        handler_names: &dyn Fn(u64) -> Option<String>,
    ) -> Option<HandlerKind> {
        let handler = base.checked_add(u64::from(info.handler_rva?))?;
        handler_names(handler)
            .filter(|name| has_handler_symbol(name))
            .map(|name| HandlerKind::from_name(&name))
    }

    // Preserve the noexcept dispatch identity; only its metadata layout is shared.
    fn is_gs_seh_noexcept(&self) -> bool {
        matches!(self, Self::Other(name) if name == "__GSHandlerCheck_SEH_noexcept")
    }

    /// Whether this kind's handler data begins with a `SCOPE_TABLE_AMD64`.
    /// The named CRT noexcept wrapper shares the C scope-table layout, not
    /// its dispatch semantics. Keep its distinct name in [`Self::Other`].
    pub fn has_scope_table(&self) -> bool {
        matches!(
            self,
            HandlerKind::CSpecificHandler | HandlerKind::GsHandlerCheckSeh
        ) || self.is_gs_seh_noexcept()
            || matches!(self, HandlerKind::Other(name) if name == "__C_specific_handler_noexcept")
    }

    /// Whether this kind's handler data carries a `GS_HANDLER_DATA`.
    pub fn has_gs_handler_data(&self) -> bool {
        matches!(
            self,
            HandlerKind::GsHandlerCheck
                | HandlerKind::GsHandlerCheckSeh
                | HandlerKind::GsHandlerCheckEh
                | HandlerKind::GsHandlerCheckEh4
        ) || self.is_gs_seh_noexcept()
    }
}

impl fmt::Display for HandlerKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            HandlerKind::CSpecificHandler => "__C_specific_handler",
            HandlerKind::GsHandlerCheck => "__GSHandlerCheck",
            HandlerKind::GsHandlerCheckSeh => "__GSHandlerCheck_SEH",
            HandlerKind::GsHandlerCheckEh => "__GSHandlerCheck_EH",
            HandlerKind::GsHandlerCheckEh4 => "__GSHandlerCheck_EH4",
            HandlerKind::CxxFrameHandler3 => "__CxxFrameHandler3",
            HandlerKind::CxxFrameHandler4 => "__CxxFrameHandler4",
            HandlerKind::Other(name) => name,
        })
    }
}

/// `EXCEPTION_EXECUTE_HANDLER` as a scope record's `HandlerAddress`: an
/// `__except(1)` with no filter function — the constant is stored in the
/// filter's slot.
pub const SCOPE_EXECUTE_HANDLER: u32 = 1;

/// `sizeof(SCOPE_TABLE_AMD64::ScopeRecord[0])`: four RVAs.
const SCOPE_RECORD_SIZE: u64 = 16;

/// The most scope records a table is read with — see the ceilings registry.
pub use crate::limits::MAX_SCOPE_RECORDS;

/// One `SCOPE_TABLE_AMD64::ScopeRecord`, as the file stores it: four RVAs.
///
/// The brief's interface named the third field `filter` with `0` marking a
/// `__finally`; the file's own rule — `chandler.c`, and the `seh.c` fixture
/// measured — is that `JumpTarget == 0` marks a `__finally`, and for one
/// the third field is the **termination handler's** RVA, not a filter's.
/// So the field keeps `winnt.h`'s name, `handler`, and the three questions
/// are methods. `#[non_exhaustive]` (fix round 1, L12): build one with
/// [`ScopeEntry::new`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ScopeEntry {
    /// `BeginAddress`: the first RVA of the `__try` body.
    pub begin: u32,
    /// `EndAddress`: one past the last RVA of the `__try` body.
    pub end: u32,
    /// `HandlerAddress`: the filter funclet's RVA, [`SCOPE_EXECUTE_HANDLER`]
    /// for `__except(EXCEPTION_EXECUTE_HANDLER)` without a filter, or — when
    /// [`jump_target`](Self::jump_target) is zero — the `__finally`
    /// funclet's RVA.
    pub handler: u32,
    /// `JumpTarget`: the `__except` block's RVA, or zero for a `__finally`.
    pub jump_target: u32,
}

impl ScopeEntry {
    /// A record with its four RVAs named, in `winnt.h` order.
    pub fn new(begin: u32, end: u32, handler: u32, jump_target: u32) -> Self {
        ScopeEntry {
            begin,
            end,
            handler,
            jump_target,
        }
    }

    /// Whether this scope is a `__finally` (`JumpTarget == 0`).
    pub fn is_finally(&self) -> bool {
        self.jump_target == 0
    }

    /// The filter funclet's RVA, for an `__except` with a filter function;
    /// `None` for a `__finally` and for a constant `EXCEPTION_EXECUTE_HANDLER`.
    pub fn filter_rva(&self) -> Option<u32> {
        (!self.is_finally() && self.handler != SCOPE_EXECUTE_HANDLER).then_some(self.handler)
    }

    /// The `__except` block's RVA — the landing pad — for an `__except`;
    /// `None` for a `__finally`.
    pub fn except_rva(&self) -> Option<u32> {
        (!self.is_finally()).then_some(self.jump_target)
    }

    /// The `__finally` funclet's RVA, for a `__finally`; `None` otherwise.
    pub fn finally_rva(&self) -> Option<u32> {
        self.is_finally().then_some(self.handler)
    }
}

/// A `SCOPE_TABLE_AMD64`: `Count` then `Count` [`ScopeEntry`]s, in file
/// order (inner scopes first, which is the order `__C_specific_handler`
/// searches them in).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScopeTable {
    /// Every record, in file order.
    pub entries: Vec<ScopeEntry>,
}

impl ScopeTable {
    /// Bytes the table occupies in the image: `4 + 16 * Count`.
    pub fn byte_size(&self) -> u64 {
        4 + SCOPE_RECORD_SIZE * self.entries.len() as u64
    }
}

/// The `GS_HANDLER_DATA` a `__GSHandlerCheck*` handler reads: where the
/// `/GS` cookie sits in the frame, and how the frame base is found when the
/// function aligns its stack.
///
/// ```text
/// union { ULONG CookieOffset; struct { EHandler:1; UHandler:1; HasAlignment:1; } }
/// [ LONG AlignedBaseOffset; LONG Alignment; ]   -- only when HasAlignment
/// ```
///
/// The three low bits of the first word are the flags and the cookie
/// offset is the word with them masked off (`gs_support`'s
/// `__GSHandlerCheckCommon`; the CRT's union member is an `int`, and so is
/// the field here). Measured 2026-09-19 on `seh.c` (`cl.exe` 14.51 x64):
/// `seh_gs_only`'s (`__GSHandlerCheck`) is `0xA0` — offset `0xA0`, no flags
/// — `seh_with_gs_buffer`'s (`__GSHandlerCheck_SEH`) is `0x61` — offset
/// `0x60`, `EHandler` — and `seh_aligned_gs`'s (a `__declspec(align(32))`
/// local, fix round 1 L8) is `0x45, 0x40, 0x20` — offset `0x40`, `EHandler`,
/// `HasAlignment` with `AlignedBaseOffset 0x40` and `Alignment 0x20`, the
/// 12-byte shape. `#[non_exhaustive]` (L12): build one with
/// [`GsHandlerData::new`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GsHandlerData {
    /// The cookie's offset from the frame base, the flag bits masked off.
    pub cookie_offset: i32,
    /// `EHandler`: the wrapped handler is called for the dispatch pass.
    pub is_ehandler: bool,
    /// `UHandler`: the wrapped handler is called for the unwind pass.
    pub is_uhandler: bool,
    /// `(AlignedBaseOffset, Alignment)` when `HasAlignment` is set: the
    /// frame base is `(EstablisherFrame + AlignedBaseOffset) & -Alignment`.
    pub alignment: Option<(i32, i32)>,
}

/// `GS_HANDLER_DATA`'s size in bytes: four, or twelve with alignment.
impl GsHandlerData {
    /// A record with every field named.
    pub fn new(
        cookie_offset: i32,
        is_ehandler: bool,
        is_uhandler: bool,
        alignment: Option<(i32, i32)>,
    ) -> Self {
        GsHandlerData {
            cookie_offset,
            is_ehandler,
            is_uhandler,
            alignment,
        }
    }

    /// Bytes the record occupies.
    pub fn byte_size(&self) -> u64 {
        if self.alignment.is_some() { 12 } else { 4 }
    }
}

/// The `SCOPE_TABLE_AMD64` at `address` in guest memory — `Count` then the
/// records — refused by name when `Count` is above [`MAX_SCOPE_RECORDS`]
/// or the records would run past the address space. This is the one
/// reader: the `__C_specific_handler` shim (`winapi/exceptions.rs`) calls
/// it, and [`scope_table_of`] calls it after deciding, from the handler's
/// kind, that there is one to read.
pub fn read_scope_table(memory: &dyn MemoryTrait, address: u64) -> Result<ScopeTable> {
    let count = memory
        .read_u32(address)
        .with_context(|| format!("reading the Count of the SCOPE_TABLE at {address:#x}"))?;
    if count > MAX_SCOPE_RECORDS {
        bail!(
            "the SCOPE_TABLE at {address:#x} claims {count} records, more than any compiler emits ({MAX_SCOPE_RECORDS}); not a scope table"
        );
    }
    // Grown as each record is read: `Count` is the memory's claim, and
    // reserving it first held 1 MiB for a table with no readable record
    // (task FUZZ fix round 1).
    let mut entries = Vec::new();
    for index in 0..u64::from(count) {
        let at = address
            .checked_add(4)
            .and_then(|first| first.checked_add(index * SCOPE_RECORD_SIZE))
            .filter(|at| at.checked_add(SCOPE_RECORD_SIZE).is_some())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "the SCOPE_TABLE at {address:#x} runs past the end of the address space at record {index}"
                )
            })?;
        let read = |offset: u64| {
            memory.read_u32(at + offset).with_context(|| {
                format!("reading record {index} of the SCOPE_TABLE at {address:#x}")
            })
        };
        entries.push(ScopeEntry {
            begin: read(0)?,
            end: read(4)?,
            handler: read(8)?,
            jump_target: read(12)?,
        });
    }
    Ok(ScopeTable { entries })
}

/// The `GS_HANDLER_DATA` at `address` in guest memory.
pub fn read_gs_handler_data(memory: &dyn MemoryTrait, address: u64) -> Result<GsHandlerData> {
    let word = memory
        .read_u32(address)
        .with_context(|| format!("reading the GS_HANDLER_DATA at {address:#x}"))?;
    let has_alignment = word & 4 != 0;
    let alignment = if has_alignment {
        let base = memory.read_u32(address.checked_add(4).ok_or_else(|| {
            anyhow::anyhow!(
                "the GS_HANDLER_DATA at {address:#x} runs past the end of the address space"
            )
        })?)?;
        let align = memory.read_u32(address.checked_add(8).ok_or_else(|| {
            anyhow::anyhow!(
                "the GS_HANDLER_DATA at {address:#x} runs past the end of the address space"
            )
        })?)?;
        Some((base as i32, align as i32))
    } else {
        None
    };
    Ok(GsHandlerData {
        cookie_offset: (word & !7) as i32,
        is_ehandler: word & 1 != 0,
        is_uhandler: word & 2 != 0,
        alignment,
    })
}

/// The scope table of the function `info` describes: `Some` exactly when
/// the handler resolves, through the caller's `handler_names`, to a kind
/// whose data begins with a `SCOPE_TABLE_AMD64` — `__C_specific_handler`, `__GSHandlerCheck_SEH`,
/// or their measured noexcept wrappers — read at `info.language_data_rva` above `base`.
/// `None` for an info without a handler, a handler the resolver cannot
/// name, and every other kind (a C++ `FuncInfo` is task 3's; a plain
/// `__GSHandlerCheck` has no scopes). An unreadable or over-ceiling table
/// is an error naming it, never `None`.
///
/// The resolver is the caller's because the name lives in different places
/// for different callers: an import thunk's target for a shipped DLL, a
/// PDB or export name for a fixture, a symbolizer's answer under a
/// debugger. [`handler_name_in_image`] is the resolver for a [`PeImage`].
pub fn scope_table_of(
    memory: &dyn MemoryTrait,
    base: u64,
    info: &UnwindInfo,
    handler_names: &dyn Fn(u64) -> Option<String>,
) -> Result<Option<ScopeTable>> {
    let Some(kind) = HandlerKind::of(base, info, handler_names) else {
        return Ok(None);
    };
    if !kind.has_scope_table() {
        return Ok(None);
    }
    let Some(data_rva) = info.language_data_rva else {
        return Ok(None);
    };
    let address = base.checked_add(u64::from(data_rva)).ok_or_else(|| {
        anyhow::anyhow!(
            "the handler data at RVA {data_rva:#x} does not fit above the module at {base:#x}"
        )
    })?;
    read_scope_table(memory, address)
        .with_context(|| format!("reading the scope table {kind} hands to the module at {base:#x}"))
        .map(Some)
}

/// The `GS_HANDLER_DATA` of the function `info` describes: `Some` exactly
/// when the handler resolves to a `__GSHandlerCheck*` kind. For
/// `__GSHandlerCheck` it is the whole handler data; for
/// `__GSHandlerCheck_SEH` it **follows** the scope table (measured — see
/// [`HandlerKind`]); for `__GSHandlerCheck_EH`/`_EH4` it follows the
/// 4-byte `FuncInfo` RVA.
pub fn gs_handler_data_of(
    memory: &dyn MemoryTrait,
    base: u64,
    info: &UnwindInfo,
    handler_names: &dyn Fn(u64) -> Option<String>,
) -> Result<Option<GsHandlerData>> {
    let Some(kind) = HandlerKind::of(base, info, handler_names) else {
        return Ok(None);
    };
    if !kind.has_gs_handler_data() {
        return Ok(None);
    }
    let Some(data_rva) = info.language_data_rva else {
        return Ok(None);
    };
    let data = base.checked_add(u64::from(data_rva)).ok_or_else(|| {
        anyhow::anyhow!(
            "the handler data at RVA {data_rva:#x} does not fit above the module at {base:#x}"
        )
    })?;
    let skip = match kind {
        HandlerKind::GsHandlerCheck => 0,
        ref scoped if scoped.has_scope_table() => read_scope_table(memory, data)
            .with_context(|| {
                format!(
                    "reading the scope table before {kind}'s GS data in the module at {base:#x}"
                )
            })?
            .byte_size(),
        HandlerKind::GsHandlerCheckEh | HandlerKind::GsHandlerCheckEh4 => 4,
        _ => return Ok(None),
    };
    let at = data.checked_add(skip).ok_or_else(|| {
        anyhow::anyhow!(
            "the GS_HANDLER_DATA {skip} bytes after RVA {data_rva:#x} does not fit above the module at {base:#x}"
        )
    })?;
    read_gs_handler_data(memory, at)
        .with_context(|| {
            format!("reading the GS_HANDLER_DATA {kind} hands to the module at {base:#x}")
        })
        .map(Some)
}

/// A handler-name resolver over a file image: the name of the function at
/// `va`, when it is an **import thunk** (`FF 25 disp32`, `jmp [rip+disp]`
/// on x64) whose slot one of `imports` names, or an **export** at that RVA,
/// or one of `symbols` (a PDB's, a caller's) at that VA. `None` otherwise.
///
/// This is what a shipped DLL needs: `__C_specific_handler` is an import
/// from `ntdll` (or `vcruntime140` under `/MD`) and the `UNWIND_INFO` names
/// the thunk, while `__GSHandlerCheck*` are linked in statically and have
/// no name in the file — those need `symbols`. `ntdll.dll` itself exports
/// `__C_specific_handler` and names the export directly. **A statically
/// linked CRT (`/MT`) has a local, nameless `__C_specific_handler` too**
/// (`libvcruntime.lib` links `riscchandler.cpp` in): without a PDB no scope
/// table of such an image is read — `scope_table_of` answers `None`, never
/// a wrong table — and identifying that handler by code shape or signature
/// is wave 6 task 3's (fix round 1, M2).
///
/// O(exports) per call; a caller resolving thousands of handlers builds a
/// [`HandlerNames`] once instead (fix round 1, L10).
pub fn handler_name_in_image(
    image: &PeImage,
    imports: &[crate::pe_imports::PeImport],
    exports: &[crate::pe_exports::PeExport],
    symbols: &dyn Fn(u64) -> Option<String>,
    va: u64,
) -> Option<String> {
    HandlerNames::new(image, imports, exports).resolve_with(symbols, va)
}

/// The handler-name resolver over a file image, built once: the imports by
/// IAT slot and the exports by RVA in two maps, and the image for the thunk
/// decode. [`resolve`](Self::resolve) is the `Fn(u64) -> Option<String>`
/// every scope-table reader takes; [`resolve_with`](Self::resolve_with)
/// consults the caller's symbols (a PDB's) first. Same answers as
/// [`handler_name_in_image`], without its per-call scan (fix round 1, L10).
pub struct HandlerNames<'a> {
    image: &'a PeImage,
    imports_by_slot: std::collections::BTreeMap<u32, String>,
    exports_by_rva: std::collections::BTreeMap<u32, String>,
}

impl<'a> HandlerNames<'a> {
    /// The resolver over `image`'s `imports` and `exports`.
    pub fn new(
        image: &'a PeImage,
        imports: &[crate::pe_imports::PeImport],
        exports: &[crate::pe_exports::PeExport],
    ) -> Self {
        let imports_by_slot = imports
            .iter()
            .map(|import| {
                let name = match &import.name {
                    crate::pe_imports::ImportName::Named(name) => name.clone(),
                    crate::pe_imports::ImportName::Ordinal(ordinal) => {
                        format!("{}#{ordinal}", import.library)
                    }
                };
                (import.iat_rva, name)
            })
            .collect();
        let exports_by_rva = exports
            .iter()
            .filter_map(|export| match (&export.name, &export.target) {
                (Some(name), crate::pe_exports::PeExportTarget::Address { rva }) => {
                    Some((*rva, name.clone()))
                }
                _ => None,
            })
            .collect();
        HandlerNames {
            image,
            imports_by_slot,
            exports_by_rva,
        }
    }

    /// The name of the function at `va`: an export at that RVA, or the
    /// import an `FF 25` thunk there jumps through.
    pub fn resolve(&self, va: u64) -> Option<String> {
        let rva = u32::try_from(va.checked_sub(self.image.base())?).ok()?;
        if let Some(name) = self.exports_by_rva.get(&rva) {
            return Some(name.clone());
        }
        let bytes = self.image.image();
        let start = rva as usize;
        let thunk = bytes.get(start..start.checked_add(6)?)?;
        if thunk[0] != 0xFF || thunk[1] != 0x25 {
            return None;
        }
        let disp = i32::from_le_bytes(thunk[2..6].try_into().ok()?);
        let slot_rva = if self.image.is_64_bit() {
            // RIP-relative: the slot is `disp` past the end of the 6-byte jmp.
            u32::try_from(i64::from(rva) + 6 + i64::from(disp)).ok()?
        } else {
            // Absolute: the four bytes are the slot's VA.
            u32::try_from(u64::from(disp as u32).checked_sub(self.image.base())?).ok()?
        };
        self.imports_by_slot.get(&slot_rva).cloned()
    }

    /// [`resolve`](Self::resolve), the caller's `symbols` consulted first.
    /// Blank labels, including a module or import prefix without a symbol,
    /// carry no identity and do not shadow the image's import or export.
    pub fn resolve_with(&self, symbols: &dyn Fn(u64) -> Option<String>, va: u64) -> Option<String> {
        symbols(va)
            .filter(|name| has_handler_symbol(name))
            .or_else(|| self.resolve(va))
    }
}

// ===========================================================================
// Handler identification by code shape (wave 6 task 3, STATUS row 31)
// ===========================================================================

/// One measured handler body: the bytes a CRT handler starts with, with
/// every `rel32` of a `call`/`jmp` masked (`None`), and — for the
/// `__GSHandlerCheck_*` wrappers — where the `rel32` that names the handler
/// they wrap sits, so the wrapped handler can be resolved in turn.
///
/// **These are compiled functions, not stubs.** The brief expected each CRT
/// handler to be a small `mov r9d, <constant>; jmp __CxxFrameHandlerN`
/// thunk; measured 2026-09-19, a `/MT` build of `hierarchy.cpp` links the
/// **whole** `__CxxFrameHandler3` / `__CxxFrameHandler4` out of
/// `libvcruntime.lib` (`frame.cpp` compiled at `/O2`), 0x70 and 0xBA bytes
/// long, calling `__vcrt_getptd` and `__InternalCxxFrameHandlerWrapper`;
/// the `__GSHandlerCheck_*` family is compiled from `gshandlereh.cpp` /
/// `gshandlereh4.cpp` / `gshandlerseh.c` the same way in every build, `/MD`
/// included. So a shape is a toolset's code layout, and there is one row
/// per layout that was measured:
///
/// * **14.51 / 14.52** (`cl.exe` 14.51.36231 and 14.52.36520 emit
///   byte-identical bodies; `vcruntime140.dll` 14.51.36247 and
///   `vcruntime140_1.dll` carry the same bytes for their exported
///   `__CxxFrameHandler3` and `__CxxFrameHandler4`);
/// * **14.44** (`cl.exe` 14.44.35207 — and the layout Windows 11's own
///   `ucrtbase.dll` 10.0.26100 carries for its statically linked
///   `__CxxFrameHandler3` at `0xADE90`, `__GSHandlerCheck_EH` at `0xECAEC`,
///   `__GSHandlerCheck_SEH` at `0xB3938`, `__C_specific_handler` at
///   `0xB14D0`; `__GSHandlerCheck` is the same 29 bytes in both layouts).
///
/// A shape that is not in this table is **not identified** — `None`, never
/// a guess; a toolset this host does not have adds a row when it is
/// measured. The `__GSHandlerCheck_EH` and `_EH4` bodies are byte-identical
/// (they differ only in the handler the tail jump names), so the row is
/// one, and which of the two it is comes from resolving the wrapped
/// handler — by name, or by its own shape.
#[derive(Debug, Clone, Copy)]
struct HandlerShape {
    /// The handler this body is (for the EH wrapper, resolved further).
    kind: ShapeKind,
    /// Which toolset's layout.
    toolset: &'static str,
    /// The bytes as `dumpbin` spells them, sixteen to a line, `??` where a
    /// `rel32` is.
    bytes: &'static [&'static str],
    /// Byte offset of the `rel32` that names the wrapped handler, for the
    /// wrappers that have one.
    wrapped_rel32_at: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShapeKind {
    GsHandlerCheckSehNoexcept,
    CSpecificHandlerNoexcept,
    CxxFrameHandler3,
    CxxFrameHandler4,
    CSpecificHandler,
    GsHandlerCheck,
    GsHandlerCheckSeh,
    /// `__GSHandlerCheck_EH` or `_EH4`: decided by the wrapped handler.
    GsHandlerCheckEhEither,
}

/// The read window at a handler, and the wrap budget — from the registry.
pub use crate::limits::{MAX_HANDLER_SHAPE_BYTES, MAX_HANDLER_WRAP_DEPTH};

/// The measured shapes — see [`HandlerShape`]. Byte lists from `dumpbin
/// /disasm` of the builds named there, `rel32`s masked.
const HANDLER_SHAPES: &[HandlerShape] = &[
    // Entire ucrtbase body, labelled by Microsoft public symbols (PDB GUID
    // 66a3e8df-b8b8-8614-6544-529e6a6dd4f4). Rel32 call operands move;
    // the first call must resolve to the ordinary GS/SEH metadata consumer.
    HandlerShape {
        kind: ShapeKind::GsHandlerCheckSehNoexcept,
        toolset: "ucrtbase (66a3e8df)",
        bytes: &[
            "48 89 5C 24 08 57 48 83 EC 20 49 8B F8 48 8B D9",
            "E8 ?? ?? ?? ?? F6 43 04 66 75 0D 81 3B 63 73 6D",
            "E0 75 05 83 F8 01 74 0B 48 8B 5C 24 30 48 83 C4",
            "20 5F C3 E8 ?? ?? ?? ?? 48 89 18 E8 ?? ?? ?? ??",
            "48 89 38 E8 ?? ?? ?? ?? CC",
        ],
        wrapped_rel32_at: Some(17),
    },
    // Full PDB-named /MT body; independently identical (apart from call
    // displacements) to the named ucrtbase export. Verify the delegate too.
    HandlerShape {
        kind: ShapeKind::CSpecificHandlerNoexcept,
        toolset: "MSVC 14.52.37025 /MT and ucrtbase",
        bytes: &[
            "48 89 5C 24 08 57 48 83 EC 20 49 8B F8 48 8B D9",
            "E8 ?? ?? ?? ?? F6 43 04 66 75 0D 81 3B 63 73 6D",
            "E0 75 05 83 F8 01 74 0B 48 8B 5C 24 30 48 83 C4",
            "20 5F C3 E8 ?? ?? ?? ?? 48 89 58 20 E8 ?? ?? ??",
            "?? 48 89 78 28 E8 ?? ?? ?? ?? CC",
        ],
        wrapped_rel32_at: Some(17),
    },
    HandlerShape {
        kind: ShapeKind::CxxFrameHandler3,
        toolset: "14.51/14.52",
        bytes: &[
            "40 53 55 56 57 48 83 EC 48 49 8B 59 08 49 8B F9",
            "49 8B F0 48 89 54 24 70 48 8B E9 E8 ?? ?? ?? ??",
        ],
        wrapped_rel32_at: None,
    },
    HandlerShape {
        kind: ShapeKind::CxxFrameHandler3,
        toolset: "14.44",
        bytes: &[
            "48 8B C4 48 89 58 10 48 89 68 18 48 89 70 20 57",
            "48 83 EC 40 49 8B 59 08 49 8B F9 49 8B F0 48 89",
            "50 08 48 8B E9 E8 ?? ?? ?? ??",
        ],
        wrapped_rel32_at: None,
    },
    // PDB-labelled x64 /MT __CxxFrameHandler4 in the newer static CRT.
    // Match the complete setup before its first call (no relocated operands).
    HandlerShape {
        kind: ShapeKind::CxxFrameHandler4,
        toolset: "14.52.37025/14.53.36930",
        bytes: &[
            "48 8B C4 53 55 56 57 48 83 EC 68 49 8B 59 08 49",
            "8B F9 49 8B F0 C6 40 B8 00 48 8B E9 48 C7 40 BC",
            "00 00 00 00 48 C7 40 C4 00 00 00 00 C7 40 CC 00",
            "00 00 00 48 89 50 08",
        ],
        wrapped_rel32_at: None,
    },
    HandlerShape {
        kind: ShapeKind::CxxFrameHandler4,
        toolset: "14.51/14.52",
        bytes: &[
            "48 8B C4 48 89 58 10 48 89 68 18 56 57 41 56 48",
            "83 EC 60 49 8B 59 08 45 33 F6 4C 89 70 CC 49 8B",
            "F9 4C 89 70 D4 49 8B F0 44 89 70 DC 48 8B E9 C6",
            "40 C8 00 48 89 50 08 E8 ?? ?? ?? ??",
        ],
        wrapped_rel32_at: None,
    },
    HandlerShape {
        kind: ShapeKind::CxxFrameHandler4,
        toolset: "14.44",
        bytes: &[
            "48 8B C4 48 89 58 10 48 89 68 18 48 89 70 20 57",
            "48 83 EC 60 49 8B 59 08 49 8B F9 49 8B F0 C6 40",
            "D8 00 48 8B E9 48 C7 40 DC 00 00 48 C7 40 E4 00",
            "00 C7 40 EC 00 00 00 48 89 50 08 E8 ?? ?? ?? ??",
        ],
        wrapped_rel32_at: None,
    },
    HandlerShape {
        kind: ShapeKind::GsHandlerCheck,
        toolset: "14.44/14.51/14.52",
        bytes: &[
            "48 83 EC 28 4D 8B 41 38 48 8B CA 49 8B D1 E8 ??",
            "?? ?? ?? B8 01 00 00 00 48 83 C4 28 C3",
        ],
        wrapped_rel32_at: None,
    },
    HandlerShape {
        kind: ShapeKind::GsHandlerCheckSeh,
        toolset: "14.51/14.52",
        bytes: &[
            "40 53 55 56 57 41 56 48 83 EC 20 4D 8B 51 38 48",
            "8B F2 4D 8B F0 48 8B E9 49 8B D1 48 8B CE 49 8B",
            "F9 41 8B 1A 48 C1 E3 04 49 03 DA 4C 8D 43 04 E8",
            "?? ?? ?? ??",
        ],
        wrapped_rel32_at: None,
    },
    HandlerShape {
        kind: ShapeKind::GsHandlerCheckSeh,
        toolset: "14.44",
        bytes: &[
            "48 8B C4 48 89 58 08 48 89 68 10 48 89 70 18 48",
            "89 78 20 41 56 48 83 EC 20 4D 8B 51 38 48 8B F2",
            "4D 8B F0 48 8B E9 49 8B D1 48 8B CE 49 8B F9 41",
            "8B 1A 48 C1 E3 04 49 03 DA 4C 8D 43 04 E8 ?? ??",
            "?? ??",
        ],
        wrapped_rel32_at: None,
    },
    HandlerShape {
        kind: ShapeKind::GsHandlerCheckEhEither,
        toolset: "14.51/14.52",
        bytes: &[
            "40 53 55 56 57 41 56 48 83 EC 20 49 8B 59 38 48",
            "8B F2 4D 8B F0 48 8B E9 49 8B D1 48 8B CE 49 8B",
            "F9 4C 8D 43 04 E8 ?? ?? ?? ?? F6 45 04 66 B8 00",
            "00 00 00 0F 95 C0 FF C0 85 43 04 74 1B 4C 8B CF",
            "4D 8B C6 48 8B D6 48 8B CD 48 83 C4 20 41 5E 5F",
            "5E 5D 5B E9 ?? ?? ?? ??",
        ],
        wrapped_rel32_at: Some(84),
    },
    HandlerShape {
        kind: ShapeKind::GsHandlerCheckEhEither,
        toolset: "14.44",
        bytes: &[
            "48 8B C4 48 89 58 08 48 89 68 10 48 89 70 18 48",
            "89 78 20 41 56 48 83 EC 20 49 8B 59 38 48 8B F2",
            "4D 8B F0 48 8B E9 49 8B D1 48 8B CE 49 8B F9 4C",
            "8D 43 04 E8 ?? ?? ?? ?? 8B 45 04 24 66 F6 D8 B8",
            "01 00 00 00 45 1B C9 41 F7 D9 44 03 C8 44 85 4B",
            "04 74 11 4C 8B CF 4D 8B C6 48 8B D6 48 8B CD E8",
            "?? ?? ?? ??",
        ],
        wrapped_rel32_at: Some(96),
    },
    // Windows 11 26100's `ucrtbase.dll` at `0xECAEC`: the 14.44 body with
    // `r8d` where 14.44's `libvcruntime.lib` chose `r9d` for the flag test
    // (`45 1B C0 41 F7 D8 44 03 C0 44 85 43 04` against
    // `45 1B C9 41 F7 D9 44 03 C8 44 85 4B 04`) — one register allocation
    // apart, from whatever toolset built that image. Measured, not derived.
    HandlerShape {
        kind: ShapeKind::GsHandlerCheckEhEither,
        toolset: "14.4x (ucrtbase 10.0.26100)",
        bytes: &[
            "48 8B C4 48 89 58 08 48 89 68 10 48 89 70 18 48",
            "89 78 20 41 56 48 83 EC 20 49 8B 59 38 48 8B F2",
            "4D 8B F0 48 8B E9 49 8B D1 48 8B CE 49 8B F9 4C",
            "8D 43 04 E8 ?? ?? ?? ?? 8B 45 04 24 66 F6 D8 B8",
            "01 00 00 00 45 1B C0 41 F7 D8 44 03 C0 44 85 43",
            "04 74 11 4C 8B CF 4D 8B C6 48 8B D6 48 8B CD E8",
            "?? ?? ?? ??",
        ],
        wrapped_rel32_at: Some(96),
    },
    // PDB-labelled x64 /MT seh.c, 14.52.37025 and 14.53.36930.
    // This is a second layout, not a replacement for earlier 14.52 CRTs.
    // Only the displacement of the first direct call is link-dependent.
    HandlerShape {
        kind: ShapeKind::CSpecificHandler,
        toolset: "14.52.37025/14.53.36930",
        bytes: &[
            "40 53 55 56 57 41 54 41 55 41 56 41 57 48 83 EC",
            "48 4C 8B F1 4D 8B E1 49 8B C8 49 8B F8 4C 8B EA",
            "E8 ?? ?? ?? ?? 4D 8B 7C 24 08 49 8B 2C 24 49 8B",
            "5C 24 38 49 2B EF 41 F6 46 04 66 41 8B 74 24 48",
        ],
        wrapped_rel32_at: None,
    },
    HandlerShape {
        kind: ShapeKind::CSpecificHandler,
        toolset: "14.51/14.52",
        bytes: &[
            "4C 89 4C 24 20 53 55 56 57 41 54 41 55 41 56 41",
            "57 48 83 EC 48 4C 8B F1 49 8B E9 49 8B C8 49 8B",
            "D8 4C 8B EA E8 ?? ?? ?? ??",
        ],
        wrapped_rel32_at: None,
    },
    HandlerShape {
        kind: ShapeKind::CSpecificHandler,
        toolset: "14.44",
        bytes: &[
            "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57",
            "41 54 41 55 41 56 41 57 48 83 EC 40 48 8B F1 4D",
            "8B F9 49 8B C8 49 8B E8 4C 8B EA E8 ?? ?? ?? ??",
        ],
        wrapped_rel32_at: None,
    },
];

/// How many `jmp rel32` stubs [`identify_handler_by_code`] follows before
/// giving up — from the registry.
pub use crate::limits::MAX_JMP_STUBS;

/// The handler at `base + handler_rva` identified by the **shape of its
/// code** alone — the measured bodies in this file's table — or `None`. A
/// bare `jmp rel32` stub at the address is followed (at most twice); a
/// `__GSHandlerCheck_EH*` body's tail jump is followed to decide `_EH` from
/// `_EH4`, and when that target has no shape here (an `FF 25` import
/// thunk, say — a name question, not a shape one) the answer is `None`,
/// never a guess between the two. [`resolve_handler_kind`] is the
/// combination with a name resolver that most callers want.
///
/// The unwrapping is bounded by [`MAX_HANDLER_WRAP_DEPTH`]: a wrapper whose
/// tail jump names another wrapper — two crafted bodies naming each other,
/// say — is refused (`None`) rather than followed, because following it is
/// unbounded recursion over bytes from a file (fix round 1, H1).
pub fn identify_handler_by_code(
    memory: &dyn MemoryTrait,
    base: u64,
    handler_rva: u32,
) -> Option<HandlerKind> {
    identify_handler(memory, base, handler_rva, &|_| None, MAX_HANDLER_WRAP_DEPTH)
        .map(|(kind, _)| kind)
}

/// The kind of the handler at `base + handler_rva`: by **name** through
/// `handler_names` first ([`HandlerKind::from_name`] of what it answers —
/// an import thunk's import, an export, a PDB symbol), and by **code
/// shape** ([`identify_handler_by_code`]) when the name resolver has
/// nothing — the statically linked `__GSHandlerCheck*` family in every
/// build and the whole CRT in a `/MT` one. A wrapper's wrapped handler is
/// resolved the same two ways. `None` when neither knows.
pub fn resolve_handler_kind(
    memory: &dyn MemoryTrait,
    base: u64,
    handler_rva: u32,
    handler_names: &dyn Fn(u64) -> Option<String>,
) -> Option<HandlerKind> {
    identify_handler(
        memory,
        base,
        handler_rva,
        handler_names,
        MAX_HANDLER_WRAP_DEPTH,
    )
    .map(|(kind, _)| kind)
}

/// [`resolve_handler_kind`] with the evidence: the toolset label of the
/// shape that matched (`None` when the name decided).
pub fn resolve_handler_kind_with_evidence(
    memory: &dyn MemoryTrait,
    base: u64,
    handler_rva: u32,
    handler_names: &dyn Fn(u64) -> Option<String>,
) -> Option<(HandlerKind, Option<&'static str>)> {
    identify_handler(
        memory,
        base,
        handler_rva,
        handler_names,
        MAX_HANDLER_WRAP_DEPTH,
    )
}

/// The identifier proper. `wraps_left` is the [`MAX_HANDLER_WRAP_DEPTH`]
/// budget: each `__GSHandlerCheck_EH*` body spends one to identify the
/// handler its tail jump names, and a body reached with none left is not
/// identified. That is what makes this terminate on bytes that name each
/// other in a cycle (fix round 1, H1).
fn identify_handler(
    memory: &dyn MemoryTrait,
    base: u64,
    handler_rva: u32,
    handler_names: &dyn Fn(u64) -> Option<String>,
    wraps_left: usize,
) -> Option<(HandlerKind, Option<&'static str>)> {
    let mut rva = handler_rva;
    for _ in 0..=MAX_JMP_STUBS {
        let address = base.checked_add(u64::from(rva))?;
        if let Some(name) = handler_names(address).filter(|name| has_handler_symbol(name)) {
            return Some((HandlerKind::from_name(&name), None));
        }
        let mut window = [0u8; MAX_HANDLER_SHAPE_BYTES];
        // The window may run past a section or the image: read what is
        // there, byte by byte at the tail if the block read fails.
        let got = read_window(memory, address, &mut window);
        let bytes = &window[..got];
        if bytes.len() >= 5 && bytes[0] == 0xE9 {
            // A `jmp rel32` stub: follow it once more.
            let disp = i32::from_le_bytes(bytes[1..5].try_into().ok()?);
            rva = u32::try_from(i64::from(rva) + 5 + i64::from(disp)).ok()?;
            continue;
        }
        let shape = HANDLER_SHAPES
            .iter()
            .find(|shape| shape_matches(shape.bytes, bytes))?;
        let kind = match shape.kind {
            ShapeKind::CxxFrameHandler3 => HandlerKind::CxxFrameHandler3,
            ShapeKind::CxxFrameHandler4 => HandlerKind::CxxFrameHandler4,
            ShapeKind::CSpecificHandler => HandlerKind::CSpecificHandler,
            ShapeKind::GsHandlerCheck => HandlerKind::GsHandlerCheck,
            ShapeKind::GsHandlerCheckSeh => HandlerKind::GsHandlerCheckSeh,
            ShapeKind::GsHandlerCheckEhEither
            | ShapeKind::CSpecificHandlerNoexcept
            | ShapeKind::GsHandlerCheckSehNoexcept => {
                // The wrap budget, spent here: a wrapper reached from a
                // wrapper is not identified, so a cycle cannot recurse.
                let wraps_left = wraps_left.checked_sub(1)?;
                let at = shape.wrapped_rel32_at?;
                let disp = i32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?);
                let target =
                    u32::try_from(i64::from(rva) + at as i64 + 4 + i64::from(disp)).ok()?;
                let callee = wrapped_kind(memory, base, target, handler_names, wraps_left)?;
                match (shape.kind, callee) {
                    (ShapeKind::GsHandlerCheckSehNoexcept, HandlerKind::GsHandlerCheckSeh) => {
                        HandlerKind::from_name("__GSHandlerCheck_SEH_noexcept")
                    }
                    (ShapeKind::CSpecificHandlerNoexcept, HandlerKind::CSpecificHandler) => {
                        // The two calls that obtain the CRT context must resolve
                        // to the same address in both measured bodies.
                        let first = i32::from_le_bytes(bytes.get(52..56)?.try_into().ok()?);
                        let second = i32::from_le_bytes(bytes.get(61..65)?.try_into().ok()?);
                        if i64::from(first) != i64::from(second) + 9 {
                            return None;
                        }
                        HandlerKind::from_name("__C_specific_handler_noexcept")
                    }
                    (ShapeKind::GsHandlerCheckEhEither, HandlerKind::CxxFrameHandler3) => {
                        HandlerKind::GsHandlerCheckEh
                    }
                    (ShapeKind::GsHandlerCheckEhEither, HandlerKind::CxxFrameHandler4) => {
                        HandlerKind::GsHandlerCheckEh4
                    }
                    _ => return None,
                }
            }
        };
        return Some((kind, Some(shape.toolset)));
    }
    None
}

/// The wrapped handler of a `__GSHandlerCheck_EH*` body: the tail jump's
/// target by name (an `FF 25` thunk resolves through `handler_names`, as
/// [`HandlerNames::resolve`] does), else by shape.
fn wrapped_kind(
    memory: &dyn MemoryTrait,
    base: u64,
    target_rva: u32,
    handler_names: &dyn Fn(u64) -> Option<String>,
    wraps_left: usize,
) -> Option<HandlerKind> {
    identify_handler(memory, base, target_rva, handler_names, wraps_left).map(|(kind, _)| kind)
}

/// Read up to `window.len()` bytes at `address`; on a short region, as
/// many as are there. Returns how many.
fn read_window(memory: &dyn MemoryTrait, address: u64, window: &mut [u8]) -> usize {
    if memory.read(address, window).is_ok() {
        return window.len();
    }
    let mut got = 0;
    while got < window.len() {
        let Some(at) = address.checked_add(got as u64) else {
            break;
        };
        match memory.read_u8(at) {
            Ok(byte) => {
                window[got] = byte;
                got += 1;
            }
            Err(_) => break,
        }
    }
    got
}

/// Whether `bytes` starts with `shape` — every `XX` token equal, every
/// `??` token anything; a shape longer than the bytes does not match.
fn shape_matches(shape: &[&str], bytes: &[u8]) -> bool {
    let mut have = bytes.iter();
    for token in shape.iter().flat_map(|line| line.split_ascii_whitespace()) {
        let Some(byte) = have.next() else {
            return false;
        };
        if token == "??" {
            continue;
        }
        match u8::from_str_radix(token, 16) {
            Ok(want) if want == *byte => {}
            _ => return false,
        }
    }
    true
}

impl HandlerNames<'_> {
    /// [`resolve`](Self::resolve), and when no name is known, the name of
    /// the handler its **code shape** identifies ([`identify_handler_by_code`]
    /// with this resolver for the wrapped handler) — so that
    /// `scope_table_of`, `scope_seeds` and `cxx_seeds` read the tables of a
    /// `/MT` binary's nameless CRT (STATUS row 31). The answer is a
    /// canonical name [`HandlerKind::from_name`] parses back, and `None`
    /// when neither the names nor the shapes know.
    pub fn resolve_or_identify(&self, va: u64) -> Option<String> {
        let rva = u32::try_from(va.checked_sub(self.image.base())?).ok()?;
        let memory = self.image.as_memory();
        resolve_handler_kind(&memory, self.image.base(), rva, &|va| self.resolve(va))
            .map(|kind| kind.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pe_image::{DOS_MAGIC, PE_SIGNATURE, PE32_MAGIC, PE32PLUS_MAGIC};

    /// The enum is public and its variants constructible: a consumer-built
    /// `NotSorted { first_unsorted: 0, .. }` must print, not overflow (fix
    /// round 1, L3).
    #[test]
    fn a_not_sorted_at_index_zero_still_displays() {
        let error = PeExceptionError::NotSorted {
            rva: 0x4000,
            first_unsorted: 0,
            begin: 1,
            previous_begin: 2,
        };
        assert!(error.to_string().contains("entry 0 begins"), "{error}");
    }

    fn entry(begin: u32, end: u32) -> PeRuntimeFunction {
        PeRuntimeFunction {
            begin,
            end,
            unwind_info: 0,
        }
    }

    #[test]
    fn from_bytes_reads_three_little_endian_rvas() {
        let bytes = [
            0x10, 0x20, 0x00, 0x00, 0x40, 0x20, 0x00, 0x00, 0x00, 0x30, 0x00, 0x00,
        ];
        assert_eq!(
            PeRuntimeFunction::from_bytes(&bytes),
            PeRuntimeFunction {
                begin: 0x2010,
                end: 0x2040,
                unwind_info: 0x3000
            }
        );
    }

    #[test]
    fn lookup_on_an_empty_table_is_none() {
        assert_eq!(lookup_runtime_function(&[], 0), None);
        assert_eq!(lookup_runtime_function(&[], u32::MAX), None);
    }

    #[test]
    fn lookup_before_the_first_entry_is_none() {
        let table = [entry(0x1000, 0x1010)];
        assert_eq!(lookup_runtime_function(&table, 0xfff), None);
        assert_eq!(lookup_runtime_function(&table, 0x1000), Some(&table[0]));
    }

    /// x86-64 only, not merely Windows: on Windows/ARM64 `kernel32.dll` is an
    /// ARM64 image `PeImage::load` refuses by machine, and on 32-bit Windows
    /// it has no `.pdata` at all — either would be a wrong assertion, not a
    /// skipped one.
    #[test]
    #[cfg(all(windows, target_arch = "x86_64"))]
    fn the_exception_directory_of_kernel32_reads_and_is_searchable() {
        let path = r"C:\Windows\System32\kernel32.dll";
        let file = std::fs::read(path).expect("kernel32.dll readable");
        let image = PeImage::load(&file).expect("kernel32.dll loads");
        let table = read_pe_exception_directory(&image).expect("exception directory parses");
        assert!(
            table.len() > 100,
            "kernel32.dll has thousands of functions with unwind data, not {}",
            table.len()
        );
        let middle = table[table.len() / 2];
        assert_eq!(
            lookup_runtime_function(&table, middle.begin),
            Some(&middle),
            "the middle entry is found by its own begin"
        );
    }

    /// The memory reader over the mapped image reads the same table the file
    /// reader reads from the same file: same count, same entries, and the
    /// directory slot it found is the file's. `PeImage::map_into` maps the
    /// headers, which is what makes the memory walk possible at all.
    #[test]
    #[cfg(all(windows, target_arch = "x86_64"))]
    fn the_memory_reader_reads_kernel32s_table_as_the_file_reader_does() {
        use remu64::memory::OwnedMemory;
        let path = r"C:\Windows\System32\kernel32.dll";
        let file = std::fs::read(path).expect("kernel32.dll readable");
        let image = PeImage::load(&file).expect("kernel32.dll loads");
        let from_file = read_pe_exception_directory(&image).expect("file reader");
        let mut memory = OwnedMemory::new();
        image.map_into(&mut memory).expect("map_into");
        let from_memory =
            read_pe_exception_directory_from_memory(&memory, image.base()).expect("memory reader");
        assert_eq!(from_memory.len(), from_file.len());
        assert_eq!(from_memory, from_file);
        assert_eq!(
            mapped_exception_directory(&memory, image.base()).expect("directory slot"),
            image.data_directory(pe::IMAGE_DIRECTORY_ENTRY_EXCEPTION)
        );
    }

    /// The smallest PE32+ header a memory walk can be run over: `MZ`,
    /// `e_lfanew`, `PE\0\0`, the optional-header magic, `SizeOfImage`,
    /// `NumberOfRvaAndSizes` and directory slot 3. Everything else stays zero.
    fn headers(magic: u16, size_of_image: u32, directories: u32, slot: (u32, u32)) -> Vec<u8> {
        let mut bytes = vec![0u8; 0x400];
        bytes[0..2].copy_from_slice(&DOS_MAGIC.to_le_bytes());
        let e_lfanew = 0x80u32;
        bytes[0x3c..0x40].copy_from_slice(&e_lfanew.to_le_bytes());
        let nt = e_lfanew as usize;
        bytes[nt..nt + 4].copy_from_slice(&PE_SIGNATURE.to_le_bytes());
        // `Machine`: AMD64 for a PE32+ header, I386 for a PE32 one, as a
        // loaded image carries it (the table is read for AMD64 only).
        let machine: u16 = if magic == 0x20b { 0x8664 } else { 0x014c };
        bytes[nt + 4..nt + 6].copy_from_slice(&machine.to_le_bytes());
        let optional = nt + 0x18;
        bytes[optional..optional + 2].copy_from_slice(&magic.to_le_bytes());
        bytes[optional + 0x38..optional + 0x3c].copy_from_slice(&size_of_image.to_le_bytes());
        bytes[optional + 0x3c..optional + 0x40].copy_from_slice(&0x400u32.to_le_bytes());
        bytes[optional + 0x6c..optional + 0x70].copy_from_slice(&directories.to_le_bytes());
        let at = optional + 0x70 + 3 * 8;
        bytes[at..at + 4].copy_from_slice(&slot.0.to_le_bytes());
        bytes[at + 4..at + 8].copy_from_slice(&slot.1.to_le_bytes());
        bytes
    }

    /// A `SizeOfImage` that covers every RVA the tests below name.
    const SMALL_IMAGE: u32 = 0x6000;

    fn mapped(base: u64, bytes: &[u8]) -> remu64::memory::OwnedMemory {
        let mut memory = remu64::memory::OwnedMemory::new();
        memory
            .map(
                base,
                0x1000,
                remu64::Permission::READ | remu64::Permission::WRITE,
            )
            .expect("map");
        memory.write(base, bytes).expect("write");
        memory
    }

    #[test]
    fn a_mapped_pe32_image_has_no_table() {
        let base = 0x40_0000;
        let memory = mapped(base, &headers(PE32_MAGIC, SMALL_IMAGE, 16, (0x1000, 24)));
        assert_eq!(mapped_exception_directory(&memory, base).unwrap(), None);
        assert_eq!(
            read_pe_exception_directory_from_memory(&memory, base).unwrap(),
            Vec::new()
        );
    }

    /// Slot 3 is only there if the header says it is: with three directories
    /// declared, the bytes where slot 3 would be belong to something else.
    #[test]
    fn a_mapped_image_declaring_fewer_than_four_directories_has_no_table() {
        let base = 0x1_0000_0000;
        let memory = mapped(base, &headers(PE32PLUS_MAGIC, SMALL_IMAGE, 3, (0x1000, 24)));
        assert_eq!(mapped_exception_directory(&memory, base).unwrap(), None);
        let memory = mapped(base, &headers(PE32PLUS_MAGIC, SMALL_IMAGE, 4, (0x1000, 24)));
        assert_eq!(
            mapped_exception_directory(&memory, base).unwrap(),
            Some((0x1000, 24))
        );
    }

    /// The table a mapped image's directory names, read back and searched:
    /// two entries at RVA `0x200` of the same page as the headers.
    #[test]
    fn a_mapped_table_is_read_and_its_entries_are_indexable() {
        let base = 0x1_0000_0000;
        let mut bytes = headers(PE32PLUS_MAGIC, SMALL_IMAGE, 16, (0x200, 24));
        for (index, (begin, end, unwind)) in
            [(0x1000u32, 0x1020u32, 0x3000u32), (0x1040, 0x1050, 0x3010)]
                .into_iter()
                .enumerate()
        {
            let at = 0x200 + index * RUNTIME_FUNCTION_SIZE;
            bytes[at..at + 4].copy_from_slice(&begin.to_le_bytes());
            bytes[at + 4..at + 8].copy_from_slice(&end.to_le_bytes());
            bytes[at + 8..at + 12].copy_from_slice(&unwind.to_le_bytes());
        }
        let memory = mapped(base, &bytes);
        let table = read_pe_exception_directory_from_memory(&memory, base).unwrap();
        assert_eq!(
            table,
            vec![
                entry_with(0x1000, 0x1020, 0x3000),
                entry_with(0x1040, 0x1050, 0x3010)
            ]
        );
        assert_eq!(lookup_runtime_function_index(&table, 0x1000), Some(0));
        assert_eq!(lookup_runtime_function_index(&table, 0x101f), Some(0));
        assert_eq!(lookup_runtime_function_index(&table, 0x1020), None);
        assert_eq!(lookup_runtime_function_index(&table, 0x1040), Some(1));
        assert_eq!(lookup_runtime_function_index(&table, 0x1050), None);
        assert_eq!(lookup_runtime_function_index(&table, 0x0fff), None);
    }

    fn entry_with(begin: u32, end: u32, unwind_info: u32) -> PeRuntimeFunction {
        PeRuntimeFunction {
            begin,
            end,
            unwind_info,
        }
    }

    /// A directory naming pages that are not mapped — what a dump that did
    /// not capture the module's `.pdata` looks like — is an error naming the
    /// range, not an empty table.
    #[test]
    fn a_mapped_table_the_memory_does_not_hold_is_an_error_naming_the_range() {
        let base = 0x1_0000_0000;
        let memory = mapped(
            base,
            &headers(PE32PLUS_MAGIC, SMALL_IMAGE, 16, (0x5000, 24)),
        );
        let error = read_pe_exception_directory_from_memory(&memory, base)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("RVA 0x5000") && error.contains("0x100005000"),
            "the error must name the directory it could not read: {error}"
        );
    }

    /// The Important finding of the wave-4 task-3 review: `size` is a `u32`
    /// the guest's headers chose, and the first draft allocated it before
    /// checking anything. `0xFFFF_FFF0` is a multiple of 12, so the size rule
    /// does not catch it. Measured on the first draft (bounds injected away):
    /// the 4 GiB zeroed `vec!` **succeeded** on this host — committed lazily,
    /// `finished in 0.00s` — and the read then failed naming the range; on a
    /// host whose commit limit refuses it, the same line is
    /// `handle_alloc_error`, an abort. Neither is an answer. Now: an `Err`
    /// naming the number, and no allocation, because the directory ends past
    /// `SizeOfImage`.
    #[test]
    fn a_directory_size_the_image_cannot_hold_is_refused_before_anything_is_allocated() {
        let base = 0x1_0000_0000;
        let memory = mapped(
            base,
            &headers(PE32PLUS_MAGIC, SMALL_IMAGE, 16, (0x1000, 0xFFFF_FFF0)),
        );
        let error = read_pe_exception_directory_from_memory(&memory, base)
            .unwrap_err()
            .to_string();
        // At RVA 0x1000 this size also wraps the RVA, so the overflow rule
        // is the one that fires; the point is the number is named and
        // nothing was allocated.
        assert!(
            error.contains("0xfffffff0"),
            "the refusal must name the declared size: {error}"
        );

        // The largest size that does *not* wrap from RVA 0x1000 and is a
        // whole number of entries: refused by the image bound instead.
        let size = 0xFFFF_EFE8u32;
        assert_eq!(size as usize % RUNTIME_FUNCTION_SIZE, 0);
        assert!(0x1000u32.checked_add(size).is_some());
        let memory = mapped(
            base,
            &headers(PE32PLUS_MAGIC, SMALL_IMAGE, 16, (0x1000, size)),
        );
        let error = read_pe_exception_directory_from_memory(&memory, base)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("0xffffefe8") && error.contains("SizeOfImage 0x6000"),
            "the refusal must name the declared size and the image size it exceeds: {error}"
        );
    }

    /// `rva + size` that wraps a 32-bit RVA is refused as an overflow, before
    /// the end is compared with anything.
    #[test]
    fn a_directory_whose_end_overflows_an_rva_is_refused() {
        let base = 0x1_0000_0000;
        let memory = mapped(
            base,
            &headers(PE32PLUS_MAGIC, SMALL_IMAGE, 16, (0xFFFF_F000, 0x1200)),
        );
        let error = mapped_exception_directory(&memory, base)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("overflow") && error.contains("0xfffff000"),
            "{error}"
        );
    }

    /// A `SizeOfImage` the loader would refuse is refused here too, so the
    /// image-bound on the directory cannot be lifted by the same header that
    /// declares the directory.
    #[test]
    fn a_size_of_image_the_loader_would_refuse_is_refused_here_too() {
        let base = 0x1_0000_0000;
        let memory = mapped(
            base,
            &headers(PE32PLUS_MAGIC, u32::MAX, 16, (0x1000, 0xFFFF_FFF0)),
        );
        let error = mapped_exception_directory(&memory, base)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("SizeOfImage = 0xffffffff") && error.contains("MAX_IMAGE_SIZE"),
            "{error}"
        );
    }

    /// The allocation cap, on a directory the image bound alone would allow:
    /// a 512 MiB image declaring a 256 MiB table is inside `SizeOfImage` and
    /// inside `MAX_IMAGE_SIZE`, and is still not allocated.
    #[test]
    fn a_directory_above_the_allocation_cap_is_refused_even_inside_the_image() {
        let base = 0x1_0000_0000;
        let size = 0x1000_0008u32;
        assert_eq!(size as usize % RUNTIME_FUNCTION_SIZE, 0);
        assert!(size > MAX_EXCEPTION_DIRECTORY_SIZE);
        let memory = mapped(
            base,
            &headers(PE32PLUS_MAGIC, 0x2000_0000, 16, (0x1000, size)),
        );
        assert_eq!(
            mapped_exception_directory(&memory, base).unwrap(),
            Some((0x1000, size)),
            "the slot itself is inside the image and is returned; the cap is the reader's"
        );
        let error = read_pe_exception_directory_from_memory(&memory, base)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("0x10000008") && error.contains("MAX_EXCEPTION_DIRECTORY_SIZE"),
            "{error}"
        );
    }

    // -----------------------------------------------------------------------
    // chain_parent
    // -----------------------------------------------------------------------

    /// An `UNWIND_INFO` with no codes: version 1, `flags`, and either
    /// nothing or a chained `RUNTIME_FUNCTION` after the header.
    fn info_bytes(flags: u8, chain: Option<(u32, u32, u32)>) -> Vec<u8> {
        let mut bytes = vec![1 | (flags << 3), 0, 0, 0];
        if let Some((begin, end, unwind)) = chain {
            bytes.extend_from_slice(&begin.to_le_bytes());
            bytes.extend_from_slice(&end.to_le_bytes());
            bytes.extend_from_slice(&unwind.to_le_bytes());
        }
        bytes
    }

    /// A mapped image whose `.pdata` at RVA `0x200` holds `entries` and whose
    /// `UNWIND_INFO`s sit at the RVAs `infos` names, all on the header page.
    fn chain_fixture(
        entries: &[(u32, u32, u32)],
        infos: &[(u32, Vec<u8>)],
    ) -> (remu64::memory::OwnedMemory, Vec<PeRuntimeFunction>) {
        let base = 0x1_0000_0000;
        let size = (entries.len() * RUNTIME_FUNCTION_SIZE) as u32;
        let mut bytes = headers(PE32PLUS_MAGIC, SMALL_IMAGE, 16, (0x200, size));
        for (index, &(begin, end, unwind)) in entries.iter().enumerate() {
            let at = 0x200 + index * RUNTIME_FUNCTION_SIZE;
            bytes[at..at + 4].copy_from_slice(&begin.to_le_bytes());
            bytes[at + 4..at + 8].copy_from_slice(&end.to_le_bytes());
            bytes[at + 8..at + 12].copy_from_slice(&unwind.to_le_bytes());
        }
        for (rva, info) in infos {
            let at = *rva as usize;
            bytes[at..at + info.len()].copy_from_slice(info);
        }
        let memory = mapped(base, &bytes);
        let table = read_pe_exception_directory_from_memory(&memory, base).unwrap();
        (memory, table)
    }

    const PRIMARY: (u32, u32, u32) = (0x1000, 0x1100, 0x300);
    const FRAGMENT_ONE: (u32, u32, u32) = (0x1100, 0x1120, 0x310);
    const FRAGMENT_TWO: (u32, u32, u32) = (0x1200, 0x1210, 0x320);

    /// A two-deep chain: fragment two chains to fragment one, which chains
    /// to the primary. Both fragments name the **primary**; stopping one hop
    /// early would name fragment one for fragment two.
    #[test]
    fn a_two_deep_chain_names_the_primary_at_its_end_not_the_next_hop() {
        let (memory, table) = chain_fixture(
            &[PRIMARY, FRAGMENT_ONE, FRAGMENT_TWO],
            &[
                (0x300, info_bytes(0, None)),
                (0x310, info_bytes(UNW_FLAG_CHAININFO, Some(PRIMARY))),
                (0x320, info_bytes(UNW_FLAG_CHAININFO, Some(FRAGMENT_ONE))),
            ],
        );
        let base = 0x1_0000_0000;
        assert_eq!(chain_parent(&table, &memory, base, 0).unwrap(), None);
        assert_eq!(chain_parent(&table, &memory, base, 1).unwrap(), Some(0));
        assert_eq!(
            chain_parent(&table, &memory, base, 2).unwrap(),
            Some(0),
            "fragment two's chain ends at the primary, one hop past fragment one"
        );
        let error = chain_parent(&table, &memory, base, 3)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("index 3") && error.contains("table of 3"),
            "{error}"
        );
    }

    /// An entry whose info chains to itself is a loop, refused naming the
    /// depth rather than followed forever.
    #[test]
    fn a_chain_that_loops_is_refused_at_the_depth_limit_by_name() {
        let looping = (0x1300, 0x1310, 0x330);
        let (memory, table) = chain_fixture(
            &[PRIMARY, looping],
            &[
                (0x300, info_bytes(0, None)),
                (0x330, info_bytes(UNW_FLAG_CHAININFO, Some(looping))),
            ],
        );
        let error = chain_parent(&table, &memory, 0x1_0000_0000, 1)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains(&format!("more than {CHAIN_DEPTH_LIMIT} deep"))
                && error.contains("loop"),
            "{error}"
        );
    }

    /// A chained copy that names no entry of the table — a primary the table
    /// does not hold, or one whose fields differ — is refused naming both,
    /// never answered with the nearest index.
    #[test]
    fn a_chain_to_an_entry_the_table_does_not_hold_is_refused() {
        let stray = (0x1400, 0x1410, 0x340);
        let (memory, table) = chain_fixture(
            &[PRIMARY, stray],
            &[
                (0x300, info_bytes(0, None)),
                (
                    0x340,
                    info_bytes(UNW_FLAG_CHAININFO, Some((0x1000, 0x1180, 0x300))),
                ),
            ],
        );
        let error = chain_parent(&table, &memory, 0x1_0000_0000, 1)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("not an entry of the table")
                && error.contains("0x1180")
                && error.contains("entry containing its begin is 0"),
            "{error}"
        );
    }

    /// `RUNTIME_FUNCTION_INDIRECT` is resolved as `RtlLookupFunctionEntry`
    /// resolves it: the entry the bit points at is the one whose info is
    /// read, and its chain is followed from there.
    #[test]
    fn an_indirect_entry_is_resolved_before_its_chain_is_followed() {
        let indirect = (0x1500, 0x1510, 0x350 | RUNTIME_FUNCTION_INDIRECT);
        let mut copy_of_fragment_one = Vec::new();
        copy_of_fragment_one.extend_from_slice(&FRAGMENT_ONE.0.to_le_bytes());
        copy_of_fragment_one.extend_from_slice(&FRAGMENT_ONE.1.to_le_bytes());
        copy_of_fragment_one.extend_from_slice(&FRAGMENT_ONE.2.to_le_bytes());
        let (memory, table) = chain_fixture(
            &[PRIMARY, FRAGMENT_ONE, indirect],
            &[
                (0x300, info_bytes(0, None)),
                (0x310, info_bytes(UNW_FLAG_CHAININFO, Some(PRIMARY))),
                (0x350, copy_of_fragment_one),
            ],
        );
        assert_eq!(
            chain_parent(&table, &memory, 0x1_0000_0000, 2).unwrap(),
            Some(0)
        );
    }

    /// The other indirect shape: a fragment whose chained copy names a
    /// primary whose own table entry carries `RUNTIME_FUNCTION_INDIRECT`.
    /// The copy is the table entry, bit included; the bit is followed only
    /// to read the primary's info. Comparing the *resolved* target with the
    /// table refused this chain as "not an entry of the table".
    #[test]
    fn a_chain_to_a_primary_whose_entry_is_indirect_names_that_entry() {
        let primary_indirect = (0x1000u32, 0x1100u32, 0x360 | RUNTIME_FUNCTION_INDIRECT);
        let fragment = (0x1100, 0x1120, 0x310);
        let mut real_primary_entry = Vec::new();
        real_primary_entry.extend_from_slice(&0x1000u32.to_le_bytes());
        real_primary_entry.extend_from_slice(&0x1100u32.to_le_bytes());
        real_primary_entry.extend_from_slice(&0x300u32.to_le_bytes());
        let (memory, table) = chain_fixture(
            &[primary_indirect, fragment],
            &[
                (0x300, info_bytes(0, None)),
                (
                    0x310,
                    info_bytes(UNW_FLAG_CHAININFO, Some(primary_indirect)),
                ),
                (0x360, real_primary_entry),
            ],
        );
        let base = 0x1_0000_0000;
        assert_eq!(chain_parent(&table, &memory, base, 0).unwrap(), None);
        assert_eq!(
            chain_parent(&table, &memory, base, 1).unwrap(),
            Some(0),
            "the chained copy names table entry 0 as the table spells it, indirect bit included"
        );
    }

    /// Bytes that are not a PE's headers are refused by name, not read as an
    /// image with no table.
    #[test]
    fn a_module_without_mz_is_refused() {
        let base = 0x1_0000_0000;
        let memory = mapped(base, &[0u8; 0x100]);
        let error = mapped_exception_directory(&memory, base)
            .unwrap_err()
            .to_string();
        assert!(error.contains("MZ"), "{error}");
    }
}
