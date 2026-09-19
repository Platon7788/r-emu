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
//! This is the file-side counterpart of [`crate::pe_exports`]: same directory
//! bounds rules, same error shape, an absent directory is an empty `Vec` and a
//! present but malformed one is an error rather than a silent empty.

use core::fmt;

use anyhow::{Context, Result, bail};
use object::pe;
use remu64::memory::MemoryTrait;

use crate::pe_image::{PeImage, directory_slot, mapped_headers};

/// `sizeof(RUNTIME_FUNCTION)` on x64: three `u32` RVAs.
const RUNTIME_FUNCTION_SIZE: usize = 12;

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
    /// or its directory slot could not be read — [`mapped_headers`]'s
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
    /// memory reader's allocation cap).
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
/// is not a multiple of 12, or that runs past the image, is an error.
///
/// The table is checked to be sorted by `begin`, strictly — every linker emits
/// it that way, `RtlLookupFunctionEntry` binary-searches it on that assumption,
/// and so does [`lookup_runtime_function`]. A table that is not is refused
/// here, naming the first out-of-order index, so that the lookup can never
/// return a wrong entry from a table it was never allowed to see.
pub fn read_pe_exception_directory(image: &PeImage) -> Result<Vec<PeRuntimeFunction>> {
    read_pe_exception_directory_typed(image).map_err(anyhow::Error::from)
}

/// [`read_pe_exception_directory`] with its refusal typed — the
/// implementation the `anyhow` door wraps (wave 6 task 1).
pub fn read_pe_exception_directory_typed(
    image: &PeImage,
) -> std::result::Result<Vec<PeRuntimeFunction>, PeExceptionError> {
    if !image.is_64_bit() {
        return Ok(Vec::new());
    }
    let Some((directory_rva, directory_size)) =
        image.data_directory(pe::IMAGE_DIRECTORY_ENTRY_EXCEPTION)
    else {
        return Ok(Vec::new());
    };
    check_directory_size(directory_rva, directory_size)?;

    let bytes = image.image();
    let size_of_image = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    let end = directory_rva
        .checked_add(directory_size)
        .ok_or(PeExceptionError::OverflowsRva {
            image: "this image".to_string(),
            rva: directory_rva,
            size: directory_size,
        })?;
    if end > size_of_image {
        return Err(PeExceptionError::OutsideImage {
            image: "this image".to_string(),
            rva: directory_rva,
            size: directory_size,
            size_of_image,
        });
    }

    decode_table(&bytes[directory_rva as usize..end as usize], directory_rva)
}

/// The `IMAGE_DIRECTORY_ENTRY_EXCEPTION` slot of a module **mapped in guest
/// memory**, as `(rva, size)`, read out of the headers at `base`.
///
/// `None` when the module has no such table: a PE32 image (x86 unwinds
/// through the stack, not `.pdata`), an optional header too short to have
/// slot 3, or a slot that is zero. An error when the headers at `base` are
/// not a PE's — no `MZ`, no `PE\0\0`, an optional-header magic that is
/// neither PE32 nor PE32+ — or cannot be read, which for a minidump means
/// the dump did not capture them. The distinction matters to the caller:
/// "this module has no table" is an answer, "this module's headers are not
/// here" is not, and the `RtlLookupFunctionEntry` shim returns `NULL` for the
/// first and fails naming the module for the second.
///
/// The walk is [`mapped_headers`]'s — the one PE header walk over guest
/// memory this crate makes (hardening wave 5, task 7; until then this
/// function, the `FindResource` shims and `pe_symbolizer::analyze_module`
/// each restated it). It honours `NumberOfRvaAndSizes` through
/// [`mapped_data_directory`]: an optional header declaring fewer than four
/// directories has no slot 3 to read, and reading past the declared array
/// would hand back whatever section header happens to follow it.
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
    let headers = mapped_headers(memory, base).map_err(|error| PeExceptionError::Headers {
        reason: format!("{error:#}"),
    })?;
    if !headers.is_64_bit {
        return Ok(None);
    }
    let Some((rva, size)) =
        directory_slot(memory, base, &headers, pe::IMAGE_DIRECTORY_ENTRY_EXCEPTION).map_err(
            |error| PeExceptionError::Headers {
                reason: format!("{error:#}"),
            },
        )?
    else {
        return Ok(None);
    };
    if rva == 0 || size == 0 {
        return Ok(None);
    }

    // Every number so far came out of guest memory, and the two just read are
    // what the reader will allocate and read by. Bound them **before** either
    // happens, the way `PeImage::load` bounds `SizeOfImage` before its own
    // `vec!`: a hostile or corrupt image declaring a 4 GiB directory must be
    // an `Err` naming the number, not a 4 GiB zeroed allocation and whatever
    // the allocator does when it cannot honour one. `SizeOfImage` itself was
    // bounded to `MAX_IMAGE_SIZE` by `mapped_headers`.
    let size_of_image = headers.size_of_image;
    let end = rva
        .checked_add(size)
        .ok_or(PeExceptionError::OverflowsRva {
            image: format!("the module mapped at {base:#x}"),
            rva,
            size,
        })?;
    if end > size_of_image {
        return Err(PeExceptionError::OutsideImage {
            image: format!("the module mapped at {base:#x}"),
            rva,
            size,
            size_of_image,
        });
    }
    Ok(Some((rva, size)))
}

/// The largest exception directory the memory reader will allocate for.
/// Lives in the ceilings registry since wave 6 (D7); re-exported here because
/// this is the path callers found it at.
pub use crate::limits::MAX_EXCEPTION_DIRECTORY_SIZE;

/// The `IMAGE_DIRECTORY_ENTRY_EXCEPTION` table of a module **mapped in guest
/// memory** at `base`, in file order — [`read_pe_exception_directory`] for a
/// module that is in a dump or in an engine rather than in a file.
///
/// Same contract: a module with no table (PE32, or no directory) is
/// `Ok(Vec::new())`; a table whose size is not a multiple of 12 or that is not
/// sorted by `begin` is an error naming the fault; and, the one case a file
/// cannot have, a table that is not *readable* — the directory names pages
/// the dump did not capture — is an error naming the range, never a shorter
/// table. Headers that are not a PE's are an error too; see
/// [`mapped_exception_directory`] for why that is not `None`.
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
    let Some(directory) = mapped_exception_directory_typed(memory, base)? else {
        return Ok(Vec::new());
    };
    read_mapped_table(memory, base, directory)
}

/// The table a directory slot names, out of guest memory — the second half of
/// [`read_pe_exception_directory_from_memory`], split so a caller that has
/// already asked [`mapped_exception_directory`] for the slot (the
/// `RtlLookupFunctionEntry` shim keeps the RVA beside the entries) reads the
/// table without walking the headers a second time.
///
/// `directory` must be what `mapped_exception_directory` returned for the
/// same `memory` and `base`: that is where the slot was bounded to the image.
/// The allocation cap is applied here, at the one place the size becomes an
/// allocation.
pub(crate) fn read_mapped_table(
    memory: &dyn MemoryTrait,
    base: u64,
    (directory_rva, directory_size): (u32, u32),
) -> std::result::Result<Vec<PeRuntimeFunction>, PeExceptionError> {
    check_directory_size(directory_rva, directory_size)?;
    if directory_size > MAX_EXCEPTION_DIRECTORY_SIZE {
        return Err(PeExceptionError::AboveCeiling {
            image: format!("the module mapped at {base:#x}"),
            size: directory_size,
            cap: MAX_EXCEPTION_DIRECTORY_SIZE,
        });
    }

    let start =
        base.checked_add(u64::from(directory_rva))
            .ok_or(PeExceptionError::RvaAboveBase {
                base,
                rva: directory_rva,
            })?;
    let mut bytes = vec![0u8; directory_size as usize];
    memory
        .read(start, &mut bytes)
        .map_err(|error| PeExceptionError::Unreadable {
            base,
            rva: directory_rva,
            size: directory_size,
            address: start,
            reason: error.to_string(),
        })?;
    decode_table(&bytes, directory_rva)
}

/// The size rule both readers share: a directory is a whole number of entries.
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

/// The directory's bytes as entries, refusing a table the lookup could not
/// search. Shared by the file reader and the memory reader so the two cannot
/// disagree about what a well-formed table is.
///
/// `bytes.len()` is a multiple of the entry size by [`check_directory_size`],
/// so the remainder `as_chunks` returns is empty by construction.
fn decode_table(
    bytes: &[u8],
    directory_rva: u32,
) -> std::result::Result<Vec<PeRuntimeFunction>, PeExceptionError> {
    let table: Vec<PeRuntimeFunction> = bytes
        .as_chunks::<RUNTIME_FUNCTION_SIZE>()
        .0
        .iter()
        .map(PeRuntimeFunction::from_bytes)
        .collect();

    if let Some(index) =
        (1..table.len()).find(|&index| table[index].begin <= table[index - 1].begin)
    {
        return Err(PeExceptionError::NotSorted {
            rva: directory_rva,
            first_unsorted: index,
            begin: table[index].begin,
            previous_begin: table[index - 1].begin,
        });
    }

    Ok(table)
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
pub fn read_unwind_info(
    memory: &dyn MemoryTrait,
    base: u64,
    unwind_info_rva: u32,
) -> Result<UnwindInfo> {
    if unwind_info_rva & RUNTIME_FUNCTION_INDIRECT != 0 {
        bail!(
            "UNWIND_INFO RVA {unwind_info_rva:#x} of the module at {base:#x} carries RUNTIME_FUNCTION_INDIRECT: it names a RUNTIME_FUNCTION at RVA {:#x} to unwind with instead, which is the lookup's job to follow, not the reader's",
            unwind_info_rva & !RUNTIME_FUNCTION_INDIRECT
        );
    }
    let context = |what: &str| {
        format!(
            "reading the {what} of UNWIND_INFO at RVA {unwind_info_rva:#x} of the module at {base:#x}"
        )
    };
    let overflow = |what: &str| {
        anyhow::anyhow!(
            "UNWIND_INFO at RVA {unwind_info_rva:#x} of the module at {base:#x}: the address of its {what} does not fit in 64 bits"
        )
    };
    let start = base
        .checked_add(u64::from(unwind_info_rva))
        .ok_or_else(|| overflow("header"))?;

    let mut header = [0u8; UNWIND_INFO_HEADER_SIZE as usize];
    memory
        .read(start, &mut header)
        .with_context(|| context("header"))?;
    let version = header[0] & 7;
    let flags = header[0] >> 3;
    let size_of_prolog = header[1];
    let count = header[2];
    let frame_register = header[3] & 0xf;
    let frame_offset = header[3] >> 4;
    if version != 1 && version != 2 {
        bail!(
            "UNWIND_INFO at RVA {unwind_info_rva:#x} of the module at {base:#x} declares version {version}; the x64 unwinder knows versions 1 and 2"
        );
    }

    let codes_start = start
        .checked_add(UNWIND_INFO_HEADER_SIZE)
        .ok_or_else(|| overflow("codes"))?;
    let mut slots = vec![0u8; usize::from(count) * UNWIND_CODE_SIZE as usize];
    memory
        .read(codes_start, &mut slots)
        .with_context(|| context(&format!("{count} unwind codes")))?;
    let slot =
        |index: usize| -> u16 { u16::from_le_bytes([slots[index * 2], slots[index * 2 + 1]]) };

    let mut codes = Vec::new();
    let mut index = 0usize;
    while index < usize::from(count) {
        let offset = slots[index * 2];
        let op = slots[index * 2 + 1] & 0xf;
        let info = slots[index * 2 + 1] >> 4;
        let operand = |slots_used: usize| -> Result<u32> {
            let last = index + slots_used - 1;
            if last >= usize::from(count) {
                bail!(
                    "UNWIND_INFO at RVA {unwind_info_rva:#x} of the module at {base:#x}: the code at slot {index} (op {op}) needs {slots_used} slots and CountOfCodes is {count}"
                );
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
            UWOP_SPARE_CODE => bail!(
                "UNWIND_INFO at RVA {unwind_info_rva:#x} of the module at {base:#x}: the code at slot {index} is UWOP_SPARE_CODE (7), which no compiler emits and whose effect on the host has not been measured"
            ),
            other => bail!(
                "UNWIND_INFO at RVA {unwind_info_rva:#x} of the module at {base:#x}: the code at slot {index} has op {other}, above UWOP_PUSH_MACHFRAME (10), the last op the x64 unwinder knows"
            ),
        };
        codes.push(code);
        index += width;
    }

    // The trailer sits after the codes at an even slot index.
    let trailer = codes_start
        .checked_add(u64::from(count).next_multiple_of(2) * UNWIND_CODE_SIZE)
        .ok_or_else(|| overflow("trailer"))?;
    let trailer_rva = u32::try_from(trailer - base).map_err(|_| {
        anyhow::anyhow!(
            "UNWIND_INFO at RVA {unwind_info_rva:#x} of the module at {base:#x}: its trailer at {trailer:#x} is more than 4 GiB above the base"
        )
    })?;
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
            .with_context(|| context("chained RUNTIME_FUNCTION"))?;
        info.chained = Some(PeRuntimeFunction::from_bytes(&bytes));
    } else if flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER) != 0 {
        let handler = memory
            .read_u32(trailer)
            .with_context(|| context("ExceptionHandler"))?;
        info.handler_rva = Some(handler);
        info.language_data_rva = Some(trailer_rva.checked_add(4).ok_or_else(|| {
            anyhow::anyhow!(
                "UNWIND_INFO at RVA {unwind_info_rva:#x} of the module at {base:#x}: its language-specific data would start past RVA 0xffffffff"
            )
        })?);
    }
    Ok(info)
}

/// How deep a chain of `UNW_FLAG_CHAININFO` fragments is followed before it
/// is called a loop: the unwinder's own bound, [`crate::unwind::MAX_CHAIN_DEPTH`],
/// so the two walks over the same chain cannot disagree about when it is a
/// loop. Every real chain is one or two long.
use crate::unwind::MAX_CHAIN_DEPTH as CHAIN_DEPTH_LIMIT;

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
