//! First-class walk of the PE exception directory — the x64 `.pdata` table.
//!
//! [`read_pe_exception_directory`] reads [`PeImage`]'s mapped bytes (RVA ==
//! offset into [`PeImage::image`]) as the array of `RUNTIME_FUNCTION` entries
//! that `IMAGE_DIRECTORY_ENTRY_EXCEPTION` points at, and
//! [`lookup_runtime_function`] answers the one question a guest that unwinds
//! asks of it: which entry, if any, contains this address.
//!
//! The entries are returned **as the file stores them**: three RVAs, nothing
//! interpreted. In particular `unwind_info` is not followed — a chained
//! `UNWIND_INFO`, the `RUNTIME_FUNCTION_INDIRECT` low bit, the prologue
//! codes and the handler are all the business of whoever consumes the
//! table. What this module proves, against the host's own
//! `RtlLookupFunctionTable` and `RtlLookupFunctionEntry` in
//! `tests/pe_exception_host_oracle.rs`, is that the table we read is the
//! table the host unwinds with and that our search of it agrees with the
//! host's.
//!
//! [`read_pe_exception_directory_from_memory`] is the same walk over a module
//! that is **mapped in guest memory** rather than held as a file: it reads
//! the headers at the module's base — a minidump and [`PeImage::map_into`]
//! both map them — down to data directory 3 and the table it names. That is
//! what the `RtlLookupFunctionEntry` shim (`crate::winapi::unwind`) runs on,
//! and `tests/unwind_host_oracle.rs` compares the shim's answers with the
//! host's. The one consumer of `unwind_info` in `rdex/src` is that shim, and
//! it interprets exactly one bit of it — `RUNTIME_FUNCTION_INDIRECT` — because
//! the host's `RtlLookupFunctionEntry` does.
//!
//! This is the file-side counterpart of [`crate::pe_exports`]: same directory
//! bounds rules, same error shape, an absent directory is an empty `Vec` and a
//! present but malformed one is an error rather than a silent empty.

use anyhow::{Context, Result, bail};
use object::pe;
use remu64::memory::MemoryTrait;

use crate::pe_image::PeImage;

/// `sizeof(RUNTIME_FUNCTION)` on x64: three `u32` RVAs.
const RUNTIME_FUNCTION_SIZE: usize = 12;

/// `IMAGE_DOS_HEADER.e_magic`, `"MZ"`.
const DOS_MAGIC: u16 = 0x5A4D;
/// `IMAGE_DOS_HEADER.e_lfanew`.
const E_LFANEW_OFFSET: u64 = 0x3c;
/// `IMAGE_NT_HEADERS.Signature`, `"PE\0\0"`.
const PE_SIGNATURE: u32 = 0x0000_4550;
/// The optional header follows the 4-byte signature and the 20-byte
/// `IMAGE_FILE_HEADER`.
const OPTIONAL_HEADER_OFFSET: u64 = 0x18;
/// `IMAGE_NT_OPTIONAL_HDR32_MAGIC`.
const PE32_MAGIC: u16 = 0x10b;
/// `IMAGE_NT_OPTIONAL_HDR64_MAGIC`.
const PE32PLUS_MAGIC: u16 = 0x20b;
/// `IMAGE_OPTIONAL_HEADER64.SizeOfImage`.
const SIZE_OF_IMAGE_OFFSET_64: u64 = 0x38;
/// `IMAGE_OPTIONAL_HEADER64.NumberOfRvaAndSizes`.
const NUMBER_OF_RVA_AND_SIZES_OFFSET_64: u64 = 0x6c;
/// `IMAGE_OPTIONAL_HEADER64.DataDirectory[0]`.
const DATA_DIRECTORY_OFFSET_64: u64 = 0x70;
/// `sizeof(IMAGE_DATA_DIRECTORY)`.
const DATA_DIRECTORY_ENTRY_SIZE: u64 = 8;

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
    /// Decode one entry from its twelve little-endian bytes.
    fn from_bytes(bytes: &[u8; RUNTIME_FUNCTION_SIZE]) -> Self {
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
    if !image.is_64_bit() {
        return Ok(Vec::new());
    }
    let Some((directory_rva, directory_size)) =
        image.data_directory(pe::IMAGE_DIRECTORY_ENTRY_EXCEPTION)
    else {
        return Ok(Vec::new());
    };
    check_directory_size(directory_rva, directory_size)?;

    let start = directory_rva as usize;
    let end = start.checked_add(directory_size as usize).ok_or_else(|| {
        anyhow::anyhow!(
            "exception directory size {directory_size:#x} at RVA {directory_rva:#x} overflows"
        )
    })?;
    let bytes = image.image();
    if end > bytes.len() {
        bail!(
            "exception directory at RVA {directory_rva:#x} size {directory_size:#x} runs past the mapped image ({} bytes)",
            bytes.len()
        );
    }

    decode_table(&bytes[start..end], directory_rva)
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
/// The walk is the one `pe_symbolizer::analyze_module` makes to reach the
/// import, export and debug directories — DOS header, `e_lfanew`, signature,
/// optional-header magic, the directory array at `+0x70` of a PE32+ optional
/// header — restated here rather than shared because that one is private to
/// its module, reads three other slots and refuses PE32 outright, where this
/// one answers `None` for it. It additionally honours `NumberOfRvaAndSizes`:
/// an optional header declaring fewer than four directories has no slot 3 to
/// read, and reading past the declared array would hand back whatever
/// section header happens to follow it.
///
/// A slot that is present is **bounded before it is returned**: `SizeOfImage`
/// must be one `PeImage::load` would map (`MAX_IMAGE_SIZE`), `rva + size`
/// must not overflow, and the directory must end inside `SizeOfImage`. Each
/// violation is an error naming the numbers. These are the file side's
/// `check_directories` rules applied to headers that came out of guest
/// memory — where nothing has checked them yet, and where the next thing
/// done with `size` is to allocate it.
pub fn mapped_exception_directory(
    memory: &dyn MemoryTrait,
    base: u64,
) -> Result<Option<(u32, u32)>> {
    let context = |what: &str| format!("reading the {what} of the module mapped at {base:#x}");

    let dos_magic = memory
        .read_u16(base)
        .with_context(|| context("DOS header"))?;
    if dos_magic != DOS_MAGIC {
        bail!("the module mapped at {base:#x} does not begin with `MZ` ({dos_magic:#06x})");
    }
    let e_lfanew = memory
        .read_u32(base + E_LFANEW_OFFSET)
        .with_context(|| context("DOS header's e_lfanew"))?;
    let nt_headers = base + u64::from(e_lfanew);
    let signature = memory
        .read_u32(nt_headers)
        .with_context(|| context("PE signature"))?;
    if signature != PE_SIGNATURE {
        bail!(
            "the module mapped at {base:#x} has no `PE\\0\\0` at e_lfanew {e_lfanew:#x} ({signature:#010x})"
        );
    }

    let optional_header = nt_headers + OPTIONAL_HEADER_OFFSET;
    let magic = memory
        .read_u16(optional_header)
        .with_context(|| context("optional header magic"))?;
    match magic {
        PE32PLUS_MAGIC => {}
        PE32_MAGIC => return Ok(None),
        other => bail!(
            "the module mapped at {base:#x} has an optional-header magic of {other:#06x}, which is neither PE32 ({PE32_MAGIC:#x}) nor PE32+ ({PE32PLUS_MAGIC:#x})"
        ),
    }

    let directories = memory
        .read_u32(optional_header + NUMBER_OF_RVA_AND_SIZES_OFFSET_64)
        .with_context(|| context("NumberOfRvaAndSizes"))?;
    if u64::from(directories) <= pe::IMAGE_DIRECTORY_ENTRY_EXCEPTION as u64 {
        return Ok(None);
    }
    let slot = optional_header
        + DATA_DIRECTORY_OFFSET_64
        + pe::IMAGE_DIRECTORY_ENTRY_EXCEPTION as u64 * DATA_DIRECTORY_ENTRY_SIZE;
    let rva = memory
        .read_u32(slot)
        .with_context(|| context("exception directory RVA"))?;
    let size = memory
        .read_u32(slot + 4)
        .with_context(|| context("exception directory size"))?;
    if rva == 0 || size == 0 {
        return Ok(None);
    }

    // Every number so far came out of guest memory, and the two just read are
    // what the reader will allocate and read by. Bound them **before** either
    // happens, the way `PeImage::load` bounds `SizeOfImage` before its own
    // `vec!`: a hostile or corrupt image declaring a 4 GiB directory must be
    // an `Err` naming the number, not a 4 GiB zeroed allocation and whatever
    // the allocator does when it cannot honour one.
    let size_of_image = memory
        .read_u32(optional_header + SIZE_OF_IMAGE_OFFSET_64)
        .with_context(|| context("SizeOfImage"))?;
    if u64::from(size_of_image) > crate::pe_image::MAX_IMAGE_SIZE {
        bail!(
            "the module mapped at {base:#x} declares SizeOfImage = {size_of_image:#x}, above the {:#x} this loader will map (pe_image::MAX_IMAGE_SIZE); its exception directory is not trusted either",
            crate::pe_image::MAX_IMAGE_SIZE
        );
    }
    let end = rva.checked_add(size).ok_or_else(|| {
        anyhow::anyhow!(
            "the exception directory of the module mapped at {base:#x} declares RVA {rva:#x} and size {size:#x}, which overflow a 32-bit RVA"
        )
    })?;
    if end > size_of_image {
        bail!(
            "the exception directory of the module mapped at {base:#x} declares RVA {rva:#x} and size {size:#x}, ending at RVA {end:#x} past the image's SizeOfImage {size_of_image:#x}"
        );
    }
    Ok(Some((rva, size)))
}

/// The largest exception directory the memory reader will allocate for.
///
/// `SizeOfImage` bounds the directory to the image, and [`MAX_IMAGE_SIZE`]
/// bounds the image to 1 GiB — which is still a 1 GiB `vec!` for a directory
/// that fills a hostile image. So a second, tighter bound on the one thing
/// that is actually allocated: 16 MiB is 1,398,101 `RUNTIME_FUNCTION`s, and
/// the largest table in the four-module oracle sample (`esent.dll`) is under
/// 200 KiB. A legitimate image that outgrows this is diagnosed by name in one
/// line rather than by an allocator abort.
///
/// [`MAX_IMAGE_SIZE`]: crate::pe_image::MAX_IMAGE_SIZE
pub const MAX_EXCEPTION_DIRECTORY_SIZE: u32 = 16 << 20;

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
    let Some(directory) = mapped_exception_directory(memory, base)? else {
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
) -> Result<Vec<PeRuntimeFunction>> {
    check_directory_size(directory_rva, directory_size)?;
    if directory_size > MAX_EXCEPTION_DIRECTORY_SIZE {
        bail!(
            "the exception directory of the module mapped at {base:#x} declares size {directory_size:#x}, above the {MAX_EXCEPTION_DIRECTORY_SIZE:#x} this reader will allocate for (pe_exception::MAX_EXCEPTION_DIRECTORY_SIZE)"
        );
    }

    let start = base + u64::from(directory_rva);
    let mut bytes = vec![0u8; directory_size as usize];
    memory.read(start, &mut bytes).with_context(|| {
        format!(
            "reading the exception directory of the module mapped at {base:#x}: RVA {directory_rva:#x}, {directory_size:#x} bytes at {start:#x}"
        )
    })?;
    decode_table(&bytes, directory_rva)
}

/// The size rule both readers share: a directory is a whole number of entries.
fn check_directory_size(directory_rva: u32, directory_size: u32) -> Result<()> {
    if !(directory_size as usize).is_multiple_of(RUNTIME_FUNCTION_SIZE) {
        bail!(
            "this image's exception directory at RVA {directory_rva:#x} declares size {directory_size:#x}, which is not a multiple of the 12-byte RUNTIME_FUNCTION"
        );
    }
    Ok(())
}

/// The directory's bytes as entries, refusing a table the lookup could not
/// search. Shared by the file reader and the memory reader so the two cannot
/// disagree about what a well-formed table is.
///
/// `bytes.len()` is a multiple of the entry size by [`check_directory_size`],
/// so the remainder `as_chunks` returns is empty by construction.
fn decode_table(bytes: &[u8], directory_rva: u32) -> Result<Vec<PeRuntimeFunction>> {
    let table: Vec<PeRuntimeFunction> = bytes
        .as_chunks::<RUNTIME_FUNCTION_SIZE>()
        .0
        .iter()
        .map(PeRuntimeFunction::from_bytes)
        .collect();

    if let Some(index) =
        (1..table.len()).find(|&index| table[index].begin <= table[index - 1].begin)
    {
        bail!(
            "this image's exception directory at RVA {directory_rva:#x} is not sorted by BeginAddress: entry {index} begins at RVA {:#x}, not after entry {}'s {:#x}. RtlLookupFunctionEntry binary-searches this table, so an unsorted one cannot be looked up, only refused",
            table[index].begin,
            index - 1,
            table[index - 1].begin
        );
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

#[cfg(test)]
mod tests {
    use super::*;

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
