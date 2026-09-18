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
//! table, and today nothing in `rdex/src` does. What this module proves,
//! against the host's own `RtlLookupFunctionTable` and
//! `RtlLookupFunctionEntry` in `tests/pe_exception_host_oracle.rs`, is that
//! the table we read is the table the host unwinds with and that our search
//! of it agrees with the host's.
//!
//! This is the file-side counterpart of [`crate::pe_exports`]: same directory
//! bounds rules, same error shape, an absent directory is an empty `Vec` and a
//! present but malformed one is an error rather than a silent empty.

use anyhow::{Result, bail};
use object::pe;

use crate::pe_image::PeImage;

/// `sizeof(RUNTIME_FUNCTION)` on x64: three `u32` RVAs.
const RUNTIME_FUNCTION_SIZE: usize = 12;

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

    if !(directory_size as usize).is_multiple_of(RUNTIME_FUNCTION_SIZE) {
        bail!(
            "this image's exception directory at RVA {directory_rva:#x} declares size {directory_size:#x}, which is not a multiple of the 12-byte RUNTIME_FUNCTION"
        );
    }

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

    // The size was checked to be a multiple of the entry above, so the
    // remainder `as_chunks` returns is empty by construction.
    let table: Vec<PeRuntimeFunction> = bytes[start..end]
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
/// `table` is what [`read_pe_exception_directory`] returned, which is the only
/// way to obtain one that has passed the sortedness check.
pub fn lookup_runtime_function(
    table: &[PeRuntimeFunction],
    rva: u32,
) -> Option<&PeRuntimeFunction> {
    // The last entry whose `begin` is at or below `rva` is the only one that
    // can contain it; then `end` decides.
    let after = table.partition_point(|entry| entry.begin <= rva);
    let candidate = table.get(after.checked_sub(1)?)?;
    (rva < candidate.end).then_some(candidate)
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
}
