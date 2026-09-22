//! The CLR header — `IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR`, index 14 — read
//! from the **file**, so that a .NET image can be named without being
//! mapped.
//!
//! # Why a reader for a directory the loader refuses
//!
//! `PeImage::load` refuses a managed image (`PE0006`), and stays that way:
//! its entry point is a stub that hands control to the runtime, and the
//! program is IL in metadata this emulator has no reader for. But the
//! consumer's request (item 8) is the *other* half of that decision — to be
//! able to say, by name and before any emulation is attempted, "this is a
//! .NET assembly, IL-only, targeting runtime 2.5, metadata at this RVA",
//! rather than disassemble `_CorExeMain`'s stub as if it were the program.
//! That is what [`read_clr_header`] answers, and `PeInspect::clr_header`
//! calls it.
//!
//! # The layout (`winnt.h`, `IMAGE_COR20_HEADER`, 72 bytes)
//!
//! ```text
//!   0x00 DWORD cb                              size of this header
//!   0x04 WORD  MajorRuntimeVersion             2.5 for every CLR since 2.0
//!   0x06 WORD  MinorRuntimeVersion
//!   0x08 IMAGE_DATA_DIRECTORY MetaData         (rva, size) of the metadata root ("BSJB")
//!   0x10 DWORD Flags                           COMIMAGE_FLAGS_*
//!   0x14 DWORD EntryPointToken / EntryPointRVA a metadata token, or an RVA when
//!                                              COMIMAGE_FLAGS_NATIVE_ENTRYPOINT is set
//!   0x18 IMAGE_DATA_DIRECTORY Resources
//!   0x20 IMAGE_DATA_DIRECTORY StrongNameSignature
//!   0x28 IMAGE_DATA_DIRECTORY CodeManagerTable
//!   0x30 IMAGE_DATA_DIRECTORY VTableFixups
//!   0x38 IMAGE_DATA_DIRECTORY ExportAddressTableJumps
//!   0x40 IMAGE_DATA_DIRECTORY ManagedNativeHeader
//! ```
//!
//! The host oracle (`tests/pe_provenance_host_oracle.rs`) compares every
//! field with the bytes `ImageDirectoryEntryToDataEx(COM_DESCRIPTOR)` hands
//! back for a managed image the host maps.
//!
//! # What follows the header
//!
//! [`ClrHeader::read_metadata`] (wave 6 task 12, in
//! [`crate::clr_metadata`]) follows [`ClrHeader::metadata`] to the `BSJB`
//! root and reads the metadata tables as far as names and shapes: every
//! type, method (with its IL body's extent), field, parameter, generic
//! parameter, type and member reference, custom attribute and assembly
//! reference. [`crate::clr_metadata::read_managed_image`] is the two in one
//! call, and `FunctionMap::of_file` maps a managed image by it.

use anyhow::Result;

use crate::pe_file::FileView;
use crate::pe_provenance::PeProvenanceError;

/// `IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR`.
pub const DIRECTORY_COM_DESCRIPTOR: usize = 14;

/// `COMIMAGE_FLAGS_ILONLY`: the image contains no native code.
pub const COMIMAGE_FLAGS_ILONLY: u32 = 0x0000_0001;
/// `COMIMAGE_FLAGS_32BITREQUIRED`: runs only in a 32-bit process.
pub const COMIMAGE_FLAGS_32BITREQUIRED: u32 = 0x0000_0002;
/// `COMIMAGE_FLAGS_IL_LIBRARY`.
pub const COMIMAGE_FLAGS_IL_LIBRARY: u32 = 0x0000_0004;
/// `COMIMAGE_FLAGS_STRONGNAMESIGNED`: the strong-name signature directory
/// holds a signature.
pub const COMIMAGE_FLAGS_STRONGNAMESIGNED: u32 = 0x0000_0008;
/// `COMIMAGE_FLAGS_NATIVE_ENTRYPOINT`: the entry-point field is an RVA of
/// native code, not a metadata token.
pub const COMIMAGE_FLAGS_NATIVE_ENTRYPOINT: u32 = 0x0000_0010;
/// `COMIMAGE_FLAGS_TRACKDEBUGDATA`.
pub const COMIMAGE_FLAGS_TRACKDEBUGDATA: u32 = 0x0001_0000;
/// `COMIMAGE_FLAGS_32BITPREFERRED`: with `32BITREQUIRED`, "Any CPU, prefer
/// 32-bit".
pub const COMIMAGE_FLAGS_32BITPREFERRED: u32 = 0x0002_0000;

/// `sizeof(IMAGE_COR20_HEADER)`.
pub const CLR_HEADER_SIZE: u32 = 72;

/// An `IMAGE_COR20_HEADER`, as the file stores it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ClrHeader {
    /// `cb`: the header's own size, 72 in every runtime shipped.
    pub cb: u32,
    /// `(MajorRuntimeVersion, MinorRuntimeVersion)`.
    pub runtime_version: (u16, u16),
    /// `MetaData`: `(rva, size)` of the metadata root.
    pub metadata: (u32, u32),
    /// `Flags`: the `COMIMAGE_FLAGS_*` bits.
    pub flags: u32,
    /// `EntryPointToken`, or `EntryPointRVA` when
    /// [`has_native_entry_point`](Self::has_native_entry_point).
    pub entry_point_token_or_rva: u32,
    /// `Resources`: `(rva, size)` of the managed resources.
    pub resources: (u32, u32),
    /// `StrongNameSignature`: `(rva, size)`.
    pub strong_name_signature: (u32, u32),
    /// `CodeManagerTable`: `(rva, size)`, always zero in practice.
    pub code_manager_table: (u32, u32),
    /// `VTableFixups`: `(rva, size)` — a mixed-mode image's unmanaged
    /// vtable thunks.
    pub vtable_fixups: (u32, u32),
    /// `ExportAddressTableJumps`: `(rva, size)`.
    pub export_address_table_jumps: (u32, u32),
    /// `ManagedNativeHeader`: `(rva, size)`, non-zero in NGEN/ReadyToRun
    /// images.
    pub managed_native_header: (u32, u32),
}

impl ClrHeader {
    /// `COMIMAGE_FLAGS_ILONLY` is set: there is no native code to run.
    pub fn is_il_only(&self) -> bool {
        self.flags & COMIMAGE_FLAGS_ILONLY != 0
    }

    /// `COMIMAGE_FLAGS_NATIVE_ENTRYPOINT` is set:
    /// [`entry_point_token_or_rva`](Self::entry_point_token_or_rva) is an RVA.
    pub fn has_native_entry_point(&self) -> bool {
        self.flags & COMIMAGE_FLAGS_NATIVE_ENTRYPOINT != 0
    }

    /// `COMIMAGE_FLAGS_32BITREQUIRED` is set.
    pub fn requires_32_bit(&self) -> bool {
        self.flags & COMIMAGE_FLAGS_32BITREQUIRED != 0
    }

    /// `COMIMAGE_FLAGS_STRONGNAMESIGNED` is set.
    pub fn is_strong_name_signed(&self) -> bool {
        self.flags & COMIMAGE_FLAGS_STRONGNAMESIGNED != 0
    }
}

/// The CLR header of `file`, or `None` when the file declares no COM
/// descriptor directory (a native image).
///
/// Presence is by the same rule as every other directory: the slot's RVA
/// and size both non-zero. A present directory whose 72 bytes the file
/// does not hold at that RVA, or whose `cb` says the header is smaller than
/// the structure the runtime reads, is an error naming the number; a
/// directory `Size` other than 72 is tolerated (the runtime reads `cb`, and
/// some linkers write the slot's size as 72 and others as the section's
/// remainder) and the header is read to its fixed layout.
pub fn read_clr_header(file: &[u8]) -> Result<Option<ClrHeader>> {
    read_clr_header_typed(file).map_err(anyhow::Error::from)
}

/// [`read_clr_header`] with its refusal typed — the door
/// `crate::diagnostics` names for every reader (fix round 1, M1).
pub fn read_clr_header_typed(
    file: &[u8],
) -> std::result::Result<Option<ClrHeader>, PeProvenanceError> {
    let view = FileView::parse(file)?;
    let Some((rva, _size)) = view.directory(DIRECTORY_COM_DESCRIPTOR) else {
        return Ok(None);
    };
    let Some(bytes) = view.bytes_at_rva(rva, CLR_HEADER_SIZE as usize) else {
        return Err(PeProvenanceError::ClrHeaderNotInFile { rva });
    };
    let u32_at = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().expect("four bytes"));
    let u16_at = |at: usize| u16::from_le_bytes(bytes[at..at + 2].try_into().expect("two bytes"));
    let pair = |at: usize| (u32_at(at), u32_at(at + 4));
    let cb = u32_at(0);
    if cb < CLR_HEADER_SIZE {
        return Err(PeProvenanceError::ClrHeaderTooSmall { rva, cb });
    }
    Ok(Some(ClrHeader {
        cb,
        runtime_version: (u16_at(4), u16_at(6)),
        metadata: pair(8),
        flags: u32_at(0x10),
        entry_point_token_or_rva: u32_at(0x14),
        resources: pair(0x18),
        strong_name_signature: pair(0x20),
        code_manager_table: pair(0x28),
        vtable_fixups: pair(0x30),
        export_address_table_jumps: pair(0x38),
        managed_native_header: pair(0x40),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_flag_accessors_read_the_documented_bits() {
        let mut header = ClrHeader {
            cb: 72,
            runtime_version: (2, 5),
            metadata: (0x2000, 0x100),
            flags: COMIMAGE_FLAGS_ILONLY | COMIMAGE_FLAGS_STRONGNAMESIGNED,
            entry_point_token_or_rva: 0x0600_0001,
            resources: (0, 0),
            strong_name_signature: (0x3000, 0x80),
            code_manager_table: (0, 0),
            vtable_fixups: (0, 0),
            export_address_table_jumps: (0, 0),
            managed_native_header: (0, 0),
        };
        assert!(header.is_il_only());
        assert!(!header.has_native_entry_point());
        assert!(!header.requires_32_bit());
        assert!(header.is_strong_name_signed());
        header.flags = COMIMAGE_FLAGS_NATIVE_ENTRYPOINT | COMIMAGE_FLAGS_32BITREQUIRED;
        assert!(!header.is_il_only());
        assert!(header.has_native_entry_point());
        assert!(header.requires_32_bit());
    }

    #[test]
    #[cfg(windows)]
    fn kernel32_is_not_managed() {
        let file =
            std::fs::read(r"C:\Windows\System32\kernel32.dll").expect("kernel32.dll readable");
        assert_eq!(read_clr_header(&file).expect("parses"), None);
    }
}
