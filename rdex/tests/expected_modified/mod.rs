//! The read-only ranges this host's modules carry modified and no table of
//! the image explains (task ARCH-AUDIT-2a0's `EXPECTED_MODIFIED`), shared by
//! `loaded_image_host_oracle.rs` and `cross_capture_host_oracle.rs` (task
//! ARCH-AUDIT-2a1: the same table, imported, not copied).

#![allow(dead_code)]

use rdex::PeImage;

/// Where in its section an expected modification lies.
#[derive(Debug, Clone, Copy)]
pub enum Within {
    /// Anywhere in the section.
    Section,
    /// Inside the export address table (`AddressOfFunctions`, four bytes
    /// per `NumberOfFunctions`).
    ExportAddressTable,
}

/// A read-only range a module's own code, or another component, writes
/// and no table of the image explains: the classifier must call it
/// `Modified`, and this row says why that is the truth and not a defect.
pub struct ExpectedModified {
    pub is_64_bit: bool,
    /// The module's file name, lowercase.
    pub module: &'static str,
    pub section: &'static str,
    pub within: Within,
    /// What kind of evidence the row rests on.
    pub evidence: &'static str,
    /// Who writes it.
    pub written_by: &'static str,
    /// The most differing bytes the row may excuse in one module of one
    /// process, near what its evidence names (review 2a1 fix 1 m3: a row
    /// that names a section was otherwise an excuse for the whole of it).
    pub cap_bytes: u64,
}

/// Every `Modified` run must match a row here, or the oracle fails and
/// names it. A row no run matches is counted and printed, not failed: a
/// Windows update or a shim that is not applied removes it (task
/// ARCH-AUDIT-2a0 fix round 1, the controller's ruling of 2026-10-13).
pub const EXPECTED_MODIFIED: &[ExpectedModified] = &[
    ExpectedModified {
        is_64_bit: false,
        module: "msvcrt.dll",
        section: ".idata",
        within: Within::Section,
        evidence: "the file's code (dumpbin /disasm and /rawdata, SysWOW64\\msvcrt.dll at 0x1005EB07): GetModuleHandleW(\"api-ms-win-core-guard-l1-1-0.dll\"), GetProcAddress(\"GuardCheckLongJumpTarget\"), VirtualProtect(0x100C02B8, 4, PAGE_READWRITE), the store, VirtualProtect back; the slot follows the load config's GuardCFCheckFunctionPointer and CastGuard slots and no field names it; measured 2026-10-13: file 00 00 00 00, live KERNELBASE+0x24bcc0",
        written_by: "msvcrt's own initialisation, behind VirtualProtect",
        // One 4-byte slot.
        cap_bytes: 4,
    },
    ExpectedModified {
        is_64_bit: false,
        module: "user32.dll",
        section: ".text",
        within: Within::ExportAddressTable,
        evidence: "the export address table entries of user32's four forwarders (ordinals 1669, 1670, 1676, 1677: DefDlgProcA/W and DefWindowProcA/W, forwarded to NTDLL) hold RVAs into the 32-bit ntdll live instead of the forwarder strings' RVAs; seen in the SysWOW64 rundll32 child, where the shim engine AcLayers.DLL is loaded; the x64 user32 of both x64 processes is not rewritten",
        written_by: "not identified: in a WoW64 process with AcLayers.DLL loaded",
        // Four 4-byte export address table entries.
        cap_bytes: 16,
    },
];

/// The export address table's RVA range, from the image's export
/// directory, or `None` for an image without one.
pub fn export_address_table(image: &PeImage) -> Option<std::ops::Range<usize>> {
    let (directory, _) = image.data_directory(0)?;
    let directory = directory as usize;
    let count = image.image().read_u32(directory + 0x14)? as usize;
    let functions = image.image().read_u32(directory + 0x1C)? as usize;
    Some(functions..functions + 4 * count)
}
