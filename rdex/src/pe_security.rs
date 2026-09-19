//! The mitigation summary a modern checker prints — ASLR, DEP, CFG, XFG,
//! CET, SafeSEH, `/GS`, RFG, the dynamic value relocation table, an
//! Authenticode signature — read from the header bits, the load
//! config and the debug directory's `EX_DLLCHARACTERISTICS` entry, as
//! the **file** states them.
//!
//! # What each field is, and where it comes from
//!
//! Every field is one or two bits of the file, and the table below is the
//! whole rule; `tests/pe_provenance_test.rs` states it a second time from
//! the same `winnt.h` numbers, and the host oracle compares the readings
//! with what `link.exe` writes for the D2 fixtures built with and without
//! each switch (`/DYNAMICBASE`, `/HIGHENTROPYVA`, `/NXCOMPAT`, `/guard:cf`,
//! `/CETCOMPAT`, `/SAFESEH`, `/GS`).
//!
//! | field | source |
//! |---|---|
//! | `dynamic_base` | `DllCharacteristics & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE (0x40)` |
//! | `relocations_stripped` | `FileHeader.Characteristics & IMAGE_FILE_RELOCS_STRIPPED (0x1)` |
//! | `aslr` | `dynamic_base && !relocations_stripped` — the loader can only move an image it can relocate |
//! | `high_entropy_va` | `DllCharacteristics & 0x20` (meaningful for PE32+; reported as the bit reads) |
//! | `dep` | `DllCharacteristics & IMAGE_DLLCHARACTERISTICS_NX_COMPAT (0x100)` |
//! | `no_seh` | `DllCharacteristics & 0x400` |
//! | `force_integrity` | `DllCharacteristics & 0x80` |
//! | `app_container` | `DllCharacteristics & 0x1000` |
//! | `cfg` | `DllCharacteristics & IMAGE_DLLCHARACTERISTICS_GUARD_CF (0x4000)` **and** `GuardFlags & IMAGE_GUARD_CF_INSTRUMENTED (0x100)` — the header bit alone is what `/guard:cf` at link time sets on an image with no instrumented objects |
//! | `xfg` | `GuardFlags & IMAGE_GUARD_XFG_ENABLED (0x800000)` |
//! | `eh_continuation` | `GuardFlags & IMAGE_GUARD_EH_CONTINUATION_TABLE_PRESENT (0x400000)` |
//! | `rfg` | `GuardFlags & IMAGE_GUARD_RF_INSTRUMENTED (0x20000)` (Return Flow Guard, never shipped; kept so the bit is named) |
//! | `retpoline` | `GuardFlags & IMAGE_GUARD_RETPOLINE_PRESENT (0x100000)` |
//! | `cet_compat` | the debug directory's `IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS` (20) payload `& IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT (0x1)` |
//! | `cet_compat_strict_mode` | the same payload `& 0x2` |
//! | `safe_seh` | PE32 only: `SEHandlerTable != 0 && SEHandlerCount != 0` in the load config; `None` for PE32+, where there is no SafeSEH |
//! | `gs_cookie` | `SecurityCookie != 0` in the load config: the loader will initialise a cookie. **Not** "compiled with `/GS`": the CRT's `_load_config_used` names `__security_cookie` whatever the compiler switches were, so a `/GS-` object linked with the CRT still has one — measured on the D2 fixture. What `/GS` did is the `VC_FEATURE` debug entry's third count, `gs_objects` |
//! | `gs_objects` | the `IMAGE_DEBUG_TYPE_VC_FEATURE` (12) entry's third `u32`: how many objects were compiled with `/GS`; `None` without the entry |
//! | `dvrt` | the load config's `DynamicValueRelocTableSection != 0` (the table's section, 1-based) or `DynamicValueRelocTable != 0` (the older VA form) |
//! | `authenticode_present` | `IMAGE_DIRECTORY_ENTRY_SECURITY` declared with a non-zero offset and size (a certificate table is there; nothing here verifies it) |
//!
//! `guard_flags` and `ex_dll_characteristics` carry the raw words so a
//! caller can read a bit this table does not name.
//!
//! # What this is not
//!
//! A statement about the *file*, not about a process: whether the loader
//! honours a bit depends on the process's policy and the OS. `aslr` says
//! the image can be moved, not that it was.

use anyhow::Result;

use crate::limits::MAX_DEBUG_ENTRIES;
use crate::pe_file::{DIRECTORY_SECURITY, FileView, LoadConfigBytes};
use crate::pe_load_config::{LAYOUT_32, LAYOUT_64};
use crate::pe_provenance::PeProvenanceError;

/// `IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA`.
pub const IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA: u16 = 0x0020;
/// `IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE`.
pub const IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE: u16 = 0x0040;
/// `IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY`.
pub const IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY: u16 = 0x0080;
/// `IMAGE_DLLCHARACTERISTICS_NX_COMPAT`.
pub const IMAGE_DLLCHARACTERISTICS_NX_COMPAT: u16 = 0x0100;
/// `IMAGE_DLLCHARACTERISTICS_NO_SEH`.
pub const IMAGE_DLLCHARACTERISTICS_NO_SEH: u16 = 0x0400;
/// `IMAGE_DLLCHARACTERISTICS_APPCONTAINER`.
pub const IMAGE_DLLCHARACTERISTICS_APPCONTAINER: u16 = 0x1000;
/// `IMAGE_DLLCHARACTERISTICS_GUARD_CF`.
pub const IMAGE_DLLCHARACTERISTICS_GUARD_CF: u16 = 0x4000;
/// `IMAGE_FILE_RELOCS_STRIPPED`.
pub const IMAGE_FILE_RELOCS_STRIPPED: u16 = 0x0001;

/// `IMAGE_GUARD_CF_INSTRUMENTED`.
pub const IMAGE_GUARD_CF_INSTRUMENTED: u32 = 0x0000_0100;
/// `IMAGE_GUARD_RF_INSTRUMENTED`.
pub const IMAGE_GUARD_RF_INSTRUMENTED: u32 = 0x0002_0000;
/// `IMAGE_GUARD_RETPOLINE_PRESENT`.
pub const IMAGE_GUARD_RETPOLINE_PRESENT: u32 = 0x0010_0000;
/// `IMAGE_GUARD_EH_CONTINUATION_TABLE_PRESENT`.
pub const IMAGE_GUARD_EH_CONTINUATION_TABLE_PRESENT: u32 = 0x0040_0000;
/// `IMAGE_GUARD_XFG_ENABLED`.
pub const IMAGE_GUARD_XFG_ENABLED: u32 = 0x0080_0000;

/// `IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT`.
pub const IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT: u32 = 0x01;
/// `IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT_STRICT_MODE`.
pub const IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT_STRICT_MODE: u32 = 0x02;

/// `IMAGE_DEBUG_TYPE_VC_FEATURE`.
const DEBUG_TYPE_VC_FEATURE: u32 = 12;
/// `IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS`.
const DEBUG_TYPE_EX_DLLCHARACTERISTICS: u32 = 20;
/// `IMAGE_DIRECTORY_ENTRY_DEBUG`.
const DIRECTORY_DEBUG: usize = 6;
/// `sizeof(IMAGE_DEBUG_DIRECTORY)`.
const DEBUG_ENTRY_SIZE: usize = 28;

/// The mitigation summary of one image. Every field is documented in the
/// module's table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SecurityFeatures {
    /// `DYNAMIC_BASE`.
    pub dynamic_base: bool,
    /// `IMAGE_FILE_RELOCS_STRIPPED`.
    pub relocations_stripped: bool,
    /// The image can be moved: `dynamic_base && !relocations_stripped`.
    pub aslr: bool,
    /// `HIGH_ENTROPY_VA`.
    pub high_entropy_va: bool,
    /// `NX_COMPAT`.
    pub dep: bool,
    /// `NO_SEH`.
    pub no_seh: bool,
    /// `FORCE_INTEGRITY`.
    pub force_integrity: bool,
    /// `APPCONTAINER`.
    pub app_container: bool,
    /// Control Flow Guard: the header bit and `IMAGE_GUARD_CF_INSTRUMENTED`.
    pub cfg: bool,
    /// eXtended Flow Guard: `IMAGE_GUARD_XFG_ENABLED`.
    pub xfg: bool,
    /// `IMAGE_GUARD_EH_CONTINUATION_TABLE_PRESENT`.
    pub eh_continuation: bool,
    /// `IMAGE_GUARD_RF_INSTRUMENTED`.
    pub rfg: bool,
    /// `IMAGE_GUARD_RETPOLINE_PRESENT`.
    pub retpoline: bool,
    /// `IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT` from the debug directory.
    pub cet_compat: bool,
    /// `IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT_STRICT_MODE`.
    pub cet_compat_strict_mode: bool,
    /// SafeSEH on a PE32 image; `None` on PE32+.
    pub safe_seh: Option<bool>,
    /// The load config names a security cookie.
    pub gs_cookie: bool,
    /// Objects compiled with `/GS`, from `VC_FEATURE`; `None` without it.
    pub gs_objects: Option<u32>,
    /// A dynamic value relocation table is declared.
    pub dvrt: bool,
    /// A certificate table is declared.
    pub authenticode_present: bool,
    /// The load config's `GuardFlags`, when the structure covers it.
    pub guard_flags: Option<u32>,
    /// The `EX_DLLCHARACTERISTICS` payload, when the entry is there.
    pub ex_dll_characteristics: Option<u32>,
}

/// The mitigation summary of `file`, by the module's table.
///
/// `file` is the file's bytes. A load config structure whose `Size` runs
/// past the section data, or a debug directory that is not whole entries
/// or names a payload the file does not hold, is an error naming the
/// number; an image without either directory answers with the header bits
/// alone and `None` where the missing directory would have spoken.
pub fn security_features(file: &[u8]) -> Result<SecurityFeatures> {
    security_features_typed(file).map_err(anyhow::Error::from)
}

/// [`security_features`] with its refusal typed (fix round 1, M1).
pub fn security_features_typed(
    file: &[u8],
) -> std::result::Result<SecurityFeatures, PeProvenanceError> {
    let view = FileView::parse(file)?;
    let dll = view.dll_characteristics;
    let bit = |mask: u16| dll & mask != 0;
    let relocations_stripped = view.file_characteristics & IMAGE_FILE_RELOCS_STRIPPED != 0;

    let layout = if view.is_64_bit {
        &LAYOUT_64
    } else {
        &LAYOUT_32
    };
    let config = LoadConfigBytes::read(&view)?;
    let field =
        |at: (usize, usize)| -> Option<u64> { config.as_ref().and_then(|config| config.field(at)) };
    let guard_flags = field(layout.guard_flags).map(|flags| flags as u32);
    let guard = |mask: u32| guard_flags.is_some_and(|flags| flags & mask != 0);
    let security_cookie = field(layout.security_cookie).unwrap_or(0);
    let safe_seh = (!view.is_64_bit).then(|| {
        field(layout.se_handler_table).unwrap_or(0) != 0
            && field(layout.se_handler_count).unwrap_or(0) != 0
    });
    let dvrt = field(layout.dynamic_value_reloc_table_section).unwrap_or(0) != 0
        || field(layout.dynamic_value_reloc_table).unwrap_or(0) != 0;

    let (ex_dll_characteristics, gs_objects) = debug_payloads(&view)?;

    Ok(SecurityFeatures {
        dynamic_base: bit(IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE),
        relocations_stripped,
        aslr: bit(IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE) && !relocations_stripped,
        high_entropy_va: bit(IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA),
        dep: bit(IMAGE_DLLCHARACTERISTICS_NX_COMPAT),
        no_seh: bit(IMAGE_DLLCHARACTERISTICS_NO_SEH),
        force_integrity: bit(IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY),
        app_container: bit(IMAGE_DLLCHARACTERISTICS_APPCONTAINER),
        cfg: bit(IMAGE_DLLCHARACTERISTICS_GUARD_CF) && guard(IMAGE_GUARD_CF_INSTRUMENTED),
        xfg: guard(IMAGE_GUARD_XFG_ENABLED),
        eh_continuation: guard(IMAGE_GUARD_EH_CONTINUATION_TABLE_PRESENT),
        rfg: guard(IMAGE_GUARD_RF_INSTRUMENTED),
        retpoline: guard(IMAGE_GUARD_RETPOLINE_PRESENT),
        cet_compat: ex_dll_characteristics
            .is_some_and(|bits| bits & IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT != 0),
        cet_compat_strict_mode: ex_dll_characteristics
            .is_some_and(|bits| bits & IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT_STRICT_MODE != 0),
        safe_seh,
        gs_cookie: security_cookie != 0,
        gs_objects,
        dvrt,
        authenticode_present: view
            .directories
            .get(DIRECTORY_SECURITY)
            .is_some_and(|&(offset, size)| offset != 0 && size != 0),
        guard_flags,
        ex_dll_characteristics,
    })
}

/// `(EX_DLLCHARACTERISTICS payload, VC_FEATURE's /GS count)` from the
/// debug directory in the file: the entries' `PointerToRawData` is a file
/// offset, so no RVA mapping is needed for the payloads. The first entry of
/// each type wins, as `read_pe_debug_directory` reports them in order.
fn debug_payloads(
    view: &FileView<'_>,
) -> std::result::Result<(Option<u32>, Option<u32>), PeProvenanceError> {
    let Some((rva, size)) = view.directory(DIRECTORY_DEBUG) else {
        return Ok((None, None));
    };
    if !(size as usize).is_multiple_of(DEBUG_ENTRY_SIZE) {
        return Err(PeProvenanceError::DebugDirectoryNotWholeEntries { rva, size });
    }
    let count = size as usize / DEBUG_ENTRY_SIZE;
    if count > MAX_DEBUG_ENTRIES {
        return Err(PeProvenanceError::DebugDirectoryAboveCeiling {
            count,
            cap: MAX_DEBUG_ENTRIES,
        });
    }
    let Some(entries) = view.bytes_at_rva(rva, size as usize) else {
        return Err(PeProvenanceError::DebugDirectoryNotInFile { rva, size });
    };
    let mut ex_dll_characteristics = None;
    let mut gs_objects = None;
    for entry in entries.as_chunks::<DEBUG_ENTRY_SIZE>().0 {
        let u32_at = |at: usize| u32::from_le_bytes(entry[at..at + 4].try_into().expect("four"));
        let kind = u32_at(12);
        let size_of_data = u32_at(16) as usize;
        let pointer_to_raw_data = u32_at(24) as usize;
        let wanted = match kind {
            DEBUG_TYPE_EX_DLLCHARACTERISTICS if ex_dll_characteristics.is_none() => 4,
            DEBUG_TYPE_VC_FEATURE if gs_objects.is_none() => 20,
            _ => continue,
        };
        if size_of_data != wanted {
            // A payload of the wrong shape for its type: `pe_debug.rs`
            // reports it as `Other`; here it is simply not the answer.
            continue;
        }
        if pointer_to_raw_data == 0 {
            // An entry whose data the image does not carry (`pe_debug.rs`
            // treats a zero address the same way). Reading file offset 0
            // would hand back `MZ` as the payload — the first draft did,
            // and reported `cet_compat` on any image with such an entry
            // (fix round 1, L1).
            continue;
        }
        let Some(payload) = pointer_to_raw_data
            .checked_add(size_of_data)
            .and_then(|end| view.file.get(pointer_to_raw_data..end))
        else {
            return Err(PeProvenanceError::DebugPayloadPastFile {
                kind,
                size: size_of_data,
                offset: pointer_to_raw_data,
                file_len: view.file.len() as u64,
            });
        };
        let word = |at: usize| u32::from_le_bytes(payload[at..at + 4].try_into().expect("four"));
        match kind {
            DEBUG_TYPE_EX_DLLCHARACTERISTICS => ex_dll_characteristics = Some(word(0)),
            _ => gs_objects = Some(word(8)),
        }
    }
    Ok((ex_dll_characteristics, gs_objects))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(windows)]
    fn kernel32_has_the_mitigations_a_system_dll_ships_with() {
        let file =
            std::fs::read(r"C:\Windows\System32\kernel32.dll").expect("kernel32.dll readable");
        let features = security_features(&file).expect("reads");
        assert!(features.aslr && features.dynamic_base && features.high_entropy_va);
        assert!(features.dep && features.cfg && features.gs_cookie);
        assert!(features.authenticode_present);
        assert_eq!(features.safe_seh, None, "PE32+ has no SafeSEH");
        assert!(features.eh_continuation, "{features:?}");
        assert!(
            features.dvrt,
            "kernel32.dll carries a DVRT (function overrides)"
        );
    }
}
