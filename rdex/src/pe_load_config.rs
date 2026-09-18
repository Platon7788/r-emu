//! The PE load configuration directory — `IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG`,
//! index 10 — read at the image's own width, as far as its own `Size` says it
//! extends.
//!
//! [`read_pe_load_config`] reads the `IMAGE_LOAD_CONFIG_DIRECTORY32` or
//! `IMAGE_LOAD_CONFIG_DIRECTORY64` that the directory points at in
//! [`PeImage`]'s mapped bytes and hands back the handful of fields a loader
//! acts on or a guest can observe: where the `/GS` security cookie lives, the
//! x86 SafeSEH handler table, and the Control Flow Guard check pointer, function
//! table and flags. Everything is returned **as the file stores it** — VAs are
//! VAs (already relocated, because `PeImage` relocated the image before this
//! ran), counts are counts, and no pointer is followed.
//!
//! # `Size` governs — the structure's own, not the data directory's
//!
//! The structure begins with its own `Size`, and that field, not the data
//! directory's size and not the header's idea of the current structure, is
//! what says which fields exist. A 0x40-byte structure from an old linker
//! stops before `SecurityCookie`; a 0x48-byte PE32 one stops after
//! `SEHandlerCount` and has no Guard fields at all. Each field here is `None`
//! when `Size` stops before the end of it, which is the same test
//! `LdrpInitSecurityCookie` makes before it dereferences `SecurityCookie`.
//!
//! The data directory's size is **not** a bound on the structure, and this
//! was measured rather than decided: `C:\Windows\SysWOW64\jscript9.dll` on
//! this host declares a load config directory of `0x40` bytes whose structure
//! says `Size = 0xC4`, and Windows loads it — the loader has read the fields
//! by the structure's `Size` since the days when it *required* the directory
//! to say exactly 64 (`LdrpInitSecurityCookie` in the WRK:
//! `DirSize == 64 && ConfigInfo->Size >= 72`), and linkers kept emitting
//! that 64 long after the structure outgrew it. The first draft here refused a
//! `Size` larger than the directory, and the 32-bit host oracle refused
//! `jscript9.dll` on the first run. The one thing a `Size` may not do is run
//! past the mapped image: that structure claims bytes the image does not have,
//! and it is an error naming both numbers rather than a partial read.
//!
//! # What is and is not done with the Guard fields
//!
//! Control Flow Guard is **read, not enforced**. [`PeLoadConfig::guard_flags`]
//! and [`PeLoadConfig::guard_cf_function_table`] are exposed so a caller can
//! see what the image declares and so the host oracle can compare the reading
//! with the host's mapping; no indirect call in the guest is checked against
//! the table, and `GuardCFCheckFunctionPointer` is never resolved. Likewise
//! the SafeSEH table is read and not consulted — nothing in `rdex/src`
//! dispatches an x86 exception through it.
//!
//! The one field that *is* acted on is `SecurityCookie`, and by
//! [`crate::PeProcess`] rather than here: see
//! [`PeProcess::security_cookie`](crate::PeProcess::security_cookie).
//!
//! # Offsets
//!
//! Taken from `winnt.h` (Windows Kits 10.0.28000.0) and checked against real
//! linker output at both widths — in every `System32` image the host oracle
//! compares, the eight bytes at the PE32+ `SecurityCookie` VA hold
//! [`DEFAULT_SECURITY_COOKIE_64`], and in the `SysWOW64` copies the four bytes
//! at the PE32 `SecurityCookie` VA hold [`DEFAULT_SECURITY_COOKIE_32`]. The
//! layout is packing-independent up to `GuardFlags`: every `ULONGLONG` in the
//! 64-bit structure lands 8-aligned by the sizes of the fields before it, so
//! the offsets below hold under `pshpack4` and natural alignment alike.
//!
//! ```text
//! IMAGE_LOAD_CONFIG_DIRECTORY32          IMAGE_LOAD_CONFIG_DIRECTORY64
//!   0x00 DWORD Size                        0x00 DWORD     Size
//!   0x3C DWORD SecurityCookie              0x58 ULONGLONG SecurityCookie
//!   0x40 DWORD SEHandlerTable              0x60 ULONGLONG SEHandlerTable
//!   0x44 DWORD SEHandlerCount              0x68 ULONGLONG SEHandlerCount
//!   0x48 DWORD GuardCFCheckFunctionPointer 0x70 ULONGLONG GuardCFCheckFunctionPointer
//!   0x50 DWORD GuardCFFunctionTable        0x80 ULONGLONG GuardCFFunctionTable
//!   0x54 DWORD GuardCFFunctionCount        0x88 ULONGLONG GuardCFFunctionCount
//!   0x58 DWORD GuardFlags                  0x90 DWORD     GuardFlags
//! ```

use anyhow::{Result, bail};
use object::pe;

use crate::pe_image::PeImage;

/// The `/GS` cookie placeholder the MSVC CRT links into a PE32 image
/// (`__security_cookie` in `gs_cookie.c`): what a 32-bit image's cookie holds
/// until the loader replaces it.
pub const DEFAULT_SECURITY_COOKIE_32: u32 = 0xBB40_E64E;

/// The `/GS` cookie placeholder the MSVC CRT links into a PE32+ image: what a
/// 64-bit image's cookie holds until the loader replaces it. 48 bits wide by
/// design, as the value ntdll writes over it is.
pub const DEFAULT_SECURITY_COOKIE_64: u64 = 0x0000_2B99_2DDF_A232;

/// The fields of one width's structure, as `(offset, width)`.
struct Layout {
    security_cookie: (usize, usize),
    se_handler_table: (usize, usize),
    se_handler_count: (usize, usize),
    guard_cf_check_function_pointer: (usize, usize),
    guard_cf_function_table: (usize, usize),
    guard_cf_function_count: (usize, usize),
    guard_flags: (usize, usize),
}

/// `IMAGE_LOAD_CONFIG_DIRECTORY32`.
const LAYOUT_32: Layout = Layout {
    security_cookie: (0x3C, 4),
    se_handler_table: (0x40, 4),
    se_handler_count: (0x44, 4),
    guard_cf_check_function_pointer: (0x48, 4),
    guard_cf_function_table: (0x50, 4),
    guard_cf_function_count: (0x54, 4),
    guard_flags: (0x58, 4),
};

/// `IMAGE_LOAD_CONFIG_DIRECTORY64`.
const LAYOUT_64: Layout = Layout {
    security_cookie: (0x58, 8),
    se_handler_table: (0x60, 8),
    se_handler_count: (0x68, 8),
    guard_cf_check_function_pointer: (0x70, 8),
    guard_cf_function_table: (0x80, 8),
    guard_cf_function_count: (0x88, 8),
    guard_flags: (0x90, 4),
};

/// What the load configuration directory declares, as far as its `Size` goes.
///
/// Every `Option` is `None` exactly when [`size`](Self::size) stops before the
/// end of that field; a field the structure *does* cover is `Some` even when
/// its value is zero, because "the file says zero" and "the file does not say"
/// are different facts to a loader (a zero `SecurityCookie` means `/GS-`, an
/// absent one means a linker that predates it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeLoadConfig {
    /// The structure's own `Size` field: how many bytes of it the file claims.
    pub size: u32,
    /// `SecurityCookie`: the VA of `__security_cookie`, or zero for an image
    /// linked without `/GS`.
    pub security_cookie_va: Option<u64>,
    /// `(SEHandlerTable, SEHandlerCount)`: the SafeSEH handler table of a
    /// PE32 image. Present but zero in a PE32+ structure, where x64 unwinds
    /// through `.pdata` and never through it.
    pub se_handler_table: Option<(u64, u64)>,
    /// `GuardCFCheckFunctionPointer`: the VA of the slot holding the CFG check
    /// routine's address. Read, not resolved and not called.
    pub guard_cf_check_function_pointer_va: Option<u64>,
    /// `(GuardCFFunctionTable, GuardCFFunctionCount)`: the CFG valid-target
    /// table. Read, not enforced — no guest indirect call is checked against it.
    pub guard_cf_function_table: Option<(u64, u64)>,
    /// `GuardFlags`, the `IMAGE_GUARD_*` bits.
    pub guard_flags: Option<u32>,
}

/// The image's load configuration directory, or `None` when it declares none
/// (no RVA, or a zero size — presence is by [`PeImage::data_directory`], as
/// for every directory but the two import walks).
///
/// The structure is read to its **own** `Size`, wherever the directory's size
/// stops — see the module doc for the shipped DLL that settled that — and
/// every field `Size` stops before is `None`. The one error is a `Size` that
/// runs past the mapped image: that structure claims bytes the image does not
/// have, and a partial read of a structure that lies about its length is how a
/// wrong field gets a plausible value. `PeImage::load` bounds the *directory*
/// to `SizeOfImage`; it does not bound the structure, which is why this check
/// is live here.
pub fn read_pe_load_config(image: &PeImage) -> Result<Option<PeLoadConfig>> {
    let Some((directory_rva, _directory_size)) =
        image.data_directory(pe::IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG)
    else {
        return Ok(None);
    };

    let start = directory_rva as usize;
    let bytes = image.image();
    let Some(size_bytes) = bytes.get(start..start + 4) else {
        bail!(
            "this image's load config directory at RVA {directory_rva:#x} has no room for the structure's own 4-byte Size field before the mapped image ends ({} bytes)",
            bytes.len()
        );
    };
    let size = u32::from_le_bytes(size_bytes.try_into().expect("four bytes"));

    let Some(structure) = bytes.get(start..start + size as usize) else {
        bail!(
            "this image's load config structure at RVA {directory_rva:#x} says it is {size:#x} bytes, which runs past the mapped image ({:#x} bytes)",
            bytes.len()
        );
    };

    let layout = if image.is_64_bit() {
        &LAYOUT_64
    } else {
        &LAYOUT_32
    };

    // A field exists only when `Size` covers the whole of it. Reading it
    // otherwise would hand back whatever the linker put after the structure —
    // padding, or the next object in `.rdata` — as a VA.
    let field = |(offset, width): (usize, usize)| -> Option<u64> {
        let bytes = structure.get(offset..offset + width)?;
        let mut value = [0u8; 8];
        value[..width].copy_from_slice(bytes);
        Some(u64::from_le_bytes(value))
    };
    let pair = |table: (usize, usize), count: (usize, usize)| -> Option<(u64, u64)> {
        Some((field(table)?, field(count)?))
    };

    Ok(Some(PeLoadConfig {
        size,
        security_cookie_va: field(layout.security_cookie),
        se_handler_table: pair(layout.se_handler_table, layout.se_handler_count),
        guard_cf_check_function_pointer_va: field(layout.guard_cf_check_function_pointer),
        guard_cf_function_table: pair(
            layout.guard_cf_function_table,
            layout.guard_cf_function_count,
        ),
        guard_flags: field(layout.guard_flags).map(|flags| flags as u32),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The two layouts against `winnt.h`, field by field, so a transposed
    /// offset is a failing unit test naming the field rather than a fixture
    /// test naming a value.
    #[test]
    fn the_offsets_are_winnt_h_s() {
        assert_eq!(LAYOUT_32.security_cookie, (0x3C, 4));
        assert_eq!(LAYOUT_32.se_handler_table, (0x40, 4));
        assert_eq!(LAYOUT_32.se_handler_count, (0x44, 4));
        assert_eq!(LAYOUT_32.guard_cf_check_function_pointer, (0x48, 4));
        assert_eq!(LAYOUT_32.guard_cf_function_table, (0x50, 4));
        assert_eq!(LAYOUT_32.guard_cf_function_count, (0x54, 4));
        assert_eq!(LAYOUT_32.guard_flags, (0x58, 4));

        assert_eq!(LAYOUT_64.security_cookie, (0x58, 8));
        assert_eq!(LAYOUT_64.se_handler_table, (0x60, 8));
        assert_eq!(LAYOUT_64.se_handler_count, (0x68, 8));
        assert_eq!(LAYOUT_64.guard_cf_check_function_pointer, (0x70, 8));
        assert_eq!(LAYOUT_64.guard_cf_function_table, (0x80, 8));
        assert_eq!(LAYOUT_64.guard_cf_function_count, (0x88, 8));
        assert_eq!(LAYOUT_64.guard_flags, (0x90, 4));
    }

    /// The placeholders have their low bit clear, which is what lets a
    /// replacement of `default ^ x | 1` be distinct from the default for
    /// every `x`. That property is relied on by `PeProcess`, so it is pinned.
    #[test]
    fn both_default_cookies_have_the_low_bit_clear() {
        assert_eq!(DEFAULT_SECURITY_COOKIE_32 & 1, 0);
        assert_eq!(DEFAULT_SECURITY_COOKIE_64 & 1, 0);
        assert_eq!(
            DEFAULT_SECURITY_COOKIE_64 >> 48,
            0,
            "48 bits wide, as ntdll's is"
        );
    }

    /// x86-64 only, not merely Windows: on Windows/ARM64 `kernel32.dll` is an
    /// ARM64 image `PeImage::load` refuses by machine.
    #[test]
    #[cfg(all(windows, target_arch = "x86_64"))]
    fn kernel32_s_load_config_names_a_cookie_holding_the_placeholder_and_a_guard_table() {
        let path = r"C:\Windows\System32\kernel32.dll";
        let file = std::fs::read(path).expect("kernel32.dll readable");
        let image = PeImage::load(&file).expect("kernel32.dll loads");
        let config = read_pe_load_config(&image)
            .expect("load config parses")
            .expect("kernel32.dll has a load config directory");
        let cookie_va = config
            .security_cookie_va
            .expect("a modern linker's structure covers SecurityCookie");
        let rva = (cookie_va - image.base()) as usize;
        let held = u64::from_le_bytes(image.image()[rva..rva + 8].try_into().unwrap());
        assert_eq!(
            held, DEFAULT_SECURITY_COOKIE_64,
            "the eight bytes at kernel32.dll's SecurityCookie VA {cookie_va:#x} hold {held:#x}, not the CRT placeholder"
        );
        let (_, count) = config
            .guard_cf_function_table
            .expect("kernel32.dll is CFG-instrumented");
        assert!(
            count > 100,
            "kernel32.dll declares thousands of CFG targets, not {count}"
        );
        let flags = config.guard_flags.expect("GuardFlags is covered");
        assert_ne!(
            flags & 0x100,
            0,
            "IMAGE_GUARD_CF_INSTRUMENTED is set on every System32 image; GuardFlags read {flags:#x}"
        );
    }
}
