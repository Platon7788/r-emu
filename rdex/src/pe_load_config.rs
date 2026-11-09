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
//! # The Guard tables are read whole — wave 6, task 2 (VectRE item 9, D9)
//!
//! [`read_guard_cf_function_table`] and its siblings walk the tables the
//! structure names — the CFG function table, the EH-continuation table, the
//! address-taken IAT entry table, the long-jump target table, and the PE32
//! SafeSEH handler table — and hand back every entry, each held to
//! [`MAX_GUARD_CF_ENTRIES`] and to the mapped image. These are the pointer
//! tables a disassembler's function discovery cannot find by following
//! `call`s: on `vectre.exe` the consumer measured 616 of 14,700 functions
//! reachable only through them. `crate::pe_seeds::entry_points` is the
//! reader that turns them into seeds and holds each entry to a code
//! section.
//!
//! **Declared, not gated.** The tables are read as the structure declares
//! them — a table VA and a count — whether or not the `IMAGE_GUARD_*_PRESENT`
//! flag the loader gates on is set: an analysis reader wants what a packer or
//! an old linker left in the structure. The inconsistencies are not silent:
//! `crate::pe_seeds::entry_points_with_diagnostics` records a `PE0019` note
//! for a declared table whose flag is clear and for a count declared with a
//! zero VA ([`read_guard_table_declaration`], [`GuardTable::present_flag`]).
//!
//! **The stride is in `GuardFlags`, for every Guard table.** Bits 28..31
//! (`IMAGE_GUARD_CF_FUNCTION_TABLE_SIZE_MASK`) are the count of *extra*
//! bytes after each 4-byte RVA; the first extra byte is the entry's flags
//! (`IMAGE_GUARD_FLAG_FID_SUPPRESSED`, `..EXPORT_SUPPRESSED`,
//! `..FID_LANGEXCPTHANDLER`, `..FID_XFG`). Measured 2026-09-19 over 2,781
//! `System32` DLLs: 2,720 declare a stride of 5 and 61 (older, non-CFG
//! images) a stride of 4; every EH-continuation, address-taken-IAT and
//! long-jump table read at *that* stride is sorted and lands in the right
//! kind of section, and read at 4 it is garbage — the flag bytes shift into
//! the RVAs. The `winnt.h` comment names only the function table; the
//! host's linker uses the one stride for all four. The SafeSEH table has no
//! stride: it is a plain array of 4-byte RVAs, `SEHandlerCount` long.
//!
//! **XFG.** An entry with `IMAGE_GUARD_FLAG_FID_XFG` has its 64-bit XFG
//! hash in the eight bytes before the function's first instruction
//! (`pe_seeds` reads it). `cl.exe` 14.44, 14.51 and 14.52 all accept
//! `/guard:xfg`, set `IMAGE_GUARD_XFG_ENABLED` (which `winnt.h` 10.0.28000
//! marks *deprecated*) and emit **no** hash and no `FID_XFG` entry — the
//! indirect call goes through `__guard_dispatch_icall_fptr`, not the XFG
//! dispatch; the x86 linker refuses `/GUARD:XFG` outright (LNK1246). No
//! image Windows delivers to `System32` carries real hashes (measured
//! 2026-11-06), so the oracle's second leg for them is the Windows SDK's
//! `dxil.dll` (536 of 544 entries); `appverifUI.dll` held that place until
//! the SDK build of 2026-11-04, which has none.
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
//! IMAGE_LOAD_CONFIG_DIRECTORY32               IMAGE_LOAD_CONFIG_DIRECTORY64
//!   0x00 DWORD Size                             0x00  DWORD     Size
//!   0x3C DWORD SecurityCookie                   0x58  ULONGLONG SecurityCookie
//!   0x40 DWORD SEHandlerTable                   0x60  ULONGLONG SEHandlerTable
//!   0x44 DWORD SEHandlerCount                   0x68  ULONGLONG SEHandlerCount
//!   0x48 DWORD GuardCFCheckFunctionPointer      0x70  ULONGLONG GuardCFCheckFunctionPointer
//!   0x50 DWORD GuardCFFunctionTable             0x80  ULONGLONG GuardCFFunctionTable
//!   0x54 DWORD GuardCFFunctionCount             0x88  ULONGLONG GuardCFFunctionCount
//!   0x58 DWORD GuardFlags                       0x90  DWORD     GuardFlags
//!   0x68 DWORD GuardAddressTakenIatEntryTable   0xA0  ULONGLONG GuardAddressTakenIatEntryTable
//!   0x6C DWORD GuardAddressTakenIatEntryCount   0xA8  ULONGLONG GuardAddressTakenIatEntryCount
//!   0x70 DWORD GuardLongJumpTargetTable         0xB0  ULONGLONG GuardLongJumpTargetTable
//!   0x74 DWORD GuardLongJumpTargetCount         0xB8  ULONGLONG GuardLongJumpTargetCount
//!   0xA4 DWORD GuardEHContinuationTable         0x108 ULONGLONG GuardEHContinuationTable
//!   0xA8 DWORD GuardEHContinuationCount         0x110 ULONGLONG GuardEHContinuationCount
//!   0x78 DWORD DynamicValueRelocTable      0xC0 ULONGLONG DynamicValueRelocTable
//!   0x88 DWORD DynamicValueRelocTableOffset 0xE0 DWORD    DynamicValueRelocTableOffset
//!   0x8C WORD  DynamicValueRelocTableSection 0xE4 WORD    DynamicValueRelocTableSection
//! ```
//!
//! The `CodeIntegrity` block between `GuardFlags` and the IAT table is 12
//! bytes at both widths (`WORD Flags, WORD Catalog, DWORD CatalogOffset,
//! DWORD Reserved`), which is why the 64-bit tables resume at `0xA0`
//! (8-aligned from `0x94 + 12 = 0xA0`) and the 32-bit ones at `0x68`.

use std::borrow::Cow;

use anyhow::{Result, bail};
use object::pe;

use crate::byte_source::{Chunk, Chunks};
use crate::module_source::{ModuleSource, first_absent, read_rva};
use crate::pe_image::PeImage;

/// The most entries any Guard table or the SafeSEH table is read with.
/// Lives in the ceilings registry (D7); re-exported here beside the readers
/// that enforce it.
pub use crate::limits::MAX_GUARD_CF_ENTRIES;

/// `IMAGE_GUARD_CF_INSTRUMENTED`: the module performs CFG checks.
pub const IMAGE_GUARD_CF_INSTRUMENTED: u32 = 0x0000_0100;
/// `IMAGE_GUARD_CF_FUNCTION_TABLE_PRESENT`: the CFG function table is
/// valid.
pub const IMAGE_GUARD_CF_FUNCTION_TABLE_PRESENT: u32 = 0x0000_0400;
/// `IMAGE_GUARD_CF_EXPORT_SUPPRESSION_INFO_PRESENT`: the address-taken IAT
/// entry table is present too (`winnt.h`'s own comment).
pub const IMAGE_GUARD_CF_EXPORT_SUPPRESSION_INFO_PRESENT: u32 = 0x0000_4000;
/// `IMAGE_GUARD_CF_LONGJUMP_TABLE_PRESENT`: the long-jump target table is
/// declared — set on every CFG `System32` image on this host, most of which
/// then declare an empty one.
pub const IMAGE_GUARD_CF_LONGJUMP_TABLE_PRESENT: u32 = 0x0001_0000;
/// `IMAGE_GUARD_EH_CONTINUATION_TABLE_PRESENT`: the EH-continuation table
/// is declared (`/guard:ehcont`, x64 only).
pub const IMAGE_GUARD_EH_CONTINUATION_TABLE_PRESENT: u32 = 0x0040_0000;
/// `IMAGE_GUARD_XFG_ENABLED`: built with `/guard:xfg` — *deprecated* in
/// `winnt.h` 10.0.28000, and on this host's compilers a flag with nothing
/// behind it (module doc).
pub const IMAGE_GUARD_XFG_ENABLED: u32 = 0x0080_0000;
/// `IMAGE_GUARD_CF_FUNCTION_TABLE_SIZE_MASK`: bits 28..31 of `GuardFlags`,
/// the count of extra bytes after each Guard-table entry's RVA.
pub const IMAGE_GUARD_CF_FUNCTION_TABLE_SIZE_MASK: u32 = 0xF000_0000;
/// `IMAGE_GUARD_CF_FUNCTION_TABLE_SIZE_SHIFT`.
pub const IMAGE_GUARD_CF_FUNCTION_TABLE_SIZE_SHIFT: u32 = 28;

/// `IMAGE_GUARD_FLAG_FID_SUPPRESSED`: the entry is a suppressed target
/// (valid only once `SetProcessValidCallTargets` unsuppresses it).
pub const IMAGE_GUARD_FLAG_FID_SUPPRESSED: u8 = 0x01;
/// `IMAGE_GUARD_FLAG_EXPORT_SUPPRESSED`: an export, suppressed until
/// `GetProcAddress` names it — what the linker marks every export with.
pub const IMAGE_GUARD_FLAG_EXPORT_SUPPRESSED: u8 = 0x02;
/// `IMAGE_GUARD_FLAG_FID_LANGEXCPTHANDLER`: a language exception handler.
pub const IMAGE_GUARD_FLAG_FID_LANGEXCPTHANDLER: u8 = 0x04;
/// `IMAGE_GUARD_FLAG_FID_XFG`: the function carries an XFG hash in the
/// eight bytes before it.
pub const IMAGE_GUARD_FLAG_FID_XFG: u8 = 0x08;

/// The `/GS` cookie placeholder the MSVC CRT links into a PE32 image
/// (`__security_cookie` in `gs_cookie.c`): what a 32-bit image's cookie holds
/// until the loader replaces it.
pub const DEFAULT_SECURITY_COOKIE_32: u32 = 0xBB40_E64E;

/// The `/GS` cookie placeholder the MSVC CRT links into a PE32+ image: what a
/// 64-bit image's cookie holds until the loader replaces it. 48 bits wide by
/// design, as the value ntdll writes over it is.
pub const DEFAULT_SECURITY_COOKIE_64: u64 = 0x0000_2B99_2DDF_A232;

/// The fields of one width's structure, as `(offset, width)`.
///
/// `pub(crate)` since wave 6 task 4 (fix round 1, L4): `pe_security.rs` and
/// `pe_dvrt.rs` read the same structure from the file and take their offsets
/// from here, so the layout is stated once in `src` and pinned once against
/// `winnt.h` below.
pub(crate) struct Layout {
    pub(crate) security_cookie: (usize, usize),
    pub(crate) se_handler_table: (usize, usize),
    pub(crate) se_handler_count: (usize, usize),
    pub(crate) guard_cf_check_function_pointer: (usize, usize),
    pub(crate) guard_cf_function_table: (usize, usize),
    pub(crate) guard_cf_function_count: (usize, usize),
    pub(crate) guard_flags: (usize, usize),
    /// `DynamicValueRelocTable`, the older VA form (task 4).
    pub(crate) dynamic_value_reloc_table: (usize, usize),
    /// `DynamicValueRelocTableOffset` (task 4).
    pub(crate) dynamic_value_reloc_table_offset: (usize, usize),
    /// `DynamicValueRelocTableSection`, 1-based (task 4).
    pub(crate) dynamic_value_reloc_table_section: (usize, usize),
    pub(crate) guard_address_taken_iat_entry_table: (usize, usize),
    pub(crate) guard_address_taken_iat_entry_count: (usize, usize),
    pub(crate) guard_long_jump_target_table: (usize, usize),
    pub(crate) guard_long_jump_target_count: (usize, usize),
    pub(crate) guard_eh_continuation_table: (usize, usize),
    pub(crate) guard_eh_continuation_count: (usize, usize),
}

/// `IMAGE_LOAD_CONFIG_DIRECTORY32`.
pub(crate) const LAYOUT_32: Layout = Layout {
    security_cookie: (0x3C, 4),
    se_handler_table: (0x40, 4),
    se_handler_count: (0x44, 4),
    guard_cf_check_function_pointer: (0x48, 4),
    guard_cf_function_table: (0x50, 4),
    guard_cf_function_count: (0x54, 4),
    guard_flags: (0x58, 4),
    guard_address_taken_iat_entry_table: (0x68, 4),
    guard_address_taken_iat_entry_count: (0x6C, 4),
    guard_long_jump_target_table: (0x70, 4),
    guard_long_jump_target_count: (0x74, 4),
    guard_eh_continuation_table: (0xA4, 4),
    guard_eh_continuation_count: (0xA8, 4),
    dynamic_value_reloc_table: (0x78, 4),
    dynamic_value_reloc_table_offset: (0x88, 4),
    dynamic_value_reloc_table_section: (0x8C, 2),
};

/// `IMAGE_LOAD_CONFIG_DIRECTORY64`.
pub(crate) const LAYOUT_64: Layout = Layout {
    security_cookie: (0x58, 8),
    se_handler_table: (0x60, 8),
    se_handler_count: (0x68, 8),
    guard_cf_check_function_pointer: (0x70, 8),
    guard_cf_function_table: (0x80, 8),
    guard_cf_function_count: (0x88, 8),
    guard_flags: (0x90, 4),
    guard_address_taken_iat_entry_table: (0xA0, 8),
    guard_address_taken_iat_entry_count: (0xA8, 8),
    guard_long_jump_target_table: (0xB0, 8),
    guard_long_jump_target_count: (0xB8, 8),
    guard_eh_continuation_table: (0x108, 8),
    guard_eh_continuation_count: (0x110, 8),
    dynamic_value_reloc_table: (0xC0, 8),
    dynamic_value_reloc_table_offset: (0xE0, 4),
    dynamic_value_reloc_table_section: (0xE4, 2),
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

impl PeLoadConfig {
    /// Bytes per Guard-table entry — `4 + (GuardFlags >> 28)`, the RVA plus
    /// the extra bytes `IMAGE_GUARD_CF_FUNCTION_TABLE_SIZE_MASK` declares —
    /// or `None` when `Size` stops before `GuardFlags`. One stride for every
    /// Guard table; see the module doc for the measurement.
    pub fn guard_table_stride(&self) -> Option<usize> {
        self.guard_flags.map(guard_table_stride)
    }
}

/// `4 + (flags >> 28)`: the per-entry stride the flags declare.
pub fn guard_table_stride(flags: u32) -> usize {
    4 + ((flags & IMAGE_GUARD_CF_FUNCTION_TABLE_SIZE_MASK)
        >> IMAGE_GUARD_CF_FUNCTION_TABLE_SIZE_SHIFT) as usize
}

/// One entry of a Guard table: the RVA and the first extra byte — the
/// `IMAGE_GUARD_FLAG_*` byte — or `0` for a table whose stride is 4.
/// `#[non_exhaustive]`: a stride above 5 would add a second extra byte
/// (fix round 1, L12); build one with [`GuardTableEntry::new`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct GuardTableEntry {
    /// The entry's RVA: a function's first instruction in the CFG,
    /// EH-continuation and long-jump tables; an IAT *slot* in the
    /// address-taken IAT entry table.
    pub rva: u32,
    /// The `IMAGE_GUARD_FLAG_*` byte (`FID_SUPPRESSED`, `EXPORT_SUPPRESSED`,
    /// `FID_LANGEXCPTHANDLER`, `FID_XFG`), or `0` when the stride carries
    /// none.
    pub flags: u8,
}

impl GuardTableEntry {
    /// An entry with the two fields named.
    pub fn new(rva: u32, flags: u8) -> Self {
        GuardTableEntry { rva, flags }
    }
}

/// Which Guard table [`read_guard_table`] reads — one name per field pair,
/// so a refusal says which table it is about.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GuardTable {
    /// `GuardCFFunctionTable`/`Count`: every valid indirect-call target —
    /// every function whose address is taken, plus the exports.
    CfFunction,
    /// `GuardEHContinuationTable`/`Count`: every address an exception
    /// dispatch may resume at (`/guard:ehcont`, x64).
    EhContinuation,
    /// `GuardAddressTakenIatEntryTable`/`Count`: the IAT slots whose
    /// *contents* are taken as values (`&GetCurrentProcessId`).
    AddressTakenIatEntry,
    /// `GuardLongJumpTargetTable`/`Count`: every `setjmp` return address.
    LongJumpTarget,
}

impl GuardTable {
    /// The `GuardFlags` bit that says this table is *valid* — what the kernel
    /// (`MiParseImageCfgBits`) and `ntdll` gate the table on. This reader
    /// reads what the structure **declares**, flag or no flag (an analysis
    /// reader wants the table a packer left behind); `crate::pe_seeds`
    /// records a `PE0019` note when the flag is clear on a declared table,
    /// or a count is declared with a zero table VA.
    pub fn present_flag(self) -> u32 {
        match self {
            GuardTable::CfFunction => IMAGE_GUARD_CF_FUNCTION_TABLE_PRESENT,
            GuardTable::EhContinuation => IMAGE_GUARD_EH_CONTINUATION_TABLE_PRESENT,
            // `winnt.h`'s own comment on the flag: it "also infers that the
            // address taken taken IAT table is also present".
            GuardTable::AddressTakenIatEntry => IMAGE_GUARD_CF_EXPORT_SUPPRESSION_INFO_PRESENT,
            GuardTable::LongJumpTarget => IMAGE_GUARD_CF_LONGJUMP_TABLE_PRESENT,
        }
    }

    /// The `winnt.h` field name, for messages.
    pub fn field_name(self) -> &'static str {
        match self {
            GuardTable::CfFunction => "GuardCFFunctionTable",
            GuardTable::EhContinuation => "GuardEHContinuationTable",
            GuardTable::AddressTakenIatEntry => "GuardAddressTakenIatEntryTable",
            GuardTable::LongJumpTarget => "GuardLongJumpTargetTable",
        }
    }

    fn fields(self, layout: &Layout) -> ((usize, usize), (usize, usize)) {
        match self {
            GuardTable::CfFunction => (
                layout.guard_cf_function_table,
                layout.guard_cf_function_count,
            ),
            GuardTable::EhContinuation => (
                layout.guard_eh_continuation_table,
                layout.guard_eh_continuation_count,
            ),
            GuardTable::AddressTakenIatEntry => (
                layout.guard_address_taken_iat_entry_table,
                layout.guard_address_taken_iat_entry_count,
            ),
            GuardTable::LongJumpTarget => (
                layout.guard_long_jump_target_table,
                layout.guard_long_jump_target_count,
            ),
        }
    }
}

/// What [`structure_of`] answers: `Size`, the bytes read of the structure,
/// and the layout for the image's width.
type Structure<'a> = (u32, Cow<'a, [u8]>, &'static Layout);

/// The load config structure's bytes (to its own `Size`) and the layout for
/// this image's width, or `None` for an image that declares no directory.
/// The two refusals are [`read_pe_load_config`]'s.
///
/// One body over any [`ModuleSource`] (task ARCH-AUDIT-3d, for type
/// recovery's memory door): the bytes are read through
/// [`read_rva`], so a byte the source does not hold — a page an image was
/// read back without — is a refusal naming it, never the zeros
/// `SparseImage::get` read it as.
fn structure_of<S: ModuleSource + ?Sized>(source: &S) -> Result<Option<Structure<'static>>> {
    let Some((directory_rva, _directory_size)) =
        source.directory(pe::IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG)?
    else {
        return Ok(None);
    };
    let who = source.who();
    let start = directory_rva as usize;
    let len = usize::try_from(source.byte_len()).unwrap_or(usize::MAX);
    let mut size_bytes = [0u8; 4];
    if start.checked_add(4).is_none_or(|end| end > len) {
        bail!(
            "{who}'s load config directory at RVA {directory_rva:#x} has no room for the structure's own 4-byte Size field before the mapped image ends ({len} bytes)"
        );
    }
    read_rva(source, directory_rva, &mut size_bytes).map_err(|hole| {
        anyhow::anyhow!(
            "{who}'s load config structure at RVA {directory_rva:#x}: its Size field is not held: {}",
            hole.reason
        )
    })?;
    let size = u32::from_le_bytes(size_bytes);
    // The structure must lie in the image to its own `Size`; what is read of
    // it is the fields, all below `STRUCTURE_READ` (task FUZZ-F1: `Size` is
    // a number the file declares, and the bytes past the last field are
    // never looked at).
    let fits = start
        .checked_add(size as usize)
        .is_some_and(|end| end <= len);
    if !fits {
        bail!(
            "{who}'s load config structure at RVA {directory_rva:#x} says it is {size:#x} bytes, which runs past the mapped image ({len:#x} bytes)"
        );
    }
    let mut buffer = [0u8; STRUCTURE_READ];
    let structure = &mut buffer[..(size as usize).min(STRUCTURE_READ)];
    read_rva(source, directory_rva, structure).map_err(|hole| {
        anyhow::anyhow!(
            "{who}'s load config structure at RVA {directory_rva:#x} is not all held: {}",
            hole.reason
        )
    })?;
    let structure = structure.to_vec();
    let layout = if source.is_pe32_plus() {
        &LAYOUT_64
    } else {
        &LAYOUT_32
    };
    Ok(Some((size, Cow::Owned(structure), layout)))
}

/// How much of the structure the readers here look at: the end of the last
/// field of either width's [`Layout`] (`GuardEHContinuationCount`, `0x118` at
/// 64 bits), rounded up. A field past `Size` is still `None`: the bytes read
/// are the smaller of this and `Size`.
const STRUCTURE_READ: usize = 0x200;

/// A field of the structure, `None` when `Size` stops before the end of it.
fn field(structure: &[u8], (offset, width): (usize, usize)) -> Option<u64> {
    let bytes = structure.get(offset..offset.checked_add(width)?)?;
    let mut value = [0u8; 8];
    value[..width].copy_from_slice(bytes);
    Some(u64::from_le_bytes(value))
}

/// A `(VA, count)` table declared by the structure, resolved to the
/// `(rva, count)` of its first entry: `None` when `Size` stops before either
/// field or the VA is zero (the table is not declared); an error when the
/// count is above [`MAX_GUARD_CF_ENTRIES`] or the VA is not inside the image.
fn declared_table<S: ModuleSource + ?Sized>(
    image: &S,
    structure: &[u8],
    what: &str,
    table: (usize, usize),
    count: (usize, usize),
) -> Result<Option<(u32, u64)>> {
    let (Some(va), Some(count)) = (field(structure, table), field(structure, count)) else {
        return Ok(None);
    };
    if va == 0 {
        return Ok(None);
    }
    let who = image.who();
    if count > MAX_GUARD_CF_ENTRIES {
        bail!(
            "{who}'s {what} at {va:#x} declares {count} entries, more than MAX_GUARD_CF_ENTRIES ({MAX_GUARD_CF_ENTRIES}); not a table this reader will allocate for"
        );
    }
    let size_of_image = u64::from(ModuleSource::size_of_image(image));
    let Some(rva) = va
        .checked_sub(image.base())
        .filter(|rva| *rva < size_of_image)
    else {
        bail!(
            "{who}'s {what} is at {va:#x}, which is not inside the {size_of_image:#x} bytes mapped at {:#x}",
            image.base()
        );
    };
    Ok(Some((rva as u32, count)))
}

/// One Guard table of the load config, every entry, read at the stride
/// `GuardFlags` declares — empty when the image has no load config, its
/// `Size` stops before the table's fields, or the table's VA is zero.
///
/// Refused by name when: the count is above [`MAX_GUARD_CF_ENTRIES`]; the
/// table's VA is outside the image; `GuardFlags` is not covered by `Size`
/// while the table is (the stride would be a guess); the table's
/// `count * stride` bytes run past the mapped image. An entry wholly in
/// the image's zero fill is not an entry and is not returned (task FUZZ-F1
/// round 1): a count the file declares must not make zeros into up to
/// `MAX_GUARD_CF_ENTRIES` entries. Every entry is
/// returned **as the file stores it** — an RVA outside any section is the
/// caller's to judge (`crate::pe_seeds::entry_points` drops it with a
/// `PE0018` and holds the rest to a code section).
pub fn read_guard_table(image: &PeImage, which: GuardTable) -> Result<Vec<GuardTableEntry>> {
    guard_table_of(image, which)
}

/// Membership without allocating a table, used after a discovery storage cut.
pub(crate) fn guard_table_contains<S: ModuleSource + ?Sized>(
    image: &S,
    which: GuardTable,
    target: u32,
) -> Result<bool> {
    let Some((_, structure, layout)) = structure_of(image)? else {
        return Ok(false);
    };
    let (table, count) = which.fields(layout);
    let Some((rva, count)) = declared_table(image, &structure, which.field_name(), table, count)?
    else {
        return Ok(false);
    };
    let flags = field(&structure, layout.guard_flags)
        .ok_or_else(|| anyhow::anyhow!("Guard table stride is absent from the load config"))?;
    let stride = guard_table_stride(flags as u32);
    let length = usize::try_from(count)
        .ok()
        .and_then(|n| n.checked_mul(stride))
        .ok_or_else(|| anyhow::anyhow!("Guard table length overflows"))?;
    if u64::from(rva)
        .checked_add(length as u64)
        .is_none_or(|end| end > image.byte_len())
    {
        bail!("Guard table runs past the mapped image");
    }
    if let Some(absent) = first_absent(image, rva, length as u64) {
        bail!("Guard table is not all held at RVA {absent:#x}");
    }
    if let Ok(table) = image.slice(u64::from(rva), length as u64) {
        return Ok(table.chunks_exact(stride).any(|raw| {
            raw.iter().any(|&byte| byte != 0)
                && u32::from_le_bytes(raw[..4].try_into().expect("four bytes")) == target
        }));
    }
    for index in 0..count {
        let at = u64::from(rva) + index * stride as u64;
        let mut raw = [0; 19];
        read_rva(image, at as u32, &mut raw[..stride])
            .map_err(|_| anyhow::anyhow!("Guard table entry is not held"))?;
        if raw[..stride].iter().any(|&byte| byte != 0)
            && u32::from_le_bytes(raw[..4].try_into().expect("four bytes")) == target
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// [`read_guard_table`]'s one body, over any [`ModuleSource`] (task
/// ARCH-AUDIT-3d: type recovery reads a mapped module's Guard CF table
/// through it rather than through a copy of the module loaded as an
/// image). A byte of the structure or the table the source does not hold
/// is a refusal naming it.
pub(crate) fn guard_table_of<S: ModuleSource + ?Sized>(
    image: &S,
    which: GuardTable,
) -> Result<Vec<GuardTableEntry>> {
    let Some((_, structure, layout)) = structure_of(image)? else {
        return Ok(Vec::new());
    };
    let (table, count) = which.fields(layout);
    let Some((rva, count)) = declared_table(image, &structure, which.field_name(), table, count)?
    else {
        return Ok(Vec::new());
    };
    let Some(flags) = field(&structure, layout.guard_flags) else {
        bail!(
            "this image declares a {} of {count} entries but its load config's Size ({:#x}) stops before GuardFlags, which holds the per-entry stride; the table cannot be read at a guessed stride",
            which.field_name(),
            structure.len()
        );
    };
    let stride = guard_table_stride(flags as u32);
    read_rva_table(image, which.field_name(), rva, count, stride)
}

/// `count` entries of `stride` bytes from `rva`, the RVA in the first four
/// bytes of each and the flags byte, when the stride has one, in the fifth.
fn read_rva_table<S: ModuleSource + ?Sized>(
    image: &S,
    what: &str,
    rva: u32,
    count: u64,
    stride: usize,
) -> Result<Vec<GuardTableEntry>> {
    let who = image.who();
    let len = usize::try_from(image.byte_len()).unwrap_or(usize::MAX);
    let start = rva as usize;
    let length = (count as usize).checked_mul(stride).ok_or_else(|| {
        anyhow::anyhow!("{who}'s {what}: {count} entries of {stride} bytes overflow")
    })?;
    if start.checked_add(length).is_none_or(|end| end > len) {
        bail!(
            "{who}'s {what} at RVA {rva:#x} declares {count} entries of {stride} bytes ({length:#x} bytes), which runs past the mapped image ({len:#x} bytes)"
        );
    }
    let end = start + length;
    // A byte of the table the source does not hold refuses the table: an
    // entry read from it would be zeros nobody saw (task ARCH-AUDIT-3d).
    if let Some(absent) = first_absent(image, rva, length as u64) {
        // The source's sentence for the one byte, so the re-read on this
        // failure path is a byte whatever the table declares.
        let reason = image.hole_reason(absent as u32, 1, absent);
        bail!("{who}'s {what} at RVA {rva:#x} is not all held: RVA {absent:#x} is not: {reason}");
    }
    let entry = |entry: &[u8]| GuardTableEntry {
        rva: u32::from_le_bytes(entry[..4].try_into().expect("four bytes")),
        flags: entry.get(4).copied().unwrap_or(0),
    };
    // The entries whose bytes the image holds (task FUZZ-F1 round 1): an
    // entry wholly in zero fill is not an entry — it is the zeros a count
    // the file declares reaches into, and up to MAX_GUARD_CF_ENTRIES of them
    // held 18 MB for a file of 2 KB (the image oracle's finding). Every
    // table a linker writes lies in one run of the image's bytes, and is
    // read whole, as before.
    // An entry of zero bytes is zero fill too, wherever it is held (task
    // ARCH-AUDIT-3d): a memory lends its zero pages as bytes, where the image
    // read back from it stored none, and RVA 0 — the headers — is no Guard
    // table's entry. Without this a count the file declares reached into a
    // memory's zero fill as entries again (the `pe_image` target's
    // `guard-cf-table-in-zero-fill`: 18.9 MB for a file of 1.5 KB).
    let real = |raw: &&[u8]| raw.iter().any(|&b| b != 0);
    // Zero fill the source knows of is stepped over unread: a memory lends
    // its zero fill as bytes (fix round 1: the `pe_image` target's input
    // above then spent 43 ms filtering a megabyte of lent zeros, of the
    // 53 ms its mapped-space slope allows).
    let zero_fill_end = |at: usize| {
        image
            .zero_fill_end(at as u64)
            .and_then(|end| usize::try_from(end).ok())
            .filter(|&end| end > at)
    };
    if zero_fill_end(start).is_none()
        && let Ok(table) = image.slice(start as u64, length as u64)
    {
        return Ok(table.chunks_exact(stride).filter(real).map(entry).collect());
    }
    let mut out = Vec::new();
    let mut next = 0usize;
    let mut at = start;
    while at < end {
        if let Some(zero_end) = zero_fill_end(at) {
            at = zero_end.min(end);
            continue;
        }
        let Some(chunk) = Chunks::new(image, at as u64, (end - at) as u64).next() else {
            break;
        };
        let n = chunk.len() as usize;
        if let Chunk::Held(held) = &chunk {
            let first = ((at - start) / stride).max(next);
            let last = (at + n - start).div_ceil(stride).min(count as usize);
            for index in first..last {
                let from = start + index * stride;
                // An entry inside the chunk is read from it; one that
                // straddles its edge through the source, inside the table,
                // which holds no absent byte (a relocated image's runs are
                // split at every patched word: msedge.dll's 345,850 entries
                // read one by one held a cancel off for half a second).
                if from >= at && from + stride <= at + n {
                    let raw = &held[from - at..from - at + stride];
                    if real(&raw) {
                        out.push(entry(raw));
                    }
                } else {
                    let mut raw = [0u8; 4 + 15];
                    let _ = read_rva(image, from as u32, &mut raw[..stride]);
                    if real(&&raw[..stride]) {
                        out.push(entry(&raw[..stride]));
                    }
                }
            }
            next = next.max(last);
        }
        at += n;
    }
    Ok(out)
}

/// What the structure **declares** for one Guard table — `(VA, count)` as
/// the file stores them, unchecked — or `None` when the image has no load
/// config or `Size` stops before the fields. What [`read_guard_table`] reads
/// is bounded; this is for a caller that wants to notice a declaration the
/// reader answers nothing for: a count with a zero VA, a VA with a zero
/// count (fix round 1, L2).
pub fn read_guard_table_declaration(
    image: &PeImage,
    which: GuardTable,
) -> Result<Option<(u64, u64)>> {
    let Some((_, structure, layout)) = structure_of(image)? else {
        return Ok(None);
    };
    let (table, count) = which.fields(layout);
    Ok(match (field(&structure, table), field(&structure, count)) {
        (Some(va), Some(count)) => Some((va, count)),
        _ => None,
    })
}

/// `GuardCFFunctionTable`, every entry — see [`read_guard_table`].
pub fn read_guard_cf_function_table(image: &PeImage) -> Result<Vec<GuardTableEntry>> {
    read_guard_table(image, GuardTable::CfFunction)
}

/// `GuardEHContinuationTable`, every entry — see [`read_guard_table`].
pub fn read_guard_eh_continuation_table(image: &PeImage) -> Result<Vec<GuardTableEntry>> {
    read_guard_table(image, GuardTable::EhContinuation)
}

/// `GuardAddressTakenIatEntryTable`, every entry (each RVA is an IAT slot,
/// not code) — see [`read_guard_table`].
pub fn read_guard_address_taken_iat_entry_table(image: &PeImage) -> Result<Vec<GuardTableEntry>> {
    read_guard_table(image, GuardTable::AddressTakenIatEntry)
}

/// `GuardLongJumpTargetTable`, every entry — see [`read_guard_table`].
pub fn read_guard_long_jump_target_table(image: &PeImage) -> Result<Vec<GuardTableEntry>> {
    read_guard_table(image, GuardTable::LongJumpTarget)
}

/// The PE32 SafeSEH handler table — `SEHandlerTable`, `SEHandlerCount`
/// entries of four bytes, no stride — as RVAs; empty for a PE32+ image
/// (x64 has no `FS:[0]` chain and the linker writes zero there), for an
/// image without a load config, or for one whose `Size` stops before the
/// fields or whose table VA is zero. Refused by name above
/// [`MAX_GUARD_CF_ENTRIES`], outside the image, or past its end.
pub fn read_se_handler_table(image: &PeImage) -> Result<Vec<u32>> {
    if image.is_64_bit() {
        return Ok(Vec::new());
    }
    let Some((_, structure, layout)) = structure_of(image)? else {
        return Ok(Vec::new());
    };
    let Some((rva, count)) = declared_table(
        image,
        &structure,
        "SEHandlerTable",
        layout.se_handler_table,
        layout.se_handler_count,
    )?
    else {
        return Ok(Vec::new());
    };
    Ok(read_rva_table(image, "SEHandlerTable", rva, count, 4)?
        .into_iter()
        .map(|entry| entry.rva)
        .collect())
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
///
/// A `Size` of `0..=3` — a structure that does not even cover its own `Size`
/// field, which is what a load config in the zero-filled tail of a section
/// mapped short under `TruncatedFilePolicy::MapWhatIsThere` looks like — is
/// `Ok(Some(PeLoadConfig { size, .. }))` with every field `None`, exactly as
/// this reader answered before wave 6 task 2: a structure that declares
/// nothing is not a refusal, it is a structure with no fields, and the
/// `size` it reports says so. (Task 2's first draft re-read the four bytes
/// out of the empty slice and panicked; the never-panic harness now sweeps
/// every truncation of a fixture that carries one — fix round 1, H1.)
pub fn read_pe_load_config(image: &PeImage) -> Result<Option<PeLoadConfig>> {
    let Some((size, structure, layout)) = structure_of(image)? else {
        return Ok(None);
    };

    // A field exists only when `Size` covers the whole of it. Reading it
    // otherwise would hand back whatever the linker put after the structure —
    // padding, or the next object in `.rdata` — as a VA.
    let field = |at: (usize, usize)| -> Option<u64> { field(&structure, at) };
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
        assert_eq!(LAYOUT_32.dynamic_value_reloc_table, (0x78, 4));
        assert_eq!(LAYOUT_32.dynamic_value_reloc_table_offset, (0x88, 4));
        assert_eq!(LAYOUT_32.dynamic_value_reloc_table_section, (0x8C, 2));

        assert_eq!(LAYOUT_64.security_cookie, (0x58, 8));
        assert_eq!(LAYOUT_64.se_handler_table, (0x60, 8));
        assert_eq!(LAYOUT_64.se_handler_count, (0x68, 8));
        assert_eq!(LAYOUT_64.guard_cf_check_function_pointer, (0x70, 8));
        assert_eq!(LAYOUT_64.guard_cf_function_table, (0x80, 8));
        assert_eq!(LAYOUT_64.guard_cf_function_count, (0x88, 8));
        assert_eq!(LAYOUT_64.guard_flags, (0x90, 4));
        assert_eq!(LAYOUT_64.dynamic_value_reloc_table, (0xC0, 8));
        assert_eq!(LAYOUT_64.dynamic_value_reloc_table_offset, (0xE0, 4));
        assert_eq!(LAYOUT_64.dynamic_value_reloc_table_section, (0xE4, 2));

        assert_eq!(LAYOUT_32.guard_address_taken_iat_entry_table, (0x68, 4));
        assert_eq!(LAYOUT_32.guard_address_taken_iat_entry_count, (0x6C, 4));
        assert_eq!(LAYOUT_32.guard_long_jump_target_table, (0x70, 4));
        assert_eq!(LAYOUT_32.guard_long_jump_target_count, (0x74, 4));
        assert_eq!(LAYOUT_32.guard_eh_continuation_table, (0xA4, 4));
        assert_eq!(LAYOUT_32.guard_eh_continuation_count, (0xA8, 4));

        assert_eq!(LAYOUT_64.guard_address_taken_iat_entry_table, (0xA0, 8));
        assert_eq!(LAYOUT_64.guard_address_taken_iat_entry_count, (0xA8, 8));
        assert_eq!(LAYOUT_64.guard_long_jump_target_table, (0xB0, 8));
        assert_eq!(LAYOUT_64.guard_long_jump_target_count, (0xB8, 8));
        assert_eq!(LAYOUT_64.guard_eh_continuation_table, (0x108, 8));
        assert_eq!(LAYOUT_64.guard_eh_continuation_count, (0x110, 8));
    }

    /// The stride is `4 + bits 28..31`, and nothing else in the flags moves
    /// it: `0x10417500` (every CFG System32 image on this host) is 5,
    /// `0x00000100` (an old CFG image) is 4, `0xF0000000` is the widest, 19.
    #[test]
    fn the_stride_is_the_top_nibble_plus_four() {
        assert_eq!(guard_table_stride(0x1041_7500), 5);
        assert_eq!(guard_table_stride(0x0000_0100), 4);
        assert_eq!(guard_table_stride(0xF000_0000), 19);
        assert_eq!(guard_table_stride(0x0FFF_FFFF), 4);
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
        let held = image.image().read_u64(rva).unwrap();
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

    /// Task ARCH-AUDIT-3d: an image read back out of a memory that did not
    /// hold the Guard CF table's page refuses the table, naming the range;
    /// it read the page's zeros before, which are not entries, and answered
    /// an empty table. With the page held, both entries.
    #[test]
    fn a_guard_table_on_a_page_the_read_back_image_does_not_hold_is_refused() {
        use crate::parsed_image::pe_fixture::{
            DATA_RVA, Fixture, LOAD_CONFIG_64_THROUGH_GUARD_FLAGS, LoadConfig, PREFERRED_BASE_64,
            Section, TEXT_RVA, build_load_config_blob,
        };
        use remu64::memory::{MemoryTrait, OwnedMemory};
        let config = LoadConfig {
            size: LOAD_CONFIG_64_THROUGH_GUARD_FLAGS,
            security_cookie: 0,
            se_handler_table: (0, 0),
            guard_cf_check_function_pointer: 0,
            guard_cf_function_table: (PREFERRED_BASE_64 + u64::from(DATA_RVA), 2),
            guard_flags: 0,
        };
        let mut table = Vec::new();
        table.extend_from_slice(&TEXT_RVA.to_le_bytes());
        table.extend_from_slice(&(TEXT_RVA + 0x10).to_le_bytes());
        let file = Fixture::x64()
            .section(Section::text(vec![0xC3; 0x40]))
            .load_config(&build_load_config_blob(true, &config))
            .section(Section::data(table))
            .build();
        let image = PeImage::load(&file).unwrap();
        let mut memory = OwnedMemory::new();
        image.map_into(&mut memory).unwrap();
        let held = PeImage::from_mapped_memory(&memory, image.base()).unwrap();
        assert_eq!(
            read_guard_table(&held, GuardTable::CfFunction)
                .unwrap()
                .len(),
            2
        );
        memory
            .unmap(image.base() + u64::from(DATA_RVA), 0x1000)
            .unwrap();
        let holed = PeImage::from_mapped_memory(&memory, image.base()).unwrap();
        let refusal = read_guard_table(&holed, GuardTable::CfFunction).unwrap_err();
        assert!(
            format!("{refusal:#}").contains("is not all held"),
            "{refusal:#}"
        );
    }
}
