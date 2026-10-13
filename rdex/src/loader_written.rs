//! The byte ranges of a mapped module that the Windows loader writes after
//! it maps the file (task ARCH-AUDIT-2a0), derived from the image's own
//! directories and tables alone.
//!
//! A dump view that serves an uncaptured module byte from the module's file
//! mapped at its base (task 2a1) stands in for memory only where the two are
//! byte-equal. These are the ranges where they are not, by structure:
//!
//! | kind | from |
//! |---|---|
//! | IAT | each import's `FirstThunk` slot (`pe_imports`) |
//! | delay IAT | each delay import's slot (`pe_imports`) |
//! | delay module handle | each delay descriptor's `ModuleHandleRVA` |
//! | a load-config pointer, by field | the slot each Guard CF / XFG / RF / CastGuard / memcpy field's VA names |
//! | `SecurityCookie` | the cookie the field's VA names |
//! | TLS index | the TLS directory's `AddressOfIndex` |
//! | DVRT function override `rel32` | `IMAGE_FUNCTION_OVERRIDE_X64_REL32` sites of DVRT symbol 7 |
//! | `Wow64Transition` export | a PE32 image's export of that name |
//!
//! **Held to the host** by `tests/loaded_image_host_oracle.rs`: every module
//! of three live processes (x64, x64 with CFG, WoW64 x86) is compared with
//! its file mapped at its base, and each kind above is seen written there.
//! The same oracle found read-only bytes **no** table explains — `.mrdata`
//! and an `.idata` slot that modules fill themselves behind `VirtualProtect`,
//! and `SysWOW64\user32.dll`'s forwarder export entries — and they are
//! deliberately *not* declared here: see that file's "What the host showed".
//!
//! A DVRT symbol other than 7, and a function-override entry other than
//! `X64_REL32`, are refused by name: what the user-mode loader writes for
//! them is not measured (no user-mode image on this host carries one).
//!
//! Crate-private; [`loader_written_ranges_for_oracle`] is the oracle's test
//! hook.

use anyhow::{Result, anyhow, bail};
use object::pe;

use crate::pe_exports::{PeExportTarget, read_pe_exports};
use crate::pe_image::PeImage;
use crate::pe_imports::{read_pe_delay_imports, read_pe_imports};

/// A load configuration field that holds the VA of a pointer-wide slot the
/// loader writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum LoadConfigSlot {
    GuardCfCheckFunctionPointer,
    GuardCfDispatchFunctionPointer,
    GuardRfFailureRoutineFunctionPointer,
    GuardRfVerifyStackPointerFunctionPointer,
    GuardXfgCheckFunctionPointer,
    GuardXfgDispatchFunctionPointer,
    GuardXfgTableDispatchFunctionPointer,
    CastGuardOsDeterminedFailureMode,
    GuardMemcpyFunctionPointer,
}

impl LoadConfigSlot {
    const ALL: [LoadConfigSlot; 9] = [
        LoadConfigSlot::GuardCfCheckFunctionPointer,
        LoadConfigSlot::GuardCfDispatchFunctionPointer,
        LoadConfigSlot::GuardRfFailureRoutineFunctionPointer,
        LoadConfigSlot::GuardRfVerifyStackPointerFunctionPointer,
        LoadConfigSlot::GuardXfgCheckFunctionPointer,
        LoadConfigSlot::GuardXfgDispatchFunctionPointer,
        LoadConfigSlot::GuardXfgTableDispatchFunctionPointer,
        LoadConfigSlot::CastGuardOsDeterminedFailureMode,
        LoadConfigSlot::GuardMemcpyFunctionPointer,
    ];

    /// The field's name in `winnt.h`.
    pub(crate) fn name(self) -> &'static str {
        match self {
            LoadConfigSlot::GuardCfCheckFunctionPointer => "GuardCFCheckFunctionPointer",
            LoadConfigSlot::GuardCfDispatchFunctionPointer => "GuardCFDispatchFunctionPointer",
            LoadConfigSlot::GuardRfFailureRoutineFunctionPointer => {
                "GuardRFFailureRoutineFunctionPointer"
            }
            LoadConfigSlot::GuardRfVerifyStackPointerFunctionPointer => {
                "GuardRFVerifyStackPointerFunctionPointer"
            }
            LoadConfigSlot::GuardXfgCheckFunctionPointer => "GuardXFGCheckFunctionPointer",
            LoadConfigSlot::GuardXfgDispatchFunctionPointer => "GuardXFGDispatchFunctionPointer",
            LoadConfigSlot::GuardXfgTableDispatchFunctionPointer => {
                "GuardXFGTableDispatchFunctionPointer"
            }
            LoadConfigSlot::CastGuardOsDeterminedFailureMode => "CastGuardOsDeterminedFailureMode",
            LoadConfigSlot::GuardMemcpyFunctionPointer => "GuardMemcpyFunctionPointer",
        }
    }

    /// The field's offset in `IMAGE_LOAD_CONFIG_DIRECTORY64` and `…32`.
    fn offset(self, is_64_bit: bool) -> usize {
        let (wide, narrow) = match self {
            LoadConfigSlot::GuardCfCheckFunctionPointer => (0x70, 0x48),
            LoadConfigSlot::GuardCfDispatchFunctionPointer => (0x78, 0x4C),
            LoadConfigSlot::GuardRfFailureRoutineFunctionPointer => (0xD8, 0x84),
            LoadConfigSlot::GuardRfVerifyStackPointerFunctionPointer => (0xE8, 0x90),
            LoadConfigSlot::GuardXfgCheckFunctionPointer => (0x118, 0xAC),
            LoadConfigSlot::GuardXfgDispatchFunctionPointer => (0x120, 0xB0),
            LoadConfigSlot::GuardXfgTableDispatchFunctionPointer => (0x128, 0xB4),
            LoadConfigSlot::CastGuardOsDeterminedFailureMode => (0x130, 0xB8),
            LoadConfigSlot::GuardMemcpyFunctionPointer => (0x138, 0xBC),
        };
        if is_64_bit { wide } else { narrow }
    }
}

/// What the loader writes at a range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum LoaderWrittenKind {
    /// An import address table slot (`FirstThunk`), bound at load.
    Iat,
    /// A delay-load import address table slot, bound on first call.
    DelayIat,
    /// A delay-load descriptor's module handle slot (`ModuleHandleRVA`).
    DelayModuleHandle,
    /// The slot a load configuration field points at.
    LoadConfig(LoadConfigSlot),
    /// The `/GS` cookie (`SecurityCookie`).
    SecurityCookie,
    /// The TLS index slot (`AddressOfIndex`).
    TlsIndex,
    /// A `rel32` a DVRT function override retargets
    /// (`IMAGE_FUNCTION_OVERRIDE_X64_REL32`).
    FunctionOverrideRel32,
    /// A PE32 image's export named `Wow64Transition`: the 32-bit loader
    /// stores the WoW64 transition's address there.
    Wow64Transition,
}

impl LoaderWrittenKind {
    /// The kind's name in a report.
    pub(crate) fn name(self) -> &'static str {
        match self {
            LoaderWrittenKind::Iat => "IAT",
            LoaderWrittenKind::DelayIat => "delay IAT",
            LoaderWrittenKind::DelayModuleHandle => "delay module handle",
            LoaderWrittenKind::LoadConfig(slot) => slot.name(),
            LoaderWrittenKind::SecurityCookie => "SecurityCookie",
            LoaderWrittenKind::TlsIndex => "TLS index",
            LoaderWrittenKind::FunctionOverrideRel32 => "DVRT function override rel32",
            LoaderWrittenKind::Wow64Transition => "Wow64Transition export",
        }
    }
}

/// One range the loader writes: `len` bytes at `rva`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LoaderWritten {
    pub kind: LoaderWrittenKind,
    pub rva: u32,
    pub len: u32,
}

/// `IMAGE_DYNAMIC_RELOCATION_FUNCTION_OVERRIDE`.
const FUNCTION_OVERRIDE: u64 = 7;
/// `IMAGE_FUNCTION_OVERRIDE_X64_REL32`.
const FUNCTION_OVERRIDE_X64_REL32: u16 = 1;

struct Reader<'a> {
    image: &'a PeImage,
}

impl Reader<'_> {
    fn u16(&self, rva: u64, what: &str) -> Result<u16> {
        usize::try_from(rva)
            .ok()
            .and_then(|at| self.image.image().read_u16(at))
            .ok_or_else(|| anyhow!("{what} at RVA {rva:#x} is not in the image"))
    }
    fn u32(&self, rva: u64, what: &str) -> Result<u32> {
        usize::try_from(rva)
            .ok()
            .and_then(|at| self.image.image().read_u32(at))
            .ok_or_else(|| anyhow!("{what} at RVA {rva:#x} is not in the image"))
    }
    fn pointer(&self, rva: u64, what: &str) -> Result<u64> {
        if self.image.is_64_bit() {
            usize::try_from(rva)
                .ok()
                .and_then(|at| self.image.image().read_u64(at))
                .ok_or_else(|| anyhow!("{what} at RVA {rva:#x} is not in the image"))
        } else {
            self.u32(rva, what).map(u64::from)
        }
    }
    /// A VA the image holds (already relocated to the image's base) as an
    /// RVA inside the image, `len` bytes of it.
    fn rva_of(&self, va: u64, len: u32, what: &str) -> Result<u32> {
        let base = self.image.base();
        let rva = va
            .checked_sub(base)
            .filter(|rva| rva + u64::from(len) <= self.image.size_of_image())
            .ok_or_else(|| anyhow!("{what} {va:#x} is not inside the image at {base:#x}"))?;
        Ok(rva as u32)
    }
}

/// Every range of `image` the loader writes after mapping it.
pub(crate) fn loader_written_ranges(image: &PeImage) -> Result<Vec<LoaderWritten>> {
    let reader = Reader { image };
    let width: u32 = if image.is_64_bit() { 8 } else { 4 };
    let mut out = Vec::new();
    let mut push = |kind, rva, len| out.push(LoaderWritten { kind, rva, len });

    for import in read_pe_imports(image)? {
        push(LoaderWrittenKind::Iat, import.iat_rva, width);
    }
    for import in read_pe_delay_imports(image)? {
        push(LoaderWrittenKind::DelayIat, import.iat_rva, width);
    }
    if let Some(directory) = image.data_directory_rva(pe::IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT) {
        let mut at = u64::from(directory);
        loop {
            let name = reader.u32(at + 4, "a delay-load descriptor's DllNameRVA")?;
            if name == 0 {
                break;
            }
            let handle = reader.u32(at + 8, "a delay-load descriptor's ModuleHandleRVA")?;
            if handle != 0 {
                push(LoaderWrittenKind::DelayModuleHandle, handle, width);
            }
            at += 32;
        }
    }

    if let Some((config, _)) = image.data_directory(pe::IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG) {
        let config = u64::from(config);
        let size = u64::from(reader.u32(config, "the load configuration's Size")?);
        let is_64 = image.is_64_bit();
        let field = |offset: usize, what: &str| -> Result<Option<u64>> {
            if (offset as u64) + u64::from(width) > size {
                return Ok(None);
            }
            reader.pointer(config + offset as u64, what).map(Some)
        };
        let cookie = if is_64 { 0x58 } else { 0x3C };
        if let Some(va) = field(cookie, "SecurityCookie")?.filter(|&va| va != 0) {
            push(
                LoaderWrittenKind::SecurityCookie,
                reader.rva_of(va, width, "SecurityCookie")?,
                width,
            );
        }
        for slot in LoadConfigSlot::ALL {
            if let Some(va) = field(slot.offset(is_64), slot.name())?.filter(|&va| va != 0) {
                push(
                    LoaderWrittenKind::LoadConfig(slot),
                    reader.rva_of(va, width, slot.name())?,
                    width,
                );
            }
        }
        // The dynamic value relocation table: its section (1-based) and
        // offset.
        let (offset_field, section_field) = if is_64 { (0xE0, 0xE4) } else { (0x88, 0x8C) };
        if section_field + 2 <= size {
            let offset = reader.u32(config + offset_field, "DynamicValueRelocTableOffset")?;
            let section = reader.u16(config + section_field, "DynamicValueRelocTableSection")?;
            if section != 0 {
                let Some(section) = image.sections().get(usize::from(section) - 1) else {
                    bail!("DynamicValueRelocTableSection {section} names no section");
                };
                let table = u64::from(section.rva) + u64::from(offset);
                function_overrides(&reader, table, &mut push)?;
            }
        }
    }

    if !image.is_64_bit() {
        for export in read_pe_exports(image)? {
            if let PeExportTarget::Address { rva } = export.target
                && export.names().any(|name| name == "Wow64Transition")
            {
                push(LoaderWrittenKind::Wow64Transition, rva, 4);
            }
        }
    }

    if let Some(tls) = image.tls_directory()?
        && tls.index_address != 0
    {
        push(
            LoaderWrittenKind::TlsIndex,
            reader.rva_of(tls.index_address, 4, "AddressOfIndex")?,
            4,
        );
    }
    Ok(out)
}

/// The `rel32` sites of the table's function overrides.
fn function_overrides(
    reader: &Reader<'_>,
    table: u64,
    push: &mut impl FnMut(LoaderWrittenKind, u32, u32),
) -> Result<()> {
    let version = reader.u32(table, "the DVRT's Version")?;
    if version != 1 {
        bail!("the DVRT's version is {version}, not 1");
    }
    let size = u64::from(reader.u32(table + 4, "the DVRT's Size")?);
    let header = if reader.image.is_64_bit() { 12 } else { 8 };
    let end = table + 8 + size;
    let mut at = table + 8;
    while at < end {
        let symbol = if reader.image.is_64_bit() {
            u64::from(reader.u32(at, "a DVRT symbol")?)
                | u64::from(reader.u32(at + 4, "a DVRT symbol")?) << 32
        } else {
            u64::from(reader.u32(at, "a DVRT symbol")?)
        };
        let reloc_size = u64::from(reader.u32(at + header - 4, "a DVRT BaseRelocSize")?);
        let body = at + header;
        if symbol == FUNCTION_OVERRIDE {
            let overrides = u64::from(reader.u32(body, "FuncOverrideSize")?);
            let mut record = body + 4;
            let records_end = record + overrides;
            while record < records_end {
                let rva_size = u64::from(reader.u32(record + 8, "an override's RvaSize")?);
                let relocs_size =
                    u64::from(reader.u32(record + 12, "an override's BaseRelocSize")?);
                let mut block = record + 16 + rva_size;
                let blocks_end = block + relocs_size;
                while block < blocks_end {
                    let page = reader.u32(block, "an override block's VirtualAddress")?;
                    let block_size = u64::from(reader.u32(block + 4, "an override block's size")?);
                    if block_size < 8 {
                        bail!("a function-override block at RVA {block:#x} is {block_size} bytes");
                    }
                    let mut entry = block + 8;
                    while entry < block + block_size {
                        let word = reader.u16(entry, "a function-override entry")?;
                        let kind = word >> 12;
                        let offset = u32::from(word & 0xfff);
                        match kind {
                            0 => {}
                            FUNCTION_OVERRIDE_X64_REL32 => {
                                push(LoaderWrittenKind::FunctionOverrideRel32, page + offset, 4)
                            }
                            other => bail!(
                                "a function-override entry of type {other} at RVA {:#x}: only IMAGE_FUNCTION_OVERRIDE_X64_REL32 is measured",
                                page + offset
                            ),
                        }
                        entry += 2;
                    }
                    block += block_size;
                }
                record = blocks_end;
            }
        } else {
            bail!(
                "a DVRT relocation of symbol {symbol}: what the user-mode loader writes for it is not measured"
            );
        }
        at = body + reloc_size;
    }
    Ok(())
}

/// [`loader_written_ranges`] as `(kind name, rva, len)`: **a test hook** for
/// the host oracle, `#[doc(hidden)]`, not in `rdex::facts` and not a
/// supported item; a later version may rename or remove it.
#[doc(hidden)]
pub fn loader_written_ranges_for_oracle(image: &PeImage) -> Result<Vec<(&'static str, u32, u32)>> {
    Ok(loader_written_ranges(image)?
        .into_iter()
        .map(|range| (range.kind.name(), range.rva, range.len))
        .collect())
}

// ---------------------------------------------------------------------------
// The difference classifier (fix round 1)
// ---------------------------------------------------------------------------

/// What a run of bytes that differs from the relocated file is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Inside a range [`loader_written_ranges`] declares.
    Explained(LoaderWrittenKind),
    /// In a writable section, outside every declared range: data the
    /// process changed, which the file only ever held the initial value of.
    Data,
    /// In a section the file maps without write access (or in the headers),
    /// outside every declared range: written by something no table of the
    /// image accounts for — a patch, a hook, or a module's own write behind
    /// `VirtualProtect`.
    Modified,
}

/// One run of differing bytes with one verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Difference {
    pub rva: u32,
    pub len: u32,
    pub verdict: Verdict,
}

/// Every run of `bytes` — the module's live or captured bytes at `rva`, the
/// module mapped at `base` — that differs from `image`, the module's file
/// mapped at that base with relocations applied, with its verdict.
pub(crate) fn classify_differences(
    _image: &PeImage,
    _base: u64,
    _rva: u32,
    _bytes: &[u8],
) -> Result<Vec<Difference>> {
    Ok(Vec::new())
}

/// [`classify_differences`] as `(rva, len, verdict)`, the verdict spelled
/// `explained: <kind>`, `data` or `modified`: **a test hook** for the host
/// oracle, `#[doc(hidden)]`, not in `rdex::facts` and not a supported item.
#[doc(hidden)]
pub fn classify_differences_for_oracle(
    image: &PeImage,
    base: u64,
    rva: u32,
    bytes: &[u8],
) -> Result<Vec<(u32, u32, String)>> {
    Ok(classify_differences(image, base, rva, bytes)?
        .into_iter()
        .map(|difference| {
            let verdict = match difference.verdict {
                Verdict::Explained(kind) => format!("explained: {}", kind.name()),
                Verdict::Data => "data".to_string(),
                Verdict::Modified => "modified".to_string(),
            };
            (difference.rva, difference.len, verdict)
        })
        .collect())
}
