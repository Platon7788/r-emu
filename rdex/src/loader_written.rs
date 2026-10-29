//! The byte ranges of a mapped module that are written after the file is
//! mapped (task ARCH-AUDIT-2a0), derived from the image's own directories,
//! tables and section names alone — and the classifier of a module's
//! captured bytes against its file (fix round 1).
//!
//! A dump view may serve an uncaptured module byte from the module's file
//! mapped at its base (task 2a1) as an *inferred* byte, never a current one
//! (the controller's ruling, 2026-10-13). These are the ranges where the
//! file's byte is known not to be what the process holds, by structure:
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
//! | `MutableReadOnly` | a section named `.mrdata`, whole, to its page-rounded size |
//!
//! # `.mrdata`, by its name (fix round 1)
//!
//! `.mrdata` is the section Microsoft's own modules put **mutable read-only
//! data** in: values the module writes while it initialises — function
//! pointers it resolves, policy it reads — and then protects read-only, so a
//! stray write faults (`ntdll` keeps its loader state there and toggles
//! the protection itself; the others follow the convention with
//! `VirtualProtect`). The
//! name is the structure: no directory points into it, and what the
//! section's characteristics say is only its *initial* protection, which
//! the convention then changes. Measured 2026-10-13: `ntdll`'s is writable
//! in the file (`0xC0000040`) and protected later; `dbghelp`'s (x64 and
//! x86), `imagehlp`'s (x86) and the 64-bit `wow64.dll`'s are read-only in
//! the file (`0x40000040`) and written behind `VirtualProtect` — the
//! `dbghelp` x64 one holds 93 `kernel32` function pointers live over file
//! zeros, on a page `PAGE_READONLY` when read. Either way the file's byte is
//! the pre-initialisation value, so the kind is declared whatever the
//! characteristics.
//!
//! # The classifier
//!
//! [`classify_differences`] takes the module's captured bytes at an RVA and
//! the base they were captured at, and returns every run that differs from
//! the image relocated to that base: [`Verdict::Explained`] by a kind above,
//! [`Verdict::Data`] in a writable section, or [`Verdict::Modified`] —
//! read-only, explained by nothing in the image: a patch, a hook, or a
//! module's own write no convention names. That last verdict is patch and
//! hook detection; the oracle's `EXPECTED_MODIFIED` table lists the two the
//! host carries by itself (`SysWOW64\msvcrt.dll`'s `GuardCheckLongJumpTarget`
//! slot, `SysWOW64\user32.dll`'s forwarder export entries), and a patch the
//! oracle makes itself is its positive control.
//!
//! **Held to the host** by `tests/loaded_image_host_oracle.rs`: every module
//! of three live processes (x64, x64 with CFG, WoW64 x86) is compared with
//! its file mapped at its base, and each kind above is seen written there.
//!
//! A DVRT symbol other than 7, and a function-override entry other than
//! `X64_REL32`, are refused by name: what the user-mode loader writes for
//! them is not measured (no user-mode image on this host carries one).
//!
//! Crate-private; [`loader_written_ranges_for_oracle`] and
//! [`classify_differences_for_oracle`] are the oracle's test hooks.

use anyhow::{Result, anyhow, bail};

use crate::limits::MAX_LOADER_WRITTEN_RANGES;
use object::pe;

use crate::pe_exports::{PeExportTarget, read_pe_exports};
use crate::pe_image::PeImage;
use crate::pe_imports::{read_pe_delay_imports, read_pe_imports};

/// A load configuration field that holds the VA of a pointer-wide slot the
/// loader writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum LoadConfigSlot {
    /// `GuardCFCheckFunctionPointer` (`__guard_check_icall_fptr`).
    GuardCfCheckFunctionPointer,
    /// `GuardCFDispatchFunctionPointer` (`__guard_dispatch_icall_fptr`).
    GuardCfDispatchFunctionPointer,
    /// `GuardRFFailureRoutineFunctionPointer`.
    GuardRfFailureRoutineFunctionPointer,
    /// `GuardRFVerifyStackPointerFunctionPointer`.
    GuardRfVerifyStackPointerFunctionPointer,
    /// `GuardXFGCheckFunctionPointer`.
    GuardXfgCheckFunctionPointer,
    /// `GuardXFGDispatchFunctionPointer`.
    GuardXfgDispatchFunctionPointer,
    /// `GuardXFGTableDispatchFunctionPointer`.
    GuardXfgTableDispatchFunctionPointer,
    /// `CastGuardOsDeterminedFailureMode`.
    CastGuardOsDeterminedFailureMode,
    /// `GuardMemcpyFunctionPointer`.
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
    pub fn name(self) -> &'static str {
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
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum LoaderWrittenKind {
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
    /// A section named `.mrdata`: "mutable read-only data", which the
    /// module's own code writes after it initialises and then protects (see
    /// the module documentation). Declared whole, to its page-rounded size.
    MutableReadOnly,
}

impl LoaderWrittenKind {
    /// The kind's name in a report.
    pub fn name(self) -> &'static str {
        match self {
            LoaderWrittenKind::Iat => "IAT",
            LoaderWrittenKind::DelayIat => "delay IAT",
            LoaderWrittenKind::DelayModuleHandle => "delay module handle",
            LoaderWrittenKind::LoadConfig(slot) => slot.name(),
            LoaderWrittenKind::SecurityCookie => "SecurityCookie",
            LoaderWrittenKind::TlsIndex => "TLS index",
            LoaderWrittenKind::FunctionOverrideRel32 => "DVRT function override rel32",
            LoaderWrittenKind::Wow64Transition => "Wow64Transition export",
            LoaderWrittenKind::MutableReadOnly => "MutableReadOnly (.mrdata)",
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
/// The section name of mutable read-only data.
const MUTABLE_READ_ONLY_SECTION: &str = ".mrdata";
/// The page the host commits a section to.
const PAGE: u32 = 0x1000;
/// `IMAGE_SCN_MEM_WRITE`.
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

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
    loader_written_ranges_with(image, &crate::cancel::Checkpoint::never())
}

/// [`loader_written_ranges`] under `checkpoint`'s probe and held to
/// [`MAX_LOADER_WRITTEN_RANGES`]: a cancel is an error carrying
/// [`Cancelled`](crate::cancel::Cancelled) (`cancel::is_cancelled`).
pub(crate) fn loader_written_ranges_with(
    image: &PeImage,
    checkpoint: &crate::cancel::Checkpoint<'_>,
) -> Result<Vec<LoaderWritten>> {
    let mut out = Vec::new();
    walk_ranges::<false>(image, checkpoint, &mut |kind, rva, len| {
        out.push(LoaderWritten { kind, rva, len });
    })?;
    Ok(out)
}

/// What [`iat_intervals_with`] read: the intervals, a refused admission, or
/// a fill walk that visited a different number of slots than the count
/// walk. The last is a broken invariant (both walks read one immutable
/// image), never a defect of the file, so it is not an `Err`: the caller
/// names it as an invariant (C1e2 re-review P3-1).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum IatIntervals {
    /// The admitted intervals, one per IAT or delay-IAT slot.
    Read(Vec<(u32, u32)>),
    /// The admission refused the bytes; nothing was allocated.
    Refused,
    /// The fill walk's slots, then the count walk's.
    FillMismatch { filled: usize, counted: usize },
}

/// Validate without import/export records, count actual slots, then admit the
/// intervals and sorting scratch before allocating.
pub(crate) fn iat_intervals_with(
    image: &PeImage,
    checkpoint: &crate::cancel::Checkpoint<'_>,
    admit: impl FnOnce(u64) -> bool,
) -> Result<IatIntervals> {
    let is_iat = |kind| matches!(kind, LoaderWrittenKind::Iat | LoaderWrittenKind::DelayIat);
    let mut count = 0;
    walk_ranges::<true>(image, checkpoint, &mut |kind, _, _| {
        if is_iat(kind) {
            count += 1;
        }
    })?;
    // Counted from validated slots, never a file-declared count.
    if !admit(iat_bytes(count)) {
        return Ok(IatIntervals::Refused);
    }
    let mut out = interval_rows(count);
    // The fill walk is the count walk over the same image; were it ever to
    // visit more slots, they are not pushed past the admitted capacity, and
    // any difference is reported as the broken invariant it is.
    let mut filled = 0usize;
    walk_ranges::<true>(image, checkpoint, &mut |kind, rva, len| {
        if is_iat(kind) {
            filled += 1;
            if out.len() < count {
                out.push((rva, rva.saturating_add(len)));
            }
        }
    })?;
    if filled != count {
        return Ok(IatIntervals::FillMismatch {
            filled,
            counted: count,
        });
    }
    Ok(IatIntervals::Read(out))
}

/// The interval vector for `count` admitted rows (C1e2): its allocation and
/// the test's marker of it in one place, so a test that watches the marker
/// from inside the admission sees an allocation made before it.
fn interval_rows(count: usize) -> Vec<(u32, u32)> {
    #[cfg(test)]
    INTERVAL_ALLOCATIONS.with(|n| n.set(n.get() + 1));
    Vec::with_capacity(count)
}

pub(crate) fn iat_bytes(rows: usize) -> u64 {
    if rows == 0 {
        return 0;
    }
    // Two blocks with allocator slack overlap during the stable sort.
    2 * (rows as u64 * 8 + 4160)
}

#[cfg(test)]
thread_local! {
    static INTERVAL_ALLOCATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Visit validated ranges without constructing import/export records.
pub(crate) fn visit_ranges_with(
    image: &PeImage,
    checkpoint: &crate::cancel::Checkpoint<'_>,
    visit: &mut impl FnMut(LoaderWrittenKind, u32, u32),
) -> Result<()> {
    walk_ranges::<true>(image, checkpoint, visit)
}

fn walk_ranges<const COUNT: bool>(
    image: &PeImage,
    checkpoint: &crate::cancel::Checkpoint<'_>,
    visit: &mut impl FnMut(LoaderWrittenKind, u32, u32),
) -> Result<()> {
    let reader = Reader { image };
    let width: u32 = if image.is_64_bit() { 8 } else { 4 };
    let mut rows = 0;
    let mut stride = checkpoint.stride(4096);
    let mut push = |kind, rva, len| {
        if rows == MAX_LOADER_WRITTEN_RANGES {
            bail!(
                "the image declares more than MAX_LOADER_WRITTEN_RANGES ({MAX_LOADER_WRITTEN_RANGES}) ranges the loader writes"
            );
        }
        if stride.tick() {
            return Err(anyhow::Error::new(crate::cancel::Cancelled));
        }
        rows += 1;
        visit(kind, rva, len);
        Ok(())
    };
    if COUNT {
        for (delay, kind) in [
            (false, LoaderWrittenKind::Iat),
            (true, LoaderWrittenKind::DelayIat),
        ] {
            let mut error = None;
            crate::pe_imports::visit_import_slots(image, delay, &mut |rva| {
                if error.is_none() {
                    error = push(kind, rva, width).err();
                }
            })?;
            if let Some(error) = error {
                return Err(error);
            }
        }
    } else {
        for import in read_pe_imports(image)? {
            push(LoaderWrittenKind::Iat, import.iat_rva, width)?;
        }
        for import in read_pe_delay_imports(image)? {
            push(LoaderWrittenKind::DelayIat, import.iat_rva, width)?;
        }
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
                push(LoaderWrittenKind::DelayModuleHandle, handle, width)?;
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
            )?;
        }
        for slot in LoadConfigSlot::ALL {
            if let Some(va) = field(slot.offset(is_64), slot.name())?.filter(|&va| va != 0) {
                push(
                    LoaderWrittenKind::LoadConfig(slot),
                    reader.rva_of(va, width, slot.name())?,
                    width,
                )?;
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

    for section in image.sections() {
        if section.name == MUTABLE_READ_ONLY_SECTION {
            let declared = if section.virtual_size == 0 {
                section.raw_size
            } else {
                section.virtual_size
            };
            let len = declared
                .checked_next_multiple_of(PAGE)
                .unwrap_or(u32::MAX)
                .min(section.mapped_size);
            push(LoaderWrittenKind::MutableReadOnly, section.rva, len)?;
        }
    }

    if !image.is_64_bit() && COUNT {
        let mut error = None;
        crate::pe_exports::visit_wow64_exports(image, &mut |rva| {
            if error.is_none() {
                error = push(LoaderWrittenKind::Wow64Transition, rva, 4).err();
            }
        })?;
        if let Some(error) = error {
            return Err(error);
        }
    } else if !image.is_64_bit() {
        for export in read_pe_exports(image)? {
            if let PeExportTarget::Address { rva } = export.target
                && export.names().any(|name| name == "Wow64Transition")
            {
                push(LoaderWrittenKind::Wow64Transition, rva, 4)?;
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
        )?;
    }
    Ok(())
}

/// The `rel32` sites of the table's function overrides.
fn function_overrides(
    reader: &Reader<'_>,
    table: u64,
    push: &mut impl FnMut(LoaderWrittenKind, u32, u32) -> Result<()>,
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
                        if kind == 0 {
                            entry += 2;
                            continue;
                        }
                        // The file declares `page` (review 2a1 fix 1 m16):
                        // an RVA past u32 is refused, never wrapped.
                        let Some(site) = page.checked_add(offset) else {
                            bail!(
                                "a function-override block at RVA {block:#x} declares page {page:#x}, and its entry at offset {offset:#x} lies past the 32-bit RVA space"
                            );
                        };
                        match kind {
                            FUNCTION_OVERRIDE_X64_REL32 => {
                                push(LoaderWrittenKind::FunctionOverrideRel32, site, 4)?
                            }
                            other => bail!(
                                "a function-override entry of type {other} at RVA {site:#x}: only IMAGE_FUNCTION_OVERRIDE_X64_REL32 is measured"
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
    image: &PeImage,
    base: u64,
    rva: u32,
    bytes: &[u8],
) -> Result<Vec<Difference>> {
    // The file stands in for the bytes only at the base it was relocated
    // to: at any other, every relocation site would differ.
    if base != image.base() {
        bail!(
            "the bytes are of a module mapped at {base:#x} and the image is relocated to {:#x}",
            image.base()
        );
    }
    let start = rva as usize;
    let end = start
        .checked_add(bytes.len())
        .filter(|&end| end as u64 <= image.size_of_image())
        .ok_or_else(|| {
            anyhow!(
                "{:#x} bytes at RVA {rva:#x} run past the image's {:#x}",
                bytes.len(),
                image.size_of_image()
            )
        })?;
    let file = image
        .image()
        .get(start..end)
        .ok_or_else(|| anyhow!("the image does not hold RVA {start:#x}..{end:#x}"))?;

    // The declared ranges, sorted and made disjoint: where two overlap, the
    // one that starts first keeps the bytes they share.
    let mut declared = loader_written_ranges(image)?;
    declared.sort_by_key(|range| (range.rva, range.kind));
    let mut disjoint: Vec<(u32, u32, LoaderWrittenKind)> = Vec::new();
    for range in declared {
        let from = disjoint
            .last()
            .map_or(range.rva, |&(_, end, _)| range.rva.max(end));
        let to = range.rva.saturating_add(range.len);
        if from < to {
            disjoint.push((from, to, range.kind));
        }
    }
    let kind_at = |at: u32| -> Option<LoaderWrittenKind> {
        let after = disjoint.partition_point(|&(from, _, _)| from <= at);
        let &(_, to, kind) = disjoint.get(after.checked_sub(1)?)?;
        (at < to).then_some(kind)
    };
    let writable_at = |at: u32| {
        image
            .sections()
            .iter()
            .find(|section| section.rva <= at && at < section.end_rva())
            .is_some_and(|section| section.characteristics & IMAGE_SCN_MEM_WRITE != 0)
    };

    let mut out: Vec<Difference> = Vec::new();
    for (offset, (&live, &stored)) in bytes.iter().zip(file.iter()).enumerate() {
        if live == stored {
            continue;
        }
        let at = rva + offset as u32;
        let verdict = match kind_at(at) {
            Some(kind) => Verdict::Explained(kind),
            None if writable_at(at) => Verdict::Data,
            None => Verdict::Modified,
        };
        match out.last_mut() {
            Some(run) if run.verdict == verdict && run.rva + run.len == at => run.len += 1,
            _ => out.push(Difference {
                rva: at,
                len: 1,
                verdict,
            }),
        }
    }
    Ok(out)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsed_image::pe_fixture::{
        Fixture, IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_MEM_READ, Section,
    };

    /// Review 2a1 fix 1 m16: a function-override block whose
    /// `VirtualAddress` the file declares near `u32::MAX` is refused by
    /// name, not added past `u32` (a panic under overflow checks, a wrapped
    /// RVA without them).
    #[test]
    fn a_function_override_block_past_u32_is_refused_not_wrapped() {
        const TABLE: u32 = 0x2000;
        let mut block = Vec::new();
        block.extend_from_slice(&u32::MAX.to_le_bytes()); // VirtualAddress
        block.extend_from_slice(&12u32.to_le_bytes()); // SizeOfBlock
        block.extend_from_slice(&((FUNCTION_OVERRIDE_X64_REL32 << 12) | 1).to_le_bytes());
        block.extend_from_slice(&0u16.to_le_bytes());
        let mut record = Vec::new();
        record.extend_from_slice(&0x1000u32.to_le_bytes()); // OriginalRva
        record.extend_from_slice(&0u32.to_le_bytes()); // BDDOffset
        record.extend_from_slice(&0u32.to_le_bytes()); // RvaSize
        record.extend_from_slice(&(block.len() as u32).to_le_bytes()); // BaseRelocSize
        record.extend_from_slice(&block);
        let mut body = Vec::new();
        body.extend_from_slice(&(record.len() as u32).to_le_bytes()); // FuncOverrideSize
        body.extend_from_slice(&record);
        let mut entry = Vec::new();
        entry.extend_from_slice(&FUNCTION_OVERRIDE.to_le_bytes()); // Symbol
        entry.extend_from_slice(&(body.len() as u32).to_le_bytes()); // BaseRelocSize
        entry.extend_from_slice(&body);
        let mut table = Vec::new();
        table.extend_from_slice(&1u32.to_le_bytes()); // Version
        table.extend_from_slice(&(entry.len() as u32).to_le_bytes()); // Size
        table.extend_from_slice(&entry);
        let file = Fixture::x64()
            .section(Section::new(
                ".rdata",
                TABLE,
                IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
                table,
            ))
            .build();
        let image = PeImage::load(&file).expect("the fixture loads");
        let mut pushed = Vec::new();
        let result = function_overrides(
            &Reader { image: &image },
            u64::from(TABLE),
            &mut |kind, rva, len| {
                pushed.push((kind, rva, len));
                Ok(())
            },
        );
        let error = format!("{:#}", result.expect_err("an RVA past u32 is refused"));
        assert!(error.contains("0xffffffff"), "{error}");
        assert!(pushed.is_empty(), "{pushed:x?}");
    }
}

#[cfg(test)]
mod interval_tests {
    use super::*;
    use crate::parsed_image::pe_fixture::*;

    /// The tracked PEs that load, at least: the count on 2026-10-28.
    const IN_TREE_PES: usize = 104;
    /// The reader-edge fixtures that load and that do not, then the
    /// truncation cuts that load and that do not.
    const EDGE_LOADS: (usize, usize, usize, usize) = (66, 0, 96, 0);

    /// Compare the full and count-only walks over `image`: the number of
    /// `Wow64Transition` rows when both read it, None when both refuse.
    fn compare(image: &PeImage) -> Option<usize> {
        let full = loader_written_ranges(image);
        let mut compact = Vec::new();
        let counted = walk_ranges::<true>(
            image,
            &crate::cancel::Checkpoint::never(),
            &mut |kind, rva, len| {
                compact.push(LoaderWritten { kind, rva, len });
            },
        );
        match (full, counted) {
            (Ok(full), Ok(())) => {
                assert_eq!(full, compact);
                let expected: Vec<_> = full
                    .iter()
                    .filter(|r| {
                        matches!(r.kind, LoaderWrittenKind::Iat | LoaderWrittenKind::DelayIat)
                    })
                    .map(|r| (r.rva, r.rva.saturating_add(r.len)))
                    .collect();
                assert_eq!(
                    iat_intervals_with(image, &crate::cancel::Checkpoint::never(), |_| true)
                        .unwrap(),
                    IatIntervals::Read(expected)
                );
                Some(
                    full.iter()
                        .filter(|r| r.kind == LoaderWrittenKind::Wow64Transition)
                        .count(),
                )
            }
            (Err(_), Err(_)) => None,
            (full, counted) => panic!("different loader verdicts: {full:?}, {counted:?}"),
        }
    }

    #[test]
    fn count_only_equals_full_on_every_in_tree_pe() {
        use std::io::Read;
        // C1e2: the tracked files only, as git lists them, so a copy or a
        // scratch directory in the checkout is never read; a file that
        // cannot be opened or read (held by another process, say) is
        // counted and named, not a panic.
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("the workspace root");
        let listed = std::process::Command::new("git")
            .arg("-C")
            .arg(root)
            .args(["ls-files", "-z"])
            .output()
            .expect("git lists the tracked files");
        assert!(listed.status.success(), "git ls-files: {listed:?}");
        let mut count = 0;
        let mut unread = Vec::new();
        for name in listed.stdout.split(|&byte| byte == 0) {
            if name.is_empty() {
                continue;
            }
            let path = root.join(String::from_utf8_lossy(name).as_ref());
            let mut magic = [0; 2];
            let opened = std::fs::File::open(&path).and_then(|mut file| file.read(&mut magic));
            match opened {
                Ok(2) if magic == *b"MZ" => {}
                Ok(_) => continue,
                Err(error) => {
                    unread.push(format!("{}: {error}", path.display()));
                    continue;
                }
            }
            let bytes = match std::fs::read(&path) {
                Ok(bytes) => bytes,
                Err(error) => {
                    unread.push(format!("{}: {error}", path.display()));
                    continue;
                }
            };
            if let Ok((image, _)) = PeImage::load_lenient(&bytes) {
                compare(&image);
                count += 1;
            }
        }
        println!(
            "{count} tracked PEs: equal intervals and failure verdicts; {} unread: {unread:?}",
            unread.len()
        );
        assert!(count >= IN_TREE_PES, "only {count} tracked PEs compared");
    }

    #[test]
    fn count_only_equals_full_on_reader_edges() {
        // C1e2: what loads is compared and what does not is counted, each
        // count held to what these fixtures give, so a fixture that stops
        // loading cannot drop out unseen.
        let (mut fixtures, mut fixtures_unloaded) = (0, 0);
        let (mut cuts, mut cuts_unloaded) = (0, 0);
        let load = |file: &[u8], loaded: &mut usize, unloaded: &mut usize| {
            if let Ok((image, _)) = PeImage::load_lenient(file) {
                compare(&image);
                *loaded += 1;
            } else {
                *unloaded += 1;
            }
        };
        for wide in [false, true] {
            for f in leniency_fixtures(wide) {
                load(&f.file, &mut fixtures, &mut fixtures_unloaded);
            }
            for f in lenient_fixtures(wide) {
                load(&f.file, &mut fixtures, &mut fixtures_unloaded);
            }
            let width = if wide { 8 } else { 4 };
            for delay in [false, true] {
                let (mut data, iat) = if delay {
                    bulk_delay_import_section(RDATA_RVA, 1, 3, width)
                } else {
                    bulk_import_section(RDATA_RVA, 1, 3, width, |_, _| 0)
                };
                let lookup = RDATA_RVA + if delay { 64 } else { 40 };
                let hint = RDATA_RVA + data.len() as u32;
                data.extend([0, 0]);
                data.extend(std::iter::repeat_n(b'a', 4097));
                data.push(0);
                // Ordinal, exactly 4096 bytes, 4097 bytes, empty, bad thunk.
                for name in [
                    if wide { 1u64 << 63 | 1 } else { 0x8000_0001u64 },
                    hint as u64,
                    hint as u64 + 1,
                    hint as u64 + 4097,
                    TEXT_RVA as u64, // In-image address without a readable section.
                    u32::MAX as u64,
                ] {
                    let mut bytes = data.clone();
                    for slot in 0..3 {
                        let at = (lookup - RDATA_RVA + slot * width) as usize;
                        bytes[at..at + width as usize]
                            .copy_from_slice(&name.to_le_bytes()[..width as usize]);
                    }
                    let fixture = if wide { Fixture::x64() } else { Fixture::x86() };
                    let file = fixture
                        .section(Section::rdata(bytes))
                        .directory(
                            if delay {
                                DIRECTORY_DELAY_IMPORT
                            } else {
                                DIRECTORY_IMPORT
                            },
                            RDATA_RVA,
                            1,
                        )
                        .directory(DIRECTORY_IAT, iat, 4 * width)
                        .build();
                    compare(&PeImage::load(&file).unwrap());
                    // Cuts through descriptors, lookup tables, and names. Lenient
                    // mapping serves the missing tail as zero fill.
                    for keep in [0x410, 0x430, file.len() - 4096, file.len() - 2] {
                        load(&file[..keep], &mut cuts, &mut cuts_unloaded);
                    }
                }
            }
            // Names, aliases, duplicate rows, invalid indices, malformed UTF-8,
            // overlong strings and forwarder failures, including unused ones.
            // A PE32 image's export named `Wow64Transition` is one row per
            // address index however many names name it; the loader reads no
            // PE32+ export directory. Every forwarder but the valid one
            // refuses a PE32 read (`None`), though no name uses it, and so
            // does a name that is not UTF-8 or is too long.
            let wow64 = Some(usize::from(!wide));
            let refused = wide.then_some(0);
            for (name, rows) in [
                ("x.dll.Sym", wow64),
                ("Wow64Transition", refused),
                ("other", refused),
                ("x.dll.#65536", refused),
                ("x.dll.", refused),
                ("nodot", refused),
            ] {
                let file = aliased_exports(
                    wide,
                    &[Exported::Rva(TEXT_RVA), Exported::Forward(name)],
                    &[
                        (0, "first"),
                        (0, "Wow64Transition"),
                        (0, "Wow64Transition"),
                        (9, "unused"),
                    ],
                );
                assert_eq!(compare(&PeImage::load(&file).unwrap()), rows, "{name}");
            }
            for (bytes, rows) in [
                (vec![0xff, 0], refused),
                (vec![b'a'; 4098], refused),
                (b"Wow64Transition\0".to_vec(), wow64),
            ] {
                let (mut data, directory) = raw_export_section(RDATA_RVA, 1, &[TEXT_RVA], 2, "x");
                let pointer = RDATA_RVA + data.len() as u32;
                let names_at = u32::from_le_bytes(data[32..36].try_into().unwrap());
                write32(&mut data, (names_at - RDATA_RVA) as usize, pointer);
                data.extend(bytes);
                let fixture = if wide { Fixture::x64() } else { Fixture::x86() };
                let file = fixture
                    .section(Section::rdata(data))
                    .directory(DIRECTORY_EXPORT, directory.0, directory.1)
                    .build();
                assert_eq!(compare(&PeImage::load(&file).unwrap()), rows);
            }
        }
        println!(
            "fixtures {fixtures} loaded, {fixtures_unloaded} not; truncation cuts {cuts} loaded, {cuts_unloaded} not"
        );
        assert_eq!(
            (fixtures, fixtures_unloaded, cuts, cuts_unloaded),
            EDGE_LOADS,
            "fixtures loaded and not, truncation cuts loaded and not"
        );
    }

    #[test]
    fn interval_allocation_follows_admission() {
        let (data, _) = bulk_import_section(RDATA_RVA, 1, 1000, 4, |_, _| 0);
        let file = Fixture::x86()
            .section(Section::rdata(data))
            .directory(DIRECTORY_IMPORT, RDATA_RVA, 40)
            .build();
        let image = PeImage::load(&file).unwrap();
        let allocations = || INTERVAL_ALLOCATIONS.with(std::cell::Cell::get);
        let mut seen = 0;
        let before = allocations();
        // C1e2: the admission itself sees no allocation yet, refused or
        // accepted: the marker sits in the allocating helper.
        let refused = iat_intervals_with(&image, &crate::cancel::Checkpoint::never(), |bytes| {
            seen = bytes;
            assert_eq!(
                allocations(),
                before,
                "allocated before a refused admission"
            );
            false
        })
        .unwrap();
        assert_eq!(seen, iat_bytes(1000));
        assert_eq!(refused, IatIntervals::Refused);
        assert_eq!(allocations(), before);
        let admitted = iat_intervals_with(&image, &crate::cancel::Checkpoint::never(), |_| {
            assert_eq!(
                allocations(),
                before,
                "allocated before an accepted admission"
            );
            true
        })
        .unwrap();
        let IatIntervals::Read(admitted) = admitted else {
            panic!("an accepted admission read no intervals: {admitted:?}");
        };
        assert_eq!(admitted.len(), 1000);
        assert_eq!(admitted.capacity(), 1000, "made at the admitted count");
        assert_eq!(allocations(), before + 1);
    }
}
