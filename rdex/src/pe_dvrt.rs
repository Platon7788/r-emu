//! The Dynamic Value Relocation Table — the load configuration's list of
//! code sites the kernel rewrites at load time (retpoline import calls,
//! indirect-branch and switch-table thunks, PTE-base constants, function
//! overrides) — read from the **file** and decoded per symbol.
//!
//! # Why a reader (audit decision D9)
//!
//! Every Windows 10+ system image carries one: `kernel32.dll` and `ntdll.dll`
//! a `FUNCTION_OVERRIDE` entry, `ntoskrnl.exe` the retpoline trio and a
//! dozen absolute-symbol tables besides. A consumer that scans code for
//! pointers, or diffs an image against a dump, sees these sites change under
//! it and needs to know why; and a mitigation summary that says "retpoline"
//! or "DVRT" without being able to say *which sites* is a claim without a
//! number. This reader names the table, walks it whole or refuses by name,
//! and decodes the entry kinds whose format `winnt.h` publishes.
//!
//! # The layout (`winnt.h` 10.0.28000.0)
//!
//! The load config's `DynamicValueRelocTableSection` (1-based) and
//! `DynamicValueRelocTableOffset` name the table: it lies at that section's
//! `PointerToRawData + Offset` in the file (`VirtualAddress + Offset` once
//! mapped). The older `DynamicValueRelocTable` VA field is zero in every
//! image measured and is reported, not followed.
//!
//! ```text
//!   IMAGE_DYNAMIC_RELOCATION_TABLE { DWORD Version; DWORD Size; }   // Size counts what follows
//!   repeated while Size remains, version 1:
//!     IMAGE_DYNAMIC_RELOCATION64 { ULONGLONG Symbol; DWORD BaseRelocSize; }   // 12 bytes, packed
//!     IMAGE_DYNAMIC_RELOCATION32 { DWORD     Symbol; DWORD BaseRelocSize; }   //  8 bytes, PE32
//!     BaseRelocSize bytes of IMAGE_BASE_RELOCATION blocks:
//!       { DWORD VirtualAddress /* page RVA */; DWORD SizeOfBlock; } then entries:
//!         Symbol 3  GUARD_IMPORT_CONTROL_TRANSFER   DWORD PageRelativeOffset:12, IndirectCall:1, IATIndex:19
//!         Symbol 4  GUARD_INDIR_CONTROL_TRANSFER    WORD  PageRelativeOffset:12, IndirectCall:1, RexWPrefix:1, CfgCheck:1, Reserved:1
//!         Symbol 5  GUARD_SWITCHTABLE_BRANCH        WORD  PageRelativeOffset:12, RegisterNumber:4
//!         other     an absolute VA the sites hold   WORD  PageRelativeOffset:12, Type:4
//!     Symbols 1, 2 (RF prologue/epilogue), 6 (ARM64X), 7 (FUNCTION_OVERRIDE), 8
//!     (ARM64 kernel import call): BaseRelocSize bytes with their own headers — carried
//!     undecoded, delimited by the size, named by kind.
//! ```
//!
//! A two-byte entry list is padded to a `DWORD` with a zero word, exactly
//! as `.reloc` pads with `IMAGE_REL_BASED_ABSOLUTE`; trailing zero words
//! of a block are padding and are not fixups. Measured on `ntoskrnl.exe`
//! (2026-09-19): 20 of 122 `INDIR_CONTROL_TRANSFER` words are zero, every
//! one the last word of its block, and `dumpbin /loadconfig` lists 102.
//!
//! Version 2 tables (`IMAGE_DYNAMIC_RELOCATION64_V2`, a variable-length
//! header with `SymbolGroup` and `Flags`) have not been seen in a shipped
//! image on this host and are refused by name rather than guessed at.
//!
//! # What this host's images carry (measured 2026-09-19)
//!
//! `kernel32.dll` and `ntdll.dll` — and, by that measurement, the user-mode
//! DLLs a consumer opens — carry exactly one relocation each, symbol 7
//! `FUNCTION_OVERRIDE`, which this reader names and delimits but does not
//! decode; the decoded kinds live in `ntoskrnl.exe`, which is therefore the
//! oracle's image for them. Decoding function overrides (`winnt.h`
//! publishes `IMAGE_FUNCTION_OVERRIDE_HEADER`, `…_DYNAMIC_RELOCATION` and
//! `IMAGE_BDD_INFO`, and `dumpbin` lists them) is the named follow-up in
//! `docs/VECTRE-REQUESTS-STATUS.md`.
//!
//! # The oracle
//!
//! `tests/pe_provenance_host_oracle.rs` compares every decoded fixup —
//! symbol, page, RVA, and the flags — with `dumpbin /loadconfig`'s listing
//! on `kernel32.dll` and `ntoskrnl.exe`, and `tests/pe_provenance_test.rs`
//! carries a second statement of the layout over a fixture.

use anyhow::Result;

use crate::limits::MAX_DYNAMIC_RELOCATION_TABLE_SIZE;
use crate::pe_file::{FileView, LoadConfigBytes};
use crate::pe_load_config::{LAYOUT_32, LAYOUT_64};
use crate::pe_provenance::PeProvenanceError;

/// Every refusal here is a [`PeProvenanceError`] (fix round 1, M1).
type Typed<T> = std::result::Result<T, PeProvenanceError>;

/// `IMAGE_DYNAMIC_RELOCATION_GUARD_RF_PROLOGUE`.
pub const IMAGE_DYNAMIC_RELOCATION_GUARD_RF_PROLOGUE: u64 = 1;
/// `IMAGE_DYNAMIC_RELOCATION_GUARD_RF_EPILOGUE`.
pub const IMAGE_DYNAMIC_RELOCATION_GUARD_RF_EPILOGUE: u64 = 2;
/// `IMAGE_DYNAMIC_RELOCATION_GUARD_IMPORT_CONTROL_TRANSFER`.
pub const IMAGE_DYNAMIC_RELOCATION_GUARD_IMPORT_CONTROL_TRANSFER: u64 = 3;
/// `IMAGE_DYNAMIC_RELOCATION_GUARD_INDIR_CONTROL_TRANSFER`.
pub const IMAGE_DYNAMIC_RELOCATION_GUARD_INDIR_CONTROL_TRANSFER: u64 = 4;
/// `IMAGE_DYNAMIC_RELOCATION_GUARD_SWITCHTABLE_BRANCH`.
pub const IMAGE_DYNAMIC_RELOCATION_GUARD_SWITCHTABLE_BRANCH: u64 = 5;
/// `IMAGE_DYNAMIC_RELOCATION_ARM64X`.
pub const IMAGE_DYNAMIC_RELOCATION_ARM64X: u64 = 6;
/// `IMAGE_DYNAMIC_RELOCATION_FUNCTION_OVERRIDE`.
pub const IMAGE_DYNAMIC_RELOCATION_FUNCTION_OVERRIDE: u64 = 7;
/// `IMAGE_DYNAMIC_RELOCATION_ARM64_KERNEL_IMPORT_CALL_TRANSFER`.
pub const IMAGE_DYNAMIC_RELOCATION_ARM64_KERNEL_IMPORT_CALL_TRANSFER: u64 = 8;

/// What a dynamic relocation's `Symbol` names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DvrtKind {
    /// Symbol 1: Return Flow Guard prologues (undecoded).
    GuardRfPrologue,
    /// Symbol 2: Return Flow Guard epilogues (undecoded).
    GuardRfEpilogue,
    /// Symbol 3: retpoline'd import calls and branches.
    GuardImportControlTransfer,
    /// Symbol 4: retpoline'd indirect calls and branches through a register.
    GuardIndirControlTransfer,
    /// Symbol 5: retpoline'd switch-table branches.
    GuardSwitchtableBranch,
    /// Symbol 6: ARM64X (undecoded).
    Arm64X,
    /// Symbol 7: function overrides (undecoded).
    FunctionOverride,
    /// Symbol 8: ARM64 kernel import call transfers (undecoded).
    Arm64KernelImportCallTransfer,
    /// Any other symbol: an absolute value the fixup sites hold, to be
    /// replaced with what the kernel decides at boot (the PTE base and its
    /// derivatives, in `ntoskrnl.exe`).
    Absolute,
}

impl DvrtKind {
    /// The kind of `symbol`.
    pub fn of_symbol(symbol: u64) -> DvrtKind {
        match symbol {
            IMAGE_DYNAMIC_RELOCATION_GUARD_RF_PROLOGUE => DvrtKind::GuardRfPrologue,
            IMAGE_DYNAMIC_RELOCATION_GUARD_RF_EPILOGUE => DvrtKind::GuardRfEpilogue,
            IMAGE_DYNAMIC_RELOCATION_GUARD_IMPORT_CONTROL_TRANSFER => {
                DvrtKind::GuardImportControlTransfer
            }
            IMAGE_DYNAMIC_RELOCATION_GUARD_INDIR_CONTROL_TRANSFER => {
                DvrtKind::GuardIndirControlTransfer
            }
            IMAGE_DYNAMIC_RELOCATION_GUARD_SWITCHTABLE_BRANCH => DvrtKind::GuardSwitchtableBranch,
            IMAGE_DYNAMIC_RELOCATION_ARM64X => DvrtKind::Arm64X,
            IMAGE_DYNAMIC_RELOCATION_FUNCTION_OVERRIDE => DvrtKind::FunctionOverride,
            IMAGE_DYNAMIC_RELOCATION_ARM64_KERNEL_IMPORT_CALL_TRANSFER => {
                DvrtKind::Arm64KernelImportCallTransfer
            }
            _ => DvrtKind::Absolute,
        }
    }

    /// The width of one entry in a page block, or `None` for a kind whose
    /// payload is carried undecoded.
    fn entry_width(self) -> Option<usize> {
        match self {
            DvrtKind::GuardImportControlTransfer => Some(4),
            DvrtKind::GuardIndirControlTransfer
            | DvrtKind::GuardSwitchtableBranch
            | DvrtKind::Absolute => Some(2),
            _ => None,
        }
    }
}

/// One fixup site.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DvrtFixup {
    /// `IMAGE_IMPORT_CONTROL_TRANSFER_DYNAMIC_RELOCATION`.
    ImportControlTransfer {
        /// Page RVA + `PageRelativeOffset`: the call or branch instruction.
        rva: u32,
        /// `IndirectCall`: a `call` (true) or a `jmp` (false).
        indirect_call: bool,
        /// `IATIndex`: which IAT slot the site goes through; `0x7FFFF`
        /// means none.
        iat_index: u32,
    },
    /// `IMAGE_INDIR_CONTROL_TRANSFER_DYNAMIC_RELOCATION`.
    IndirControlTransfer {
        /// The instruction's RVA.
        rva: u32,
        /// `IndirectCall`.
        indirect_call: bool,
        /// `RexWPrefix`.
        rex_w_prefix: bool,
        /// `CfgCheck`: the site is preceded by a CFG check.
        cfg_check: bool,
    },
    /// `IMAGE_SWITCHTABLE_BRANCH_DYNAMIC_RELOCATION`.
    SwitchtableBranch {
        /// The instruction's RVA.
        rva: u32,
        /// `RegisterNumber`: the register the branch goes through.
        register: u8,
    },
    /// A site holding an absolute symbol's value: the word's high nibble
    /// is carried as `kind`, as `dumpbin` prints it (`type N`).
    Absolute {
        /// The site's RVA.
        rva: u32,
        /// The entry's high 4 bits.
        kind: u8,
    },
}

impl DvrtFixup {
    /// The site's RVA, whichever kind.
    pub fn rva(&self) -> u32 {
        match *self {
            DvrtFixup::ImportControlTransfer { rva, .. }
            | DvrtFixup::IndirControlTransfer { rva, .. }
            | DvrtFixup::SwitchtableBranch { rva, .. }
            | DvrtFixup::Absolute { rva, .. } => rva,
        }
    }
}

/// One `IMAGE_BASE_RELOCATION` block of a decoded relocation.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct DvrtPage {
    /// The block's `VirtualAddress`: the page the fixups are relative to.
    pub page_rva: u32,
    /// The fixups, padding excluded, in file order.
    pub fixups: Vec<DvrtFixup>,
}

/// One `IMAGE_DYNAMIC_RELOCATION` of the table.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct DynamicRelocation {
    /// `Symbol`, as the file stores it.
    pub symbol: u64,
    /// What the symbol names.
    pub kind: DvrtKind,
    /// The page blocks, for a decoded kind; empty for an undecoded one.
    pub pages: Vec<DvrtPage>,
    /// The `BaseRelocSize` bytes as they are, for a kind this reader does
    /// not decode; `None` for a decoded one.
    pub undecoded: Option<Vec<u8>>,
}

impl DynamicRelocation {
    /// Every fixup of every page, in file order.
    pub fn fixups(&self) -> impl Iterator<Item = &DvrtFixup> {
        self.pages.iter().flat_map(|page| page.fixups.iter())
    }
}

/// The whole table.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct DynamicRelocationTable {
    /// `Version` (1).
    pub version: u32,
    /// `Size`: the bytes after the 8-byte header.
    pub size: u32,
    /// The file offset of the table's header.
    pub file_offset: u64,
    /// The relocations in file order.
    pub relocations: Vec<DynamicRelocation>,
}

/// The dynamic value relocation table of `file`, or `None` when its load
/// config declares none (no load config, a structure too short to name
/// one, or a zero `DynamicValueRelocTableSection`).
///
/// A table that is declared and cannot be walked whole is an error naming
/// the byte: a section index past the table, an offset past the section's
/// raw data, a `Size` above [`MAX_DYNAMIC_RELOCATION_TABLE_SIZE`] or past
/// the section, a version other than 1, a relocation whose `BaseRelocSize`
/// runs past the table, a block whose `SizeOfBlock` is below its 8-byte
/// header or past its relocation or not a whole number of entries. No
/// prefix is returned.
pub fn read_dynamic_relocation_table(file: &[u8]) -> Result<Option<DynamicRelocationTable>> {
    read_dynamic_relocation_table_typed(file).map_err(anyhow::Error::from)
}

/// [`read_dynamic_relocation_table`] with its refusal typed (fix round 1,
/// M1).
pub fn read_dynamic_relocation_table_typed(file: &[u8]) -> Typed<Option<DynamicRelocationTable>> {
    let view = FileView::parse(file)?;
    let Some(config) = LoadConfigBytes::read(&view)? else {
        return Ok(None);
    };
    let layout = if view.is_64_bit {
        &LAYOUT_64
    } else {
        &LAYOUT_32
    };
    let (Some(offset), Some(section_index)) = (
        config.field(layout.dynamic_value_reloc_table_offset),
        config.field(layout.dynamic_value_reloc_table_section),
    ) else {
        return Ok(None);
    };
    if section_index == 0 {
        return Ok(None);
    }
    let Some(section) = (section_index as usize)
        .checked_sub(1)
        .and_then(|index| view.sections.get(index))
    else {
        return Err(PeProvenanceError::DvrtSectionOutOfRange {
            section: section_index,
            sections: view.sections.len(),
        });
    };
    let section_end = u64::from(section.raw_offset) + u64::from(section.raw_size);
    let table_offset = u64::from(section.raw_offset) + offset;
    if offset + 8 > u64::from(section.raw_size) {
        return Err(PeProvenanceError::DvrtNoRoomForHeader {
            offset,
            section: section_index,
            raw_size: section.raw_size,
        });
    }
    let header = file_bytes(file, table_offset, 8, "the table header")?;
    let version = u32_at(header, 0);
    let size = u32_at(header, 4);
    if version != 1 {
        return Err(PeProvenanceError::DvrtUnsupportedVersion { version });
    }
    if size > MAX_DYNAMIC_RELOCATION_TABLE_SIZE {
        return Err(PeProvenanceError::DvrtAboveCeiling {
            size,
            cap: MAX_DYNAMIC_RELOCATION_TABLE_SIZE,
        });
    }
    let body_offset = table_offset + 8;
    let body_end = body_offset + u64::from(size);
    if body_end > section_end {
        return Err(PeProvenanceError::DvrtPastSection {
            table_offset,
            size,
            body_end,
            section: section_index,
            section_end,
        });
    }
    let body = file_bytes(file, body_offset, size as usize, "the table body")?;

    let header_size = if view.is_64_bit { 12 } else { 8 };
    let mut relocations = Vec::new();
    let mut cursor = 0usize;
    while cursor < body.len() {
        let Some(head) = body.get(cursor..cursor + header_size) else {
            return Err(PeProvenanceError::DvrtRelocationHeaderTruncated {
                index: relocations.len(),
                offset: cursor,
                remaining: body.len() - cursor,
                header_size,
            });
        };
        let (symbol, base_reloc_size) = if view.is_64_bit {
            (u64_at(head, 0), u32_at(head, 8))
        } else {
            (u64::from(u32_at(head, 0)), u32_at(head, 4))
        };
        let payload_start = cursor + header_size;
        let Some(payload) = payload_start
            .checked_add(base_reloc_size as usize)
            .and_then(|end| body.get(payload_start..end))
        else {
            return Err(PeProvenanceError::DvrtRelocationPastTable {
                index: relocations.len(),
                symbol,
                offset: cursor,
                base_reloc_size,
                size,
            });
        };
        let kind = DvrtKind::of_symbol(symbol);
        let relocation = match kind.entry_width() {
            None => DynamicRelocation {
                symbol,
                kind,
                pages: Vec::new(),
                undecoded: Some(payload.to_vec()),
            },
            Some(width) => DynamicRelocation {
                symbol,
                kind,
                pages: decode_pages(payload, kind, width, symbol, relocations.len())?,
                undecoded: None,
            },
        };
        relocations.push(relocation);
        cursor = payload_start + base_reloc_size as usize;
    }

    Ok(Some(DynamicRelocationTable {
        version,
        size,
        file_offset: table_offset,
        relocations,
    }))
}

/// The `IMAGE_BASE_RELOCATION` blocks of one relocation's payload.
fn decode_pages(
    payload: &[u8],
    kind: DvrtKind,
    width: usize,
    symbol: u64,
    index: usize,
) -> Typed<Vec<DvrtPage>> {
    let mut pages = Vec::new();
    let mut cursor = 0usize;
    while cursor < payload.len() {
        let Some(head) = payload.get(cursor..cursor + 8) else {
            return Err(PeProvenanceError::DvrtBlockHeaderTruncated {
                index,
                symbol,
                offset: cursor,
                remaining: payload.len() - cursor,
            });
        };
        let page_rva = u32_at(head, 0);
        let size_of_block = u32_at(head, 4) as usize;
        if size_of_block < 8 {
            return Err(PeProvenanceError::DvrtBlockTooSmall {
                index,
                symbol,
                offset: cursor,
                page_rva,
                size_of_block,
            });
        }
        let Some(entries) = cursor
            .checked_add(size_of_block)
            .and_then(|end| payload.get(cursor + 8..end))
        else {
            return Err(PeProvenanceError::DvrtBlockPastRelocation {
                index,
                symbol,
                offset: cursor,
                page_rva,
                size_of_block,
                payload_len: payload.len(),
            });
        };
        if entries.len() % width != 0 {
            return Err(PeProvenanceError::DvrtBlockNotWholeEntries {
                index,
                symbol,
                page_rva,
                entry_bytes: entries.len(),
                width,
            });
        }
        let mut fixups = Vec::with_capacity(entries.len() / width);
        for entry in entries.chunks_exact(width) {
            let word = if width == 4 {
                u32_at(entry, 0)
            } else {
                u32::from(u16::from_le_bytes([entry[0], entry[1]]))
            };
            let rva = page_rva.wrapping_add(word & 0xFFF);
            fixups.push(match kind {
                DvrtKind::GuardImportControlTransfer => DvrtFixup::ImportControlTransfer {
                    rva,
                    indirect_call: word & (1 << 12) != 0,
                    iat_index: word >> 13,
                },
                DvrtKind::GuardIndirControlTransfer => DvrtFixup::IndirControlTransfer {
                    rva,
                    indirect_call: word & (1 << 12) != 0,
                    rex_w_prefix: word & (1 << 13) != 0,
                    cfg_check: word & (1 << 14) != 0,
                },
                DvrtKind::GuardSwitchtableBranch => DvrtFixup::SwitchtableBranch {
                    rva,
                    register: (word >> 12) as u8,
                },
                _ => DvrtFixup::Absolute {
                    rva,
                    kind: (word >> 12) as u8,
                },
            });
        }
        // Trailing zero words are the block's alignment padding.
        while width == 2
            && fixups
                .last()
                .is_some_and(|fixup| is_zero_word(fixup, page_rva))
        {
            fixups.pop();
        }
        pages.push(DvrtPage { page_rva, fixups });
        cursor += size_of_block;
    }
    Ok(pages)
}

/// Whether a decoded two-byte fixup came from a zero word.
fn is_zero_word(fixup: &DvrtFixup, page_rva: u32) -> bool {
    match *fixup {
        DvrtFixup::IndirControlTransfer {
            rva,
            indirect_call,
            rex_w_prefix,
            cfg_check,
        } => rva == page_rva && !indirect_call && !rex_w_prefix && !cfg_check,
        DvrtFixup::SwitchtableBranch { rva, register } => rva == page_rva && register == 0,
        DvrtFixup::Absolute { rva, kind } => rva == page_rva && kind == 0,
        DvrtFixup::ImportControlTransfer { .. } => false,
    }
}

fn file_bytes<'a>(file: &'a [u8], offset: u64, len: usize, what: &'static str) -> Typed<&'a [u8]> {
    let start = usize::try_from(offset).ok();
    let Some(bytes) = start
        .and_then(|start| start.checked_add(len).map(|end| (start, end)))
        .and_then(|(start, end)| file.get(start..end))
    else {
        return Err(PeProvenanceError::DvrtPastFile {
            what,
            offset,
            len,
            file_len: file.len() as u64,
        });
    };
    Ok(bytes)
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().expect("four bytes"))
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().expect("eight bytes"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_symbol_table_is_winnt_h_s() {
        assert_eq!(DvrtKind::of_symbol(1), DvrtKind::GuardRfPrologue);
        assert_eq!(DvrtKind::of_symbol(2), DvrtKind::GuardRfEpilogue);
        assert_eq!(DvrtKind::of_symbol(3), DvrtKind::GuardImportControlTransfer);
        assert_eq!(DvrtKind::of_symbol(4), DvrtKind::GuardIndirControlTransfer);
        assert_eq!(DvrtKind::of_symbol(5), DvrtKind::GuardSwitchtableBranch);
        assert_eq!(DvrtKind::of_symbol(6), DvrtKind::Arm64X);
        assert_eq!(DvrtKind::of_symbol(7), DvrtKind::FunctionOverride);
        assert_eq!(
            DvrtKind::of_symbol(8),
            DvrtKind::Arm64KernelImportCallTransfer
        );
        assert_eq!(DvrtKind::of_symbol(0), DvrtKind::Absolute);
        assert_eq!(
            DvrtKind::of_symbol(0xFFFF_DE00_0000_0000),
            DvrtKind::Absolute
        );
    }

    #[test]
    #[cfg(windows)]
    fn kernel32_carries_a_function_override_table() {
        let file =
            std::fs::read(r"C:\Windows\System32\kernel32.dll").expect("kernel32.dll readable");
        let table = read_dynamic_relocation_table(&file)
            .expect("reads")
            .expect("kernel32.dll declares a DVRT");
        assert_eq!(table.version, 1);
        assert!(
            table
                .relocations
                .iter()
                .any(|r| r.kind == DvrtKind::FunctionOverride),
            "{table:?}"
        );
    }
}
