//! The named-leniency catalogue: every place `rdex` accepts what `object`
//! or the PE/COFF specification refuses, because the **Windows loader**
//! accepts it — hardening wave 5, task 8.
//!
//! # The principle
//!
//! For every PE structure `rdex` reads, the rule is the loader's (`ntdll`:
//! `LdrRelocateImageWithBias`, `LdrProcessRelocationBlockLongLong`,
//! `LdrpGetProcedureAddress`, `LdrpNameToOrdinal`,
//! `RtlImageDirectoryEntryToData`), measured on the host by
//! `rdex/tests/loader_parity_oracle.rs` — not `object`'s and not the
//! specification's. Where the loader is more lenient than `object`, `rdex`
//! reads the structure itself and **names** the leniency with one of the
//! variants below, so an accepted oddity is never silent. Where the loader
//! is stricter, `rdex` refuses by name as it always has.
//!
//! # The codes
//!
//! One code per variant, **never renumbered** and never reused — wave 6
//! task 1 folds this enum into a `Diagnostics` type and the codes are what
//! survives that fold. A new leniency takes the next number.
//!
//! | code | variant | the loader's rule |
//! |---|---|---|
//! | `PE1001` | [`LoadNote::UnalignedRelocationBlock`] | `count = (SizeOfBlock - 8) / 2`; no alignment is required (`object` requires `SizeOfBlock & 3 == 0`) |
//! | `PE1002` | [`LoadNote::RelocationBlockSizeZeroEndsTheTable`] | **reserved, never emitted** — the brief expected a zero `SizeOfBlock` to end the walk; the host refuses the image (see below), and so does `rdex`, by name |
//! | `PE1003` | [`LoadNote::RelocationsNotWalked`] | at the preferred base the loader never reads the relocation table, and neither does `PeImage` — so a malformed table is found on the first rebase, as on Windows |
//! | `PE1004` | [`LoadNote::ExportTableOutsideDirectory`] | the address, name and ordinal tables are read by RVA from anywhere in the image (`object` reads them from the directory's slice) |
//! | `PE1005` | [`LoadNote::ExportNameRvaZero`] | `IMAGE_EXPORT_DIRECTORY.Name == 0` is a DLL with no name, not a refusal |
//! | `PE1006` | [`LoadNote::ExportEntryOutsideImage`] | an address-table entry at or past `SizeOfImage` is listed with its ordinal and noted; the directory is not refused for it |
//! | `PE1007` | [`LoadNote::ExportNameOutsideImage`] | a name pointer at or past `SizeOfImage` loses the name; the slot keeps its ordinal |
//! | `PE1008` | [`LoadNote::ExportNamesNotSorted`] | `LdrpNameToOrdinal` binary-searches the name table, so `GetProcAddress` by name may miss on an unsorted one; the list is read in table order regardless |
//! | `PE1009` | [`LoadNote::HighAdjRelocation`] | `IMAGE_REL_BASED_HIGHADJ` is applied, consuming the next entry as its addend, as `ntdll` does |
//! | `PE1010` | [`LoadNote::ExportNameIndexPastTable`] | an ordinal-table index at or past `NumberOfFunctions` drops that name (`LdrpGetProcedureAddress` answers `STATUS_PROCEDURE_NOT_FOUND` for it) |
//! | `PE1011` | [`LoadNote::SectionRawDataRoundedToSector`] | a section's `SizeOfRawData` that is not a multiple of the 512-byte sector is mapped to the end of its last sector, as the memory manager maps it (`bb.dll`, measured) |
//! | `PE1012` | [`LoadNote::ExportAddressTableAtRvaZero`] | `AddressOfFunctions == 0` with `NumberOfFunctions > 0`: the loader reads the address table at RVA 0 — the DOS header — and `GetProcAddress` by ordinal answers what it finds there (measured, `functions_rva_zero`) |
//! | `PE1013` | [`LoadNote::ExportNameUnterminated`] | a name string that reaches `SizeOfImage` without a NUL loses the name; the slot keeps its ordinal (the host faults comparing it, as for `PE1007`) |
//! | `PE1015` | [`LoadNote::RelocationEntriesInZeroFill`] | a relocation block's entries run on into the image's zero fill: those entries are `(ABSOLUTE, 0)`, the loader's no-op, and are counted rather than listed (task FUZZ-F1 round 1) |
//! | `PE1014` | [`LoadNote::ExportNamesInZeroFill`] | the name pointer and ordinal tables end in the image's zero fill: the first name whose two slots lie there is read as the loader reads it (pointer 0, ordinal index 0), and the rest — the same name for the same slot, again and again — are counted, not read (task FUZZ-F1 round 1) |
//! | `PE1016` | [`LoadNote::ExportNamesRepeated`] | a run of names, not at the tables' end, each repeating the name pointer and ordinal index before it — both slots in the image's zero fill (pointer 0, ordinal index 0), or the same bytes again: the run's first name is read as the loader reads it and the rest are counted, not read — PE1014's rule for every run (task R25.4) |
//!
//! `PE1010`..`PE1013` are not in the brief's enum. The brief's rule text
//! for the export core ("an ordinal-table index >= NumberOfFunctions drops
//! that name with a note") needed a code, the corpus oracle found `PE1011`
//! on its first run over a real directory, and the review of the first cut
//! (fix round 1, L3 and L4) named two more unnamed leniencies; all four are
//! additive.
//!
//! `PE1002` is **reserved and never emitted**: the brief expected a zero
//! `SizeOfBlock` to end the loader's walk, and the host said otherwise
//! (2026-09-18, `size_zero_terminator` / `size_zero_then_zeros` fixtures:
//! `ERROR_BAD_EXE_FORMAT` from the x64 loader, `ERROR_NOACCESS` from the
//! x86 one — `ntdll` subtracts the 8-byte header from the size and walks
//! the underflow). `rdex` refuses such a block by name, and the code stays
//! in the catalogue so it is never reused for something else.
//!
//! # The one note that is not a leniency
//!
//! [`LoadNote::RelocationSitesCapped`] carries `PE0134`, a `PE0xxx` code:
//! the relocation walk's own ceiling, which the loader does not have. It is
//! a `LoadNote` because the walk returns its findings as a list of these
//! (task R26.1: the public walk used to drop the cut), and it keeps the code
//! a lenient `PeImage` load has recorded for the same cut since task
//! FUZZ-F1, so the cut has one code wherever it is read. It is not in
//! [`LoadNote::CODES`] and not in `PeImage::load_notes`, and its
//! [`Refusal`](crate::diagnostics::Refusal) is `Degraded`, not a `Note`.

use core::fmt;

/// `PE0134`. The relocation walk's own ceiling (task FUZZ-F1): not a
/// Windows-loader leniency; since task R26.1 the relocation walk returns it as
/// [`LoadNote::RelocationSitesCapped`](crate::pe_load_note::LoadNote::RelocationSitesCapped), the one `LoadNote` outside the leniency catalogue.
pub const RELOCATION_SITES_CAPPED: &str = "PE0134";

/// Which of the export directory's three tables a note is about.
///
/// Exhaustive on purpose (task FACADE3): `IMAGE_EXPORT_DIRECTORY` has
/// exactly these three arrays, so a `match` over them is complete by the
/// format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportTable {
    /// `AddressOfFunctions`.
    Functions,
    /// `AddressOfNames`.
    Names,
    /// `AddressOfNameOrdinals`.
    NameOrdinals,
}

impl ExportTable {
    /// The table's name as `IMAGE_EXPORT_DIRECTORY` spells its field.
    pub fn field(self) -> &'static str {
        match self {
            ExportTable::Functions => "AddressOfFunctions",
            ExportTable::Names => "AddressOfNames",
            ExportTable::NameOrdinals => "AddressOfNameOrdinals",
        }
    }
}

/// One place `rdex` accepted what `object` (or the specification) refuses,
/// by the Windows loader's rule. See the module doc for the catalogue.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadNote {
    /// `PE1001`: a relocation block whose `SizeOfBlock` is not a multiple of
    /// four. `ntdll` computes `(SizeOfBlock - 8) / 2` entries and requires
    /// nothing else; `Engine.dll` ships blocks of `0xa` and `0x12` bytes.
    UnalignedRelocationBlock {
        /// The block's `VirtualAddress`.
        page_rva: u32,
        /// The block's `SizeOfBlock`.
        size_of_block: u32,
    },
    /// `PE1002`: a block with `SizeOfBlock == 0` ended the walk before the
    /// directory's declared size was used up.
    RelocationBlockSizeZeroEndsTheTable {
        /// Offset of the zero-sized block from the start of the directory.
        at_offset: u32,
        /// The directory's declared size.
        declared_size: u32,
    },
    /// `PE1003`: the image was mapped at its preferred base, so the
    /// relocation table was not read at all.
    RelocationsNotWalked {
        /// Why.
        reason: &'static str,
    },
    /// `PE1004`: one of the export tables lies outside the export
    /// directory's declared extent and was read by RVA.
    ExportTableOutsideDirectory {
        /// Which table.
        table: ExportTable,
        /// Its RVA.
        rva: u32,
        /// The directory as `(rva, size)`.
        directory: (u32, u32),
    },
    /// `PE1005`: `IMAGE_EXPORT_DIRECTORY.Name` is zero.
    ExportNameRvaZero,
    /// `PE1006`: an address-table entry lies at or past `SizeOfImage`. It
    /// is listed as `Address { rva }` under its ordinal, and this note
    /// says so; the directory is not refused for it.
    ExportEntryOutsideImage {
        /// The entry's ordinal.
        ordinal: u16,
        /// The entry's RVA.
        rva: u32,
    },
    /// `PE1007`: a name pointer lies at or past `SizeOfImage`; the slot it
    /// would have named keeps its ordinal and no name.
    ExportNameOutsideImage {
        /// The ordinal the name would have gone to: `Base + index` in
        /// 16-bit wrapping arithmetic, whether or not the index is inside
        /// the table (the loader's `Ordinal - Base` is the same subtraction).
        ordinal: u16,
        /// The name pointer.
        rva: u32,
    },
    /// `PE1008`: the name pointer table is not in ascending byte order.
    ExportNamesNotSorted {
        /// The first index whose name sorts below the one before it.
        first_unsorted_index: u32,
    },
    /// `PE1009`: `IMAGE_REL_BASED_HIGHADJ` entries were applied, each
    /// consuming the entry after it as its addend.
    HighAdjRelocation {
        /// The block's `VirtualAddress`.
        page_rva: u32,
        /// How many `HIGHADJ` pairs the block held.
        count: u32,
    },
    /// `PE1010`: a name whose ordinal-table index is at or past
    /// `NumberOfFunctions` names no slot and was dropped.
    ExportNameIndexPastTable {
        /// The name's position in the name pointer table.
        name_index: u32,
        /// The ordinal-table entry, an index into the address table.
        address_index: u16,
        /// `NumberOfFunctions`.
        number_of_functions: u32,
    },
    /// `PE1011`: a section's `SizeOfRawData` is not a multiple of the
    /// 512-byte sector, and the bytes to the end of that sector were
    /// copied from the file, as the memory manager maps them.
    SectionRawDataRoundedToSector {
        /// The section's name.
        section: String,
        /// `SizeOfRawData` as declared.
        size_of_raw_data: u32,
        /// How many bytes were copied.
        copied: u32,
    },
    /// `PE1012`: `AddressOfFunctions` is 0 while `NumberOfFunctions` is
    /// not; the address table was read at RVA 0, where the DOS header is,
    /// because that is where the loader reads it.
    ExportAddressTableAtRvaZero {
        /// `NumberOfFunctions`.
        number_of_functions: u32,
    },
    /// `PE1013`: a name string reaches `SizeOfImage` without a terminating
    /// NUL; the slot keeps its ordinal and loses the name.
    ExportNameUnterminated {
        /// The ordinal the name would have gone to (`Base + index`, wrapping).
        ordinal: u16,
        /// The name pointer.
        rva: u32,
    },
    /// `PE1015`: the block for `page_rva` runs on into the image's zero
    /// fill, and `count` of its entries lie there: `(ABSOLUTE, 0)`, the
    /// loader's no-op, counted and not listed in the block (task FUZZ-F1
    /// round 1: 64 MiB of them held 134 MB). They lie between
    /// `first_offset` and `last_offset`, not always at the block's end (fix
    /// round 1, M3): a block can run through zero fill into held bytes
    /// again, and then held entries are listed after them, so the block's
    /// `entries[i]` is not the entry at block offset `8 + 2i`. `count` less
    /// than `(last_offset - first_offset) / 2 + 1` says some entries
    /// between the two were held and listed.
    RelocationEntriesInZeroFill {
        /// The block's `VirtualAddress`.
        page_rva: u32,
        /// How many of its entries lie in zero fill and were not listed.
        count: u32,
        /// The block offset (from the block's header, `8 + 2 × index`) of
        /// the first entry not listed.
        first_offset: u32,
        /// The block offset of the last entry not listed.
        last_offset: u32,
    },
    /// `PE1014`: the name pointer table and the ordinal table both run on
    /// into the image's zero fill; the names from `read` on, whose slots
    /// both lie there, are each the one read before them — pointer 0,
    /// ordinal index 0 — and were counted, not read again (task FUZZ-F1
    /// round 1: 262,144 of them, each a note, held 18 MB for a file of
    /// 2 KB). No export and no name changes for it. Since task R25.4 a
    /// source that holds the zeros (a dump's pages) gives the same note for
    /// a run of pointer 0 and ordinal index 0 that ends the tables, and the
    /// run counted is the whole repeat, from its first repeated name.
    ExportNamesInZeroFill {
        /// How many names were read: the ones whose slots the image holds.
        read: u32,
        /// `NumberOfNames` as declared.
        declared: u32,
    },
    /// `PE1016`: a run of names, other than a zero-fill run that ends the tables (that is
    /// `PE1014`), each of which repeats the name before it — the same name
    /// pointer and the same ordinal index. Most often both slots lie in the
    /// image's zero fill (pointer 0, ordinal index 0: the name at RVA 0, for
    /// slot 0), and a source that knows its zero fill does not read them at
    /// all; a source that holds the zeros (a dump's pages) reads them and
    /// finds the same repeat. The first name of the run is read, as the
    /// loader reads it; the `count` after it, from name index `first_index`,
    /// are counted (task R25.4: 983,384 such names held 39.5 MB and took
    /// 243 ms for a file of 2 KB). No export and no name changes for it: the
    /// run's name is one alias of its slot, not one a position.
    ExportNamesRepeated {
        /// The name index of the first name counted, not read.
        first_index: u32,
        /// How many names were counted.
        count: u32,
    },
    /// `PE0134`: **not a loader leniency**, and the one variant whose code
    /// is outside the `PE1xxx` catalogue. It is the relocation walk's own
    /// ceiling (task FUZZ-F1), named in the notes the walk returns (task
    /// R26.1). A lenient [`PeImage`](crate::pe_image::PeImage) stops the
    /// base-relocation walk after `limit` listed entries: half the bytes the
    /// file holds, or half the bytes a memory held for an image read back
    /// out of one, so that sections mapping one `.reloc` more than once do
    /// not list it once per section. The blocks the walk returned list
    /// `kept` entries; the block it stopped in lost its last `omitted`
    /// entries, and no block after it was decoded. The Windows loader has no
    /// such ceiling, so the answer is missing what the file declared: a
    /// [`Refusal`] built from this note is [`Severity::Degraded`] with code
    /// [`RELOCATION_SITES_CAPPED`], the entry a lenient load has recorded
    /// since FUZZ-F1. It is in neither [`CODES`](LoadNote::CODES) nor
    /// [`PeImage::load_notes`](crate::pe_image::PeImage::load_notes), which
    /// list the loader's leniencies.
    ///
    /// [`Refusal`]: crate::diagnostics::Refusal
    /// [`Severity::Degraded`]: crate::diagnostics::Severity::Degraded
    /// [`RELOCATION_SITES_CAPPED`]: crate::diagnostics::RELOCATION_SITES_CAPPED
    RelocationSitesCapped {
        /// The ceiling, in entries.
        limit: u32,
        /// The entries the returned blocks list: `limit`, or `limit - 1` when
        /// the entry at the ceiling was a `HIGHADJ` whose addend (the next
        /// entry of its block) would have been past it, since a pair is never
        /// cut.
        kept: u32,
        /// Entries of the block the walk stopped in that were not decoded.
        omitted: u64,
    },
}

impl LoadNote {
    /// The note's code, `PE1001`.. — stable, never renumbered.
    pub fn code(&self) -> &'static str {
        match self {
            LoadNote::UnalignedRelocationBlock { .. } => "PE1001",
            LoadNote::RelocationBlockSizeZeroEndsTheTable { .. } => "PE1002",
            LoadNote::RelocationsNotWalked { .. } => "PE1003",
            LoadNote::ExportTableOutsideDirectory { .. } => "PE1004",
            LoadNote::ExportNameRvaZero => "PE1005",
            LoadNote::ExportEntryOutsideImage { .. } => "PE1006",
            LoadNote::ExportNameOutsideImage { .. } => "PE1007",
            LoadNote::ExportNamesNotSorted { .. } => "PE1008",
            LoadNote::HighAdjRelocation { .. } => "PE1009",
            LoadNote::ExportNameIndexPastTable { .. } => "PE1010",
            LoadNote::SectionRawDataRoundedToSector { .. } => "PE1011",
            LoadNote::ExportAddressTableAtRvaZero { .. } => "PE1012",
            LoadNote::ExportNameUnterminated { .. } => "PE1013",
            LoadNote::ExportNamesInZeroFill { .. } => "PE1014",
            LoadNote::RelocationEntriesInZeroFill { .. } => "PE1015",
            LoadNote::ExportNamesRepeated { .. } => "PE1016",
            LoadNote::RelocationSitesCapped { .. } => RELOCATION_SITES_CAPPED,
        }
    }

    /// Every code the catalogue has, in order — for a census that lists the
    /// leniencies nobody's file exercises by name. The loader's leniencies
    /// only: [`LoadNote::RelocationSitesCapped`]'s `PE0134` is not one, and
    /// its line is in the `PE0xxx` registry. So `CODES.contains(&note.code())`
    /// asks "is this a loader leniency", not "is this a `LoadNote`": it is
    /// `false` for that variant.
    pub const CODES: &'static [&'static str] = &[
        "PE1001", "PE1002", "PE1003", "PE1004", "PE1005", "PE1006", "PE1007", "PE1008", "PE1009",
        "PE1010", "PE1011", "PE1012", "PE1013", "PE1014", "PE1015", "PE1016",
    ];
}

impl fmt::Display for LoadNote {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: ", self.code())?;
        match self {
            LoadNote::UnalignedRelocationBlock {
                page_rva,
                size_of_block,
            } => write!(
                f,
                "relocation block for page {page_rva:#x} declares SizeOfBlock {size_of_block:#x}, not a multiple of four; {} entries read as ntdll counts them, (SizeOfBlock - 8) / 2",
                size_of_block.saturating_sub(8) / 2
            ),
            LoadNote::RelocationBlockSizeZeroEndsTheTable {
                at_offset,
                declared_size,
            } => write!(
                f,
                "relocation block at offset {at_offset:#x} of the {declared_size:#x}-byte directory declares SizeOfBlock 0, which ends the walk as it ends the loader's; the {} bytes after it were not read",
                declared_size.saturating_sub(*at_offset)
            ),
            LoadNote::RelocationsNotWalked { reason } => write!(
                f,
                "the relocation table was not read: {reason}; the loader does not read it either, and a malformed table is found on the first rebase"
            ),
            LoadNote::ExportTableOutsideDirectory {
                table,
                rva,
                directory,
            } => write!(
                f,
                "export {} ({}) at RVA {rva:#x} lies outside the export directory {:#x}+{:#x}; read by RVA as the loader does",
                match table {
                    ExportTable::Functions => "address table",
                    ExportTable::Names => "name pointer table",
                    ExportTable::NameOrdinals => "ordinal table",
                },
                table.field(),
                directory.0,
                directory.1
            ),
            LoadNote::ExportNameRvaZero => write!(
                f,
                "the export directory's Name is 0: a DLL that names itself nothing, which the loader never reads"
            ),
            LoadNote::ExportEntryOutsideImage { ordinal, rva } => write!(
                f,
                "export ordinal {ordinal} points at RVA {rva:#x}, at or past SizeOfImage; listed under its ordinal as the loader would answer it, not refused"
            ),
            LoadNote::ExportNameOutsideImage { ordinal, rva } => write!(
                f,
                "the name pointer for export ordinal {ordinal} is RVA {rva:#x}, at or past SizeOfImage; the slot keeps its ordinal and loses its name"
            ),
            LoadNote::ExportNamesNotSorted {
                first_unsorted_index,
            } => write!(
                f,
                "the export name pointer table is not sorted (name {first_unsorted_index} sorts below the one before it); LdrpNameToOrdinal binary-searches it, so GetProcAddress by name may miss names this list has"
            ),
            LoadNote::HighAdjRelocation { page_rva, count } => write!(
                f,
                "{count} IMAGE_REL_BASED_HIGHADJ relocation(s) in the block for page {page_rva:#x} applied with ntdll's arithmetic, each consuming the entry after it as its addend"
            ),
            LoadNote::ExportNameIndexPastTable {
                name_index,
                address_index,
                number_of_functions,
            } => write!(
                f,
                "export name {name_index} indexes address-table slot {address_index} of {number_of_functions}; it names no export and was dropped, as GetProcAddress answers NULL for it"
            ),
            LoadNote::SectionRawDataRoundedToSector {
                section,
                size_of_raw_data,
                copied,
            } => write!(
                f,
                "section `{section}` declares SizeOfRawData {size_of_raw_data:#x}, not a multiple of the 512-byte sector; {copied:#x} bytes were copied from the file, to the end of the sector, as the memory manager maps them"
            ),
            LoadNote::ExportAddressTableAtRvaZero {
                number_of_functions,
            } => write!(
                f,
                "the export directory declares AddressOfFunctions 0 with NumberOfFunctions {number_of_functions}; the address table was read at RVA 0, over the DOS header, as the loader reads it"
            ),
            LoadNote::ExportNameUnterminated { ordinal, rva } => write!(
                f,
                "the name for export ordinal {ordinal} at RVA {rva:#x} reaches SizeOfImage without a terminating NUL; the slot keeps its ordinal and loses its name"
            ),
            LoadNote::RelocationEntriesInZeroFill {
                page_rva,
                count,
                first_offset,
                last_offset,
            } => write!(
                f,
                "{count} entries of the relocation block for page {page_rva:#x}, from block offset {first_offset:#x} to {last_offset:#x}, lie in the image's zero fill: they are (ABSOLUTE, 0), the loader's no-op, and were counted rather than listed, so the block's entries after them are not at 8 + 2 × their index"
            ),
            LoadNote::ExportNamesInZeroFill { read, declared } => write!(
                f,
                "the export directory declares {declared} names and the name pointer and ordinal tables run on into the image's zero fill: the last {} name(s) are each the one read before them (pointer 0, ordinal index 0) and were counted, not read again",
                declared.saturating_sub(*read)
            ),
            LoadNote::ExportNamesRepeated { first_index, count } => write!(
                f,
                "{count} export name(s) from name index {first_index} each repeat the name pointer and ordinal index of the name before them (both slots in the image's zero fill: pointer 0, ordinal index 0, or the same bytes again): each is the name read before them, for the same slot, and they were counted, not read again"
            ),
            LoadNote::RelocationSitesCapped {
                limit,
                kept,
                omitted,
            } => write!(
                f,
                "the base relocation walk stopped at {limit} entries (two bytes of the file each, {:#x} bytes): {kept} were kept, {omitted} entries of the block it stopped in were not decoded, and no later block was",
                u64::from(*limit).saturating_mul(2)
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One code per variant, in catalogue order, no two alike.
    #[test]
    fn every_variant_has_its_own_code_and_the_list_is_the_catalogue() {
        let notes = [
            LoadNote::UnalignedRelocationBlock {
                page_rva: 0,
                size_of_block: 0xa,
            },
            LoadNote::RelocationBlockSizeZeroEndsTheTable {
                at_offset: 0,
                declared_size: 8,
            },
            LoadNote::RelocationsNotWalked { reason: "test" },
            LoadNote::ExportTableOutsideDirectory {
                table: ExportTable::Names,
                rva: 0,
                directory: (0, 0),
            },
            LoadNote::ExportNameRvaZero,
            LoadNote::ExportEntryOutsideImage { ordinal: 1, rva: 0 },
            LoadNote::ExportNameOutsideImage { ordinal: 1, rva: 0 },
            LoadNote::ExportNamesNotSorted {
                first_unsorted_index: 1,
            },
            LoadNote::HighAdjRelocation {
                page_rva: 0,
                count: 1,
            },
            LoadNote::ExportNameIndexPastTable {
                name_index: 0,
                address_index: 9,
                number_of_functions: 3,
            },
            LoadNote::SectionRawDataRoundedToSector {
                section: ".reloc".to_string(),
                size_of_raw_data: 0x10,
                copied: 0x200,
            },
            LoadNote::ExportAddressTableAtRvaZero {
                number_of_functions: 3,
            },
            LoadNote::ExportNameUnterminated { ordinal: 2, rva: 0 },
            LoadNote::ExportNamesInZeroFill {
                read: 1,
                declared: 3,
            },
            LoadNote::RelocationEntriesInZeroFill {
                page_rva: 0x1000,
                count: 2,
                first_offset: 8,
                last_offset: 0xa,
            },
            LoadNote::ExportNamesRepeated {
                first_index: 2,
                count: 5,
            },
            // The one variant outside the catalogue (task R26.1; R26 fix
            // round 1, M2): listed here so that a new variant cannot be
            // added without this test naming where its code belongs.
            LoadNote::RelocationSitesCapped {
                limit: 4,
                kept: 4,
                omitted: 6,
            },
        ];
        let (outside, catalogue): (Vec<&LoadNote>, Vec<&LoadNote>) = notes
            .iter()
            .partition(|note| matches!(note, LoadNote::RelocationSitesCapped { .. }));
        assert_eq!(outside.len(), 1);
        assert_eq!(
            outside[0].code(),
            crate::diagnostics::RELOCATION_SITES_CAPPED
        );
        assert!(!LoadNote::CODES.contains(&outside[0].code()));
        assert!(crate::diagnostics::known_code(outside[0].code()).is_some());
        let codes: Vec<&str> = catalogue.iter().map(|note| note.code()).collect();
        assert_eq!(codes, LoadNote::CODES);
        for (index, code) in codes.iter().enumerate() {
            assert_eq!(*code, format!("PE{}", 1001 + index));
        }
    }

    /// The relocation walk's ceiling is a note with the registry's `PE0134`,
    /// outside the leniency catalogue (task R26.1).
    #[test]
    fn the_relocation_ceiling_note_carries_the_registry_code_not_a_catalogue_one() {
        let note = LoadNote::RelocationSitesCapped {
            limit: 4,
            kept: 4,
            omitted: 6,
        };
        assert_eq!(note.code(), crate::diagnostics::RELOCATION_SITES_CAPPED);
        assert!(!LoadNote::CODES.contains(&note.code()));
        assert_eq!(
            note.to_string(),
            "PE0134: the base relocation walk stopped at 4 entries (two bytes of the file each, 0x8 bytes): 4 were kept, 6 entries of the block it stopped in were not decoded, and no later block was"
        );
    }

    /// A consumer can build a note with fields no walk would produce; its
    /// `Display` must not panic on them (fix round 1, L6).
    #[test]
    fn a_note_with_impossible_fields_still_displays() {
        let note = LoadNote::UnalignedRelocationBlock {
            page_rva: 0,
            size_of_block: 4,
        };
        assert!(note.to_string().contains("0 entries"), "{note}");
    }

    /// The brief's example line, with the field name in parentheses added
    /// after the table's name (the one departure from the brief's text).
    #[test]
    fn the_display_names_the_code_the_table_and_the_numbers() {
        let note = LoadNote::ExportTableOutsideDirectory {
            table: ExportTable::Names,
            rva: 0x2e9abbf,
            directory: (0x2ea830f, 0xb4344),
        };
        assert_eq!(
            note.to_string(),
            "PE1004: export name pointer table (AddressOfNames) at RVA 0x2e9abbf lies outside the export directory 0x2ea830f+0xb4344; read by RVA as the loader does"
        );
        assert!(
            LoadNote::UnalignedRelocationBlock {
                page_rva: 0xb2000,
                size_of_block: 0xa,
            }
            .to_string()
            .starts_with("PE1001: relocation block for page 0xb2000 declares SizeOfBlock 0xa")
        );
    }
}
