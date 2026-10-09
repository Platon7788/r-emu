//! The authoritative module set of a dump — task MODSRC.
//!
//! [`MinidumpLoader::list_modules`](crate::MinidumpLoader::list_modules) is the
//! `ModuleListStream` and nothing else, and that is its contract: a caller that
//! wants "what the dump's stream says" must keep getting exactly that. But a
//! process holds images the stream does not, and a consumer that builds its
//! module set out of `list_modules` never analyses them and **no refusal says
//! so** — the shape task MODSRC was opened on.
//!
//! [`MinidumpLoader::module_set`](crate::MinidumpLoader::module_set) is the
//! other door: the union of every source the dump actually carries, each module
//! labelled with [`ModuleProvenance`] — which source showed it — and with
//! either a [`ModuleName`] carrying *where the name came from* or no name and a
//! `PE0220` saying so. A source the dump does not let it consult is a named
//! degradation (`PE0221`, `PE0222`), never a shorter answer; a page-aligned PE
//! header it decides is **not** a mapped image is a named note (`PE0225`), never
//! a module; and one it cannot decide is in the set with a `PE0226` saying so.
//!
//! **What this was measured on** (`rdex/examples/module_sources.rs`, the
//! 106-dump corpus, 2026-10-05). The `ModuleListStream` is complete against the
//! witness legs' ground truth — 920 of 920 modules over every writer, flag,
//! architecture and moment — so this door is not here to fix a module list that
//! loses entries. It is here because the same corpus holds 19 mapped images
//! *outside* that list, of which `hidden_modules` reports zero on 92 of the 106
//! dumps: its header sweep and its `MEM_IMAGE` evidence both stand down when the
//! dump carries no `MemoryInfoListStream` (`PE0075`), and only `cdb /ma` carries
//! one. 7 of those 19 images no source names at all.
//!
//! **The layout test, and how far it reaches.** The sweep's finding is a
//! page-aligned `MZ`/`PE` header, which a PE *file* read into a heap buffer also
//! is — 55 of the corpus's 110 findings are exactly that. A loader that maps an
//! image by sections leaves the gap between `SizeOfHeaders` and the first
//! section's `VirtualAddress` zero; a file read into memory has the first
//! section's raw bytes there. On the one writer cell that carries both a
//! memory-info list and the headers, that test called 3 of 3
//! [`HeaderLayout::Mapped`] findings `MEM_IMAGE` and 0 of 11
//! [`HeaderLayout::FileLayout`] ones: it never lied in either direction. It
//! could not decide 8, 4 of which were `MEM_IMAGE`.
//!
//! **It cannot do better, and that is a fact about the images rather than about
//! the test.** A modern x64 system DLL is linked with `FileAlignment` equal to
//! `SectionAlignment` (`0x1000`) and `SizeOfHeaders` equal to the first section's
//! `VirtualAddress`: its file layout and its mapped layout *coincide*, so no byte
//! of it distinguishes the two. Measured on this host, 2026-10-05:
//! `System32\version.dll` and `System32\ntdll.dll` are both
//! `FileAlignment == SectionAlignment == 0x1000`, `SizeOfHeaders == 0x1000`;
//! `SysWOW64\version.dll` is `FileAlignment 0x200`, `SizeOfHeaders 0x400`, and is
//! decidable.
//!
//! So on a dump with no memory-info list the rule is: [`HeaderLayout::Mapped`]
//! is admitted, [`HeaderLayout::FileLayout`] is refused by name (`PE0225`), and
//! [`HeaderLayout::Undecided`] is **admitted with a `PE0226`** saying it is
//! undecided. Admitting it costs the set 4 PE-file buffers per process-moment on
//! this corpus and gains it 4 of the 7 real images; dropping it would lose 4 of 7
//! real images in silence, which is the defect this door exists to close. A
//! consumer that must not read a PE file lying in memory filters on
//! [`ModuleProvenance::HeaderSweep`]'s `layout`, or on
//! [`ModuleSet::is_complete`].
//!
//! Where the memory manager *can* be asked, the layout never decides
//! ([`judge_header`], one rule for both doors): an executable region or
//! allocation makes a header a module, a `MEM_MAPPED` data view across its whole
//! allocation makes it data, and anything else is undecided (`PE0226`) with the
//! layout recorded beside it as a hint — the header's bytes are the process's to
//! write, the memory manager's fields are not (fix round M-FINAL2).
//!
//! **Missing evidence is never agreement.** Every `?`, `.ok()`, `unwrap_or` and
//! `is_none_or` in this module is on the conservative side of its question: a read
//! that fails makes an extent *unproven*, a layout *undecided*, a name *absent*
//! and a module's captured bytes *fewer*, never the reverse. `is_proven` says so
//! explicitly — it needs **both** witnesses, so a dump with no memory-info list
//! proves nothing and suppresses nothing (the security review of `b6b12774`
//! found the earlier `is_none_or` form counting a missing allocation as
//! agreement, which left one dump's own two numbers as the whole proof). The four
//! sites where the direction is not obvious from the expression carry a comment
//! saying which way they fall.

use super::*;

use crate::diagnostics::{
    MEMORY_INFO_ROWS_DISAGREE, MODULE_SET_ALLOCATION_BASES_INCONSISTENT,
    MODULE_SET_ALLOCATION_BASES_UNRECORDED, MODULE_SET_CEILING, MODULE_SET_DUPLICATE_BASE,
    MODULE_SET_EXTENT_NOT_PROVEN, MODULE_SET_IMAGES_OVERLAP, MODULE_SET_INSIDE_CLAIMED_RANGE,
    MODULE_SET_LAYOUT_UNDECIDED, MODULE_SET_LOADER_LISTS_UNREADABLE,
    MODULE_SET_LOADER_WORLD_UNREAD, MODULE_SET_NAMES_DISAGREE, MODULE_SET_NO_MEMORY_INFO,
    MODULE_SET_NOT_A_MAPPED_IMAGE, MODULE_SET_UNNAMED, MODULE_SET_WITHOUT_BYTES,
};
use crate::limits::{MAX_MODULE_SET_NAME, MAX_MODULE_SET_NAMES_PER_BASE};
use crate::pe_debug::{DebugPayload, read_pe_debug_directory_from_memory};
use crate::pe_image::mapped_data_directory;

/// `IMAGE_DIRECTORY_ENTRY_EXPORT`.
const EXPORT_DIRECTORY: usize = 0;
/// `IMAGE_EXPORT_DIRECTORY.Name`'s offset in the directory.
const EXPORT_NAME_OFFSET: u64 = 12;

/// Which source showed that an image is at a base — evidence, not a verdict.
/// The order of the variants is the order of authority: the dump's own stream,
/// then the loader's lists, then the memory manager's region type, then the
/// bytes alone.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum ModuleProvenance {
    /// In the dump's `ModuleListStream` — what
    /// [`MinidumpLoader::list_modules`](crate::MinidumpLoader::list_modules)
    /// answers, and the only provenance that existed before this door.
    Listed,
    /// Not in the module list; in one of `PEB.Ldr`'s three lists. `which` is the
    /// first list of [`LdrList::ALL`]'s order that holds it.
    LoaderList {
        /// The list the entry was reached through.
        which: LdrList,
    },
    /// Not in the module list and in no `Ldr` list; a committed `MEM_IMAGE`
    /// allocation — the memory manager mapped an image section there.
    MappedImageRegion {
        /// `(AllocationBase, extent)`, the extent reaching the end of the
        /// allocation's last memory-info row.
        region: (u64, u64),
    },
    /// A page-aligned `MZ`/`PE` header no other source covers — the manual-map
    /// shape: `VirtualAlloc` and a copy, no `LoadLibrary`.
    ///
    /// On a dump **with** a memory-info list, admitted when its own region or
    /// allocation is executable, or — with a `PE0226` — when nothing the memory
    /// manager says decides it (`judge_header`). On a dump **without** one, admitted when `layout` is
    /// [`HeaderLayout::Mapped`] or [`HeaderLayout::Undecided`] — the undecided
    /// one with a `PE0226` saying so — and refused by a `PE0225` note when it is
    /// [`HeaderLayout::FileLayout`].
    HeaderSweep {
        /// `NumberOfSections` of the header found.
        section_count: u16,
        /// How the bytes lie — recorded beside the memory manager's answer, and
        /// the whole evidence when the dump has no memory-info list.
        layout: HeaderLayout,
    },
    /// A page-aligned `MZ`/`PE` header **inside another image's claimed range**,
    /// on a dump whose memory-info list cannot say whether an image is mapped
    /// there — so whether it is a module of this process or PE-like data inside
    /// that image (an `MZ` in a resource, a stub in `.rsrc`) is **undecidable**
    /// from this dump.
    ///
    /// It is in the set rather than skipped, with a `PE0230` naming it, because
    /// "inside a range some source claims" is what an over-claiming or tampered
    /// entry hides an injected module behind. A consumer that will read the bytes
    /// of every member filters this variant out; one looking for an injected
    /// module reads it. With a memory-info list the question is decided instead —
    /// by the allocation base — and this variant is not used.
    InsideClaimedRange {
        /// The base of the image whose claimed range covers it.
        inside: u64,
        /// `NumberOfSections` of the header found.
        section_count: u16,
        /// How the bytes lie. Evidence, not a verdict: an embedded PE *file* is
        /// `FileLayout` and so is a file read into memory.
        layout: HeaderLayout,
    },
}

impl ModuleProvenance {
    /// A one-word name for the source, for a report.
    pub fn source(&self) -> &'static str {
        match self {
            Self::Listed => "module-list",
            Self::LoaderList { .. } => "peb-ldr",
            Self::MappedImageRegion { .. } => "mem-image-region",
            Self::HeaderSweep { .. } => "header-sweep",
            Self::InsideClaimedRange { .. } => "inside-a-claimed-range",
        }
    }
}

/// How the bytes behind a page-aligned PE header lie — the test that separates
/// an image a loader mapped from a PE file read into memory. See this module's
/// doc for what it was calibrated against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum HeaderLayout {
    /// The bytes from `SizeOfHeaders` to the first section's `VirtualAddress`
    /// are zero: the gap a loader leaves when it maps an image by sections.
    Mapped,
    /// Those bytes are not zero: a PE **file** read into memory, whose first
    /// section's raw data begins right after the headers.
    FileLayout,
    /// There is no gap to read — `SizeOfHeaders` is not below the first
    /// section's `VirtualAddress`, the image declares no section with a
    /// `VirtualAddress`, or the section table is not in the header page.
    ///
    /// For a modern x64 system DLL this is the **permanent** answer rather than a
    /// near miss: linked with `FileAlignment == SectionAlignment == 0x1000` and
    /// `SizeOfHeaders == 0x1000`, its file layout and its mapped layout coincide,
    /// so no byte of it can tell them apart. See this module's doc.
    Undecided,
}

impl HeaderLayout {
    /// What the layout says, for a message.
    pub fn why(self) -> &'static str {
        match self {
            Self::Mapped => {
                "the gap between SizeOfHeaders and the first section's VirtualAddress is zero, which is what a loader leaves when it maps an image by sections"
            }
            Self::FileLayout => {
                "the bytes between SizeOfHeaders and the first section's VirtualAddress are not zero, so these are a PE file's bytes read into memory rather than an image a loader mapped"
            }
            Self::Undecided => {
                "there is no gap between SizeOfHeaders and the first section's VirtualAddress to read, so whether a loader mapped these bytes is not decided by them"
            }
        }
    }
}

/// Where a module's name came from. Nothing here is a guess: each variant names
/// a field of a structure that was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum ModuleNameSource {
    /// `MINIDUMP_MODULE.ModuleNameRva` — the dump writer's recorded path.
    ModuleList,
    /// `LDR_DATA_TABLE_ENTRY.FullDllName`.
    LdrFullDllName,
    /// `LDR_DATA_TABLE_ENTRY.BaseDllName`.
    LdrBaseDllName,
    /// `IMAGE_EXPORT_DIRECTORY.Name` — the name the image carries for itself,
    /// which a renamed file keeps and a repacked one may not.
    ExportDirectory,
    /// The CodeView record's PDB path. A path on the **build** machine, so it
    /// names the build rather than the file, and it is the last source asked.
    DebugDirectoryPdbPath,
}

impl ModuleNameSource {
    /// A one-word name for the source, for a report.
    pub fn label(self) -> &'static str {
        match self {
            Self::ModuleList => "module-list",
            Self::LdrFullDllName => "ldr-full-dll-name",
            Self::LdrBaseDllName => "ldr-base-dll-name",
            Self::ExportDirectory => "export-directory",
            Self::DebugDirectoryPdbPath => "debug-directory-pdb",
        }
    }
}

/// A module's name and where it was read from.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct ModuleName {
    /// The name as the source spelled it — a full path from the module list or
    /// `FullDllName`, a bare file name from `BaseDllName` or the export
    /// directory, a build-machine `.pdb` path from the debug directory.
    /// Never empty: an empty field is no name.
    pub text: String,
    /// Which field it came from.
    pub source: ModuleNameSource,
}

/// A module's extent, and whether anything but the claim proves it.
///
/// **Why this exists.** A claimed extent is a number in a structure, and a
/// structure can be wrong or tampered with: one `ModuleListStream` entry whose
/// `SizeOfImage` claims a gigabyte swallows every image mapped under it, and a
/// reader that treats "inside a claimed range" as "already known" loses them
/// all without a word. So a claimed range **never** suppresses evidence of
/// another image here, and a claim is only called proven when something other
/// than the claim agrees with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct ModuleExtent {
    /// The size the source claimed — `SizeOfImage` of a `MINIDUMP_MODULE` or an
    /// `LDR_DATA_TABLE_ENTRY`, the allocation's extent for a `MEM_IMAGE` region
    /// with no readable header.
    pub claimed: u64,
    /// `SizeOfImage` of the header mapped at the base, when the dump holds that
    /// page and it is a PE header. `None` is "not captured", not "disagrees".
    pub header: Option<u64>,
    /// The extent of the committed `MEM_IMAGE` allocation at the base, when the
    /// dump's memory-info list names one there **and records allocation bases for
    /// this image** (`PE0231` says when it does not; then this is `None`).
    pub allocation: Option<u64>,
    /// What the memory-info list's **region types** say about the image, read
    /// only when the allocation witness is unavailable for it (`PE0231`): where
    /// allocation bases are recorded they say strictly more — two adjacent images
    /// are two allocations but may be one run of `MEM_IMAGE` rows — so this is
    /// `None` there. Task MODSRC fix round 3.
    pub typed: Option<TypedRun>,
}

/// The region types' account of one image (task MODSRC fix round 3): which
/// `MEM_IMAGE` rows it owns, and whether anything inside its claimed range is not
/// it.
///
/// An image owns the committed `MEM_IMAGE` rows from its base up to its header's
/// `SizeOfImage` **across gaps** — a 32-bit `kernel32.dll` on Windows 11 is linked
/// with 64 KiB section alignment and its sections are separate rows with
/// unlisted space between them, measured on the owner's L2Reborn dump — and,
/// without a header, the rows contiguous with its base.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct TypedRun {
    /// Bytes from the base to the end of the last `MEM_IMAGE` row the image owns.
    pub reach: u64,
    /// The first address inside the image's range that the region types say is
    /// **not** this image: a committed row of another type, or another image's
    /// start (a known base, or a captured PE header at a 64 KiB boundary). `None`
    /// when nothing in the range is foreign.
    pub foreign: Option<u64>,
}

/// The allocation granularity: an image's base, and so its reservation, is a
/// multiple of it, and its last row ends inside its last granule.
const GRANULE: u64 = 0x1_0000;

impl TypedRun {
    /// The region types agree with a claim of `claimed` bytes: nothing foreign in
    /// the range, and the owned rows end in the claim's last allocation granule —
    /// no earlier than a granule short of it (64 KiB section alignment leaves the
    /// last section short of `SizeOfImage`) and no later than the granule
    /// boundary after it (Windows 11 maps a committed page past `SizeOfImage` in
    /// the image's own allocation).
    pub fn confirms(&self, claimed: u64) -> bool {
        let end = page_up(claimed);
        let ceiling = end.saturating_add(GRANULE - 1) & !(GRANULE - 1);
        self.foreign.is_none()
            && self.reach <= ceiling.max(end)
            && self.reach > end.saturating_sub(GRANULE)
    }
}

impl ModuleExtent {
    /// Something other than the claim agrees with it: the header mapped at the
    /// base declares the same `SizeOfImage`, **and** the memory manager's
    /// `MEM_IMAGE` allocation at that base reaches at least that far.
    ///
    /// A missing witness is **not** agreement (the security review of
    /// `b6b12774`). The earlier form passed a claim whose allocation the dump
    /// does not name, which left `header == claimed` as the whole proof — and the
    /// header page and the `MINIDUMP_MODULE` are both bytes of the same dump, so
    /// whoever can forge one can forge the other. Two numbers from one source are
    /// one witness, and a dump with no memory-info list gives no second one: on
    /// such a dump **nothing** is proven here, and the sweep suppresses nothing.
    ///
    /// The second witness is the `MEM_IMAGE` allocation when the dump records
    /// allocation bases, and the typed run ([`typed`](Self::typed)) when it does
    /// not (fix round 3): a typed run proves the claim when nothing in the range
    /// is foreign and the owned rows end in its last allocation granule
    /// ([`TypedRun::confirms`]). Neither present is still **unproven**.
    pub fn is_proven(&self) -> bool {
        self.header == Some(self.claimed)
            && (self.allocation.is_some_and(|extent| extent >= self.claimed)
                || self.typed.is_some_and(|typed| typed.confirms(self.claimed)))
    }

    /// Why the claim is not proven — a witness contradicts it, or a witness is
    /// missing — for a message; `None` when [`is_proven`](Self::is_proven).
    pub fn why_unproven(&self) -> Option<String> {
        if self.is_proven() {
            return None;
        }
        Some(match (self.header, self.allocation) {
            (Some(header), _) if header != self.claimed => format!(
                "the claim of {:#x} bytes disagrees with the SizeOfImage the header at this base declares ({header:#x})",
                self.claimed
            ),
            (_, Some(allocation)) if allocation < self.claimed => format!(
                "the claim of {:#x} bytes reaches past the MEM_IMAGE allocation at this base ({allocation:#x} bytes)",
                self.claimed
            ),
            _ if self
                .typed
                .is_some_and(|typed| !typed.confirms(self.claimed)) =>
            {
                let typed = self.typed.unwrap_or(TypedRun {
                    reach: 0,
                    foreign: None,
                });
                match typed.foreign {
                    Some(at) => format!(
                        "the claim of {:#x} bytes covers {at:#x}, which the memory-info list's region types say is not this image (a row of another type, a row past the claim's end, or another image's start)",
                        self.claimed
                    ),
                    None => format!(
                        "the claim of {:#x} bytes disagrees with the MEM_IMAGE rows the memory-info list types from this base, which end {:#x} bytes in",
                        self.claimed, typed.reach
                    ),
                }
            }
            (None, _) => format!(
                "the page at this base is not in the dump, or is not a PE header, so the image's own bytes do not confirm the claim of {:#x} bytes",
                self.claimed
            ),
            (Some(_), None) => format!(
                "the dump's memory-info list names no MEM_IMAGE allocation and types no MEM_IMAGE run at this base, so nothing outside the claim's own source confirms it: the claim of {:#x} bytes and the header's SizeOfImage are both bytes of this dump",
                self.claimed
            ),
            // Both witnesses agree, which `is_proven` already answered: the guards
            // above cover every disagreement, so this arm exists for the compiler
            // rather than for a dump. Worded as a fact rather than a panic — a
            // reader does not abort over its own exhaustiveness.
            (Some(_), Some(_)) => format!(
                "the claim of {:#x} bytes is confirmed by both witnesses, so it is proven",
                self.claimed
            ),
        })
    }

    /// A witness **contradicts** the claim, rather than merely being missing. A
    /// contradiction is one image's own story and is named per image; a missing
    /// witness is true of every module of a dump with no memory-info list and is
    /// counted once.
    pub fn is_contradicted(&self) -> bool {
        self.header.is_some_and(|header| header != self.claimed)
            || self.allocation.is_some_and(|extent| extent < self.claimed)
            || self
                .typed
                .is_some_and(|typed| !typed.confirms(self.claimed))
    }
}

/// `value` rounded up to the next page, saturating: a `SizeOfImage` is a
/// multiple of `SectionAlignment` in a real image, and the memory manager maps it
/// in whole pages.
fn page_up(value: u64) -> u64 {
    value.saturating_add(PAGE - 1) & !(PAGE - 1)
}

/// How much of a module the dump holds. A module with `captured == 0` is an
/// entry nothing can be read out of — the shape a consumer renders as a bare
/// address — and the set reports the count of them as `PE0223`.
///
/// Named `ModuleCapture` rather than `ModuleBytes` (its name on the MODSRC
/// branch) when it entered the facts with version 19: the facade already holds
/// [`byte_source::ModuleBytes`](crate::byte_source::ModuleBytes), the reader of
/// a mapped module's bytes, and one name cannot be two items.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct ModuleCapture {
    /// Bytes of `[base, base + size)` the dump captured.
    pub captured: u64,
    /// The page at `base` is captured and begins an `MZ`/`PE` header, so a
    /// reader that walks headers out of guest memory has something to walk.
    pub header: bool,
}

impl ModuleCapture {
    /// Nothing of this module is in the dump.
    pub fn is_empty(&self) -> bool {
        self.captured == 0
    }
}

/// What decided a member's header: the memory manager, executable evidence, or
/// neither. A list entry is [`MemoryManager`](Self::MemoryManager) only when
/// its allocation bases are read; a swept header is
/// [`Executable`](Self::Executable) only when an executable row names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum HeaderVerdict {
    /// A `MEM_IMAGE` region, or a recorded allocation, decided it.
    MemoryManager,
    /// An executable row names the header's own region or its allocation.
    Executable,
    /// Nothing the memory manager or an executable row decided.
    Undecided,
}

/// The verdict of `provenance` from the two flags the doors already have.
/// `executable` is the swept header's own region or allocation. `by_manager`
/// is a recorded allocation for a listed or loader entry. A mapped-image
/// region is the memory manager's by provenance. A header inside a claim is
/// undecided whatever the flags say.
pub(super) fn header_verdict(
    provenance: &ModuleProvenance,
    executable: bool,
    by_manager: bool,
) -> HeaderVerdict {
    match provenance {
        ModuleProvenance::MappedImageRegion { .. } => HeaderVerdict::MemoryManager,
        ModuleProvenance::HeaderSweep { .. } if executable => HeaderVerdict::Executable,
        ModuleProvenance::Listed | ModuleProvenance::LoaderList { .. } if by_manager => {
            HeaderVerdict::MemoryManager
        }
        _ => HeaderVerdict::Undecided,
    }
}

/// One image of the set.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct SetModule {
    /// Where the image begins.
    pub base: u64,
    /// `SizeOfImage` where a stream, a loader entry or a header gave one; the
    /// allocation's extent for a `MEM_IMAGE` region that carries no header.
    pub size: u64,
    /// Which source showed it.
    pub provenance: ModuleProvenance,
    /// What decided its header. See [`header_verdict`].
    pub header_verdict: HeaderVerdict,
    /// `size` with what confirms it. An image whose extent is not proven is
    /// reported with a `PE0227`, and its claimed range suppresses no evidence of
    /// another image.
    pub extent: ModuleExtent,
    /// Its name and where the name came from, or `None` — and then a `PE0220`
    /// in the set's diagnostics names the base and the sources that were asked.
    pub name: Option<ModuleName>,
    /// Names other sources give the same image whose file part disagrees with
    /// [`name`](Self::name)'s — the module list, a `Ldr` entry (either world's),
    /// the export directory — each with its source, so a disagreement is kept
    /// rather than resolved in silence; a `PE0233` names it. Empty when every
    /// source agrees.
    pub other_names: Vec<ModuleName>,
    /// How much of it the dump holds.
    pub bytes: ModuleCapture,
}

impl SetModule {
    /// The name, or the base in hexadecimal when there is none. Never empty, so
    /// a renderer always has something to print — and a caller that must tell
    /// the two apart reads [`name`](Self::name) rather than this.
    pub fn label(&self) -> String {
        match &self.name {
            Some(name) => name.text.clone(),
            None => format!("{:#x}", self.base),
        }
    }

    /// `[base, base + size)` holds `address`.
    pub fn contains(&self, address: u64) -> bool {
        address >= self.base && u128::from(address) < u128::from(self.base) + u128::from(self.size)
    }
}

/// Every image of a dump's process that any source the dump carries shows, each
/// with its provenance and its name evidence, plus what was not consulted and
/// what was refused.
///
/// Built by [`MinidumpLoader::module_set`](crate::MinidumpLoader::module_set).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct ModuleSet {
    /// The images, sorted by base. Two entries may share a base: a WoW64 dump
    /// read through
    /// [`load_native_view_of_wow64`](crate::MinidumpLoader::load_native_view_of_wow64)
    /// lists the process image twice, and that is the dump's own shape rather
    /// than something to silently fold (`PE0224`).
    pub modules: Vec<SetModule>,
    /// What was degraded, noted or not consulted — never silent.
    pub diagnostics: Diagnostics,
}

impl ModuleSet {
    /// The first module at exactly `base`. `O(log n)`: the set is sorted by
    /// base. Two images may share a base (`PE0224`), and this answers the one
    /// with the smaller extent, which is the order
    /// [`modules`](Self::modules) holds them in.
    pub fn by_base(&self, base: u64) -> Option<&SetModule> {
        let at = self.modules.partition_point(|module| module.base < base);
        self.modules.get(at).filter(|module| module.base == base)
    }

    /// Every module at exactly `base`, in extent order.
    pub fn all_at_base(&self, base: u64) -> &[SetModule] {
        let from = self.modules.partition_point(|module| module.base < base);
        let to = self.modules.partition_point(|module| module.base <= base);
        &self.modules[from..to]
    }

    /// The first module whose `[base, base + size)` holds `address`. Unlike
    /// [`find_module_for_address`](crate::MinidumpLoader::find_module_for_address),
    /// which answers out of the module list alone, this answers out of the whole
    /// set — so an address in a manually mapped image resolves here and not
    /// there.
    /// **`O(n)`** in the set's size, because images may overlap (`PE0228`) and
    /// an interval cover cannot be binary-searched by base alone. A caller
    /// resolving many addresses builds its own index over
    /// [`modules`](Self::modules), which is sorted by base.
    pub fn containing(&self, address: u64) -> Option<&SetModule> {
        self.modules.iter().find(|module| module.contains(address))
    }

    /// `(label, base, size)` per module, in base order — the shape
    /// [`list_modules`](crate::MinidumpLoader::list_modules) answers, so a
    /// consumer moves to this door by changing which call it iterates. The label
    /// is [`SetModule::label`]: a name, or the base in hexadecimal when no
    /// source named the image. A consumer that must not treat those alike reads
    /// [`modules`](Self::modules).
    pub fn labelled(&self) -> Vec<(String, u64, u64)> {
        self.modules
            .iter()
            .map(|module| (module.label(), module.base, module.size))
            .collect()
    }

    /// The codes of the sources this set could not consult in full, or whose
    /// answers disagree — `PE0221` when the loader's lists were unreadable,
    /// `PE0222` when the dump carries no usable memory-info list, `PE0076` when
    /// a memory-info row had to be left out of the `MEM_IMAGE` evidence,
    /// `PE0226` when a swept header was left undecided, `PE0227` when an
    /// image's extent is not proven, `PE0228` when two images of the set
    /// overlap, `PE0230` when a header inside another image's claimed range
    /// could not be decided — so a caller can say "this answer is as complete as
    /// this dump allows" and name what was missing.
    pub fn unconsulted_sources(&self) -> Vec<&'static str> {
        let mut codes = Vec::new();
        for code in [
            crate::diagnostics::MEMORY_INFO_ROW_INCONSISTENT,
            MODULE_SET_LOADER_LISTS_UNREADABLE,
            MODULE_SET_NO_MEMORY_INFO,
            MODULE_SET_LAYOUT_UNDECIDED,
            MODULE_SET_EXTENT_NOT_PROVEN,
            MODULE_SET_IMAGES_OVERLAP,
            MODULE_SET_INSIDE_CLAIMED_RANGE,
            MODULE_SET_ALLOCATION_BASES_UNRECORDED,
            MODULE_SET_ALLOCATION_BASES_INCONSISTENT,
            MEMORY_INFO_ROWS_DISAGREE,
        ] {
            if !self.diagnostics.by_code(code).is_empty() {
                codes.push(code);
            }
        }
        codes
    }

    /// Every source was consulted: no `PE0221`, no `PE0222` and nothing left
    /// undecided. A dump written without `MiniDumpWithFullMemoryInfo` is never
    /// complete by this measure, which is the point — on the corpus that is 92
    /// of 106 dumps.
    pub fn is_complete(&self) -> bool {
        self.unconsulted_sources().is_empty()
    }
}

impl MinidumpLoader<'_> {
    /// Every image of this dump's process that any source the dump carries
    /// shows, each with its [`ModuleProvenance`] and its [`ModuleName`]
    /// evidence — the authoritative module set, as against
    /// [`list_modules`](Self::list_modules)'s `ModuleListStream` alone.
    ///
    /// Four sources, in order of authority: the module list; `PEB.Ldr`'s three
    /// lists; the committed `MEM_IMAGE` allocations of the memory-info list;
    /// and a sweep of every captured page start for an `MZ`/`PE` header no
    /// other source covers whose bytes lie the way a loader maps an image. A
    /// base the first source holds is never re-added by a later one, so the
    /// provenance is the strongest source that showed it.
    ///
    /// **Nothing disappears.** A source the dump does not let it consult is a
    /// `Degraded` entry naming what was not asked — `PE0221` for the loader's
    /// lists, `PE0222` for the memory-info list — and the answer is still the
    /// set the other sources give. An image no source names has `name: None`
    /// and a `PE0220` naming its base and the sources that were asked. A
    /// page-aligned PE header the door decides is **not** a mapped image is a
    /// `PE0225` note with the reason and is not a module; one whose layout it
    /// cannot decide is in the set with a `PE0226` saying so. Modules the dump
    /// holds no bytes for are counted in one `PE0223`. Two entries at one base
    /// are a `PE0224` note.
    ///
    /// **`Err`** only for a dump built to exhaust the reader: a sweep past
    /// [`MAX_HIDDEN_MODULE_CANDIDATES`] (the sweep's own refusal) or a set past
    /// [`MAX_HIDDEN_MODULES`]. A ceiling carries no code: it is not a fact about
    /// the dump's process, it is this reader refusing to be exhausted.
    ///
    /// **Cost.** One pass over every captured page start — 110 ms on a full
    /// dump holding `msedge.dll`, the same pass
    /// [`hidden_modules`](Self::hidden_modules) pays for — plus one page read
    /// and, for an unnamed image only, an export directory and a debug
    /// directory. [`module_set_with`](Self::module_set_with) takes a probe.
    ///
    /// [`list_modules`](Self::list_modules) **is unchanged** and remains the way
    /// to ask what the dump's stream says.
    pub fn module_set(&self) -> Result<ModuleSet> {
        self.module_set_under(&Checkpoint::never())
    }

    /// [`module_set`](Self::module_set) under `options` (task R8): the same set,
    /// or an error whose root is [`Cancelled`](crate::cancel::Cancelled) once
    /// the options' probe answers `true` — never a set swept in part.
    pub fn module_set_with(&self, options: &ReadOptions) -> Result<ModuleSet> {
        let checkpoint = options.checkpoint();
        let set = self.module_set_under(&checkpoint);
        checkpoint.settle(set)
    }

    /// The body of both doors.
    pub(crate) fn module_set_under(&self, checkpoint: &Checkpoint<'_>) -> Result<ModuleSet> {
        let mut diagnostics = Diagnostics::new();
        let memory = MinidumpMemory::new(self.get_dump());
        let mut set = Building::new();

        // --- the dump's own stream ---
        //
        // Every listed module, with its claimed extent and the `SizeOfImage` the
        // header at its base declares. The header read is what makes a claim
        // checkable; `allocation` is filled once the memory-info list is read.
        for module in self.get_modules() {
            let base = module.base_address();
            let claimed = module.size();
            set.push(
                SetModule {
                    base,
                    size: claimed,
                    provenance: ModuleProvenance::Listed,
                    header_verdict: HeaderVerdict::Undecided,
                    name: named(&module.code_file(), ModuleNameSource::ModuleList),
                    other_names: Vec::new(),
                    extent: ModuleExtent {
                        claimed,
                        header: size_of_image_at(&memory, base),
                        allocation: None,
                        typed: None,
                    },
                    bytes: ModuleCapture {
                        captured: 0,
                        header: false,
                    },
                },
                &mut diagnostics,
            )?;
        }
        checkpoint.check()?;

        // --- the loader's lists, the presented world's and the other's ---
        //
        // The other world (a WOW64 process's 32-bit world in a native view, or
        // its 64-bit one in a 32-bit view) is read when the dump proves its PEB:
        // its `Ldr` names images the presented one does not, and the 32-bit
        // names are the ones a WOW64 target is analysed by. Every entry's names
        // are kept by base for the name comparison below, held or not.
        let mut ldr_names: std::collections::HashMap<u64, Vec<ModuleName>> =
            std::collections::HashMap::new();
        let presented = self.ldr_lists(&memory).map(|(lists, _)| lists);
        let presented_read = presented.is_ok();
        let (other_unread, other_lists) = match self.other_world_ldr_lists(&memory) {
            Some((_, Ok(lists))) => (None, Some(lists)),
            Some((width, Err(error))) => (Some((width, error)), None),
            None => (None, None),
        };
        let mut worlds = vec![presented];
        worlds.extend(other_lists.map(Ok));
        for world in worlds {
            match world {
                Ok(lists) => {
                    for (which, entries) in LdrList::ALL.iter().zip(&lists) {
                        for entry in entries {
                            let names: Vec<ModuleName> = [
                                named(&entry.full_name, ModuleNameSource::LdrFullDllName),
                                named(&entry.name, ModuleNameSource::LdrBaseDllName),
                            ]
                            .into_iter()
                            .flatten()
                            .collect();
                            keep_names(ldr_names.entry(entry.base).or_default(), &names);
                            // Dedup on an equal base with a consistent extent, and
                            // on nothing else. An entry inside another source's
                            // *claimed* range is a separate image until something
                            // proves otherwise: the unlink an anti-dump routine
                            // performs and an over-claiming module list are the
                            // same shape to a reader that drops what another range
                            // covers.
                            if set.already_holds(entry.base, entry.size) {
                                continue;
                            }
                            set.push(
                                SetModule {
                                    base: entry.base,
                                    size: entry.size,
                                    provenance: ModuleProvenance::LoaderList { which: *which },
                                    header_verdict: HeaderVerdict::Undecided,
                                    name: names.first().cloned(),
                                    other_names: Vec::new(),
                                    extent: ModuleExtent {
                                        claimed: entry.size,
                                        header: size_of_image_at(&memory, entry.base),
                                        allocation: None,
                                        typed: None,
                                    },
                                    bytes: ModuleCapture {
                                        captured: 0,
                                        header: false,
                                    },
                                },
                                &mut diagnostics,
                            )?;
                        }
                    }
                }
                Err(error) => diagnostics.push(Refusal::degraded(
                    "PEB.Ldr",
                    format!(
                        "the loader's module lists could not be read out of this dump, so no image is in this set by its Ldr entry and no name in it comes from FullDllName or BaseDllName: {error:#}"
                    ),
                    MODULE_SET_LOADER_LISTS_UNREADABLE,
                )),
            }
        }
        if presented_read && let Some((width, error)) = &other_unread {
            diagnostics.push(Refusal::note(
                format!("{}-bit PEB.Ldr", width.bits()),
                format!(
                    "the {}-bit world's loader lists were not read: {error:#}. The images only that world's Ldr names are in this set by another source or not at all, and its names are not compared",
                    width.bits()
                ),
                MODULE_SET_LOADER_WORLD_UNREAD,
            ));
        }
        checkpoint.check()?;

        // --- the memory manager's view ---
        let mut memory_info: Option<Vec<InfoRow>> = None;
        match self.get_dump().get_stream::<MinidumpMemoryInfoList>() {
            Ok(infos) => {
                // The count is the file's: refuse a list past the ceiling
                // before building anything on it, as the hidden door does.
                let count = infos.iter().take(MAX_MEMORY_INFO_ROWS + 1).count();
                if count > MAX_MEMORY_INFO_ROWS {
                    diagnostics.push(Refusal::degraded(
                        "MemoryInfoListStream",
                        format!(
                            "the dump's memory-info list has more than MAX_MEMORY_INFO_ROWS ({MAX_MEMORY_INFO_ROWS}) rows ({count} counted before the walk stopped), so it is not walked: no image is in this set by its MEM_IMAGE region, and a swept header's region type is not known"
                        ),
                        MODULE_SET_NO_MEMORY_INFO,
                    ));
                } else {
                    let (rows, entry) = resolve_rows(
                        infos
                            .iter()
                            .map(|info| InfoRow {
                                base: info.raw.base_address,
                                allocation_base: info.raw.allocation_base,
                                size: info.raw.region_size,
                                state: info.raw.state,
                                protection: info.raw.protection,
                                kind: info.raw._type,
                                allocation_protection: info.raw.allocation_protection,
                            })
                            .collect(),
                    );
                    if let Some(entry) = entry {
                        diagnostics.push(entry);
                    }
                    memory_info = Some(rows);
                }
            }
            Err(error) => diagnostics.push(Refusal::degraded(
                "MemoryInfoListStream",
                format!(
                    "{}, so no image is in this set by its MEM_IMAGE region and a swept header's region type is not known: on this dump the sweep's layout test is the only evidence that a header is an image a loader mapped",
                    match error {
                        minidump::Error::StreamNotFound => "the dump has no memory-info list (it was written without MiniDumpWithFullMemoryInfo)".to_string(),
                        other => format!("the dump's memory-info list is present but cannot be read ({other})"),
                    }
                ),
                MODULE_SET_NO_MEMORY_INFO,
            )),
        }

        // Fix round 3: **is `AllocationBase` worth anything in this dump?** A writer
        // that is neither dbghelp nor cdb was found recording each region's own
        // `BaseAddress` there (the owner's L2Reborn dump: every section of every
        // module its own "allocation"), so grouping by it turned 166 modules into
        // 919 images. Checked **per image** against the images whose headers the
        // dump holds (the security review of `81442119`: a per-dump verdict let one
        // edited row switch the stronger witness off everywhere). Where it is not
        // recorded it is not a contradiction, and never a source of images.
        let header_proven: Vec<(u64, u64)> = set
            .modules
            .iter()
            .filter_map(|module| Some((module.base, module.extent.header?)))
            .collect();
        let witness = memory_info
            .as_ref()
            .map(|rows| AllocationWitness::of(rows, &header_proven));
        if let Some(witness) = &witness {
            for entry in witness.refusals(WITNESS_CONSEQUENCE) {
                diagnostics.push(entry);
            }
        }
        // `AllocationBase` is evidence for this row / this image.
        let trusts_row = |row: &InfoRow| witness.as_ref().is_some_and(|w| w.trusts_row(row));
        // The rows whose `AllocationBase` is read: those of images that record it,
        // and, where the writer records it, those no judged image holds.
        let trusted_rows: Vec<InfoRow> = memory_info
            .iter()
            .flatten()
            .filter(|row| trusts_row(row))
            .copied()
            .collect();

        // The allocations, where they can be believed — for the allocation
        // witness only, out of the trusted rows. `image_allocations` also names
        // the rows it must leave out (`PE0076`) among those.
        let image_allocations_found = memory_info
            .as_ref()
            .map(|_| image_allocations(&trusted_rows, &mut diagnostics))
            .unwrap_or_default();

        // The images the region types show, grouped by headers and contiguity
        // (`image_runs`): a run starts at a known base or at a captured PE header,
        // takes the contiguous `MEM_IMAGE` rows up to that header's `SizeOfImage`,
        // and a run nothing starts is one "image region with no header" per
        // contiguous run — never one per row. Allocation bases split runs only
        // where they are read, and no row carries a run across a captured header
        // on a 64 KiB boundary (`granule_headers`).
        let known: std::collections::HashMap<u64, Option<u64>> = set
            .modules
            .iter()
            .map(|module| (module.base, module.extent.header))
            .collect();
        let (runs, granule_headers) = match &memory_info {
            Some(rows) => {
                let granule_headers = granule_headers(&memory, checkpoint)?;
                let runs = image_runs(
                    rows,
                    &known,
                    |base| size_of_image_at(&memory, base),
                    &granule_headers,
                    |row| trusts_row(row),
                );
                (runs, granule_headers)
            }
            None => (Vec::new(), Vec::new()),
        };
        let starts: Vec<u64> = granule_headers
            .iter()
            .copied()
            .chain(known.keys().copied())
            .collect();
        let seconds =
            ExtentWitnesses::new(witness.as_ref(), image_allocations_found, &runs, starts);
        for module in &mut set.modules {
            module.extent =
                seconds.extent(module.base, module.extent.claimed, module.extent.header);
            module.header_verdict =
                header_verdict(&module.provenance, false, seconds.trusts(module.base));
        }
        for run in runs.iter().filter(|run| !run.known) {
            // The run's own extent when the header is not readable: a *claim*,
            // and `ModuleExtent.header` is then `None`, so the extent is
            // unproven and suppresses nothing. Falling back the other way — no
            // size at all — would make the region invisible.
            let size = run.size();
            if set.already_holds(run.base, size) {
                continue;
            }
            set.push(
                SetModule {
                    base: run.base,
                    size,
                    provenance: ModuleProvenance::MappedImageRegion {
                        region: (run.base, run.extent),
                    },
                    header_verdict: HeaderVerdict::MemoryManager,
                    name: None,
                    other_names: Vec::new(),
                    extent: ModuleExtent {
                        claimed: size,
                        header: run.header,
                        allocation: seconds.allocation(run.base),
                        typed: (!seconds.trusts(run.base)).then_some(run.typed()),
                    },
                    bytes: ModuleCapture {
                        captured: 0,
                        header: false,
                    },
                },
                &mut diagnostics,
            )?;
        }
        checkpoint.check()?;

        // --- the bytes ---
        //
        // What the sweep may skip, and what it may not (`SweepSkip`). A header
        // **at** a base the set already holds is that image. A header *inside*
        // another image's range is skipped only when that image's extent is
        // **proven** — its own header declares it and a second witness agrees — so
        // an over-claiming or tampered entry hides nothing, and on a dump with no
        // memory-info list nothing is proven and nothing is skipped. Even a proven
        // range hides no header on a 64 KiB boundary — where every mapping begins
        // — nor one at a `MEM_IMAGE` allocation base of its own where allocation
        // bases are read, because two images cannot own the same bytes and both
        // are then reported with a `PE0228`.
        let allocation_bases: std::collections::HashSet<u64> =
            trusted_rows.iter().map(|row| row.allocation_base).collect();
        let skip = SweepSkip::new(&set.modules, set.bases.clone(), allocation_bases);
        let candidates = header_sweep(&memory, &|address| skip.skips(address), checkpoint)?;
        checkpoint.check()?;
        // One rule for both doors (`judge_header`, the security review of
        // `94a83ba4`): a header outside every `MEM_IMAGE` image is a module of this
        // process when the region holding it is executable, or when its own
        // allocation has a committed executable region where that allocation's
        // base is read — the manual-map shape, `VirtualAlloc` plus a copy — and is
        // PE bytes in data memory when the allocation is read and has none. Where
        // the memory-info list does not decide it (no list, no row holding it, or
        // an allocation base not read) the bytes do: the layout test, and a claim
        // the header sits inside. See this module's doc for what the layout test
        // was calibrated against.
        let in_an_image = run_spans(&runs);
        // Every *claimed* range, for classifying a candidate inside one — never
        // for suppressing it (`ClaimIndex`).
        let claims = ClaimIndex::new(&set.modules);
        let addresses: Vec<u64> = candidates.iter().map(|&(base, _, _)| base).collect();
        let witnesses = header_witnesses(
            memory_info.as_deref().unwrap_or_default(),
            &addresses,
            |row| trusts_row(row),
        );
        for (&(base, section_count, size_of_image), &witness) in candidates.iter().zip(&witnesses) {
            if in_an_image.contains(base) {
                // Inside a `MEM_IMAGE` image the region types show. A header on a
                // 64 KiB boundary begins an image of its own (`image_runs`). An
                // off-granule header in a run whose extent is not proven is named
                // (`PE0230`), not dropped. A proven extent already absorbed it
                // (`SweepSkip`).
                if !base.is_multiple_of(GRANULE)
                    && let Some(run) = runs.iter().find(|run| {
                        base > run.base
                            && u128::from(base) < u128::from(run.base) + u128::from(run.span())
                    })
                {
                    diagnostics.push(header_inside_unproven_run(base, run.base));
                }
                continue;
            }
            let layout = header_layout(&memory, base);
            let HeaderCall {
                admit,
                inside,
                entry,
            } = call_header(base, witness, layout, &claims);
            if admit {
                let provenance = match inside {
                    Some(inside) => ModuleProvenance::InsideClaimedRange {
                        inside,
                        section_count,
                        layout,
                    },
                    None => ModuleProvenance::HeaderSweep {
                        section_count,
                        layout,
                    },
                };
                let executable = witness.own == Some(true) || witness.allocation == Some(true);
                set.push(
                    SetModule {
                        base,
                        size: u64::from(size_of_image),
                        header_verdict: header_verdict(&provenance, executable, false),
                        provenance,
                        name: None,
                        other_names: Vec::new(),
                        extent: ModuleExtent {
                            claimed: u64::from(size_of_image),
                            header: Some(u64::from(size_of_image)),
                            allocation: seconds.allocation(base),
                            typed: None,
                        },
                        bytes: ModuleCapture {
                            captured: 0,
                            header: true,
                        },
                    },
                    &mut diagnostics,
                )?;
            }
            if let Some(entry) = entry {
                diagnostics.push(entry);
            }
        }
        checkpoint.check()?;

        let mut modules = set.modules;

        // --- names: the sources above, the image's own bytes, and whether they agree ---
        //
        // A name the sources disagree about is not resolved in silence (fix round
        // M-FINAL, I-2): the first by authority is `name`, every other whose file
        // part differs is kept in `other_names`, and a `PE0233` says so.
        let mut stride = checkpoint.stride(cancel::PER_READ);
        for module in &mut modules {
            if stride.tick() {
                checkpoint.check()?;
            }
            let export = export_directory_name(&memory, module.base).map(|text| ModuleName {
                text,
                source: ModuleNameSource::ExportDirectory,
            });
            if module.name.is_none() {
                module.name = export.clone().or_else(|| {
                    pdb_path(&memory, module.base).map(|text| ModuleName {
                        text,
                        source: ModuleNameSource::DebugDirectoryPdbPath,
                    })
                });
            }
            let Some(chosen) = module.name.clone() else {
                diagnostics.push(Refusal::degraded(
                    format!("{:#x}", module.base),
                    format!(
                        "the image at {:#x} ({:#x} bytes, in this set by its {}) is in no source that names it: the module list does not hold it, no Ldr entry was read for it, its export directory names no DLL and its debug directory carries no PDB path. It is reported by address, and it is not reported as named",
                        module.base,
                        module.size,
                        module.provenance.source()
                    ),
                    MODULE_SET_UNNAMED,
                ));
                continue;
            };
            let candidates = ldr_names
                .get(&module.base)
                .into_iter()
                .flatten()
                .cloned()
                .chain(export);
            module.other_names = disagreeing_names(&chosen, candidates);
            if !module.other_names.is_empty() {
                diagnostics.push(Refusal::note(
                    format!("{:#x}", module.base),
                    format!(
                        "the sources disagree about the name of the image at {:#x}: {} says {:?}, and {}. The first is reported as its name and the others are kept beside it; none is chosen in silence",
                        module.base,
                        chosen.source.label(),
                        chosen.text,
                        module
                            .other_names
                            .iter()
                            .map(|name| format!("{} says {:?}", name.source.label(), name.text))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                    MODULE_SET_NAMES_DISAGREE,
                ));
            }
        }

        // --- what the dump holds of each ---
        let captured = Captured::new(
            self.get_memory_regions()
                .values()
                // A captured range whose end does not fit in a `u64` is left out,
                // so a module overlapping it is reported with *fewer* captured
                // bytes than the dump holds — and `PE0223` over-reports rather
                // than under-reports what nothing can be read out of.
                .filter_map(|&(base, size)| {
                    Some((base, base.checked_add(u64::try_from(size).ok()?)?))
                })
                .collect(),
        );
        let mut stride = checkpoint.stride(cancel::PER_ITEM);
        for module in &mut modules {
            if stride.tick() {
                checkpoint.check()?;
            }
            module.bytes = bytes_of(&captured, &memory, module.base, module.size);
        }
        modules.sort_by(|a, b| a.base.cmp(&b.base).then_with(|| a.size.cmp(&b.size)));
        for entry in counted_entries(&modules) {
            diagnostics.push(entry);
        }
        for (first, second) in overlapping_images(&modules) {
            let (a, b) = (&modules[first], &modules[second]);
            diagnostics.push(Refusal::degraded(
                format!("{:#x}", b.base),
                format!(
                    "two images of this set overlap: {} at {:#x} by its {} claims {:#x} bytes (extent {}) and {} at {:#x} by its {} claims {:#x} bytes (extent {}). Both are reported — an image inside another's claimed range is a separate image here, which is what an over-claiming or tampered entry would otherwise hide",
                    a.label(),
                    a.base,
                    a.provenance.source(),
                    a.size,
                    if a.extent.is_proven() { "proven" } else { "unproven" },
                    b.label(),
                    b.base,
                    b.provenance.source(),
                    b.size,
                    if b.extent.is_proven() { "proven" } else { "unproven" }
                ),
                MODULE_SET_IMAGES_OVERLAP,
            ));
        }

        Ok(ModuleSet {
            modules,
            diagnostics,
        })
    }
}

/// What this dump's `MINIDUMP_MEMORY_INFO.AllocationBase` can be trusted for,
/// **image by image** (task MODSRC fix round 3; per image since the security
/// review of `81442119`).
///
/// Each image whose header the dump holds is judged by its own committed
/// `MEM_IMAGE` rows: every one naming the image's base means the field is
/// recorded *for that image*; one naming another base means it is not, *for that
/// image only*. The earlier per-dump verdict let one edited row turn the stronger
/// witness off for every image of the dump. A row no judged image holds is
/// trusted when [most](Self::dump_records) judged images record the field — what
/// the writer does — and not otherwise.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct AllocationWitness {
    /// The header-proven images, `(base, SizeOfImage)`, sorted, one per base.
    images: Vec<(u64, u64)>,
    /// Per image that had a committed `MEM_IMAGE` row to check: whether every
    /// such row names the image's base.
    verdicts: std::collections::BTreeMap<u64, bool>,
    /// Rows naming another base than their image's.
    bad_rows: usize,
    /// Of those rows, the ones whose `AllocationBase` is their own
    /// `BaseAddress` — the shape the owner's L2Reborn writer has.
    own_base: usize,
}

/// What both doors do where `AllocationBase` is not read, said in the `PE0231`.
pub(super) const WITNESS_CONSEQUENCE: &str = "Where it is not read, rows are grouped into images by their headers and region types, no image is made from an allocation base, an extent's second witness is its typed run rather than its allocation, and a swept header is judged by its own region's protection and its layout rather than by its allocation";

/// How many images a `PE0232` lists by base before it counts the rest.
const INCONSISTENT_IMAGES_LISTED: usize = 32;

impl AllocationWitness {
    /// Check `AllocationBase` against the images whose headers the dump holds,
    /// `images` as `(base, SizeOfImage)`: each committed `MEM_IMAGE` row is held
    /// to the image with the greatest base at or below it whose `[base, base +
    /// SizeOfImage)` holds it, so an image's neighbour's rows are its neighbour's.
    /// `O((rows + images) log images)`: each row is looked up once.
    pub(super) fn of(rows: &[InfoRow], images: &[(u64, u64)]) -> Self {
        let mut sorted: Vec<(u64, u64)> = images.to_vec();
        sorted.sort_unstable();
        sorted.dedup_by_key(|&mut (base, _)| base);
        let mut witness = AllocationWitness {
            images: sorted,
            verdicts: std::collections::BTreeMap::new(),
            bad_rows: 0,
            own_base: 0,
        };
        for row in rows {
            step();
            if row.kind != MEM_IMAGE || row.state != MEM_COMMIT {
                continue;
            }
            let Some(base) = witness.holder(row.base) else {
                continue;
            };
            let consistent = row.allocation_base == base;
            let verdict = witness.verdicts.entry(base).or_insert(true);
            *verdict &= consistent;
            if !consistent {
                witness.bad_rows += 1;
                if row.allocation_base == row.base {
                    witness.own_base += 1;
                }
            }
        }
        witness
    }

    /// The base of the judged image whose `[base, base + SizeOfImage)` holds
    /// `address` — the one with the greatest base at or below it.
    fn holder(&self, address: u64) -> Option<u64> {
        let at = self.images.partition_point(|&(base, _)| base <= address);
        let &(base, size) = self.images.get(at.checked_sub(1)?)?;
        (u128::from(address) < u128::from(base) + u128::from(size)).then_some(base)
    }

    /// Images whose rows all name their base.
    pub(super) fn recorded(&self) -> usize {
        self.verdicts.values().filter(|&&recorded| recorded).count()
    }

    /// Images with a row naming another base.
    pub(super) fn unrecorded(&self) -> usize {
        self.verdicts
            .values()
            .filter(|&&recorded| !recorded)
            .count()
    }

    /// The writer records the field: **more** of the judged images record it
    /// than do not. Nothing judged is not a writer that records it — an
    /// unchecked witness is not one.
    pub(super) fn dump_records(&self) -> bool {
        self.recorded() > self.unrecorded()
    }

    /// `AllocationBase` is evidence for the image at `base`: its own verdict
    /// where it was judged, the writer's where it was not.
    pub(super) fn trusts(&self, base: u64) -> bool {
        self.verdicts
            .get(&base)
            .copied()
            .unwrap_or_else(|| self.dump_records())
    }

    /// `row`'s `AllocationBase` is evidence: the verdict of the judged image
    /// holding it, or the writer's for a row no judged image holds.
    pub(super) fn trusts_row(&self, row: &InfoRow) -> bool {
        match self.holder(row.base) {
            Some(base) => self.trusts(base),
            None => self.dump_records(),
        }
    }

    /// What this witness says about the dump, for its diagnostics: a `PE0231`
    /// when the field is not evidence somewhere (once per dump), and a `PE0232`
    /// when the dump records it for most images and not for some — which no
    /// writer does. `consequence` is the caller's sentence for what it does
    /// instead where the field is not read.
    pub(super) fn refusals(&self, consequence: &str) -> Vec<Refusal> {
        let (recorded, unrecorded) = (self.recorded(), self.unrecorded());
        let checked = recorded + unrecorded;
        let mut entries = Vec::new();
        if checked == 0 {
            entries.push(Refusal::degraded(
                "MemoryInfoListStream",
                format!(
                    "the memory-info list's AllocationBase could not be checked: no image whose header this dump holds has a MEM_IMAGE row to check it against, so AllocationBase is not read as evidence anywhere in this dump. {consequence}"
                ),
                MODULE_SET_ALLOCATION_BASES_UNRECORDED,
            ));
            return entries;
        }
        if unrecorded == 0 {
            return entries;
        }
        let reach = if self.dump_records() {
            "for those images, and it is still read for the rest"
        } else {
            "for those images, nor for any row no such image holds, because most images do not record it either"
        };
        entries.push(Refusal::degraded(
            "MemoryInfoListStream",
            format!(
                "the memory-info list does not record allocation bases for every image: in {unrecorded} of the {checked} images whose headers this dump holds, {} MEM_IMAGE rows name an AllocationBase other than the image's own base ({} of them their own BaseAddress), so AllocationBase is not read as evidence {reach}. {consequence}",
                self.bad_rows, self.own_base
            ),
            MODULE_SET_ALLOCATION_BASES_UNRECORDED,
        ));
        if self.dump_records() {
            let listed: Vec<String> = self
                .verdicts
                .iter()
                .filter(|&(_, &recorded)| !recorded)
                .take(INCONSISTENT_IMAGES_LISTED)
                .map(|(base, _)| format!("{base:#x}"))
                .collect();
            let more = unrecorded.saturating_sub(listed.len());
            entries.push(Refusal::degraded(
                "MemoryInfoListStream",
                format!(
                    "the memory-info list is inconsistent with itself: it records allocation bases for {recorded} of the {checked} images whose headers this dump holds and not for {unrecorded} ({}{}). A writer either records the field or does not, so one dump doing both is a sign that rows were edited rather than a writer's habit; AllocationBase is not read for those images",
                    listed.join(", "),
                    if more > 0 { format!(" and {more} more") } else { String::new() }
                ),
                MODULE_SET_ALLOCATION_BASES_INCONSISTENT,
            ));
        }
        entries
    }
}

/// What a swept header is, by the one rule both doors apply ([`judge_header`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SweptHeader {
    /// A module of the process by the memory manager: its own region, or its
    /// allocation where that is read, is executable.
    Module,
    /// Not decided by the memory-info list nor by its bytes — including a
    /// mapped layout in memory nothing executable names: reported, with a
    /// `PE0226`.
    Undecided,
    /// PE bytes in data memory, from the **memory manager's** evidence only
    /// (fix round M-FINAL2, I-C): every row of the header's allocation is a
    /// `MEM_MAPPED` view and none has an execute bit in `Protect` or
    /// `AllocationProtect` — a data-file view, which cannot run. The bytes are
    /// never this evidence: the process writes them.
    DataMemory,
}

/// What the memory-info list says about a swept header, for [`judge_header`]
/// ([`header_witnesses`](super::header_witnesses)).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct HeaderWitness {
    /// The first row holding it is committed and executable; `None` where no
    /// row holds it.
    pub(super) own: Option<bool>,
    /// An executable row names its allocation (where that allocation base is
    /// read and consistent) or its own address as an allocation.
    pub(super) allocation: Option<bool>,
    /// Every row of its allocation is a `MEM_MAPPED` view with no execute bit in
    /// `Protect` or `AllocationProtect` (fix round M-FINAL2, I-C).
    pub(super) data_view: bool,
    /// The holding row's `Type`, for what a diagnostic says.
    pub(super) kind: Option<u32>,
}

/// Whether a page-aligned PE header outside every `MEM_IMAGE` image is a module
/// of the process — **one** function for both doors (the security review of
/// `94a83ba4`).
///
/// **Two adversaries** (fix round M-FINAL2). The process writes its own memory,
/// so every byte of the header — the layout, `SizeOfHeaders`, any field — is
/// evidence the target controls, and is never what makes a header "data". The
/// memory manager's fields are beyond the target; only a dump editor changes
/// them, and against it no single field may flip the answer. So: anything
/// executable makes it a module; a `MEM_MAPPED` data view across its whole
/// allocation ([`HeaderWitness::data_view`]) makes it data; every other header
/// a row holds is [`SweptHeader::Undecided`] (`PE0226`, which the strict
/// hidden-module door refuses) whatever its layout says — a file layout is a
/// hint carried in the diagnostic. A header no row holds is undecided the same
/// way: the layout is the hint, not a verdict that the bytes are data.
pub(super) fn judge_header(
    witness: HeaderWitness,
    layout: impl FnOnce() -> HeaderLayout,
) -> SweptHeader {
    if witness.own == Some(true) || witness.allocation == Some(true) {
        return SweptHeader::Module;
    }
    if witness.own.is_some() {
        return if witness.data_view {
            SweptHeader::DataMemory
        } else {
            SweptHeader::Undecided
        };
    }
    // No row holds the header. The layout is read so the caller can carry it
    // as a hint; it does not decide. A file layout used to be data memory.
    let _hint = layout();
    SweptHeader::Undecided
}

/// A memory-info `Type` by name, for a message.
pub(super) fn region_type(kind: Option<u32>) -> &'static str {
    match kind {
        Some(MEM_IMAGE) => "MEM_IMAGE",
        Some(MEM_MAPPED) => "MEM_MAPPED",
        Some(MEM_PRIVATE) => "MEM_PRIVATE",
        Some(_) => "an unknown region type",
        None => "no memory-info row",
    }
}

impl SweptHeader {
    /// The memory-info list decided it ([`Module`](Self::Module) or
    /// [`DataMemory`](Self::DataMemory)); otherwise the bytes did, and a claim
    /// the header sits inside is all else the dump can say about it.
    pub(super) fn by_the_memory_manager(self) -> bool {
        matches!(self, Self::Module | Self::DataMemory)
    }
}

/// The spans of the images the region types show, `[base, base + extent)` —
/// what both doors hold a swept header against. A run whose rows reach past
/// what its own header's `SizeOfImage` allows ([`TypedRun::confirms`] says no)
/// spans no further than that `SizeOfImage` (fix round M-FINAL2, I-B): one
/// enlarged `RegionSize` must not carry an image over its neighbour's headers.
pub(super) fn run_spans(runs: &[ImageRun]) -> Spans {
    Spans::new(
        runs.iter()
            .map(|run| (run.base, u128::from(run.base) + u128::from(run.span())))
            .collect(),
    )
}

/// The `PE0230` for an off-granule header inside a `MEM_IMAGE` run whose extent
/// is not proven. A proven extent absorbs the header and says nothing.
pub(super) fn header_inside_unproven_run(base: u64, run_base: u64) -> Refusal {
    Refusal::degraded(
        format!("{base:#x}"),
        format!(
            "a page-aligned MZ/PE header at {base:#x} inside the MEM_IMAGE run at {run_base:#x}, whose extent is not proven: whether it is that image's own bytes or another image is not told apart by this dump, so it is reported as undecided rather than dropped"
        ),
        MODULE_SET_INSIDE_CLAIMED_RANGE,
    )
}

/// The `PE0226` both doors say for a [`SweptHeader::Undecided`] header.
pub(super) fn undecided_header(base: u64, layout: HeaderLayout, kind: Option<u32>) -> Refusal {
    let hint = match layout {
        HeaderLayout::FileLayout => {
            "file layout: likely a PE file read into a buffer — a hint from bytes the process writes, not a verdict"
        }
        HeaderLayout::Mapped => {
            "mapped layout: likely an image a loader or a manual mapper laid out"
        }
        HeaderLayout::Undecided => "layout undecided",
    };
    Refusal::degraded(
        format!("{base:#x}"),
        format!(
            "the image at {base:#x} ({}) is reported and whether a loader mapped it is not decided ({hint}; {}): no executable row names its allocation or its address, and its allocation is not a MEM_MAPPED data view — the shape of a heap buffer holding a PE file, of a sleep-masked image, and of an edited AllocationBase alike. It is reported as a module, because an image dropped in silence is the defect this door exists to close; a consumer that must not read a PE file lying in memory filters on the layout",
            region_type(kind),
            layout.why()
        ),
        MODULE_SET_LAYOUT_UNDECIDED,
    )
}

/// What one door does with a swept header outside every `MEM_IMAGE` image
/// ([`call_header`]).
#[derive(Debug, Clone, PartialEq)]
pub(super) struct HeaderCall {
    /// It is a module of the process, or may be one and is reported as
    /// undecided.
    pub(super) admit: bool,
    /// The image whose **claimed** range holds it, where that claim is all the
    /// dump can say about it besides the bytes: the header is then undecidable
    /// (`PE0230`), never absorbed into the claim and never assumed separate.
    pub(super) inside: Option<u64>,
    /// What to say about it: `PE0230` inside a claim, `PE0226` undecided,
    /// `PE0225` not a module; `None` for a module the memory manager or the
    /// layout decided.
    pub(super) entry: Option<Refusal>,
}

/// The one call both doors make on a swept header at `base` that no image's
/// **proven** extent absorbed ([`SweepSkip`]) and no `MEM_IMAGE` image holds:
/// [`judge_header`] on its witnesses and `layout`, and — where the memory-info
/// list did not decide it — the claimed range it sits inside (`claims`), which
/// makes it undecidable rather than known either way (the security review of
/// b6b12774). A claimed range never suppresses it.
pub(super) fn call_header(
    base: u64,
    witness: HeaderWitness,
    layout: HeaderLayout,
    claims: &ClaimIndex,
) -> HeaderCall {
    let verdict = judge_header(witness, || layout);
    let inside = if verdict.by_the_memory_manager() {
        None
    } else {
        claims.claimant_of(base)
    };
    let (admit, entry) = match (inside, verdict) {
        (Some(inside), _) => (
            true,
            Some(Refusal::degraded(
                format!("{base:#x}"),
                format!(
                    "a page-aligned MZ/PE header at {base:#x} inside the claimed range of the image at {inside:#x}, which no second witness proves, on a dump whose memory-info list cannot say whether an image is mapped there: a module of this process and PE-like data inside that image ({}) are not told apart from these bytes, so it is reported as undecided rather than treated as known either way",
                    layout.why()
                ),
                MODULE_SET_INSIDE_CLAIMED_RANGE,
            )),
        ),
        (None, SweptHeader::Module) => (true, None),
        (None, SweptHeader::DataMemory) => (
            false,
            Some(Refusal::note(
                format!("{base:#x}"),
                format!(
                    "a page-aligned MZ/PE header at {base:#x} that no module, no Ldr entry and no MEM_IMAGE image covers, in an allocation every row of which is a MEM_MAPPED view with no execute bit in Protect or AllocationProtect: a data-file view, which cannot run, so these are PE bytes in data memory and not a module of this process (the bytes say: {})",
                    layout.why()
                ),
                MODULE_SET_NOT_A_MAPPED_IMAGE,
            )),
        ),
        (None, SweptHeader::Undecided) => {
            (true, Some(undecided_header(base, layout, witness.kind)))
        }
    };
    HeaderCall {
        admit,
        inside,
        entry,
    }
}

/// The second witnesses of an image's extent, for both doors: the `MEM_IMAGE`
/// allocation at its base where [`AllocationWitness`] reads that image's
/// allocation bases, and its typed run ([`TypedRun`]) where it does not.
pub(super) struct ExtentWitnesses<'w> {
    witness: Option<&'w AllocationWitness>,
    /// `(AllocationBase, extent)` of the trusted rows, sorted by base.
    allocations: Vec<(u64, u64)>,
    /// The typed run of each image a source already holds (`run.known`).
    typed_at: std::collections::HashMap<u64, TypedRun>,
    /// Every address another image starts at, sorted: a captured PE header on
    /// a 64 KiB granule, and every base a source holds.
    starts: Vec<u64>,
}

impl<'w> ExtentWitnesses<'w> {
    /// `starts` are the addresses an image starts at (captured PE headers on
    /// a 64 KiB granule and the bases a source holds), in any order.
    pub(super) fn new(
        witness: Option<&'w AllocationWitness>,
        allocations: Vec<(u64, u64)>,
        runs: &[ImageRun],
        mut starts: Vec<u64>,
    ) -> Self {
        starts.sort_unstable();
        starts.dedup();
        ExtentWitnesses {
            witness,
            allocations,
            typed_at: runs
                .iter()
                .filter(|run| run.known)
                .map(|run| (run.base, run.typed()))
                .collect(),
            starts,
        }
    }

    /// The first address another image starts at strictly inside
    /// `(base, base + claimed)`.
    fn start_inside(&self, base: u64, claimed: u64) -> Option<u64> {
        let end = u128::from(base) + u128::from(claimed);
        let at = self.starts.partition_point(|&start| start <= base);
        self.starts
            .get(at)
            .copied()
            .filter(|&start| u128::from(start) < end)
    }

    /// `AllocationBase` is evidence for the image at `base` (false with no
    /// memory-info list).
    pub(super) fn trusts(&self, base: u64) -> bool {
        self.witness.is_some_and(|witness| witness.trusts(base))
    }

    /// The extent of the trusted `MEM_IMAGE` allocation at `base`.
    pub(super) fn allocation(&self, base: u64) -> Option<u64> {
        if !self.trusts(base) {
            return None;
        }
        let at = self
            .allocations
            .partition_point(|&(allocation, _)| allocation < base);
        self.allocations
            .get(at)
            .filter(|&&(allocation, _)| allocation == base)
            .map(|&(_, extent)| extent)
    }

    /// The extent of an image a source holds at `base`, with its witnesses: the
    /// allocation where it is read, the typed run where it is not (and no run is
    /// typed without a memory-info list).
    pub(super) fn extent(&self, base: u64, claimed: u64, header: Option<u64>) -> ModuleExtent {
        ModuleExtent {
            claimed,
            header,
            allocation: self.allocation(base),
            // The standing rule: a PE header on a 64 KiB granule, or a known
            // base, is never absorbed by another image's extent. One strictly
            // inside the claim is foreign to it wherever the typed run ends
            // (a row clipped by `PE0234` can end it short of that header,
            // inside the one-granule allowance of `TypedRun::confirms`).
            typed: if self.trusts(base) {
                None
            } else {
                self.typed_at.get(&base).copied().map(|mut typed| {
                    if let Some(start) = self.start_inside(base, claimed) {
                        typed.foreign = Some(typed.foreign.map_or(start, |at| at.min(start)));
                    }
                    typed
                })
            },
        }
    }
}

/// One image the memory-info list's region types show.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ImageRun {
    /// Where the run starts: a known base, a captured PE header, or the first
    /// row of a run nothing else starts.
    pub(super) base: u64,
    /// Bytes from `base` to the end of the last row it owns.
    pub(super) extent: u64,
    /// `SizeOfImage` of a PE header at `base`, when one is captured there.
    pub(super) header: Option<u64>,
    /// `base` is an image the set already holds (listed, `Ldr`): this run is
    /// that image's typed witness rather than an image of its own.
    pub(super) known: bool,
    /// The first address inside its header's range that is not it — see
    /// [`TypedRun::foreign`].
    pub(super) foreign: Option<u64>,
}

impl ImageRun {
    /// The image's size, for both doors: its header's `SizeOfImage` where one is
    /// captured at its base, else the bytes its rows reach.
    pub(super) fn size(&self) -> u64 {
        self.header.unwrap_or(self.extent)
    }

    /// A captured PE header begins it on a 64 KiB boundary — where a mapping of
    /// its own can begin — so no range, claimed or proven, absorbs it.
    pub(super) fn span(&self) -> u64 {
        match self.header {
            Some(header) if !self.typed().confirms(header) => self.extent.min(page_up(header)),
            _ => self.extent,
        }
    }

    pub(super) fn begins_a_mapping(&self) -> bool {
        self.header.is_some() && self.base.is_multiple_of(GRANULE)
    }

    fn typed(&self) -> TypedRun {
        TypedRun {
            reach: self.extent,
            foreign: self.foreign,
        }
    }
}

/// Group the committed memory-info rows into images by **headers and region
/// types**, not by `AllocationBase` alone (fix round 3's ruling).
///
/// An image starts at a row that begins at a `known` base (`base ->
/// SizeOfImage of its header`, when captured), or at a captured PE header at a 64
/// KiB boundary (`header_size_at`) — where the memory manager maps images — or at
/// a `MEM_IMAGE` row nothing else owns. With a header it owns every `MEM_IMAGE`
/// row up to its `SizeOfImage`, **across gaps** (64 KiB section alignment leaves
/// unlisted space between sections); past its `SizeOfImage`, the contiguous rows
/// of its own allocation — named so where the row's allocation base is
/// `recorded`, and otherwise those not beginning on a 64 KiB boundary, where no
/// other allocation can begin; without a header, the rows contiguous with it. A
/// committed row of another type inside a header's range, and another image
/// starting inside it, end the ownership and are recorded as `foreign`: the rows
/// after are a run of their own, so nothing a wrong `SizeOfImage` covers is
/// hidden by it. Where both the run's first row and a later row are `recorded`, a
/// row naming another allocation also ends the ownership.
///
/// **A captured header on a 64 KiB boundary is never inside a row.** Every row is
/// cut at each address of `granule_headers` (sorted) strictly inside it
/// ([`cut_at_headers`]), so the piece from that header on begins there and starts
/// an image of its own: no single row — edited, or written that way — can carry
/// one image's ownership across another image's header, and the typed witness of
/// the first then names it `foreign` rather than confirming a range over it (the
/// security review of `81442119`).
///
/// Rows repeated at one base (the owner's writer lists some twice) count once;
/// reserved and free rows are part of no image and foreign to none.
/// `O((rows + headers) log rows)`.
pub(super) fn image_runs(
    rows: &[InfoRow],
    known: &std::collections::HashMap<u64, Option<u64>>,
    header_size_at: impl Fn(u64) -> Option<u64>,
    granule_headers: &[u64],
    recorded: impl Fn(&InfoRow) -> bool,
) -> Vec<ImageRun> {
    let mut sorted: Vec<InfoRow> = rows
        .iter()
        .filter(|row| row.state == MEM_COMMIT && row.end().is_some())
        .copied()
        .collect();
    sorted.sort_unstable_by(|a, b| a.base.cmp(&b.base).then(b.size.cmp(&a.size)));
    sorted.dedup_by_key(|row| row.base);
    let pieces = cut_at_headers(sorted, granule_headers);
    let starts_an_image = |base: u64| -> bool {
        known.contains_key(&base)
            || (base.is_multiple_of(GRANULE) && header_size_at(base).is_some())
    };
    let mut runs: Vec<ImageRun> = Vec::new();
    // The run being built, its header's end (when it has one), and its
    // allocation (when its first row's is recorded).
    let mut current: Option<(ImageRun, Option<u128>, Option<u64>)> = None;
    for row in &pieces {
        step();
        let Some(end) = row.end() else {
            continue;
        };
        let image = row.kind == MEM_IMAGE;
        let row_allocation = recorded(row).then_some(row.allocation_base);
        let mut owned = false;
        let mut close = false;
        if let Some((run, limit, allocation)) = current.as_mut() {
            let run_end = u128::from(run.base) + u128::from(run.extent);
            let at = u128::from(row.base);
            let inside_limit = limit.is_some_and(|limit| at < limit);
            // Both allocations recorded: whether this row is the run's.
            let same_allocation = allocation
                .zip(row_allocation)
                .map(|(run_allocation, row_allocation)| run_allocation == row_allocation);
            if inside_limit || at == run_end {
                if !image {
                    // A committed row of another type inside the image's range:
                    // the claim is wrong past here, and so is the ownership — the
                    // rows after it are a run of their own.
                    if inside_limit {
                        run.foreign.get_or_insert(row.base);
                        close = true;
                    }
                } else if starts_an_image(row.base) || same_allocation == Some(false) {
                    // Another image begins inside this one's range.
                    if inside_limit {
                        run.foreign.get_or_insert(row.base);
                    }
                } else if limit.is_some()
                    && !inside_limit
                    && same_allocation.is_none()
                    && row.base.is_multiple_of(GRANULE)
                {
                    // Past the header's end, at an allocation boundary, with no
                    // recorded allocation to say whose it is: another allocation
                    // may begin here, so it is not taken.
                } else {
                    // Its own section; or, past the header's end, a row of its own
                    // allocation — named so where allocation bases are recorded,
                    // and otherwise one that does not begin on a 64 KiB boundary,
                    // where no other allocation can begin (Windows 11 maps a
                    // committed page past `SizeOfImage` in every image's
                    // allocation, measured on the corpus's `cdb /ma` dumps).
                    owned = true;
                    run.extent = end - run.base;
                }
            }
        }
        if close && let Some((run, _, _)) = current.take() {
            runs.push(run);
        }
        if owned || !image {
            continue;
        }
        if let Some((run, _, _)) = current.take() {
            runs.push(run);
        }
        let (header, is_known) = match known.get(&row.base) {
            Some(header) => (*header, true),
            None => (header_size_at(row.base), false),
        };
        let limit = header.map(|size| u128::from(row.base) + u128::from(page_up(size)));
        current = Some((
            ImageRun {
                base: row.base,
                extent: row.size,
                header,
                known: is_known,
                foreign: None,
            },
            limit,
            row_allocation,
        ));
    }
    if let Some((run, _, _)) = current {
        runs.push(run);
    }
    runs
}

/// `rows` (sorted by base, one per base) cut at every address of `headers`
/// (sorted) strictly inside one: the piece from a header on begins at it, so it
/// starts an image of its own in [`image_runs`]. Each header is cut once, in the
/// first row that holds it — an overlapping row after it is left whole, because
/// the piece the first row gave begins at the header all the same, and the run
/// the overlapping row extends then names it `foreign` or reaches past its claim.
/// Answered sorted by base, one per base (the larger at a shared base), as
/// `rows` were. `O((rows + headers) log rows)`.
fn cut_at_headers(rows: Vec<InfoRow>, headers: &[u64]) -> Vec<InfoRow> {
    let mut pieces = Vec::new();
    let mut next = 0usize;
    for row in rows {
        step();
        // Every row here has an end that fits (the caller filtered on it).
        let Some(end) = row.end() else {
            continue;
        };
        let mut piece = row;
        while headers
            .get(next)
            .is_some_and(|&header| header <= piece.base)
        {
            step();
            next += 1;
        }
        while let Some(&header) = headers.get(next)
            && header < end
        {
            step();
            let mut first = piece;
            first.size = header - piece.base;
            pieces.push(first);
            piece.base = header;
            piece.size = end - header;
            next += 1;
        }
        pieces.push(piece);
    }
    pieces.sort_unstable_by(|a, b| a.base.cmp(&b.base).then(b.size.cmp(&a.size)));
    pieces.dedup_by_key(|row| row.base);
    pieces
}

/// The extents of the images whose extent is **proven** — the only ranges the
/// sweep may skip headers inside.
fn proven_spans(modules: &[SetModule]) -> Spans {
    Spans::new(
        modules
            .iter()
            .filter(|module| module.extent.is_proven())
            .map(|module| {
                (
                    module.base,
                    u128::from(module.base) + u128::from(module.size),
                )
            })
            .collect(),
    )
}

/// The header sweep's skip rule, as one value, so the rule tested is the rule
/// that runs: an address the set already holds as a base, or one inside a
/// **proven** extent that is neither on a 64 KiB boundary nor an allocation base
/// of its own.
///
/// **Why 64 KiB** (ruling 2 of the security review of `81442119`): it is the
/// allocation granularity. `VirtualAlloc` and the memory manager's mapping of an
/// image section both begin on it, so a header there may begin an image of its
/// own however the range around it was proven — a proof can be forged out of one
/// dump's own bytes — and it is a candidate, reported with the overlap named
/// (`PE0228`) rather than absorbed. No mapping begins anywhere else, so a header
/// between boundaries inside a proven image is that image's bytes (a PE carried
/// in a resource), which is what the suppression exists for. **What stays
/// undecidable:** a header on a boundary inside a proven image may still be PE
/// bytes that image carries at a 64 KiB-aligned offset; this dump cannot say
/// which, and it is reported rather than suppressed.
pub(super) struct SweepSkip {
    bases: std::collections::HashSet<u64>,
    proven: Spans,
    allocation_bases: std::collections::HashSet<u64>,
}

impl SweepSkip {
    pub(super) fn new(
        modules: &[SetModule],
        bases: std::collections::HashSet<u64>,
        allocation_bases: std::collections::HashSet<u64>,
    ) -> Self {
        SweepSkip {
            bases,
            proven: proven_spans(modules),
            allocation_bases,
        }
    }

    pub(super) fn skips(&self, address: u64) -> bool {
        self.bases.contains(&address)
            || (self.proven.contains(address)
                && !address.is_multiple_of(GRANULE)
                && !self.allocation_bases.contains(&address))
    }
}

/// The entries that count or pair the images of a set **sorted by base**: one
/// `PE0223` for the images with no captured byte, a `PE0224` per two images at
/// one base, a `PE0227` per contradicted extent and one for the extents nothing
/// confirms — each said only when there is something to say.
fn counted_entries(modules: &[SetModule]) -> Vec<Refusal> {
    let mut entries = Vec::new();
    let without_bytes = modules
        .iter()
        .filter(|module| module.bytes.is_empty())
        .count();
    if without_bytes > 0 {
        entries.push(Refusal::degraded(
            "captured bytes",
            format!(
                "{without_bytes} of the {} images in this set have no captured byte, so nothing is read out of them: their name and extent are the only facts this dump carries about them, and any analysis over them is empty rather than negative",
                modules.len()
            ),
            MODULE_SET_WITHOUT_BYTES,
        ));
    }

    for pair in modules.windows(2) {
        if pair[0].base == pair[1].base {
            entries.push(Refusal::note(
                format!("{:#x}", pair[0].base),
                format!(
                    "two images of this set are at {:#x}: {} by its {} ({:#x} bytes) and {} by its {} ({:#x} bytes). Both are reported rather than folded: their sources disagree about the image at that base, and one known shape of it is a WoW64 dump read as the x86-64 process it describes, which lists the process image twice",
                    pair[0].base,
                    pair[0].label(),
                    pair[0].provenance.source(),
                    pair[0].size,
                    pair[1].label(),
                    pair[1].provenance.source(),
                    pair[1].size
                ),
                MODULE_SET_DUPLICATE_BASE,
            ));
        }
    }
    // An extent that something **contradicts** is one image's own story and
    // is named per image: the tampered or stale claim this rule exists for,
    // and rare. An extent that nothing *confirms* — the page at the base is
    // not in the dump — is true of every module of a `MiniDumpNormal` dump,
    // so it is counted once rather than said 121 times.
    let mut unconfirmed = 0usize;
    for module in modules {
        if module.extent.is_proven() {
            continue;
        }
        if !module.extent.is_contradicted() {
            unconfirmed += 1;
            continue;
        }
        let why = module
            .extent
            .why_unproven()
            .expect("an unproven extent says why");
        entries.push(Refusal::degraded(
            format!("{:#x}", module.base),
            format!(
                "the extent of the image at {:#x} (in this set by its {}) is contradicted by the image itself: {why}. Its claimed range is reported, and it suppresses no evidence of another image mapped inside it",
                module.base,
                module.provenance.source()
            ),
            MODULE_SET_EXTENT_NOT_PROVEN,
        ));
    }
    if unconfirmed > 0 {
        entries.push(Refusal::degraded(
            "claimed extents",
            format!(
                "the extent of {unconfirmed} of the {} images in this set is not confirmed by a witness outside the claim's own source: the page at the base is not in the dump or is not a PE header, or neither the memory-info list's allocation nor its region types confirm it (a dump written without MiniDumpWithFullMemoryInfo has neither). None of those claimed ranges suppresses evidence of another image mapped inside it",
                modules.len()
            ),
            MODULE_SET_EXTENT_NOT_PROVEN,
        ));
    }
    entries
}

/// Every claimed range, for **classifying** a header inside one — never for
/// suppressing it. `Spans`' shape with the claimant kept: sorted by base, each
/// entry carrying the furthest end reached by any range up to it and whose base
/// that was, so "which claimed range covers this address" is one binary search.
pub(super) struct ClaimIndex {
    reach: Vec<(u64, u128, u64)>,
}

impl ClaimIndex {
    pub(super) fn new(modules: &[SetModule]) -> Self {
        let mut sorted: Vec<(u64, u128)> = modules
            .iter()
            .map(|module| {
                (
                    module.base,
                    u128::from(module.base) + u128::from(module.size),
                )
            })
            .collect();
        sorted.sort_unstable();
        let mut reach = Vec::new();
        let mut furthest = (0u128, 0u64);
        for &(base, end) in &sorted {
            if end > furthest.0 {
                furthest = (end, base);
            }
            reach.push((base, furthest.0, furthest.1));
        }
        ClaimIndex { reach }
    }

    /// The base of the image whose claimed range covers `address`, never
    /// `address` itself.
    pub(super) fn claimant_of(&self, address: u64) -> Option<u64> {
        let at = self.reach.partition_point(|&(base, _, _)| base <= address);
        let (_, reach, claimant) = *self.reach.get(at.checked_sub(1)?)?;
        (reach > u128::from(address) && claimant != address).then_some(claimant)
    }
}

/// The set while it is being built: the modules, with their bases and their
/// `(base, claim)` pairs indexed, so "is this already in the set" is one hash
/// look-up — not a scan of everything added so far, and not a scan of the claims
/// at one base either, because a dump is free to put every entry it has at the
/// same base.
struct Building {
    modules: Vec<SetModule>,
    /// Every base in the set.
    bases: std::collections::HashSet<u64>,
    /// Every `(base, claimed extent)` in the set.
    claims: std::collections::HashSet<(u64, u64)>,
}

impl Building {
    fn new() -> Self {
        Building {
            modules: Vec::new(),
            bases: std::collections::HashSet::new(),
            claims: std::collections::HashSet::new(),
        }
    }

    /// Whether this image is already in the set: the **same base** with a
    /// **consistent extent** — the same claim, or a claim of zero, which names
    /// no extent at all. Containment in another image's claimed range is never a
    /// reason, which is the whole point (see [`ModuleExtent`]). `O(1)`.
    fn already_holds(&self, base: u64, size: u64) -> bool {
        step();
        if size == 0 {
            return self.bases.contains(&base);
        }
        self.claims.contains(&(base, size))
    }

    /// Add `module`, **refusing before the set grows** past
    /// [`MAX_HIDDEN_MODULES`]: the ceiling bounds the work and not only the
    /// answer, and the refusal is pushed as a `Refused` entry before it is
    /// returned, so a caller holding the diagnostics of a partial read sees it
    /// by code.
    fn push(&mut self, module: SetModule, diagnostics: &mut Diagnostics) -> Result<()> {
        step();
        if self.modules.len() >= MAX_HIDDEN_MODULES {
            let entry = Refusal::new(
                crate::diagnostics::Severity::Refused,
                format!("{:#x}", module.base),
                format!(
                    "the module set reached MAX_HIDDEN_MODULES ({MAX_HIDDEN_MODULES}) images and stopped before adding the one at {:#x}; a dump built to exhaust the reader is refused rather than listed",
                    module.base
                ),
                MODULE_SET_CEILING,
            );
            let message = entry.message.clone();
            diagnostics.push(entry);
            bail!("{message}");
        }
        self.bases.insert(module.base);
        self.claims.insert((module.base, module.extent.claimed));
        self.modules.push(module);
        Ok(())
    }
}

/// Pairs `(holder, inside)` of images of the set whose ranges intersect, at most
/// one pair per image, over a slice **sorted by base**.
///
/// Linear in the set, by the running furthest end: an image whose base is below
/// the furthest end reached so far overlaps whichever image reached it. A
/// pairwise scan is quadratic, and a dump is free to be built out of nothing but
/// overlapping images.
fn overlapping_images(modules: &[SetModule]) -> Vec<(usize, usize)> {
    let mut found = Vec::new();
    let mut furthest: Option<(usize, u128)> = None;
    for (index, module) in modules.iter().enumerate() {
        step();
        let end = u128::from(module.base) + u128::from(module.size);
        if let Some((holder, reach)) = furthest
            && u128::from(module.base) < reach
            && modules[holder].base != module.base
        {
            // An equal base is `PE0224`'s fact, not this one's.
            found.push((holder, index));
        }
        // Not evidence: the first image of the scan is the furthest reached so
        // far, by definition.
        if furthest.is_none_or(|(_, reach)| end > reach) {
            furthest = Some((index, end));
        }
    }
    found
}

/// One unit of work in the set's own passes, counted by the unit tests that hold
/// them to linear work on a hostile shape. Nothing outside `cfg(test)`.
#[inline(always)]
fn step() {
    #[cfg(test)]
    module_set_tests::count_step();
}

/// A [`ModuleName`] from `text` when `text` is not blank; `None` when it is —
/// an empty recorded name is no name, not a name that is empty.
fn named(text: &str, source: ModuleNameSource) -> Option<ModuleName> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    Some(ModuleName {
        text: text.to_string(),
        source,
    })
}

/// `SizeOfImage` of the module mapped at `base`, when its header is captured
/// ([`header_at`]).
pub(super) fn size_of_image_at(memory: &MinidumpMemory<'_>, base: u64) -> Option<u64> {
    header_at(memory, base).map(|(_, size)| u64::from(size))
}

/// Every captured PE header on a 64 KiB boundary, sorted — the addresses no
/// memory-info row may carry an image's ownership across ([`image_runs`]). The
/// allocation granularity is the discriminator: `VirtualAlloc` and a section
/// mapping both begin on it, so a header there may begin an image of its own,
/// and one anywhere else cannot begin a mapping. [`header_sweep`]'s walk at that
/// stride, reading what [`header_at`] reads: one page read per 64 KiB captured,
/// and refused past [`MAX_HIDDEN_MODULE_CANDIDATES`] like the sweep itself.
pub(super) fn granule_headers(
    memory: &MinidumpMemory<'_>,
    checkpoint: &Checkpoint<'_>,
) -> Result<Vec<u64>> {
    Ok(header_sweep_every(memory, &|_| false, checkpoint, GRANULE)?
        .into_iter()
        .map(|(address, _, _)| address)
        .collect())
}

/// The bytes every PE-header reader of both doors sees at `address`: from it up
/// to one page, inside the one captured region that holds it — exactly the slice
/// [`header_sweep`] reads ([`header_slice`]). One rule, so the sweep, a known
/// base's `SizeOfImage`, a region's section count and the layout test cannot
/// disagree about one header (the security review of `94a83ba4`: a page held in
/// part was a sweep finding with no `SizeOfImage`, and one split across two
/// regions had a `SizeOfImage` and was no sweep finding).
fn header_bytes<'m>(memory: &'m MinidumpMemory<'_>, address: u64) -> Option<&'m [u8]> {
    let region = memory.find_region(address)?;
    let offset = usize::try_from(address - region.address).ok()?;
    Some(header_slice(region.data, offset))
}

/// `(NumberOfSections, SizeOfImage)` of the PE header at `address`, read out of
/// [`header_bytes`].
pub(super) fn header_at(memory: &MinidumpMemory<'_>, address: u64) -> Option<(u16, u32)> {
    pe_header_at(header_bytes(memory, address)?)
}

/// [`HeaderLayout`] of the header at `base`, read out of [`header_bytes`].
///
/// `SizeOfHeaders` is at `+60` of the optional header and the section table
/// follows `SizeOfOptionalHeader` bytes after it, both in PE32 and PE32+; a
/// table, a field or a gap outside those bytes is [`HeaderLayout::Undecided`]
/// rather than a guess.
pub(super) fn header_layout(memory: &MinidumpMemory<'_>, base: u64) -> HeaderLayout {
    header_bytes(memory, base).map_or(HeaderLayout::Undecided, layout_of_header_page)
}

/// [`header_layout`] over bytes already read — the testable core.
fn layout_of_header_page(page: &[u8]) -> HeaderLayout {
    let word = |at: usize| -> Option<u32> {
        Some(u32::from_le_bytes(
            page.get(at..at.checked_add(4)?)?.try_into().ok()?,
        ))
    };
    let half = |at: usize| -> Option<u16> {
        Some(u16::from_le_bytes(
            page.get(at..at.checked_add(2)?)?.try_into().ok()?,
        ))
    };
    let decided = || -> Option<HeaderLayout> {
        if page.get(0..2)? != b"MZ" {
            return None;
        }
        let lfanew = usize::try_from(word(0x3c)?).ok()?;
        if page.get(lfanew..lfanew.checked_add(4)?)? != b"PE\0\0" {
            return None;
        }
        let sections = usize::from(half(lfanew.checked_add(6)?)?);
        let optional = usize::from(half(lfanew.checked_add(20)?)?);
        let size_of_headers = usize::try_from(word(lfanew.checked_add(24 + 60)?)?).ok()?;
        let table = lfanew.checked_add(24)?.checked_add(optional)?;
        let first = (0..sections)
            .map(|index| word(table.checked_add(index.checked_mul(40)?)?.checked_add(12)?))
            .collect::<Option<Vec<u32>>>()?
            .into_iter()
            .filter(|&rva| rva != 0)
            .min()
            .and_then(|rva| usize::try_from(rva).ok())?;
        if size_of_headers >= first || size_of_headers >= page.len() {
            return None;
        }
        let gap = page.get(size_of_headers..first.min(page.len()))?;
        Some(if gap.iter().all(|&byte| byte == 0) {
            HeaderLayout::Mapped
        } else {
            HeaderLayout::FileLayout
        })
    };
    decided().unwrap_or(HeaderLayout::Undecided)
}

/// `IMAGE_EXPORT_DIRECTORY.Name` of the module mapped at `base` — the name the
/// image carries for itself. `None` for a module with no export directory, one
/// whose `Name` RVA is zero, a string the dump did not capture, and a string
/// that is empty or not printable ASCII (a name a renderer would show as
/// mojibake is not a name).
fn export_directory_name(memory: &MinidumpMemory<'_>, base: u64) -> Option<String> {
    let (rva, size) = mapped_data_directory(memory, base, EXPORT_DIRECTORY)
        .ok()
        .flatten()?;
    if rva == 0 || u64::from(size) < EXPORT_NAME_OFFSET + 4 {
        return None;
    }
    let at = base
        .checked_add(u64::from(rva))?
        .checked_add(EXPORT_NAME_OFFSET)?;
    let name_rva = memory.read_u32(at).ok()?;
    if name_rva == 0 {
        return None;
    }
    let text = c_string(memory, base.checked_add(u64::from(name_rva))?)?;
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_graphic()) {
        return None;
    }
    Some(text)
}

/// A NUL-terminated string at `address`, at most [`MAX_MODULE_SET_NAME`] bytes, read
/// in pieces so one uncaptured page does not lose a string that ends before it.
/// `None` when no NUL is reached inside the cap.
fn c_string(memory: &MinidumpMemory<'_>, address: u64) -> Option<String> {
    const STEP: usize = 32;
    let mut text: Vec<u8> = Vec::new();
    while text.len() < MAX_MODULE_SET_NAME {
        let mut chunk = [0u8; STEP];
        let at = address.checked_add(u64::try_from(text.len()).ok()?)?;
        if memory.read(at, &mut chunk).is_err() {
            return None;
        }
        if let Some(end) = chunk.iter().position(|&byte| byte == 0) {
            text.extend_from_slice(&chunk[..end]);
            return Some(String::from_utf8_lossy(&text).trim().to_string());
        }
        text.extend_from_slice(&chunk);
    }
    None
}

/// The CodeView record's PDB path for the module mapped at `base`.
fn pdb_path(memory: &MinidumpMemory<'_>, base: u64) -> Option<String> {
    for entry in read_pe_debug_directory_from_memory(memory, base).ok()? {
        if let DebugPayload::CodeView(info) = entry.payload {
            let text = info.filename.trim().to_string();
            if !text.is_empty() {
                return Some(text);
            }
        }
    }
    None
}

/// The dump's captured ranges `[start, end)`, merged where they overlap or
/// touch, sorted, with the running total of their lengths — so the bytes a
/// module's range holds are two binary searches and a subtraction, not a walk
/// (fix round M-FINAL, I-1: 65,536 entries each claiming 4 GiB over a million
/// one-page ranges was a walk of 6.5e10).
pub(super) struct Captured {
    starts: Vec<u64>,
    ends: Vec<u64>,
    /// `before[i]`: the bytes of ranges `0..i`.
    before: Vec<u128>,
}

impl Captured {
    pub(super) fn new(mut ranges: Vec<(u64, u64)>) -> Self {
        ranges.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::new();
        for (start, end) in ranges {
            step();
            match merged.last_mut() {
                Some((_, last_end)) if start <= *last_end => *last_end = (*last_end).max(end),
                _ => merged.push((start, end)),
            }
        }
        let mut before = Vec::new();
        let mut total = 0u128;
        before.push(0);
        for &(start, end) in &merged {
            total += u128::from(end - start);
            before.push(total);
        }
        Captured {
            starts: merged.iter().map(|&(start, _)| start).collect(),
            ends: merged.iter().map(|&(_, end)| end).collect(),
            before,
        }
    }

    /// Bytes of `[base, end)` the ranges hold.
    pub(super) fn held(&self, base: u64, end: u128) -> u64 {
        // The first range that ends after `base`, and the first that begins at
        // or past `end`: the ranges between them are the ones that overlap.
        let first = self.ends.partition_point(|&stop| {
            step();
            stop <= base
        });
        let last = self.starts.partition_point(|&start| {
            step();
            u128::from(start) < end
        });
        if first >= last {
            return 0;
        }
        let mut held = self.before[last] - self.before[first];
        held -= u128::from(base.saturating_sub(self.starts[first]));
        held -= u128::from(self.ends[last - 1]).saturating_sub(end);
        // At most `end - base`, which a `u64` size bounds.
        u64::try_from(held).unwrap_or(u64::MAX)
    }
}

/// How much of `[base, base + size)` the dump holds, and whether a PE header
/// begins it ([`header_at`]).
fn bytes_of(
    captured: &Captured,
    memory: &MinidumpMemory<'_>,
    base: u64,
    size: u64,
) -> ModuleCapture {
    step();
    ModuleCapture {
        captured: captured.held(base, u128::from(base) + u128::from(size)),
        header: header_at(memory, base).is_some(),
    }
}

/// Add each of `names` to `held` that it does not hold yet, while it holds fewer
/// than [`MAX_MODULE_SET_NAMES_PER_BASE`].
fn keep_names(held: &mut Vec<ModuleName>, names: &[ModuleName]) {
    for name in names {
        if held.len() < MAX_MODULE_SET_NAMES_PER_BASE && !held.contains(name) {
            held.push(name.clone());
        }
    }
}

/// The file part of a name — what follows the last `/` or `\`, in Unicode
/// lower case — the part two sources must agree on (one gives a path, another
/// a bare file name, an export directory its own spelling).
fn file_part(text: &str) -> String {
    text.rsplit(['/', '\\'])
        .next()
        .unwrap_or(text)
        .trim()
        .to_lowercase()
}

/// The names of `candidates` whose file part is not `chosen`'s, each file part
/// once, in the order given.
fn disagreeing_names(
    chosen: &ModuleName,
    candidates: impl IntoIterator<Item = ModuleName>,
) -> Vec<ModuleName> {
    let mut seen = vec![file_part(&chosen.text)];
    let mut out = Vec::new();
    for name in candidates {
        let part = file_part(&name.text);
        if !seen.contains(&part) {
            seen.push(part);
            out.push(name);
        }
    }
    out
}

/// One memory-info row as `stack_allocations` reads it, before [`resolve_rows`].
#[derive(Clone, Copy)]
pub(crate) struct InfoRowPass {
    pub base: u64,
    pub allocation_base: u64,
    pub size: u64,
    pub state: u32,
    pub protection: u32,
    pub kind: u32,
    pub allocation_protection: u32,
}

/// `(base, end, allocation)` after [`resolve_rows`]. A row whose end overflows
/// is left out. The refusal for disagreeing rows stays with the module set.
pub(crate) fn resolved_row_spans(raw: Vec<InfoRowPass>) -> Vec<(u64, u64, u64)> {
    let rows = raw
        .into_iter()
        .map(|row| InfoRow {
            base: row.base,
            allocation_base: row.allocation_base,
            size: row.size,
            state: row.state,
            protection: row.protection,
            kind: row.kind,
            allocation_protection: row.allocation_protection,
        })
        .collect();
    let (rows, _) = resolve_rows(rows);
    rows.into_iter()
        .filter_map(|row| Some((row.base, row.end()?, row.allocation_base)))
        .collect()
}

/// One memory-info row per base, sorted by base, no row overlapping the next —
/// the same rows for both doors (fix round M-FINAL, I-3; M-FINAL2, I-B). A
/// writer is free to list one base twice; where the rows at a base disagree,
/// the safe reading wins — `MEM_IMAGE` if either is, not `MEM_MAPPED` if either
/// is not, the committed state if either is, an executable `Protect` or
/// `AllocationProtect` if either has one, the larger size.
/// Then a row whose end passes the next row's base is the same contradiction —
/// one enlarged `RegionSize` would carry its type over the neighbour's memory —
/// and it is clipped to that base. Both are named once per dump (`PE0234`,
/// which the strict hidden-module door refuses), the clipped spans by address.
/// Identical repeats are folded without a word.
pub(super) fn resolve_rows(rows: Vec<InfoRow>) -> (Vec<InfoRow>, Option<Refusal>) {
    let mut at: std::collections::HashMap<u64, usize> = std::collections::HashMap::new();
    let mut out: Vec<InfoRow> = Vec::new();
    // The first row at each base as the list gave it: a later row is held to
    // that, not to what earlier merges made of it.
    let mut listed: Vec<InfoRow> = Vec::new();
    let mut disagreeing: Vec<u64> = Vec::new();
    let mut count = 0usize;
    for row in rows {
        step();
        let Some(&index) = at.get(&row.base) else {
            at.insert(row.base, out.len());
            out.push(row);
            listed.push(row);
            continue;
        };
        if listed[index] == row {
            continue;
        }
        let kept = &mut out[index];
        count += 1;
        if disagreeing.len() < INCONSISTENT_IMAGES_LISTED && !disagreeing.contains(&row.base) {
            disagreeing.push(row.base);
        }
        if row.kind == MEM_IMAGE || kept.kind == MEM_IMAGE {
            kept.kind = MEM_IMAGE;
        } else if row.kind != MEM_MAPPED {
            // Not a data-file view if either row says otherwise. A mapped
            // reading of a private or image row would make the header data.
            kept.kind = row.kind;
        }
        if row.state == MEM_COMMIT {
            kept.state = MEM_COMMIT;
        }
        if kept.protection & PAGE_EXECUTE_ANY == 0 && row.protection & PAGE_EXECUTE_ANY != 0 {
            kept.protection = row.protection;
        }
        if kept.allocation_protection & PAGE_EXECUTE_ANY == 0
            && row.allocation_protection & PAGE_EXECUTE_ANY != 0
        {
            kept.allocation_protection = row.allocation_protection;
        }
        kept.size = kept.size.max(row.size);
    }
    // Sorted by base (stable: list order among equals is gone with the
    // duplicates), and no row past the next one's base.
    out.sort_by_key(|row| row.base);
    let mut clipped: Vec<(u64, u64)> = Vec::new();
    let mut overlaps = 0usize;
    for index in 1..out.len() {
        step();
        let next = out[index].base;
        let row = &mut out[index - 1];
        if row.end().is_none_or(|end| end > next) {
            let old_end = u128::from(row.base) + u128::from(row.size);
            row.size = next - row.base;
            overlaps += 1;
            if clipped.len() < INCONSISTENT_IMAGES_LISTED {
                clipped.push((next, u64::try_from(old_end).unwrap_or(u64::MAX)));
            }
        }
    }
    let mut said = Vec::new();
    if count > 0 {
        said.push(format!(
            "{count} more row(s) at a base it already listed, disagreeing with the first about the region (at {}): the rows are read as one, MEM_IMAGE if either is and never MEM_MAPPED unless both are, committed, and executable in Protect or AllocationProtect where either says so, and the larger size",
            disagreeing
                .iter()
                .map(|base| format!("{base:#x}"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if overlaps > 0 {
        said.push(format!(
            "{overlaps} row(s) whose RegionSize runs past the next row's base: each is clipped there, so its type, state and protection cover nothing of its neighbour's (the clipped spans: {})",
            clipped
                .iter()
                .map(|(from, to)| format!("{from:#x}..{to:#x}"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    let entry = (!said.is_empty()).then(|| {
        Refusal::degraded(
            "MemoryInfoListStream",
            format!(
                "the memory-info list contradicts itself: {}. Neither reading hides an image, and every header in the clipped spans is judged by the rows that are its own — but which the memory manager said is not known",
                said.join("; ")
            ),
            MEMORY_INFO_ROWS_DISAGREE,
        )
    });
    (out, entry)
}

#[cfg(test)]
mod module_set_tests;
