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
//! Where the memory manager *can* be asked, the layout never decides: the
//! hidden-module door's rule does (a `MEM_IMAGE` allocation, or a header whose own
//! allocation has a committed executable region), and the layout is recorded
//! beside it.

use super::*;

use crate::diagnostics::{
    MODULE_SET_DUPLICATE_BASE, MODULE_SET_LAYOUT_UNDECIDED, MODULE_SET_LOADER_LISTS_UNREADABLE,
    MODULE_SET_NO_MEMORY_INFO, MODULE_SET_NOT_A_MAPPED_IMAGE, MODULE_SET_UNNAMED,
    MODULE_SET_WITHOUT_BYTES,
};
use crate::limits::MAX_EXPORT_NAME;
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
    /// On a dump **with** a memory-info list, admitted on the hidden-module
    /// door's rule: the header's own allocation has a committed executable
    /// region. On a dump **without** one, admitted when `layout` is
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
}

impl ModuleProvenance {
    /// A one-word name for the source, for a report.
    pub fn source(&self) -> &'static str {
        match self {
            Self::Listed => "module-list",
            Self::LoaderList { .. } => "peb-ldr",
            Self::MappedImageRegion { .. } => "mem-image-region",
            Self::HeaderSweep { .. } => "header-sweep",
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

/// How much of a module the dump holds. A module with `captured == 0` is an
/// entry nothing can be read out of — the shape a consumer renders as a bare
/// address — and the set reports the count of them as `PE0224`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct ModuleBytes {
    /// Bytes of `[base, base + size)` the dump captured.
    pub captured: u64,
    /// The page at `base` is captured and begins an `MZ`/`PE` header, so a
    /// reader that walks headers out of guest memory has something to walk.
    pub header: bool,
}

impl ModuleBytes {
    /// Nothing of this module is in the dump.
    pub fn is_empty(&self) -> bool {
        self.captured == 0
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
    /// Its name and where the name came from, or `None` — and then a `PE0220`
    /// in the set's diagnostics names the base and the sources that were asked.
    pub name: Option<ModuleName>,
    /// How much of it the dump holds.
    pub bytes: ModuleBytes,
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
    /// than something to silently fold (`PE0225`).
    pub modules: Vec<SetModule>,
    /// What was degraded, noted or not consulted — never silent.
    pub diagnostics: Diagnostics,
}

impl ModuleSet {
    /// The module at exactly `base`.
    pub fn by_base(&self, base: u64) -> Option<&SetModule> {
        self.modules.iter().find(|module| module.base == base)
    }

    /// The first module whose `[base, base + size)` holds `address`. Unlike
    /// [`find_module_for_address`](crate::MinidumpLoader::find_module_for_address),
    /// which answers out of the module list alone, this answers out of the whole
    /// set — so an address in a manually mapped image resolves here and not
    /// there.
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

    /// The codes of the sources this set could not consult in full — `PE0221`
    /// when the loader's lists were unreadable, `PE0222` when the dump carries
    /// no usable memory-info list, `PE0076` when a memory-info row had to be
    /// left out of the `MEM_IMAGE` evidence, `PE0226` when a swept header was
    /// left undecided — so a caller can say "this answer is as complete as this
    /// dump allows" and name what was missing.
    pub fn unconsulted_sources(&self) -> Vec<&'static str> {
        let mut codes = Vec::new();
        for code in [
            crate::diagnostics::MEMORY_INFO_ROW_INCONSISTENT,
            MODULE_SET_LOADER_LISTS_UNREADABLE,
            MODULE_SET_NO_MEMORY_INFO,
            MODULE_SET_LAYOUT_UNDECIDED,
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

/// One `MINIDUMP_MODULE`, the module list flattened the way this door needs it.
struct Listed {
    base: u64,
    size: u64,
    path: String,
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
    fn module_set_under(&self, checkpoint: &Checkpoint<'_>) -> Result<ModuleSet> {
        let mut diagnostics = Diagnostics::new();
        let memory = MinidumpMemory::new(self.get_dump());

        // --- the dump's own stream ---
        let listed: Vec<Listed> = self
            .get_modules()
            .iter()
            .map(|module| Listed {
                base: module.base_address(),
                size: module.size(),
                path: module.code_file().to_string(),
            })
            .collect();
        let mut modules: Vec<SetModule> = Vec::new();
        for entry in &listed {
            modules.push(SetModule {
                base: entry.base,
                size: entry.size,
                provenance: ModuleProvenance::Listed,
                name: named(&entry.path, ModuleNameSource::ModuleList),
                bytes: ModuleBytes {
                    captured: 0,
                    header: false,
                },
            });
        }
        let covered = Spans::new(
            listed
                .iter()
                .map(|entry| (entry.base, u128::from(entry.base) + u128::from(entry.size)))
                .collect(),
        );

        // --- the loader's lists ---
        let mut ldr: Vec<(LdrList, LdrEntry)> = Vec::new();
        match self.ldr_lists(&memory) {
            Ok((lists, _image_base)) => {
                for (which, entries) in LdrList::ALL.iter().zip(&lists) {
                    for entry in entries {
                        if !ldr.iter().any(|(_, held)| held.base == entry.base) {
                            ldr.push((*which, entry.clone()));
                        }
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
        for (which, entry) in &ldr {
            if covered.contains(entry.base) {
                continue;
            }
            modules.push(SetModule {
                base: entry.base,
                size: entry.size,
                provenance: ModuleProvenance::LoaderList { which: *which },
                name: named(&entry.full_name, ModuleNameSource::LdrFullDllName)
                    .or_else(|| named(&entry.name, ModuleNameSource::LdrBaseDllName)),
                bytes: ModuleBytes {
                    captured: 0,
                    header: false,
                },
            });
        }
        refuse_past_the_set_ceiling(&modules)?;
        checkpoint.check()?;

        // --- the memory manager's view ---
        let mut image_regions: Vec<(u64, u64)> = Vec::new();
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
                    let rows: Vec<InfoRow> = infos
                        .iter()
                        .map(|info| InfoRow {
                            base: info.raw.base_address,
                            allocation_base: info.raw.allocation_base,
                            size: info.raw.region_size,
                            state: info.raw.state,
                            protection: info.raw.protection,
                            kind: info.raw._type,
                        })
                        .collect();
                    image_regions = image_allocations(&rows, &mut diagnostics);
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
        let in_an_image = Spans::new(
            image_regions
                .iter()
                .map(|&(base, extent)| (base, u128::from(base) + u128::from(extent)))
                .collect(),
        );
        for &(base, extent) in &image_regions {
            if covered.contains(base) || modules.iter().any(|module| module.base == base) {
                continue;
            }
            let size = size_of_image_at(&memory, base).unwrap_or(extent);
            modules.push(SetModule {
                base,
                size,
                provenance: ModuleProvenance::MappedImageRegion {
                    region: (base, extent),
                },
                name: None,
                bytes: ModuleBytes {
                    captured: 0,
                    header: false,
                },
            });
        }
        refuse_past_the_set_ceiling(&modules)?;
        checkpoint.check()?;

        // --- the bytes ---
        let known = Spans::new(
            modules
                .iter()
                .map(|module| {
                    (
                        module.base,
                        u128::from(module.base) + u128::from(module.size),
                    )
                })
                .collect(),
        );
        let candidates = header_sweep(&memory, &|address| known.contains(address), checkpoint)?;
        checkpoint.check()?;
        // Two rules, because the two kinds of dump carry different evidence.
        //
        // **With a memory-info list** the rule is the hidden-module door's own
        // (`memory_info_evidence`, wave 6 task 8 review I3): a header outside
        // every `MEM_IMAGE` allocation is a module of this process when its own
        // allocation has a committed executable region — the manual-map shape,
        // `VirtualAlloc` plus a copy — and is PE bytes in data memory when it
        // does not. The memory manager is the authority here and the layout is
        // recorded beside it, never against it.
        //
        // **Without one** no page's allocation, protection or type is known, so
        // the bytes are the only evidence and the layout test decides. See this
        // module's doc for what that test was calibrated against.
        let addresses: Vec<u64> = candidates.iter().map(|&(base, _, _)| base).collect();
        let executable = memory_info
            .as_ref()
            .map(|rows| executable_allocations(rows, &addresses));
        for (index, &(base, section_count, size_of_image)) in candidates.iter().enumerate() {
            if in_an_image.contains(base) {
                // The memory manager already put this base in the set, or it is
                // inside an image that is in it.
                continue;
            }
            let layout = header_layout(&memory, base);
            // `(is a module of this process, what to say about it)`. A header can
            // be admitted *and* carry an entry: an undecided layout is in the
            // set with its own `PE0226`, because the invariant is that nothing
            // disappears in silence and not that everything is certain.
            let (admit, entry) = match &executable {
                Some(executable) => {
                    if executable[index] {
                        (true, None)
                    } else {
                        (
                            false,
                            Some(Refusal::note(
                                format!("{base:#x}"),
                                format!(
                                    "a page-aligned MZ/PE header at {base:#x} that no module, no Ldr entry and no MEM_IMAGE allocation covers, and its own allocation has no committed executable region: these are PE bytes in data memory and not a module of this process ({})",
                                    layout.why()
                                ),
                                MODULE_SET_NOT_A_MAPPED_IMAGE,
                            )),
                        )
                    }
                }
                None => match layout {
                    HeaderLayout::Mapped => (true, None),
                    HeaderLayout::FileLayout => (
                        false,
                        Some(Refusal::note(
                            format!("{base:#x}"),
                            format!(
                                "a page-aligned MZ/PE header at {base:#x} that no other source covers, and it is not a module of this process: {}",
                                layout.why()
                            ),
                            MODULE_SET_NOT_A_MAPPED_IMAGE,
                        )),
                    ),
                    HeaderLayout::Undecided => (
                        true,
                        Some(Refusal::degraded(
                            format!("{base:#x}"),
                            format!(
                                "the image at {base:#x} is in this set by its bytes alone and whether a loader mapped them is not decided: {}, and this dump carries no memory-info list to ask. It is reported as a module, because an image dropped in silence is the defect this door exists to close; a consumer that must not read a PE file lying in memory filters on the layout",
                                layout.why()
                            ),
                            MODULE_SET_LAYOUT_UNDECIDED,
                        )),
                    ),
                },
            };
            if admit {
                modules.push(SetModule {
                    base,
                    size: u64::from(size_of_image),
                    provenance: ModuleProvenance::HeaderSweep {
                        section_count,
                        layout,
                    },
                    name: None,
                    bytes: ModuleBytes {
                        captured: 0,
                        header: true,
                    },
                });
                refuse_past_the_set_ceiling(&modules)?;
            }
            if let Some(entry) = entry {
                diagnostics.push(entry);
            }
        }
        checkpoint.check()?;

        // --- names the sources above did not give, out of the image's own bytes ---
        for module in &mut modules {
            if module.name.is_some() {
                continue;
            }
            module.name = export_directory_name(&memory, module.base)
                .map(|text| ModuleName {
                    text,
                    source: ModuleNameSource::ExportDirectory,
                })
                .or_else(|| {
                    pdb_path(&memory, module.base).map(|text| ModuleName {
                        text,
                        source: ModuleNameSource::DebugDirectoryPdbPath,
                    })
                });
            if module.name.is_none() {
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
            }
        }

        // --- what the dump holds of each ---
        let mut captured: Vec<(u64, u64)> = self
            .get_memory_regions()
            .values()
            .filter_map(|&(base, size)| Some((base, base.checked_add(u64::try_from(size).ok()?)?)))
            .collect();
        captured.sort_unstable();
        for module in &mut modules {
            module.bytes = bytes_of(&captured, &memory, module.base, module.size);
        }
        let without_bytes = modules
            .iter()
            .filter(|module| module.bytes.is_empty())
            .count();
        if without_bytes > 0 {
            diagnostics.push(Refusal::degraded(
                "captured bytes",
                format!(
                    "{without_bytes} of the {} images in this set have no captured byte, so nothing is read out of them: their name and extent are the only facts this dump carries about them, and any analysis over them is empty rather than negative",
                    modules.len()
                ),
                MODULE_SET_WITHOUT_BYTES,
            ));
        }

        modules.sort_by(|a, b| a.base.cmp(&b.base).then_with(|| a.size.cmp(&b.size)));
        for pair in modules.windows(2) {
            if pair[0].base == pair[1].base {
                diagnostics.push(Refusal::note(
                    format!("{:#x}", pair[0].base),
                    format!(
                        "two images of this set are at {:#x}: {} by its {} and {} by its {}. A WoW64 dump read as the x86-64 process it describes lists the process image twice, so this is the dump's shape rather than a duplicate to fold",
                        pair[0].base,
                        pair[0].label(),
                        pair[0].provenance.source(),
                        pair[1].label(),
                        pair[1].provenance.source()
                    ),
                    MODULE_SET_DUPLICATE_BASE,
                ));
            }
        }

        Ok(ModuleSet {
            modules,
            diagnostics,
        })
    }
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

/// Refuse a set that has grown past [`MAX_HIDDEN_MODULES`] — the ceiling the
/// hidden-module door uses for the same reason.
fn refuse_past_the_set_ceiling(modules: &[SetModule]) -> Result<()> {
    if modules.len() > MAX_HIDDEN_MODULES {
        bail!(
            "the module set grew past MAX_HIDDEN_MODULES ({MAX_HIDDEN_MODULES}) images and stopped; a dump built to exhaust the reader is refused rather than listed"
        );
    }
    Ok(())
}

/// `SizeOfImage` of the module mapped at `base`, when its header page is
/// captured and is a PE header.
fn size_of_image_at(memory: &MinidumpMemory<'_>, base: u64) -> Option<u64> {
    let mut page = [0u8; PAGE as usize];
    memory.read(base, &mut page).ok()?;
    pe_header_at(&page).map(|(_, size)| u64::from(size))
}

/// [`HeaderLayout`] of the header at `base`, read out of its own page.
///
/// `SizeOfHeaders` is at `+60` of the optional header and the section table
/// follows `SizeOfOptionalHeader` bytes after it, both in PE32 and PE32+; a
/// table, a field or a gap outside the header page is
/// [`HeaderLayout::Undecided`] rather than a guess.
fn header_layout(memory: &MinidumpMemory<'_>, base: u64) -> HeaderLayout {
    let mut page = [0u8; PAGE as usize];
    if memory.read(base, &mut page).is_err() {
        return HeaderLayout::Undecided;
    }
    layout_of_header_page(&page)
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

/// A NUL-terminated string at `address`, at most [`MAX_EXPORT_NAME`] bytes, read
/// in pieces so one uncaptured page does not lose a string that ends before it.
/// `None` when no NUL is reached inside the cap.
fn c_string(memory: &MinidumpMemory<'_>, address: u64) -> Option<String> {
    const STEP: usize = 32;
    let mut text: Vec<u8> = Vec::new();
    while text.len() < MAX_EXPORT_NAME {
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

/// How much of `[base, base + size)` the dump holds, and whether the page at
/// `base` begins a PE header. `captured` is the sum of the intersections with
/// the dump's captured ranges, which `captured` is sorted by start for.
fn bytes_of(
    captured: &[(u64, u64)],
    memory: &MinidumpMemory<'_>,
    base: u64,
    size: u64,
) -> ModuleBytes {
    let end = u128::from(base) + u128::from(size);
    // The dump's captured ranges are disjoint and sorted by start, so the last
    // range that begins at or below `base` is the first that can overlap.
    let begin = captured
        .partition_point(|&(start, _)| start <= base)
        .saturating_sub(1);
    let mut held = 0u64;
    for &(start, stop) in &captured[begin.min(captured.len())..] {
        if u128::from(start) >= end {
            break;
        }
        if u128::from(stop) <= u128::from(base) {
            continue;
        }
        let overlap = u128::from(stop).min(end) - u128::from(start).max(u128::from(base));
        held = held.saturating_add(u64::try_from(overlap).unwrap_or(u64::MAX));
    }
    let mut page = [0u8; PAGE as usize];
    let header = memory.read(base, &mut page).is_ok() && pe_header_at(&page).is_some();
    ModuleBytes {
        captured: held,
        header,
    }
}

#[cfg(test)]
mod module_set_tests;
