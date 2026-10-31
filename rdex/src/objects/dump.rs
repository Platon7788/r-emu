//! The census of a dump: [`census_of_dump`], the door that gathers the
//! census's inputs the way the rest of rdex proves them.
//!
//! - **Types and code** come from
//!   [`MinidumpLoader::memory_with_disk_images`], so a dump that did not
//!   capture a module's pages (`MiniDumpNormal`, a filtered or
//!   private-read-write dump) is answered from the module's file. Only
//!   sections the process cannot have written are taken from the file.
//! - **Data** is what the dump captured, and nothing else: a heap, a stack
//!   or a writable section the dump lacks holds no object here.
//! - **Threads**: each world of each thread, its stack from its proven TEB
//!   ([`crate::teb_worlds`]), its stack pointer and registers from
//!   [`MinidumpLoader::thread_context_of_width`] — every thread's context at
//!   one width asked for in one pass
//!   ([`MinidumpLoader::contexts_of_width`](crate::MinidumpLoader)), so the
//!   dump's thread list is parsed once and not once per thread: the dump's own
//!   record for the presented world, the WOW64 CPU area (or a
//!   compatibility-mode frame) for the 32-bit world of a 64-bit writer's WOW64
//!   thread. When that refuses, the world is unbounded and its refusal's
//!   sentence, led by its code, is the census's `PE0191` message. A world the
//!   dump holds no vftable of is passed over whole; any other world that is
//!   dropped is a `PE0191` saying why ([`thread_roots`], [`world_stack`]).
//! - **Which modules**: the dump's authoritative module set
//!   ([`MinidumpLoader::module_set`], task MODSRC), not its
//!   `ModuleListStream` alone, with the set's diagnostics among the census's
//!   refusals; the stream alone only when the set is refused, and then a
//!   `PE0194` says so ([`census_modules`]).
//! - **How much**: the modules are ranked by the evidence the dump itself
//!   holds that types are there and analysed in that order, up to
//!   [`MAX_CENSUS_MODULES`](crate::limits::MAX_CENSUS_MODULES) modules and
//!   [`MAX_CENSUS_IMAGE_BYTES`](crate::limits::MAX_CENSUS_IMAGE_BYTES) bytes
//!   of mapped image ([`analysis_order`]). The per-module work is bounded per
//!   module, so without a ceiling across modules the total was
//!   `records × per-module ceiling` with the record count taken from the dump.
//!   A module the ceiling cuts is named (`PE0194`) and its address range joins
//!   [`Prepared::unread_code`](super::Prepared::unread_code), so a frame in
//!   its code decides nothing.

use std::collections::{BTreeMap, BTreeSet};

use remu64::memory::MemoryTrait;

use super::{Census, ImageTypes, LifecycleReason, ThreadRoots, TypesReason, census_under, refused};
use crate::cancel::{CancelProbe, Cancelled, Checkpoint, HeldProbe};
use crate::diagnostics::{
    CENSUS_ANALYSIS_CAPPED, CENSUS_FUNCTIONS_NOT_RECOVERED, CENSUS_LIFECYCLE_UNDECIDED,
    CENSUS_STACK_UNBOUNDED, CENSUS_TYPES_NOT_RECOVERED, Refusal,
};
use crate::dump_heap::DumpHeaps;
use crate::function_map::{FunctionMap, FunctionMapOptions};
use crate::rtti::{PeRttiError, RecoverOptions, TypeInfo, recover_types_from_memory_with};
use crate::teb_worlds::{MemoryWords, TebWidth, TebWords, teb_of_width};
use crate::thread_context::ProcessArchitecture;
use crate::{DiskImageOutcome, DumpWithDiskImages, MinidumpLoader};

/// How [`census_of_dump`] runs.
#[non_exhaustive]
#[derive(Clone, Default)]
pub struct CensusOptions {
    cancel: Option<HeldProbe>,
    /// [`without_x86_discovery`](Self::without_x86_discovery) was asked.
    x86_discovery_off: bool,
}

impl CensusOptions {
    /// No probe.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Ask `probe` between pieces of the census, and return [`Cancelled`]
    /// once it answers `true` — see [`crate::cancel`] for the contract.
    #[must_use]
    pub fn with_cancel(mut self, probe: CancelProbe) -> Self {
        self.cancel = Some(HeldProbe(probe));
        self
    }

    /// The probe, if one was given.
    #[must_use]
    pub fn cancel(&self) -> Option<&CancelProbe> {
        self.cancel.as_ref().map(HeldProbe::get)
    }

    /// Build each analysed module's function map without x86 discovery
    /// ([`FunctionMapOptions::without_x86_discovery`]): a PE32 module's
    /// spans then come from the map that option builds, at FACTS 29's time
    /// and memory; a PE32+ module's are unchanged. Discovery is on by
    /// default (task X86-REVIEWFIX, adversarial review Medium 1).
    #[must_use]
    pub fn without_x86_discovery(mut self) -> Self {
        self.x86_discovery_off = true;
        self
    }

    /// Whether a PE32 module's map runs x86 discovery: `true` unless
    /// [`without_x86_discovery`](Self::without_x86_discovery) was asked.
    #[must_use]
    pub fn x86_discovery(&self) -> bool {
        !self.x86_discovery_off
    }

    /// The options each module's function map is built under: this
    /// census's probe, and its x86 discovery setting.
    pub(super) fn function_map_options(&self) -> FunctionMapOptions {
        let mut maps = FunctionMapOptions::new();
        if let Some(probe) = self.cancel() {
            maps = maps.with_cancel(probe.clone());
        }
        if self.x86_discovery_off {
            maps = maps.without_x86_discovery();
        }
        maps
    }

    fn checkpoint(&self) -> Checkpoint<'_> {
        Checkpoint::new(self.cancel())
    }
}

/// The object census of the dump `loader` holds, over `heaps` (from
/// [`crate::dump_heap::walk_dump_heaps`]). See the module docs of
/// [`crate::objects`] for what it reports and refuses.
///
/// # Errors
///
/// [`Cancelled`] when `options`' probe answers `true` before the census is
/// done. Everything else is in the result: a module, a thread or a world
/// that cannot be read is a refusal inside [`Census::refusals`].
pub fn census_of_dump(
    loader: &MinidumpLoader<'_>,
    heaps: &DumpHeaps,
    options: &CensusOptions,
) -> Result<Census, Cancelled> {
    let checkpoint = options.checkpoint();
    let result = run(loader, heaps, options, &checkpoint);
    checkpoint.settle(result)
}

fn run(
    loader: &MinidumpLoader<'_>,
    heaps: &DumpHeaps,
    options: &CensusOptions,
    checkpoint: &Checkpoint<'_>,
) -> Result<Census, Cancelled> {
    // Task ARCH-AUDIT-2a1, D1: a file whose section table differs from the
    // captured one does not stand in for its module's code.
    let code = DumpWithDiskImages::layout_checked(loader);
    let mut refusals = Vec::new();
    // Held so that a cancel later in the census frees every module's types
    // on the reaper thread, not on the returning one (task K2 fix round
    // G5b: on a cancel they were dropped on the thread that returns).
    let analysed = checkpoint.heavy(module_types(
        loader,
        &code,
        options,
        checkpoint,
        &mut refusals,
    )?);
    let images: Vec<ImageTypes<'_>> = analysed
        .modules
        .iter()
        .map(|m| ImageTypes::new(m.base, m.size, &m.types).with_functions(&m.functions))
        .collect();
    let mut prepared = super::prepare::prepare_under(&images, &code, checkpoint)?;
    // A module the ceiling cut is code the census never read: a frame in it
    // decides nothing, exactly as for a section the dump does not hold
    // (`PE0195`). Without this a return address in an unanalysed module's
    // range would be in no known section and the frame would pass in silence.
    prepared
        .unread_code
        .extend_from_slice(&analysed.not_analysed);
    prepared.unread_code.sort_unstable();
    prepared.unread_code.dedup();
    // The part of a member's range past its proven extent: frames there are
    // uncertain boundaries, but the member's types were read.
    prepared
        .uncertain_code
        .extend_from_slice(&analysed.uncertain);
    prepared.uncertain_code.sort_unstable();
    prepared.uncertain_code.dedup();
    // Every other analysed module's executable sections are frame
    // boundaries: a return address into a module with no vftable is still
    // the end of the frame below it (task K2 fix round G3, I4 — before it an
    // outer frame in such a module read as part of the inner one, and the
    // inner function counted the outer frame's pointers as its own). Their
    // functions store no head the census knows, so they decide nothing.
    checkpoint.check()?;
    let mut imports_head = false;
    // Fix round G5: a module with no vftable of its own that holds an
    // imported vftable's address (a dllimport class, its constructor inlined
    // there) can construct objects the census knows: its code counts as
    // unread — a frame in it is an uncertain boundary, an instruction pointer
    // in it fails the certificate. What is not established (no readable
    // header, an IAT not wholly captured, the slot budget spent) counts the
    // same way.
    {
        let heads: std::collections::HashSet<(u8, u64)> =
            prepared.heads.iter().map(|h| (h.width, h.head)).collect();
        let mut left = crate::limits::MAX_IMPORT_SLOTS;
        let mut stride = checkpoint.stride(64);
        for &(base, size) in &analysed.boundaries {
            if stride.tick() {
                return Err(Cancelled);
            }
            match super::prepare::imports_a_head(base, size, &code, &heads, &mut left) {
                Some(false) => {}
                _ => {
                    imports_head = true;
                    prepared
                        .unread_code
                        .push((base, base.saturating_add(size.max(1))));
                }
            }
        }
        prepared.unread_code.sort_unstable();
        prepared.unread_code.dedup();
    }
    // A boundary span over an analysed module's section is dropped: the
    // analysed one wins (fix round G4, I-2 — a forged module record over a
    // real `.text` would otherwise add a section with no stores there).
    let boundaries = super::prepare::drop_overlapping(
        super::prepare::boundary_spans(&analysed.boundaries, &code),
        &prepared.spans,
    );
    prepared.spans.extend(boundaries);
    prepared
        .spans
        .sort_by_key(|s| (s.start, s.end, s.executable, s.writable));
    prepared.spans.dedup();
    let prepared = prepared;
    checkpoint.check()?;
    // A world the dump holds no vftable of has nothing to find: its threads
    // are not read and nothing about them is said (the owner's ruling, task
    // K2 stage GREEN part 2).
    let widths: BTreeSet<u8> = prepared
        .heads
        .iter()
        .map(|h| h.width)
        .filter(|&w| w == 4 || w == 8)
        .collect();
    let ThreadWorlds {
        threads,
        reasons: mut world_reasons,
        stack_bases,
    } = thread_roots(loader, &widths, &mut refusals, checkpoint)?;
    let mut types_open = analysed.types_open.clone();
    if analysed.module_set_incomplete {
        world_reasons.push((None, super::LifecycleReason::ModuleSetIncomplete));
        types_open.push(TypesReason::CodeUnread);
    }
    if imports_head {
        types_open.push(TypesReason::ImportsHead);
    }
    let regions: Vec<_> = loader.captured_regions().collect();
    let spans: Vec<(u64, &[u8])> = regions.iter().map(|r| (r.start(), r.bytes())).collect();
    let input = super::CensusInput::new(&spans, heaps, &prepared, &threads, &code)
        .with_world_reasons(&world_reasons)
        .with_types_open(&types_open);
    let mut census = census_under(&input, checkpoint)?;
    census.stack_bases = stack_bases;
    refusals.append(&mut census.refusals);
    census.refusals = refusals;
    // Fix round G4, I-4: the type descriptors the analysed modules' COLs
    // name, each a `type_info` instance in `.data`.
    let mut descriptors: Vec<(u8, u64)> = analysed
        .modules
        .iter()
        .flat_map(|m| {
            let width: u8 = if m.types.is_64_bit { 8 } else { 4 };
            m.types
                .vtables
                .iter()
                .filter_map(move |vt| match &vt.header {
                    crate::rtti::VTableHeader::Msvc(h) => Some((width, h.type_descriptor_va)),
                    _ => None,
                })
        })
        .collect();
    descriptors.sort_unstable();
    descriptors.dedup();
    census.type_descriptors = descriptors;
    Ok(census)
}

struct ModuleTypes {
    base: u64,
    size: u64,
    types: TypeInfo,
    functions: Vec<super::FunctionSpan>,
}

/// What [`module_types`] analysed, and the address ranges of what it did not.
#[derive(Default)]
struct Analysed {
    modules: Vec<ModuleTypes>,
    /// Why the type recovery is not proven complete (fix round G5b).
    types_open: Vec<TypesReason>,
    /// The module set was incomplete or the census fell back to the list.
    module_set_incomplete: bool,
    /// The uncertain tails of the members ([`Selected::uncertain`]).
    uncertain: Vec<(u64, u64)>,
    /// `[base, base + SizeOfImage)` of every module the ceilings cut, so the
    /// census treats their code as never read.
    not_analysed: Vec<(u64, u64)>,
    /// `(base, SizeOfImage)` of every module analysed and found to hold no
    /// vftable (or whose types were refused): their executable sections are
    /// frame boundaries only ([`super::prepare::boundary_spans`]). The
    /// modules are the dump's module set ([`census_modules`]), so an image
    /// only `PEB.Ldr`, a `MEM_IMAGE` allocation or the header sweep shows is
    /// a boundary too (task MODSRC's integration, L4).
    boundaries: Vec<(u64, u64)>,
}

/// What the **dump itself** says about a module record, before any file is
/// searched: the order [`analysis_order`] analyses records in. Ascending is
/// worse, so `Ord` ranks them.
///
/// It is evidence, never a budget: the ceilings
/// ([`MAX_CENSUS_MODULES`](crate::limits::MAX_CENSUS_MODULES),
/// [`MAX_CENSUS_IMAGE_BYTES`](crate::limits::MAX_CENSUS_IMAGE_BYTES)) are the
/// same whatever this says. All it decides is which records are analysed
/// first, so a hostile prefix of records pointing nowhere cannot starve the
/// module that has the RTTI (the owner's ruling on the security review of
/// 73f70865).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum ModuleEvidence {
    /// The dump holds nothing at the declared base. Its file, if one is
    /// found, is the only source — which is every module of a
    /// `MiniDumpNormal` dump, so this is not "bogus", only "the dump says
    /// nothing".
    Nothing,
    /// The dump holds bytes at the base, and they are not a PE.
    Mapped,
    /// A PE parses at the base.
    Headers,
    /// A PE parses at the base and declares an exception or an export
    /// directory: the strongest sign from the dump alone that there are types
    /// to recover.
    Directories,
}

/// One module record as [`analysis_order`] ranks it.
pub(super) struct Record {
    pub path: String,
    pub base: u64,
    pub size: u64,
    pub evidence: ModuleEvidence,
    /// Provenance strength, above [`evidence`](Self::evidence). A listed
    /// module outranks a loader entry, which outranks a mapped image, which
    /// outranks a header the memory manager or an executable row decided.
    pub rank: u8,
}

/// Which records the census analyses, in which order, and which it cuts.
///
/// Deduplicated by base (one image at one base is analysed once, however many
/// records name it), then ranked by [`ModuleEvidence`], ties in list order,
/// then cut at [`MAX_CENSUS_MODULES`](crate::limits::MAX_CENSUS_MODULES)
/// records and [`MAX_CENSUS_IMAGE_BYTES`](crate::limits::MAX_CENSUS_IMAGE_BYTES)
/// bytes of declared `SizeOfImage`. Answers `(the indexes to analyse, in
/// order; the indexes cut)`; a duplicate base is in neither.
fn analysis_order(records: &[Record]) -> (Vec<usize>, Vec<usize>) {
    use crate::limits::{MAX_CENSUS_IMAGE_BYTES, MAX_CENSUS_MODULES};
    rank_and_cut(records, MAX_CENSUS_MODULES, MAX_CENSUS_IMAGE_BYTES)
}

/// [`analysis_order`] with its two ceilings given, so a test can reach them.
pub(super) fn rank_and_cut(
    records: &[Record],
    most: usize,
    most_bytes: u64,
) -> (Vec<usize>, Vec<usize>) {
    let mut seen: BTreeSet<u64> = BTreeSet::new();
    let mut ranked: Vec<(u8, ModuleEvidence, usize)> = Vec::new();
    for (i, r) in records.iter().enumerate() {
        if seen.insert(r.base) {
            ranked.push((r.rank, r.evidence, i));
        }
    }
    // Provenance first, then evidence; among equals, the order the dump lists them.
    ranked.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)).then(a.2.cmp(&b.2)));
    let mut take = Vec::new();
    let mut cut = Vec::new();
    let mut bytes = 0u64;
    for (_, _, i) in ranked {
        let size = records[i].size.min(crate::limits::MAX_IMAGE_SIZE);
        if take.len() >= most || bytes.saturating_add(size) > most_bytes {
            cut.push(i);
            continue;
        }
        bytes += size;
        take.push(i);
    }
    cut.sort_unstable();
    (take, cut)
}

/// What the dump holds at `base`, without searching for the module's file:
/// a PE's headers, its data directories, bytes that are not a PE, or
/// nothing.
pub(super) fn evidence_of(dump: &dyn MemoryTrait, base: u64) -> ModuleEvidence {
    let dos = super::prepare::read_up_to(dump, base, 0x40);
    if dos.is_empty() {
        return ModuleEvidence::Nothing;
    }
    if dos.len() < 0x40 || dos[0] != b'M' || dos[1] != b'Z' {
        return ModuleEvidence::Mapped;
    }
    let lfanew = u64::from(u32::from_le_bytes([
        dos[0x3c], dos[0x3d], dos[0x3e], dos[0x3f],
    ]));
    let Some(at) = base.checked_add(lfanew) else {
        return ModuleEvidence::Mapped;
    };
    // The COFF header, the optional header's magic, and the two data
    // directory entries that say "there are functions and names here":
    // exports (0) and the exception directory (3).
    let pe = super::prepare::read_up_to(dump, at, 0x18 + 0x70 + 0x80);
    if pe.len() < 0x1a || &pe[..4] != b"PE\0\0" {
        return ModuleEvidence::Mapped;
    }
    let directories = match u16::from_le_bytes([pe[0x18], pe[0x19]]) {
        0x10b => 0x18 + 0x60,
        0x20b => 0x18 + 0x70,
        _ => return ModuleEvidence::Headers,
    };
    let size_of = |index: usize| -> u32 {
        let at = directories + index * 8 + 4;
        pe.get(at..at + 4)
            .and_then(|b| <[u8; 4]>::try_from(b).ok())
            .map_or(0, u32::from_le_bytes)
    };
    if size_of(0) != 0 || size_of(3) != 0 {
        ModuleEvidence::Directories
    } else {
        ModuleEvidence::Headers
    }
}

/// The modules the census ranks, as `(name, base, size)`: the dump's
/// authoritative module set ([`MinidumpLoader::module_set`], task MODSRC),
/// not its `ModuleListStream` alone.
///
/// Before the integration of MODSRC the census iterated
/// [`MinidumpLoader::list_modules`], so an image only `PEB.Ldr`, a
/// `MEM_IMAGE` allocation or the header sweep shows (a manual map, a module
/// a writer left out of the stream) was never analysed and was no frame
/// boundary — and no refusal said so. Every member of the set is now a
/// record, ranked by [`analysis_order`] under the same two ceilings.
///
/// - **Order.** The set is sorted by base; the records keep the stream's
///   order for the modules the stream lists (the tie order
///   [`analysis_order`] falls back on), then the rest by base. A dump whose
///   stream holds every image is analysed exactly as before.
/// - **Names.** A listed module keeps the stream's path, so a refusal's
///   subject is what it was; any other is [`SetModule::label`] — its name,
///   or its base in hexadecimal when no source names it.
/// - **What the set could not decide** is in the census's refusals by the
///   set's own codes, every diagnostic folded in verbatim: an unnamed image
///   (`PE0220`), an extent resting on its claim (`PE0227`), an undecided
///   header (`PE0226`, `PE0230`), a source not consulted (`PE0221`,
///   `PE0222`), and the rest — never silent.
/// - **No set.** The set is refused only by a dump built to exhaust the
///   reader (a ceiling, `Err` with no code). The census then reads the
///   stream alone and says so: a `PE0194` with subject `module set` naming
///   the error, and [`TypesReason::ModulesCut`], because the images only the
///   other sources show are not analysed.
///
/// [`SetModule::label`]: crate::minidump_modules::SetModule::label
fn census_modules(
    loader: &MinidumpLoader<'_>,
    checkpoint: &Checkpoint<'_>,
    refusals: &mut Vec<Refusal>,
    types_open: &mut Vec<TypesReason>,
) -> Result<Selected, Cancelled> {
    let listed = loader.list_modules();
    let set = match loader.module_set_under(checkpoint) {
        Ok(set) => set,
        Err(error) if checkpoint.was_cancelled() || crate::cancel::is_cancelled(&error) => {
            return Err(Cancelled);
        }
        Err(error) => {
            types_open.push(TypesReason::ModulesCut);
            refusals.push(refused(
                CENSUS_ANALYSIS_CAPPED,
                "module set",
                format!(
                    "the dump's module set was not built ({error:#}), so the census reads the dump's module list alone: an image only the loader's lists, the memory-info list or the header sweep show is not analysed, no object of its classes is reported and its code is no frame boundary"
                ),
            ));
            return Ok(Selected {
                records: listed
                    .into_iter()
                    .map(|(path, base, size)| Member {
                        path,
                        base,
                        size,
                        rank: RANK_LISTED,
                    })
                    .collect(),
                unread: Vec::new(),
                incomplete: true,
                uncertain: Vec::new(),
            });
        }
    };
    checkpoint.check()?;
    refusals.extend(set.diagnostics.entries.iter().cloned());
    Ok(set_records(&listed, &set))
}

/// A module the census may recover classes from, with its provenance rank.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Member {
    pub path: String,
    pub base: u64,
    pub size: u64,
    pub rank: u8,
}

/// What [`set_records`] keeps. `unread` is code the census does not recover
/// classes from: a member whose provenance is not a list, a loader entry or a
/// mapped image, and whose header verdict is undecided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Selected {
    pub records: Vec<Member>,
    pub unread: Vec<(u64, u64)>,
    /// The set is not a complete account of the process's images.
    pub incomplete: bool,
    /// Of each member kept, the part of its range past what the module set
    /// proves of its extent ([`uncertain_tail`]), ascending by base.
    pub uncertain: Vec<(u64, u64)>,
}

/// Listed, then a loader entry, then a mapped image, then a header an
/// executable row or the memory manager decided. An undecided header is not
/// a rank: it is unread code.
const RANK_LISTED: u8 = 3;
const RANK_LOADER: u8 = 2;
const RANK_IMAGE: u8 = 1;
const RANK_HEADER: u8 = 0;

fn class_rank(module: &crate::minidump_modules::SetModule) -> Option<u8> {
    use crate::minidump_modules::{HeaderVerdict, ModuleProvenance};
    match &module.provenance {
        ModuleProvenance::Listed => Some(RANK_LISTED),
        ModuleProvenance::LoaderList { .. } => Some(RANK_LOADER),
        ModuleProvenance::MappedImageRegion { .. } => Some(RANK_IMAGE),
        ModuleProvenance::HeaderSweep { .. } | ModuleProvenance::InsideClaimedRange { .. } => {
            match module.header_verdict {
                HeaderVerdict::MemoryManager | HeaderVerdict::Executable => Some(RANK_HEADER),
                HeaderVerdict::Undecided => None,
            }
        }
    }
}

/// [`census_modules`]' order over a built set: the stream's modules in the
/// stream's order (with the stream's paths), then every other member by base.
/// One record per `(base, size)` the set holds; [`analysis_order`] folds a
/// repeated base.
pub(super) fn set_records(
    listed: &[(String, u64, u64)],
    set: &crate::minidump_modules::ModuleSet,
) -> Selected {
    use crate::minidump_modules::ModuleProvenance;
    // Sized by the set already built, not by a count the dump declares; grown
    // by iteration all the same, as the reservation guard asks of rdex/src.
    let mut taken: Vec<bool> = set.modules.iter().map(|_| false).collect();
    let mut by_listed: std::collections::HashMap<(u64, u64), Vec<usize>> =
        std::collections::HashMap::new();
    for (index, module) in set.modules.iter().enumerate() {
        if module.provenance == ModuleProvenance::Listed {
            by_listed
                .entry((module.base, module.size))
                .or_default()
                .push(index);
        }
    }
    for indexes in by_listed.values_mut() {
        indexes.reverse();
    }
    let mut records = Vec::new();
    let mut unread = Vec::new();
    let mut uncertain = Vec::new();
    for (path, base, size) in listed {
        let Some(indexes) = by_listed.get_mut(&(*base, *size)) else {
            continue;
        };
        let Some(index) = indexes.pop() else {
            continue;
        };
        if !taken[index] {
            taken[index] = true;
            uncertain.extend(uncertain_tail(&set.modules[index]));
            records.push(Member {
                path: path.clone(),
                base: *base,
                size: *size,
                rank: RANK_LISTED,
            });
        }
    }
    for (module, taken) in set.modules.iter().zip(&taken) {
        if *taken {
            continue;
        }
        match class_rank(module) {
            Some(rank) => {
                uncertain.extend(uncertain_tail(module));
                records.push(Member {
                    path: module.label(),
                    base: module.base,
                    size: module.size,
                    rank,
                });
            }
            None => unread.push((module.base, module.base.saturating_add(module.size.max(1)))),
        }
    }
    uncertain.sort_unstable();
    uncertain.dedup();
    Selected {
        records,
        unread,
        incomplete: module_set_incomplete(set),
        uncertain,
    }
}

/// How much of `extent`'s claim from the base the module set proves: the
/// whole claim when [`is_proven`](crate::minidump_modules::ModuleExtent::is_proven);
/// otherwise the header's `SizeOfImage`, cut to every second witness the
/// set has (the `MEM_IMAGE` allocation, the typed run and the first address
/// it says is not this image); nothing without a header.
fn proven_reach(base: u64, extent: &crate::minidump_modules::ModuleExtent) -> u64 {
    if extent.is_proven() {
        return extent.claimed;
    }
    let Some(header) = extent.header else {
        return 0;
    };
    let mut reach = header.min(extent.claimed);
    if let Some(allocation) = extent.allocation {
        reach = reach.min(allocation);
    }
    if let Some(typed) = extent.typed {
        reach = reach.min(typed.reach);
        if let Some(at) = typed.foreign {
            reach = reach.min(at.saturating_sub(base));
        }
    }
    reach
}

/// The part of `module`'s range past what the module set proves of its
/// extent (`PE0227`), `[base + proven, base + size)`; `None` when it is all
/// proven. The census reads the member's types and treats that part as
/// code it cannot place: a frame there is an uncertain boundary
/// ([`super::Prepared::uncertain_code`]). The S7 ruling, narrowed on
/// 2026-10-09: an unproven extent no longer fails every certificate.
pub(super) fn uncertain_tail(module: &crate::minidump_modules::SetModule) -> Option<(u64, u64)> {
    let size = module.size.max(1);
    let proven = proven_reach(module.base, &module.extent).min(size);
    (proven < size).then(|| {
        (
            module.base.saturating_add(proven),
            module.base.saturating_add(size),
        )
    })
}

/// Incomplete for the certificate: a source the set did not consult or a
/// contradiction in the memory-info list ([`ModuleSet::unconsulted_sources`](crate::minidump_modules::ModuleSet::unconsulted_sources)),
/// a header or region left undecided (`PE0226`, `PE0230`), or — set by the
/// caller — the module-list fallback: each can leave executable code the
/// census does not see. An unproven extent (`PE0227`) is not one: that
/// member's unproven part is an uncertain tail ([`uncertain_tail`]) instead
/// (the S7 ruling, narrowed 2026-10-09).
pub(super) fn module_set_incomplete(set: &crate::minidump_modules::ModuleSet) -> bool {
    set.unconsulted_sources()
        .iter()
        .any(|&code| code != crate::diagnostics::MODULE_SET_EXTENT_NOT_PROVEN)
        || !set
            .diagnostics
            .by_code(crate::diagnostics::MODULE_SET_LAYOUT_UNDECIDED)
            .is_empty()
        || !set
            .diagnostics
            .by_code(crate::diagnostics::MODULE_SET_INSIDE_CLAIMED_RANGE)
            .is_empty()
}

/// Each analysed module's types, and its functions when it has any class
/// with a vftable.
///
/// The records are ranked and cut by [`analysis_order`] first: the heavy work
/// per module (RTTI recovery, the function map) is bounded per module, so
/// without a ceiling across modules the total was `records × per-module
/// ceiling`, and the record count is the dump's own (the security review of
/// 73f70865). Ranking the records before cutting is what keeps a hostile
/// prefix from starving the real modules.
fn module_types(
    loader: &MinidumpLoader<'_>,
    code: &DumpWithDiskImages<'_>,
    options: &CensusOptions,
    checkpoint: &Checkpoint<'_>,
    refusals: &mut Vec<Refusal>,
) -> Result<Analysed, Cancelled> {
    let mut rtti = RecoverOptions::default();
    let maps = options.function_map_options();
    if let Some(probe) = options.cancel() {
        rtti = rtti.with_cancel(probe.clone());
    }
    // The ranking pass: one probe of the dump's **own** memory per record,
    // no file searched, so it is linear in the module list and cannot set a
    // file search going for a base nothing is at.
    let dump = loader.memory_view();
    let mut types_open = Vec::new();
    let selected = census_modules(loader, checkpoint, refusals, &mut types_open)?;
    let mut not_analysed = Vec::new();
    if !selected.unread.is_empty() || selected.incomplete {
        types_open.push(TypesReason::CodeUnread);
        not_analysed.extend(selected.unread);
    }
    let module_set_incomplete = selected.incomplete;
    let uncertain = selected.uncertain.clone();
    let mut records: Vec<Record> = Vec::new();
    let mut stride = checkpoint.stride(256);
    for member in selected.records {
        if stride.tick() {
            return Err(Cancelled);
        }
        let evidence = evidence_of(&dump, member.base);
        records.push(Record {
            path: member.path,
            base: member.base,
            size: member.size,
            evidence,
            rank: member.rank,
        });
    }
    let (order, cut) = analysis_order(&records);
    if !cut.is_empty() {
        types_open.push(TypesReason::ModulesCut);
        let named: Vec<&str> = cut
            .iter()
            .take(16)
            .map(|&i| records[i].path.as_str())
            .collect();
        let rest = cut.len() - named.len();
        let more = if rest == 0 {
            String::new()
        } else {
            format!(" and {rest} more")
        };
        for &i in &cut {
            let r = &records[i];
            not_analysed.push((r.base, r.base.saturating_add(r.size.max(1))));
        }
        refusals.push(refused(
            CENSUS_ANALYSIS_CAPPED,
            "modules analysed",
            format!(
                "the census analyses at most {} modules and {} bytes of mapped image: {} of the dump's {} module records, the ones it holds the least evidence of types for, are not analysed, so no object of their classes is reported and no construction or destruction is judged in their code; not analysed: {}{more}",
                crate::limits::MAX_CENSUS_MODULES,
                crate::limits::MAX_CENSUS_IMAGE_BYTES,
                cut.len(),
                records.len(),
                named.join(", "),
            ),
        ));
    }
    // A cancel part-way frees what was analysed on the reaper thread.
    let mut out = checkpoint.heavy(Vec::new());
    let mut boundaries = Vec::new();
    for i in order {
        let Record {
            path, base, size, ..
        } = &records[i];
        let (path, base, size) = (path.clone(), *base, *size);
        checkpoint.check()?;
        // The module's one disk-image search, made here under the probe
        // (task CANCEL-COLD-GAPS): `disk_image_outcome` below and the first
        // read the type recovery makes would each search without asking —
        // reading and loading `msedge.dll`'s file held the probe unasked for
        // 280–470 ms. The search is kept, so neither searches again.
        code.disk_image_under(base, checkpoint)?;
        if let Some(DiskImageOutcome::SetAsideByLayout {
            path: file,
            difference,
            ..
        }) = code.disk_image_outcome(base)
        {
            refusals.push(Refusal::degraded(
                path.clone(),
                format!(
                    "its file {} is set aside: the section table the dump captured for it differs from the file's ({difference}), so its types and functions are read from the captured pages alone",
                    file.display()
                ),
                crate::diagnostics::DUMP_IMAGE_DIFFERS_FROM_FILE,
            ));
        }
        let types = match recover_types_from_memory_with(code, base, None, &rtti) {
            Ok(types) => types,
            Err(PeRttiError::Cancelled) => return Err(Cancelled),
            Err(error) => {
                types_open.push(TypesReason::TypesRefused);
                refusals.push(refused(
                    CENSUS_TYPES_NOT_RECOVERED,
                    path,
                    format!("its types were not recovered, so no object of its classes is reported: {error}"),
                ));
                boundaries.push((base, size));
                continue;
            }
        };
        checkpoint.check()?;
        if !types.vtables.is_empty() {
            // Types recovered is not types recovered whole: a section the
            // scan read in part holds classes it never saw, and an object of
            // one of those is not reported (task K2 stage GREEN part 2 — this
            // case was silent, and only an empty answer was said).
            let missing = unread_scanned(code, base, &types.sections_scanned);
            if !missing.is_empty() {
                types_open.push(TypesReason::TypesPartial);
                refusals.push(refused(
                    CENSUS_TYPES_NOT_RECOVERED,
                    path.clone(),
                    format!(
                        "its types are recovered in part only: the type scan read no bytes in {} (neither the dump nor the module's file supplies them; a writable section is process state and is not taken from the file), so a class whose descriptor or vftable lies there is not known and no object of it is reported; {}",
                        missing.join(", "),
                        disk_outcome(code.disk_image_outcome(base)),
                    ),
                ));
            }
        }
        if types.vtables.is_empty() {
            // No types is an answer only when the scan read what it reads.
            // A module whose data sections neither the dump nor its file
            // could supply (a writable `.data` holds MSVC's type
            // descriptors, and a writable section is never taken from the
            // file) is said to be unread, by name.
            let missing = unread_scanned(code, base, &types.sections_scanned);
            if !missing.is_empty() {
                types_open.push(TypesReason::TypesPartial);
                refusals.push(refused(
                    CENSUS_TYPES_NOT_RECOVERED,
                    path,
                    format!(
                        "its types were not recovered, so no object of its classes is reported: the type scan read no bytes in {} (neither the dump nor the module's file supplies them; a writable section is process state and is not taken from the file); {}",
                        missing.join(", "),
                        disk_outcome(code.disk_image_outcome(base)),
                    ),
                ));
            }
            boundaries.push((base, size));
            continue;
        }
        let mapped = FunctionMap::of_mapped_memory_with(code, base, Some(&types), &maps);
        if checkpoint.was_cancelled() || mapped.as_ref().is_err_and(crate::cancel::is_cancelled) {
            // A cancel frees this module's types on the reaper thread, not
            // on the thread that returns (task K2 fix round G5b).
            checkpoint.bury(types);
            checkpoint.bury(mapped);
            return Err(Cancelled);
        }
        let functions = match mapped {
            Ok(map) => {
                // The map's own last ask is inside its fingerprint; taking the
                // spans out of it is this loop's work, and **freeing it** was
                // 81 ms of one stretch on mshtml — hundreds of thousands of
                // small allocations, measured in task K2 stage GREEN part 2.
                // `release` is what that is for: on a call with a probe the
                // free happens on the reaper thread, not this one.
                let spans = super::prepare::function_spans_under(&map, checkpoint);
                checkpoint.release(map);
                match spans {
                    Ok(spans) => spans,
                    Err(cancelled) => {
                        checkpoint.bury(types);
                        return Err(cancelled);
                    }
                }
            }
            Err(error) if crate::cancel::is_cancelled(&error) => return Err(Cancelled),
            Err(error) => {
                refusals.push(refused(
                    CENSUS_FUNCTIONS_NOT_RECOVERED,
                    path,
                    format!("its function map was not built, so the census has no list of its functions and a frame in its code is judged only where a destructor or a called entry names it: {error:#}"),
                ));
                Vec::new()
            }
        };
        checkpoint.check()?;
        out.push(ModuleTypes {
            base,
            size,
            types,
            functions,
        });
    }
    Ok(Analysed {
        modules: std::mem::take(&mut *out),
        types_open,
        module_set_incomplete,
        uncertain,
        not_analysed,
        boundaries,
    })
}

/// Every world of every listed thread whose TEB of that world proves:
/// `[StackLimit, StackBase)` from the TEB, and the stack pointer and
/// registers from the thread's context when the context is of that world.
///
/// `widths` are the pointer widths the dump holds a vftable of. A world of
/// another width is passed over whole: there is nothing of it to find, so
/// neither its threads nor a refusal about them say anything (the owner's
/// ruling, task K2 stage GREEN part 2).
///
/// Every world this **drops** is said by name in `refusals` (`PE0191`): a
/// TEB that does not prove, a `StackBase` or `StackLimit` the dump does not
/// hold, a stack whose limit is not below its base, and an architecture
/// whose stacks the census does not read. Before task K2 stage GREEN part 2
/// each of those was a silent `continue`, and the objects on the dropped
/// stack read as nowhere while the objects its thread was constructing read
/// `live`.
pub(super) fn thread_roots(
    loader: &MinidumpLoader<'_>,
    widths: &BTreeSet<u8>,
    refusals: &mut Vec<Refusal>,
    checkpoint: &Checkpoint<'_>,
) -> Result<ThreadWorlds, Cancelled> {
    let presented = match loader.architecture() {
        ProcessArchitecture::X64 => TebWidth::Bits64,
        ProcessArchitecture::X86 => TebWidth::Bits32,
        other => {
            if !widths.is_empty() {
                refusals.push(refused(
                    CENSUS_STACK_UNBOUNDED,
                    "every thread's stack",
                    format!("the dump is of a {other:?} process and the census reads the stacks of the x86 and x86-64 worlds only: no thread's stack is read, no object is reported on one, and no construction or destruction is judged"),
                ));
            }
            return Ok(ThreadWorlds {
                threads: Vec::new(),
                reasons: vec![(None, LifecycleReason::WorldNotRead)],
                stack_bases: BTreeMap::new(),
            });
        }
    };
    let memory = loader.memory_view();
    let words = MemoryWords(&memory);
    let listed = loader.listed_tebs();
    // Fix round G5, ruling R1: what is missing about the threads is said,
    // so that no world's certificate is complete by default.
    let mut reasons: Vec<(Option<u8>, LifecycleReason)> = Vec::new();
    if listed.is_empty() {
        reasons.push((None, LifecycleReason::NoThreads));
    }
    let listed_ids: BTreeSet<u32> = listed.iter().map(|&(id, _)| id).collect();
    if loader
        .thread_info()
        .iter()
        .any(|info| !listed_ids.contains(&info.thread_id))
    {
        reasons.push((None, LifecycleReason::ThreadMissing));
    }
    // A thread ID listed twice cannot be paired with its context: the
    // contexts are found by ID, so both listings would read one thread's
    // registers, and finding them asked the loader once per duplicate, each
    // a parse of the thread list (the re-review's I5). Each such ID is named
    // once; each of its listings keeps its stack, read whole with no context
    // (fix round G4, I-2: dropping them made the objects they hold read
    // `live`), so every object on it is unbounded and nothing is judged from
    // it.
    let twice = listed_twice(&listed);
    // Fix round G5b, R1: a thread's TEB `StackBase` is believed only when a
    // source independent of the TEB gives the same: the end of the stack's
    // reservation in the memory-info list, or the end of the thread list's
    // stack descriptor (the presented world's). The scan reads up to the
    // highest base any source gives — more words can only add frames.
    let allocations = stack_allocations(loader);
    let reservations = allocations.as_deref().map(Reservations::of);
    let descriptors = stack_descriptors(loader);
    let mut stack_bases: BTreeMap<String, u64> = BTreeMap::new();
    if !twice.is_empty() {
        reasons.push((None, LifecycleReason::DuplicateThread));
    }
    if !twice.is_empty() && !widths.is_empty() {
        for &thread_id in &twice {
            refusals.push(refused(
                CENSUS_STACK_UNBOUNDED,
                format!("thread {thread_id} stacks"),
                "the dump's thread list names this thread ID more than once, so which TEB and which context belong together cannot be said: each listing's stack is read whole, with no context, and nothing it is constructing or destroying is judged from it".to_string(),
            ));
        }
    }
    let mut out = Vec::new();
    for width in [presented, presented.other()] {
        let bytes = match width {
            TebWidth::Bits32 => 4u8,
            TebWidth::Bits64 => 8u8,
        };
        if !widths.contains(&bytes) {
            continue;
        }
        let world = u32::from(bytes) * 8;
        let drop = |refusals: &mut Vec<Refusal>, thread_id: u32, why: String| {
            refusals.push(refused(
                CENSUS_STACK_UNBOUNDED,
                format!("thread {thread_id} {world}-bit stack"),
                format!("{why}; so this world of the thread is not read: an object on its stack is reported nowhere, and nothing it is constructing or destroying is judged from it"),
            ));
        };
        // Every thread's context at this width in one pass: the thread list
        // and the system-info stream are parsed once, not once per thread.
        let mut contexts: BTreeMap<u32, _> = loader.contexts_of_width(width).into_iter().collect();
        let mut stride = checkpoint.stride(64);
        for &(thread_id, teb) in &listed {
            if stride.tick() {
                return Err(Cancelled);
            }
            let (low, high) = match world_stack(&words, thread_id, teb, width) {
                Ok(stack) => stack,
                Err(why) => {
                    drop(refusals, thread_id, why);
                    reasons.push((Some(bytes), LifecycleReason::WorldNotRead));
                    continue;
                }
            };
            let context = if twice.contains(&thread_id) {
                None
            } else {
                Some(
                    contexts
                        .remove(&thread_id)
                        .unwrap_or_else(|| loader.thread_context_of_width(thread_id, width)),
                )
            };
            let sp = match &context {
                Some(Ok(of_width)) => Some(of_width.context.rsp()),
                _ => None,
            };
            let reservation = match (reservations.as_ref(), sp) {
                (Some(reservations), Some(sp)) => reservations.end_at(sp),
                _ => None,
            };
            let descriptor = (width == presented)
                .then(|| descriptors.get(&thread_id).copied())
                .flatten();
            let verdict = stack_base_verdict(high, reservation, descriptor);
            *stack_bases.entry(verdict.how.to_string()).or_default() += 1;
            for d in &verdict.deltas {
                *stack_bases.entry(d.clone()).or_default() += 1;
            }
            if !verdict.reasons.is_empty() {
                for &reason in &verdict.reasons {
                    reasons.push((Some(bytes), reason));
                }
                if verdict.how == "disagrees" {
                    let named = |v: Option<u64>| {
                        v.map_or_else(|| "none".to_string(), |v| format!("{v:#x}"))
                    };
                    refusals.push(refused(
                        CENSUS_LIFECYCLE_UNDECIDED,
                        format!("thread {thread_id} {world}-bit stack base"),
                        format!(
                            "the sources of this thread's StackBase disagree — the TEB says {high:#x}, the memory-info list's reservation ends at {}, the thread list's stack descriptor ends at {}: the stack is read up to {:#x}, the highest, and no object of this world is said live on a complete basis",
                            named(reservation),
                            named(descriptor),
                            verdict.scan_to
                        ),
                    ));
                }
            }
            let roots = ThreadRoots::new(thread_id, bytes, (low, verdict.scan_to));
            out.push(match context {
                None => roots,
                Some(Ok(of_width)) => roots
                    .with_context(of_width.context.rsp(), of_width.context.gprs().to_vec())
                    .with_ip(of_width.context.rip),
                Some(Err(refusal)) => roots.without_context(refusal),
            });
        }
    }
    Ok(ThreadWorlds {
        threads: out,
        reasons,
        stack_bases,
    })
}

/// What [`thread_roots`] read of the threads.
pub(super) struct ThreadWorlds {
    threads: Vec<ThreadRoots>,
    /// What was not established about them, by world (`None`: every one).
    reasons: Vec<(Option<u8>, LifecycleReason)>,
    /// How each world's `StackBase` was established, counted.
    stack_bases: BTreeMap<String, u64>,
}

/// One presented-world thread: TEB `StackBase`, the thread-list stack
/// descriptor's end, and the memory-info reservation's end when the row
/// chain names one. The S9 corpus measurement is the only caller.
#[cfg(test)]
#[derive(Debug, Clone, Copy)]
pub(super) struct StackSourceRow {
    pub teb: Option<u64>,
    pub descriptor: Option<u64>,
    pub reservation: Option<u64>,
    pub memory_info: bool,
}

/// The presented world's stack sources for every listed thread. The
/// descriptor is `MINIDUMP_THREAD.Stack` (`start + size`). The reservation
/// is [`Reservations::end_at`] on [`stack_allocations`], which is
/// `resolve_rows` output.
#[cfg(test)]
pub(super) fn stack_source_rows(loader: &MinidumpLoader<'_>) -> Vec<StackSourceRow> {
    use crate::ProcessArchitecture;
    use crate::teb_worlds::{MemoryWords, TebWidth};
    let presented = match loader.architecture() {
        ProcessArchitecture::X64 => TebWidth::Bits64,
        ProcessArchitecture::X86 => TebWidth::Bits32,
        _ => return Vec::new(),
    };
    let memory = loader.memory_view();
    let words = MemoryWords(&memory);
    let descriptors = stack_descriptors(loader);
    let allocations = stack_allocations(loader);
    let memory_info = allocations.is_some();
    let reservations = allocations.as_deref().map(Reservations::of);
    loader
        .listed_tebs()
        .into_iter()
        .map(|(thread_id, teb)| {
            let high = world_stack(&words, thread_id, teb, presented)
                .ok()
                .map(|(_low, high)| high);
            let descriptor = descriptors.get(&thread_id).copied();
            let reservation = high.and_then(|sp_stand_in| {
                // The reservation is the chain holding the TEB StackBase,
                // which is the high end and usually the first byte past the
                // last committed page. Ask one byte below it, inside the stack.
                let inside = sp_stand_in.saturating_sub(1);
                reservations.as_ref().and_then(|rows| rows.end_at(inside))
            });
            StackSourceRow {
                teb: high,
                descriptor,
                reservation,
                memory_info,
            }
        })
        .collect()
}

/// The end of every listed thread's stack descriptor in the thread list,
/// `start + size`, by thread ID (an ID listed twice keeps neither).
fn stack_descriptors(loader: &MinidumpLoader<'_>) -> BTreeMap<u32, u64> {
    let mut out: BTreeMap<u32, Option<u64>> = BTreeMap::new();
    if let Ok(list) = loader
        .get_dump()
        .get_stream::<minidump::MinidumpThreadList>()
    {
        for t in &list.threads {
            let stack = &t.raw.stack;
            let end = (stack.memory.data_size != 0)
                .then(|| {
                    stack
                        .start_of_memory_range
                        .checked_add(u64::from(stack.memory.data_size))
                })
                .flatten();
            out.entry(t.raw.thread_id)
                .and_modify(|e| *e = None)
                .or_insert(end);
        }
    }
    out.into_iter()
        .filter_map(|(id, end)| Some((id, end?)))
        .collect()
}

/// One pass over resolved memory-info rows: which allocations have a row
/// that starts at the allocation base, and how far each row's contiguous
/// chain of that allocation reaches. A later lookup is a binary search.
#[derive(Clone, Debug)]
pub(super) struct Reservations {
    rows: Vec<(u64, u64, u64)>,
    /// Top of the contiguous chain that starts at this row, by row index.
    chain_top: Vec<u64>,
    /// Rows examined while this value was built. Lookups do not add to it.
    #[cfg(test)]
    steps: u64,
    /// Rows examined by lookups ([`Reservations::end_at`]), every probe of
    /// each binary search.
    #[cfg(test)]
    lookups: std::cell::Cell<u64>,
}

impl Reservations {
    pub(super) fn of(rows: &[(u64, u64, u64)]) -> Self {
        #[cfg(test)]
        let mut steps = 0u64;
        let starts: std::collections::HashSet<u64> = rows
            .iter()
            .filter(|row| {
                #[cfg(test)]
                {
                    steps += 1;
                }
                row.0 == row.2
            })
            .map(|row| row.0)
            .collect();
        // Built from the last row back, one push per row, then turned
        // around: entry `index` of the result is row `index`'s top.
        let mut chain_top: Vec<u64> = Vec::new();
        for index in (0..rows.len()).rev() {
            #[cfg(test)]
            {
                steps += 1;
            }
            let (_base, end, allocation) = rows[index];
            let continued = rows.get(index + 1).is_some_and(|next| {
                next.0 == end && next.2 == allocation && starts.contains(&allocation)
            });
            // The top of row `index + 1` is the one pushed just before.
            let top = match chain_top.last() {
                Some(&above) if continued => above,
                _ => end,
            };
            chain_top.push(top);
        }
        chain_top.reverse();
        Self {
            rows: rows.to_vec(),
            chain_top,
            #[cfg(test)]
            steps,
            #[cfg(test)]
            lookups: std::cell::Cell::new(0),
        }
    }

    #[cfg(test)]
    pub(super) fn steps(&self) -> u64 {
        self.steps
    }

    #[cfg(test)]
    pub(super) fn lookups(&self) -> u64 {
        self.lookups.get()
    }

    /// One row examined by a lookup.
    fn probe(&self) {
        #[cfg(test)]
        self.lookups.set(self.lookups.get() + 1);
    }

    /// The end of the reservation holding `sp`. `None` when no row holds it,
    /// the row names itself as its allocation, or no row starts at that
    /// allocation.
    pub(super) fn end_at(&self, sp: u64) -> Option<u64> {
        let k = self
            .rows
            .partition_point(|row| {
                self.probe();
                row.0 <= sp
            })
            .checked_sub(1)?;
        let (base, end, allocation) = self.rows[k];
        if sp >= end || allocation >= base || allocation == base {
            return None;
        }
        // The chain top is only meaningful when some row starts at the
        // allocation. A chain whose first row is this one and names another
        // base was not trusted: `of` left its top at its own end, and the
        // start check is the row at `allocation`.
        let starts_at = self.rows.partition_point(|row| {
            self.probe();
            row.0 < allocation
        });
        let trusted = self
            .rows
            .get(starts_at)
            .is_some_and(|row| row.0 == allocation && row.2 == allocation);
        if !trusted {
            return None;
        }
        Some(self.chain_top[k])
    }
}

/// What the sources say of one thread world's `StackBase` (task K2 fix
/// round G5b).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct StackBaseVerdict {
    /// The highest base any source gives: the scan reads up to it.
    pub scan_to: u64,
    /// `reservation` (the reservation's end agrees with the TEB),
    /// `stack_base_single_source` (no reservation, and the descriptor
    /// repeats the TEB: one source), `unproven` (no source), `disagrees`.
    pub how: &'static str,
    /// The certificate's reasons: empty when a source agrees and none
    /// disagrees.
    pub reasons: Vec<LifecycleReason>,
    /// Each disagreement as `<source>_delta=<signed hex>`, for the counts.
    pub deltas: Vec<String>,
}

/// The TEB's `teb` base against the reservation's end and the descriptor's
/// end, each when the dump gives one. Certified only when the reservation
/// is given and equals the TEB's, and every source given equals it; the
/// scan bound is the highest of the three whatever they say — never a
/// disagreeing base made a certified one.
///
/// The descriptor is no second witness when it agrees (S9): measured on the
/// witness corpus (`the_witness_corpus_compares_the_stack_descriptor_with_the_teb`,
/// 2026-10-06) it equals the TEB's `StackBase` on 784 of 784 threads, so
/// the writer copies one from the other. It still counts against the TEB
/// when it differs. With no reservation and a descriptor equal to the TEB
/// the base has one source (`stack_base_single_source`, incomplete),
/// whether or not the dump has a memory-info list.
pub(super) fn stack_base_verdict(
    teb: u64,
    reservation: Option<u64>,
    descriptor: Option<u64>,
) -> StackBaseVerdict {
    let scan_to = [Some(teb), reservation, descriptor]
        .into_iter()
        .flatten()
        .max()
        .unwrap_or(teb);
    let mut reasons = Vec::new();
    let mut deltas = Vec::new();
    let delta = |name: &str, v: u64| {
        let d = i128::from(v) - i128::from(teb);
        if d < 0 {
            format!("{name}_delta=-{:#x}", -d)
        } else {
            format!("{name}_delta=+{d:#x}")
        }
    };
    if let Some(r) = reservation.filter(|&r| r != teb) {
        reasons.push(LifecycleReason::StackBaseDisagreesReservation);
        deltas.push(delta("reservation", r));
    }
    if let Some(d) = descriptor.filter(|&d| d != teb) {
        reasons.push(LifecycleReason::StackBaseDisagreesDescriptor);
        deltas.push(delta("descriptor", d));
    }
    let how = if !reasons.is_empty() {
        "disagrees"
    } else if reservation.is_some() {
        "reservation"
    } else if descriptor.is_some() {
        // Equal to the TEB: the disagreement arm took every other value.
        reasons.push(LifecycleReason::StackBaseSingleSource);
        "stack_base_single_source"
    } else {
        reasons.push(LifecycleReason::StackBaseUnproven);
        "unproven"
    };
    StackBaseVerdict {
        scan_to,
        how,
        reasons,
        deltas,
    }
}

/// The memory-info list's rows as `(base, end, allocation base)`, sorted,
/// the free ones left out; `None` when the dump has no such list or it has
/// more than [`crate::limits::MAX_MEMORY_INFO_ROWS`] rows.
pub(super) fn stack_allocations(loader: &MinidumpLoader<'_>) -> Option<Vec<(u64, u64, u64)>> {
    const MEM_FREE: u32 = 0x1_0000;
    let infos = loader
        .get_dump()
        .get_stream::<minidump::MinidumpMemoryInfoList>()
        .ok()?;
    let max = crate::limits::MAX_MEMORY_INFO_ROWS;
    if infos.iter().take(max + 1).count() > max {
        return None;
    }
    let raw: Vec<crate::minidump_modules::InfoRowPass> = infos
        .iter()
        .filter(|info| info.raw.state != MEM_FREE)
        .map(|info| crate::minidump_modules::InfoRowPass {
            base: info.raw.base_address,
            allocation_base: info.raw.allocation_base,
            size: info.raw.region_size,
            state: info.raw.state,
            protection: info.raw.protection,
            kind: info.raw._type,
            allocation_protection: info.raw.allocation_protection,
        })
        .collect();
    Some(crate::minidump_modules::resolved_row_spans(raw))
}

/// The thread IDs `listed` (the dump's thread list, `(id, TEB)`) names more
/// than once.
pub(super) fn listed_twice(listed: &[(u32, u64)]) -> BTreeSet<u32> {
    let mut seen: BTreeMap<u32, usize> = BTreeMap::new();
    for &(thread_id, _) in listed {
        *seen.entry(thread_id).or_default() += 1;
    }
    seen.into_iter()
        .filter(|&(_, n)| n > 1)
        .map(|(id, _)| id)
        .collect()
}

/// What one world of one thread gives the census: `[StackLimit, StackBase)`
/// out of its proven TEB of that world, or the sentence saying why the
/// census drops the world — the TEB does not prove, the dump does not hold
/// `StackBase` or `StackLimit`, or the limit is not below the base. Each is a
/// `PE0191` in [`thread_roots`]; before task K2 stage GREEN part 2 each was
/// a silent `continue`.
pub(super) fn world_stack(
    words: &dyn TebWords,
    thread_id: u32,
    listed_teb: u64,
    width: TebWidth,
) -> Result<(u64, u64), String> {
    let proven = teb_of_width(words, thread_id, listed_teb, width)
        .map_err(|refusal| format!("its TEB of this world is not proven: {refusal}"))?;
    let layout = width.layout();
    let read = |at: u64| -> Option<u64> {
        match width {
            TebWidth::Bits32 => words.u32_at(at).map(u64::from),
            TebWidth::Bits64 => words.u64_at(at),
        }
    };
    let (Some(high), Some(low)) = (
        read(layout.stack_base(proven.address)),
        read(layout.stack_limit(proven.address)),
    ) else {
        return Err(format!(
            "the dump does not hold StackBase or StackLimit in its TEB at {:#x}",
            proven.address
        ));
    };
    if low >= high {
        return Err(format!(
            "its TEB at {:#x} names StackLimit {low:#x} at or above StackBase {high:#x}, which is no stack",
            proven.address
        ));
    }
    Ok((low, high))
}

use crate::limits::MAX_PAGES_ASKED;

/// Each section named in `scanned` (the sections the type scan read) that
/// holds pages `code` cannot read, as `` `name` (N of M bytes) ``. Empty
/// when every page of them reads, or when the headers do not.
pub(super) fn unread_scanned(code: &dyn MemoryTrait, base: u64, scanned: &[String]) -> Vec<String> {
    use remu64::memory::Stretch;
    const PAGE: u64 = 0x1000;
    let mut out = Vec::new();
    let mut asked = 0u64;
    for (name, start, len) in section_rows(code, base) {
        if !scanned.contains(&name) {
            continue;
        }
        let end = start.saturating_add(len.div_ceil(PAGE) * PAGE);
        let mut at = start;
        let mut absent = 0u64;
        while at < end && asked < MAX_PAGES_ASKED {
            asked += 1;
            let next = match code.stretch_at(at) {
                Stretch::Absent { end: stop } => {
                    let stop = stop.clamp(at + 1, end);
                    absent += stop - at;
                    stop
                }
                Stretch::Held { end: stop } | Stretch::Zero { end: stop } => {
                    stop.clamp(at + 1, end)
                }
                _ => {
                    let page_end = ((at / PAGE) + 1).saturating_mul(PAGE).min(end);
                    if code.read(at, &mut [0u8; 1]).is_err() {
                        absent += page_end - at;
                    }
                    page_end
                }
            };
            at = next;
        }
        if absent != 0 {
            out.push(format!(
                "`{name}` ({absent:#x} of {:#x} bytes)",
                end - start
            ));
        }
    }
    out
}

/// `(name, start, virtual size)` of each section of the image at `base`,
/// read through `code`; empty when its headers do not read.
fn section_rows(code: &dyn MemoryTrait, base: u64) -> Vec<(String, u64, u64)> {
    use super::prepare::read_up_to;
    let dos = read_up_to(code, base, 0x40);
    if dos.len() < 0x40 || dos[0] != b'M' || dos[1] != b'Z' {
        return Vec::new();
    }
    let lfanew = u64::from(u32::from_le_bytes([
        dos[0x3c], dos[0x3d], dos[0x3e], dos[0x3f],
    ]));
    let pe = read_up_to(code, base.saturating_add(lfanew), 0x18);
    if pe.len() < 0x18 || &pe[..4] != b"PE\0\0" {
        return Vec::new();
    }
    let count = usize::from(u16::from_le_bytes([pe[6], pe[7]])).min(96);
    let optional = u64::from(u16::from_le_bytes([pe[20], pe[21]]));
    let Some(table) = base
        .checked_add(lfanew)
        .and_then(|a| a.checked_add(0x18 + optional))
    else {
        return Vec::new();
    };
    let rows = read_up_to(code, table, count * 40);
    let (rows, _) = rows.as_chunks::<40>();
    rows.iter()
        .map(|row| {
            let name_len = row[..8].iter().position(|&b| b == 0).unwrap_or(8);
            let name = String::from_utf8_lossy(&row[..name_len]).into_owned();
            let size = u64::from(u32::from_le_bytes([row[8], row[9], row[10], row[11]]));
            let rva = u64::from(u32::from_le_bytes([row[12], row[13], row[14], row[15]]));
            (name, base.saturating_add(rva), size)
        })
        .collect()
}

/// What the disk-image search said about a module, in the words a refusal
/// carries.
fn disk_outcome(outcome: Option<&DiskImageOutcome>) -> String {
    match outcome {
        Some(DiskImageOutcome::Found {
            path,
            identity_checked,
        }) => format!(
            "its file {} (identity checked: {identity_checked:?}) served the read-only sections",
            path.display()
        ),
        Some(DiskImageOutcome::NoFileMatches { searched, .. }) => {
            format!("no file matched it ({} paths searched)", searched.len())
        }
        Some(DiskImageOutcome::Refused(refusal)) => format!("its file was refused: {refusal}"),
        Some(DiskImageOutcome::SetAsideByLayout {
            path, difference, ..
        }) => format!(
            "its file {} was set aside, its section table differing from the captured one ({difference})",
            path.display()
        ),
        _ => "no file was searched for it".to_string(),
    }
}
