//! Imports out of a dump — the import address table read back into
//! [`PeImport`]s through the loaded modules' exports, the IAT found when
//! the directory that named it is gone, delay-load slots read the same way,
//! and a rebuilt import directory as bytes (wave 6 task 7, VectRE item 14;
//! audit decision D11: "imports rebuilt like Scylla, all the way").
//!
//! # The relation this module rests on
//!
//! When the loader binds an image it overwrites every IAT slot with the
//! address of the export the import names — after following forwarders and
//! resolving API-set contracts. So a dump holds, in each slot, an address
//! that is *some loaded module's export*, and the way back is by address:
//! find the module the value lies in, read that module's export table, find
//! the export at that RVA. **Never by name.** The name the image imported
//! (`kernel32!HeapAlloc`, `api-ms-win-core-heap-l1-1-0!HeapAlloc`) is gone
//! with the descriptors; what the slot holds is `ntdll!RtlAllocateHeap`'s
//! address, and that is what the rebuilt import says — the module that owns
//! the address and the export there. `tests/imports_rebuild_test.rs` pins
//! the equality with the original import list *after* following the
//! original's forwarders and contracts through
//! [`crate::pe_exports::resolve_forwarder`] and
//! [`crate::apiset::ApiSetMap`], and it pins the "by address" half with a
//! fixture whose two exports share one address (rule 3: a rebuild that
//! matched by name would pick either).
//!
//! # What is answered, and what is refused
//!
//! - [`rebuild_imports_from_memory`]: the slots of a given IAT range —
//!   [`crate::pe_imports::iat_range_from_memory`]'s, or a
//!   [`find_iat_candidates`] run. Every non-zero slot becomes either a
//!   [`PeImport`] or an entry of the unresolved list, **never nothing**: a
//!   slot whose value lands in no module, or in a module with no export at
//!   that address, is reported with its RVA and value (`PE0050` in the
//!   diagnostics shape). Zero slots are the terminators between libraries
//!   and are skipped.
//! - [`find_iat_candidates`]: runs of at least four pointer-sized slots,
//!   anywhere in the image, whose values resolve into loaded modules'
//!   exports — `memchr`-accelerated over the high bytes the pointers into
//!   one module share, then confirmed slot by slot through the export
//!   index. One zero slot between two resolving slots joins them (a
//!   library's terminator); two do not.
//! - [`rebuild_delay_imports_from_memory`]: the delay-load directory's
//!   descriptors are still in the image (a dumper has no reason to destroy
//!   them), so each descriptor's IAT is read slot by slot: a snapped slot
//!   resolves by address like an ordinary one, an unsnapped slot (its value
//!   inside the image itself, the delay helper's thunk) falls back to the
//!   descriptor's own name table.
//! - [`ImportDirectoryBuilder`]: an `IMAGE_IMPORT_DESCRIPTOR` array, one
//!   lookup table per descriptor, the hint/name entries and the library
//!   names, laid out at an RVA the caller chooses (a new section, say) with
//!   every `FirstThunk` pointing at the image's **existing** slots — the
//!   code's `call [rip+disp]` sites reference those, so the loader must
//!   write them, not fresh ones. Pinned by reading the bytes back through
//!   [`crate::pe_imports::read_pe_imports`] and by the host loader snapping
//!   a fixture DLL whose directory was replaced with the rebuilt one.
//!
//! Ceilings: [`MAX_IAT_SLOTS`] on an IAT range read and on the slots of
//! the whole delay-load directory (the import walk's, per directory, not
//! per descriptor: task ARCH-AUDIT-3c), [`MAX_IAT_CANDIDATES`] on the runs
//! reported, [`MAX_IMPORT_DESCRIPTORS`] on the delay-load chain and the
//! builder's descriptors, `MAX_IMPORT_NAME_LENGTH` on every string the walk
//! reads, and [`MAX_IMPORT_NAME_BYTES`] on the names a rebuild copies out
//! of the export tables (each resolving slot's library name, export name
//! and aliases, task IMPNAME2); every RVA held to `SizeOfImage`, and every
//! byte read through the
//! module source, so a byte the memory does not hold is refused, never read
//! as zero;
//! every address is `checked_add`ed and an overflow is refused naming the
//! field.
//!
//! # `parallel`
//!
//! Under the `parallel` feature (default) the per-module work — reading a
//! module's export table through `exports_of` and matching the slots that
//! point into it — fans out with rayon, one task per module that owns a
//! slot; the results are sorted by slot RVA after the join, so the output
//! is the same with the feature off (`tests/imports_rebuild_test.rs` runs
//! under both). Guest memory is read before the fan-out, on the calling
//! thread: `&dyn MemoryTrait` is not `Sync` and is not asked to be.

use core::fmt;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use anyhow::Result;
use object::pe;
use remu64::memory::MemoryTrait;

use crate::byte_source::{Chunk, Chunks};
use crate::cancel::{self, Checkpoint, ReadOptions};
use crate::diagnostics::{self, Diagnostics, Refusal};
use crate::limits::{
    MAX_IAT_CANDIDATES, MAX_IAT_SLOTS, MAX_IMPORT_DESCRIPTORS, MAX_IMPORT_NAME_BYTES,
};
use crate::module_source::{MappedModule, ModuleSource, read_rva};
use crate::pe_exports::{PeExport, PeExportTarget};
use crate::pe_imports::{ImportName, PeImport, PeImportsError, ThunkWidth, walk_delay_imports};
use crate::process_trait::ModuleInfo;

mod shim;
pub use shim::{
    ImportRebuildContext, ShimRedirect, rebuild_imports_from_memory_with_context_typed,
};

/// The export tables of the loaded modules, by module base: `None` for a
/// base the caller cannot read (headers not captured, say). Called once per
/// module that owns a slot — from several threads under `parallel`, hence
/// `Sync`; a closure over a `MinidumpMemory` or a `Mutex`ed cache is.
pub type ExportsOf<'a> = dyn Fn(u64) -> Option<Vec<PeExport>> + Sync + 'a;

/// Why a rebuild was refused (wave 6 task 7).
///
/// `#[non_exhaustive]` on the enum, as on every error enum `rdex::facts`
/// re-exports: a new **variant** is not a break, but a new **field** in an
/// existing variant is (a match that names a variant's fields without `..`
/// stops compiling), and code outside rdex can still build a variant. Such
/// a field is added only as a declared break (task FACADE2, review M4).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeImportsRebuildError {
    /// The module's headers could not be read as a PE's —
    /// [`mapped_headers`](crate::pe_image::mapped_headers)'s sentence.
    Headers {
        /// The module base.
        base: u64,
        /// The sentence.
        reason: String,
    },
    /// The IAT range lies outside the image, or its size is zero.
    IatOutsideImage {
        /// The module base.
        base: u64,
        /// The range's RVA.
        rva: u32,
        /// Its size.
        size: u32,
        /// `SizeOfImage`.
        size_of_image: u32,
    },
    /// The range holds more slots than [`MAX_IAT_SLOTS`].
    TooManySlots {
        /// The module base.
        base: u64,
        /// The slots the range would hold.
        slots: u64,
        /// The ceiling.
        max: u32,
    },
    /// The range's **size** is not a whole number of slots. Its RVA need
    /// not be aligned: the loader has no such rule for `FirstThunk`.
    IatNotSlotAligned {
        /// The range's RVA.
        rva: u32,
        /// Its size.
        size: u32,
        /// The slot width.
        width: u32,
    },
    /// Guest memory did not hold what was asked for.
    Unreadable {
        /// What was being read.
        what: String,
        /// The address.
        at: u64,
        /// The memory's sentence.
        reason: String,
    },
    /// An address computed from the image overflows.
    AddressOverflow {
        /// What was being computed.
        what: String,
        /// The base it was added to.
        base: u64,
        /// The offset.
        offset: u64,
    },
    /// More candidate runs than [`MAX_IAT_CANDIDATES`].
    TooManyCandidates {
        /// The module base.
        base: u64,
        /// The ceiling.
        max: usize,
    },
    /// The delay-load chain runs past [`MAX_IMPORT_DESCRIPTORS`] descriptors.
    /// Not produced since task ARCH-AUDIT-3c: the walk's own
    /// `TooManyDescriptors`, inside [`DelayDirectory`](Self::DelayDirectory).
    TooManyDescriptors {
        /// The module base.
        base: u64,
        /// The ceiling.
        max: usize,
    },
    /// A delay-load descriptor is not `IMAGE_DELAYLOAD_RVA_BASED`. Not
    /// produced since task ARCH-AUDIT-3c: the walk's own `DelayNotRvaBased`,
    /// inside [`DelayDirectory`](Self::DelayDirectory).
    DelayNotRvaBased {
        /// The module base.
        base: u64,
        /// Which descriptor.
        index: usize,
        /// Its attributes.
        attributes: u32,
    },
    /// A delay-load descriptor names no IAT or no name table. Not produced
    /// since task ARCH-AUDIT-3c: the walk's own `DelayDescriptorIncomplete`,
    /// inside [`DelayDirectory`](Self::DelayDirectory).
    DelayDescriptorIncomplete {
        /// The module base.
        base: u64,
        /// Which descriptor.
        index: usize,
        /// The library, if its name could be read.
        library: String,
    },
    /// A string read out of guest memory did not end within
    /// [`MAX_IMPORT_NAME_LENGTH`](crate::limits::MAX_IMPORT_NAME_LENGTH)
    /// bytes. Not produced since task ARCH-AUDIT-3c: the walk's own
    /// `NameTooLong`, inside [`DelayDirectory`](Self::DelayDirectory).
    StringTooLong {
        /// What the string is.
        what: String,
        /// Where it starts.
        at: u64,
        /// The ceiling.
        max: usize,
    },
    /// The builder was given two imports for one slot.
    SlotOwnedTwice {
        /// The slot.
        iat_rva: u32,
    },
    /// The builder's layout does not fit in a 32-bit RVA from the chosen
    /// start, or has more descriptors than [`MAX_IMPORT_DESCRIPTORS`].
    LayoutTooLarge {
        /// The start RVA.
        rva: u32,
        /// What overflowed.
        what: String,
    },
    /// The caller's probe answered `true`
    /// ([`crate::cancel::ReadOptions::with_cancel`], task R8): the scan
    /// returns no candidates, and since task FACADE4 the rebuild doors
    /// ([`rebuild_imports_from_memory_with`],
    /// [`rebuild_delay_imports_from_memory_with`]) no imports.
    Cancelled,
    /// The delay-load directory, refused by the import walk that reads it —
    /// the refusal [`crate::pe_imports::read_pe_delay_imports_from_memory_typed`]
    /// gives for the same module, sentence for sentence (task ARCH-AUDIT-3c,
    /// E3). [`rebuild_delay_imports_from_memory`] refuses its directory only
    /// this way; `TooManySlots`, `Unreadable` and `AddressOverflow` stay for
    /// what the rebuild reads itself (an IAT range, a delay-load IAT slot).
    DelayDirectory(PeImportsError),
    /// The original import declaration table was malformed or unreadable
    /// while capturing shim evidence, never replaced by disk declarations.
    ImportDirectory(PeImportsError),
    /// Captured loader evidence could not be read unambiguously, or a
    /// binding context was supplied for a different importer.
    ShimEvidence {
        /// The importer base.
        base: u64,
        /// Which evidence was missing or inconsistent.
        reason: String,
    },
    /// The resolved slots would copy more than [`MAX_IMPORT_NAME_BYTES`]
    /// bytes of names out of the export tables (task IMPNAME2): per slot in
    /// a loaded module, that module's file name, and, when an export lies at
    /// the slot's address, every name there (the import's and its aliases).
    /// Refused before the copies are made; the message carries no name, so
    /// it is bounded whatever the tables hold.
    NameBytesAboveCeiling {
        /// The module base.
        base: u64,
        /// The bytes the slots would copy, over every module they lie in.
        bytes: u64,
        /// The ceiling, [`MAX_IMPORT_NAME_BYTES`].
        cap: usize,
    },
}

impl fmt::Display for PeImportsRebuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use PeImportsRebuildError as E;
        match self {
            E::Headers { base, reason } => {
                write!(f, "the module mapped at {base:#x}: {reason}")
            }
            E::IatOutsideImage {
                base,
                rva,
                size,
                size_of_image,
            } => write!(
                f,
                "the import address table of the module mapped at {base:#x} is declared at RVA {rva:#x} with size {size:#x}, which lies outside its SizeOfImage {size_of_image:#x} (or is empty)"
            ),
            E::TooManySlots { base, slots, max } => write!(
                f,
                "the import address table of the module mapped at {base:#x} would hold {slots} slots, above MAX_IAT_SLOTS ({max})"
            ),
            E::IatNotSlotAligned { rva, size, width } => write!(
                f,
                "the import address table range {rva:#x}+{size:#x} does not tile into {width}-byte slots: its size is not a multiple of the slot width (the RVA need not be aligned, and is not checked — the loader has no such rule for FirstThunk)"
            ),
            E::Unreadable { what, at, reason } => {
                write!(f, "{what} at {at:#x} could not be read: {reason}")
            }
            E::AddressOverflow { what, base, offset } => write!(
                f,
                "{what}: {base:#x} + {offset:#x} does not fit in the address space"
            ),
            E::TooManyCandidates { base, max } => write!(
                f,
                "the module mapped at {base:#x} holds more than MAX_IAT_CANDIDATES ({max}) runs of pointers into loaded modules' exports; the scan is refused rather than reported in part"
            ),
            E::TooManyDescriptors { base, max } => write!(
                f,
                "the delay-load descriptor chain of the module mapped at {base:#x} runs past MAX_IMPORT_DESCRIPTORS ({max}) without a terminator"
            ),
            E::DelayNotRvaBased {
                base,
                index,
                attributes,
            } => write!(
                f,
                "delay-load descriptor {index} of the module mapped at {base:#x} is not RVA-based (attributes {attributes:#x}); the VA-based layout from early Visual C++ is not read"
            ),
            E::DelayDescriptorIncomplete {
                base,
                index,
                library,
            } => write!(
                f,
                "delay-load descriptor {index} of the module mapped at {base:#x} (`{library}`) names no import address table or no name table"
            ),
            E::StringTooLong { what, at, max } => write!(
                f,
                "{what} at {at:#x} does not end within MAX_IMPORT_NAME_LENGTH ({max}) bytes"
            ),
            E::SlotOwnedTwice { iat_rva } => write!(
                f,
                "two imports own the slot at RVA {iat_rva:#x}; a descriptor can write it once"
            ),
            E::LayoutTooLarge { rva, what } => write!(
                f,
                "the rebuilt import directory laid out from RVA {rva:#x} does not fit: {what}"
            ),
            E::Cancelled => f.write_str(
                "the IAT candidate scan or the import rebuild was cancelled: the caller's probe answered true, and nothing it had read is returned",
            ),
            E::DelayDirectory(error) => write!(f, "{error}"),
            E::ImportDirectory(error) => write!(f, "{error}"),
            E::ShimEvidence { base, reason } => write!(
                f,
                "the shim-redirect evidence for the module mapped at {base:#x}: {reason}"
            ),
            E::NameBytesAboveCeiling { base, bytes, cap } => write!(
                f,
                "the import address table (or delay-load IAT) slots of the module mapped at {base:#x} resolve to {bytes} bytes of names (each slot's library name and every export name at its address, counted once per slot), above MAX_IMPORT_NAME_BYTES ({cap}); the rebuild is refused rather than copied"
            ),
        }
    }
}

impl std::error::Error for PeImportsRebuildError {
    /// A cancel's cause is [`Cancelled`](crate::cancel::Cancelled), which is what
    /// [`is_cancelled`](crate::cancel::is_cancelled) looks for: `cancel` sits below
    /// this module and names no error of its.
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        matches!(self, PeImportsRebuildError::Cancelled).then_some(&crate::cancel::Cancelled)
    }
}

impl From<crate::cancel::Cancelled> for PeImportsRebuildError {
    fn from(_: crate::cancel::Cancelled) -> Self {
        PeImportsRebuildError::Cancelled
    }
}

type RebuildResult<T> = std::result::Result<T, PeImportsRebuildError>;

/// A slot the rebuild could not turn into an import, with what it held.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct UnresolvedSlot {
    /// The slot's RVA.
    pub iat_rva: u32,
    /// The value it held (non-zero).
    pub value: u64,
    /// The module the value lies in, when it lies in one — a module with
    /// no export at that address. `None`: no loaded module holds it.
    pub module: Option<String>,
}

/// What [`rebuild_imports_from_memory_typed`] found.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct RebuiltImports {
    /// One per slot that resolved, in slot order. A context-aware shim
    /// redirect keeps its captured original declaration here, with the
    /// redirect target reported separately in `shim_redirects`.
    pub imports: Vec<PeImport>,
    /// One per non-zero slot that did not, in slot order.
    pub unresolved: Vec<UnresolvedSlot>,
    /// For a slot whose address is exported under several names, every
    /// name: `(iat_rva, names sorted by ordinal)`. The import carries the
    /// first named export by ordinal; this is the rest.
    pub aliases: Vec<(u32, Vec<String>)>,
    /// Slots with a captured original binding whose value lands in a
    /// loader-reported shim module. Their preserved imports are in
    /// `imports`, joined by `iat_rva`, and never in `unresolved`. Empty for
    /// the IAT-only doors, which have no captured declaration/loader context.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Vec::is_empty")
    )]
    pub shim_redirects: Vec<ShimRedirect>,
}

impl RebuiltImports {
    /// The unresolved slots' RVAs — the tuple's second element.
    pub fn unresolved_rvas(&self) -> Vec<u32> {
        self.unresolved.iter().map(|slot| slot.iat_rva).collect()
    }
}

// ===========================================================================
// The export index: address → export, per module
// ===========================================================================

/// The names at one export address: `(ordinal, name)` sorted by ordinal,
/// and the bytes of every name (task IMPNAME2).
type NamesAt = (Vec<(u16, Option<String>)>, u64);

/// One module's exports keyed by RVA — what a slot value is looked up in.
struct AddressIndex {
    /// `(ordinal, name)` per RVA, sorted by ordinal, and the bytes of every
    /// name there: what [`name_at`](Self::name_at) copies for one slot
    /// (task IMPNAME2).
    by_rva: BTreeMap<u32, NamesAt>,
}

impl AddressIndex {
    fn build(exports: Vec<PeExport>) -> Self {
        let mut by_rva: BTreeMap<u32, NamesAt> = BTreeMap::new();
        for export in exports {
            if let PeExportTarget::Address { rva } = export.target
                && rva != 0
            {
                let (entries, bytes) = by_rva.entry(rva).or_default();
                *bytes = export
                    .names()
                    .fold(*bytes, |sum, name| sum.saturating_add(name.len() as u64));
                // The slot's primary name, then its aliases in table order
                // (task R25.3): every one is a name at this RVA.
                entries.push((export.ordinal, export.name));
                entries.extend(
                    export
                        .aliases
                        .into_iter()
                        .map(|alias| (export.ordinal, Some(alias))),
                );
            }
        }
        for (names, _) in by_rva.values_mut() {
            // By ordinal; stable, so a slot keeps its primary before its
            // aliases.
            names.sort_by_key(|(ordinal, _)| *ordinal);
        }
        AddressIndex { by_rva }
    }

    /// The bytes [`name_at`](Self::name_at) copies for `rva`: every name
    /// there. `None` where no export lies.
    fn name_bytes_at(&self, rva: u32) -> Option<u64> {
        self.by_rva.get(&rva).map(|(_, bytes)| *bytes)
    }

    /// The import name for the export at `rva`, and every other name there.
    fn name_at(&self, rva: u32) -> Option<(ImportName, Vec<String>)> {
        let (entries, _) = self.by_rva.get(&rva)?;
        let named: Vec<&str> = entries
            .iter()
            .filter_map(|(_, name)| name.as_deref())
            .collect();
        let chosen = match named.first() {
            Some(name) => ImportName::Named((*name).to_string()),
            None => ImportName::Ordinal(entries[0].0),
        };
        let aliases = named
            .iter()
            .skip(1)
            .map(|name| (*name).to_string())
            .collect();
        Some((chosen, aliases))
    }
}

/// The modules sorted by base, with a bare file name each.
struct ModuleTable<'m> {
    sorted: Vec<&'m ModuleInfo>,
}

impl<'m> ModuleTable<'m> {
    fn new(modules: &'m [ModuleInfo]) -> Self {
        let mut sorted: Vec<&ModuleInfo> = modules.iter().collect();
        sorted.sort_by_key(|module| module.base_address);
        ModuleTable { sorted }
    }

    /// The index of the module holding `address`.
    fn index_of(&self, address: u64) -> Option<usize> {
        let at = self
            .sorted
            .partition_point(|module| module.base_address <= address);
        let index = at.checked_sub(1)?;
        let module = self.sorted[index];
        let end = module.base_address.checked_add(module.size)?;
        (address < end).then_some(index)
    }

    fn get(&self, index: usize) -> &'m ModuleInfo {
        self.sorted[index]
    }
}

/// The bare file name of a module as the process source recorded it.
fn bare_name(module: &ModuleInfo) -> String {
    module
        .name
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(&module.name)
        .to_string()
}

/// One resolved slot, before the per-module results are joined.
struct Resolved {
    iat_rva: u32,
    value: u64,
    outcome: Outcome,
}

enum Outcome {
    Import(PeImport, Vec<String>),
    NoExportThere(String),
    NoModule,
    /// [`Keep::Verdict`]'s answer: whether an export lies at the slot's
    /// address, no name copied.
    Resolves(bool),
}

/// What [`resolve_slots`] makes of a slot (task IMPNAME2).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Keep {
    /// The import, its aliases and an unresolved slot's module name, every
    /// name charged against [`MAX_IMPORT_NAME_BYTES`] before it is copied.
    Names,
    /// Only whether the slot resolves: the candidate scan keeps the slot's
    /// RVA and no name, so it copies none.
    Verdict,
}

/// Resolve `slots` (`(iat_rva, value)`, every value non-zero) through the
/// modules' exports: the per-module fan-out, joined and sorted by slot.
///
/// `checkpoint` is asked before each owning module's exports are asked of
/// `exports_of` — one export walk per module, the fan-out's unit of work; a
/// cancelled module resolves nothing, and the door settles the call as
/// `Cancelled` (task FACADE4).
///
/// Under [`Keep::Names`] each module's slots are charged before any of
/// their names is copied: per slot, the module's file name and the bytes of
/// every export name at the slot's address. The charges are added to one
/// count shared by the fan-out; a module whose charge takes the count past
/// [`MAX_IMPORT_NAME_BYTES`] copies nothing, so at most that many bytes of
/// names are ever made, and the call is refused
/// ([`PeImportsRebuildError::NameBytesAboveCeiling`]) when the count over
/// every module is past it. The count is a sum, so the verdict and the
/// bytes it names do not depend on the order the modules ran in (task
/// IMPNAME2: 16,384 slots naming one export with sixteen 4,096-byte names
/// were a gigabyte of copies, `fuzz_regressions`'
/// `many_slots_of_one_long_named_export_are_bounded`).
fn resolve_slots(
    slots: Vec<(u32, u64)>,
    modules: &ModuleTable<'_>,
    exports_of: &ExportsOf<'_>,
    checkpoint: &Checkpoint<'_>,
    keep: Keep,
    base: u64,
) -> RebuildResult<Vec<Resolved>> {
    use std::sync::atomic::{AtomicU64, Ordering};
    // Group by owning module on this thread; the fan-out below reads no
    // guest memory.
    let mut per_module: BTreeMap<usize, Vec<(u32, u64)>> = BTreeMap::new();
    let mut homeless = Vec::new();
    for (iat_rva, value) in slots {
        match modules.index_of(value) {
            Some(index) => per_module.entry(index).or_default().push((iat_rva, value)),
            None => homeless.push(Resolved {
                iat_rva,
                value,
                outcome: Outcome::NoModule,
            }),
        }
    }
    let work: Vec<(usize, Vec<(u32, u64)>)> = per_module.into_iter().collect();
    let held = AtomicU64::new(0);
    let cap = MAX_IMPORT_NAME_BYTES as u64;
    let resolve_one = |(index, slots): &(usize, Vec<(u32, u64)>)| -> Vec<Resolved> {
        if checkpoint.poll() {
            return Vec::new();
        }
        let module = modules.get(*index);
        let index = exports_of(module.base_address).map(AddressIndex::build);
        let rva_of = |value: u64| u32::try_from(value - module.base_address).ok();
        if keep == Keep::Verdict {
            return slots
                .iter()
                .map(|&(iat_rva, value)| {
                    let found = index
                        .as_ref()
                        .zip(rva_of(value))
                        .and_then(|(index, rva)| index.name_bytes_at(rva))
                        .is_some();
                    Resolved {
                        iat_rva,
                        value,
                        outcome: Outcome::Resolves(found),
                    }
                })
                .collect();
        }
        // The charge first, from lengths alone: nothing is copied for a
        // module that would take the count past the ceiling.
        let library = bare_name(module);
        let charge = slots.iter().fold(0u64, |sum, &(_, value)| {
            let names = index
                .as_ref()
                .zip(rva_of(value))
                .and_then(|(index, rva)| index.name_bytes_at(rva))
                .unwrap_or(0);
            sum.saturating_add(library.len() as u64)
                .saturating_add(names)
        });
        // Saturating, so a total past `u64::MAX` still reads as past the
        // ceiling whatever the order.
        let mut before = held.load(Ordering::Relaxed);
        while let Err(now) = held.compare_exchange_weak(
            before,
            before.saturating_add(charge),
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            before = now;
        }
        if before.saturating_add(charge) > cap {
            return Vec::new();
        }
        slots
            .iter()
            .map(|&(iat_rva, value)| {
                let found = index
                    .as_ref()
                    .zip(rva_of(value))
                    .and_then(|(index, rva)| index.name_at(rva));
                let outcome = match found {
                    Some((name, aliases)) => Outcome::Import(
                        PeImport {
                            library: library.clone(),
                            name,
                            iat_rva,
                        },
                        aliases,
                    ),
                    None => Outcome::NoExportThere(library.clone()),
                };
                Resolved {
                    iat_rva,
                    value,
                    outcome,
                }
            })
            .collect()
    };
    let mut resolved: Vec<Resolved> = fan_out(&work, resolve_one).into_iter().flatten().collect();
    let bytes = held.into_inner();
    if bytes > cap {
        return Err(PeImportsRebuildError::NameBytesAboveCeiling {
            base,
            bytes,
            cap: MAX_IMPORT_NAME_BYTES,
        });
    }
    resolved.extend(homeless);
    resolved.sort_by_key(|slot| slot.iat_rva);
    Ok(resolved)
}

/// `work.iter().map(f)` — in parallel under the `parallel` feature. The
/// caller sorts afterwards, so the order here is not relied on.
fn fan_out<W: Sync, T: Send>(work: &[W], f: impl Fn(&W) -> T + Sync + Send) -> Vec<T> {
    #[cfg(feature = "parallel")]
    {
        use rayon::prelude::*;
        work.par_iter().map(f).collect()
    }
    #[cfg(not(feature = "parallel"))]
    {
        work.iter().map(f).collect()
    }
}

fn fold(resolved: Vec<Resolved>) -> RebuiltImports {
    let mut out = RebuiltImports::default();
    for slot in resolved {
        match slot.outcome {
            Outcome::Import(import, aliases) => {
                if !aliases.is_empty() {
                    out.aliases.push((slot.iat_rva, aliases));
                }
                out.imports.push(import);
            }
            Outcome::NoExportThere(module) => out.unresolved.push(UnresolvedSlot {
                iat_rva: slot.iat_rva,
                value: slot.value,
                module: Some(module),
            }),
            Outcome::NoModule => out.unresolved.push(UnresolvedSlot {
                iat_rva: slot.iat_rva,
                value: slot.value,
                module: None,
            }),
            // Only the candidate scan asks for verdicts, and it folds none.
            Outcome::Resolves(_) => {
                unreachable!("a verdict is never folded into a rebuild")
            }
        }
    }
    out
}

// ===========================================================================
// Reading the module, through the module source (task ARCH-AUDIT-3c)
// ===========================================================================
//
// Every byte the rebuild reads goes through the crate's module source and its
// one read rule ([`read_rva`]): a byte the memory does not hold — a page a
// dump did not capture, a page mapped without read access — is the
// `Unreadable` refusal carrying the memory's own sentence over the range
// asked for, never zeros. The delay-load directory's descriptors, names and
// name tables are the import walk's to read
// ([`crate::pe_imports::walk_delay_imports`], one walk for the three
// readers); what the walk does not read — the slots of an IAT range, the
// delay-load IAT, the candidate scan — is read here, through the same
// source. A memory answers no byte as zero fill it does not hold, so the
// zero-filled mark of [`read_rva`] (the file door's `PE0016` taint) never
// arises over one and is not carried, as the import walk's memory doors do
// not carry it (E4, task ARCH-AUDIT-3b).

fn checked_va(base: u64, offset: u64, what: &str) -> RebuildResult<u64> {
    base.checked_add(offset)
        .ok_or_else(|| PeImportsRebuildError::AddressOverflow {
            what: what.to_string(),
            base,
            offset,
        })
}

/// The module mapped at `base` in `memory`, as a module source: its headers
/// walked once ([`crate::pe_image::mapped_headers`], whose sentence a
/// refusal carries), its bytes read when asked.
fn module_at(memory: &dyn MemoryTrait, base: u64) -> RebuildResult<MappedModule<'_>> {
    MappedModule::new(memory, base).map_err(|error| PeImportsRebuildError::Headers {
        base,
        reason: format!("{error:#}"),
    })
}

/// `into.len()` bytes at `rva`, through the one read rule: a byte the source
/// does not hold is [`PeImportsRebuildError::Unreadable`] naming `what` (built
/// only for the refusal) and the address, with the source's own sentence.
fn read_at<S: ModuleSource + ?Sized>(
    source: &S,
    rva: u32,
    into: &mut [u8],
    what: &dyn Fn() -> String,
) -> RebuildResult<()> {
    let base = source.base();
    let Some(at) = base.checked_add(u64::from(rva)) else {
        return Err(PeImportsRebuildError::AddressOverflow {
            what: what(),
            base,
            offset: u64::from(rva),
        });
    };
    read_rva(source, rva, into)
        .map(drop)
        .map_err(|hole| PeImportsRebuildError::Unreadable {
            what: what(),
            at,
            reason: hole.reason,
        })
}

/// A slot of `width` at `rva`, through [`read_at`].
fn read_slot<S: ModuleSource + ?Sized>(
    source: &S,
    rva: u32,
    width: ThunkWidth,
    what: &dyn Fn() -> String,
) -> RebuildResult<u64> {
    let mut buf = [0u8; 8];
    read_at(source, rva, &mut buf[..width.bytes()], what)?;
    Ok(u64::from_le_bytes(buf))
}

// ===========================================================================
// rebuild_imports_from_memory
// ===========================================================================

/// The imports of the module mapped at `base`, read back out of its import
/// address table `iat` (`(rva, size)`) through the loaded `modules`'
/// exports: every slot whose value is the address of an export becomes a
/// [`PeImport`] naming the module that owns the address and the export
/// there (by address, never by name — see the module doc); every non-zero
/// slot that resolves nowhere is in the second element by RVA, never
/// dropped. Zero slots are terminators and are skipped.
///
/// `iat` is [`crate::pe_imports::iat_range_from_memory`]'s answer when the
/// image still declares directory 12, or a [`find_iat_candidates`] run as
/// `(va - base, slots * width)` when it does not.
pub fn rebuild_imports_from_memory(
    memory: &dyn MemoryTrait,
    base: u64,
    iat: (u32, u32),
    modules: &[ModuleInfo],
    exports_of: &ExportsOf<'_>,
) -> Result<(Vec<PeImport>, Vec<u32>)> {
    let rebuilt = rebuild_imports_from_memory_typed(memory, base, iat, modules, exports_of)?;
    let unresolved = rebuilt.unresolved_rvas();
    Ok((rebuilt.imports, unresolved))
}

/// [`rebuild_imports_from_memory`] with the refusal typed and the
/// unresolved slots carrying their values and the aliases listed.
pub fn rebuild_imports_from_memory_typed(
    memory: &dyn MemoryTrait,
    base: u64,
    iat: (u32, u32),
    modules: &[ModuleInfo],
    exports_of: &ExportsOf<'_>,
) -> RebuildResult<RebuiltImports> {
    rebuild_under(memory, base, iat, modules, exports_of, &Checkpoint::never())
}

/// [`rebuild_imports_from_memory_typed`] under `options` (task FACADE4,
/// VectRE's R8 repeat): the same answer, or
/// [`PeImportsRebuildError::Cancelled`] once the options' probe answers
/// `true` — never the slots of a part of the IAT, never the imports of a
/// part of its modules. The probe is asked between the IAT's page reads and
/// before each owning module's exports are asked of `exports_of` (the
/// rebuild's cost on a dump of hundreds of modules), not inside the
/// caller's `exports_of`.
pub fn rebuild_imports_from_memory_with(
    memory: &dyn MemoryTrait,
    base: u64,
    iat: (u32, u32),
    modules: &[ModuleInfo],
    exports_of: &ExportsOf<'_>,
    options: &ReadOptions,
) -> RebuildResult<RebuiltImports> {
    let checkpoint = options.checkpoint();
    let rebuilt = rebuild_under(memory, base, iat, modules, exports_of, &checkpoint);
    checkpoint.settle(rebuilt)
}

/// The body of the IAT-range doors.
fn rebuild_under(
    memory: &dyn MemoryTrait,
    base: u64,
    iat: (u32, u32),
    modules: &[ModuleInfo],
    exports_of: &ExportsOf<'_>,
    checkpoint: &Checkpoint<'_>,
) -> RebuildResult<RebuiltImports> {
    let module = module_at(memory, base)?;
    checkpoint.check()?;
    let slots = read_iat_slots(&module, iat, checkpoint)?;
    let table = ModuleTable::new(modules);
    Ok(fold(resolve_slots(
        slots,
        &table,
        exports_of,
        checkpoint,
        Keep::Names,
        base,
    )?))
}

/// [`rebuild_imports_from_memory`] with every unresolved slot as a
/// `Degraded` `PE0050` entry naming its RVA, its value and — when the value
/// lies in a loaded module — that module.
pub fn rebuild_imports_from_memory_with_diagnostics(
    memory: &dyn MemoryTrait,
    base: u64,
    iat: (u32, u32),
    modules: &[ModuleInfo],
    exports_of: &ExportsOf<'_>,
) -> RebuildResult<(Vec<PeImport>, Diagnostics)> {
    let rebuilt = rebuild_imports_from_memory_typed(memory, base, iat, modules, exports_of)?;
    let mut diagnostics = Diagnostics::new();
    for slot in &rebuilt.unresolved {
        let message = match &slot.module {
            Some(module) => format!(
                "import address table slot at RVA {:#x} holds {:#x}, which lies in `{module}` at an address it does not export; no import is rebuilt for it",
                slot.iat_rva, slot.value
            ),
            None => format!(
                "import address table slot at RVA {:#x} holds {:#x}, which lies in no loaded module; no import is rebuilt for it",
                slot.iat_rva, slot.value
            ),
        };
        diagnostics.push(Refusal::degraded(
            format!("IAT slot {:#x}", slot.iat_rva),
            message,
            diagnostics::IAT_SLOT_UNRESOLVED,
        ));
    }
    Ok((rebuilt.imports, diagnostics))
}

/// Every non-zero slot of `iat` as `(rva, value)`, the range held to the
/// image, the width and [`MAX_IAT_SLOTS`].
fn read_iat_slots<S: ModuleSource + ?Sized>(
    source: &S,
    (iat_rva, iat_size): (u32, u32),
    checkpoint: &Checkpoint<'_>,
) -> RebuildResult<Vec<(u32, u64)>> {
    let base = source.base();
    let size_of_image = source.size_of_image();
    let width = ThunkWidth::of_source(source);
    let end = iat_rva.checked_add(iat_size);
    if iat_size == 0 || end.is_none_or(|end| end > size_of_image) {
        return Err(PeImportsRebuildError::IatOutsideImage {
            base,
            rva: iat_rva,
            size: iat_size,
            size_of_image,
        });
    }
    let width_bytes = width.bytes() as u32;
    // The **size** must tile into slots; the **RVA** need not be aligned.
    // The loader has no alignment rule for `FirstThunk` — the hand-built
    // fixtures' IATs follow a 20-byte descriptor array and sit 4-aligned at
    // 64 bits, and the host maps and snaps them (measured; the builder says
    // the same at `ImportDirectoryBuilder::build`). A reader stricter than
    // the loader it is compared against would refuse an image the loader
    // runs (fix round 1, M2).
    if !iat_size.is_multiple_of(width_bytes) {
        return Err(PeImportsRebuildError::IatNotSlotAligned {
            rva: iat_rva,
            size: iat_size,
            width: width_bytes,
        });
    }
    let slots = iat_size / width_bytes;
    if slots > MAX_IAT_SLOTS {
        return Err(PeImportsRebuildError::TooManySlots {
            base,
            slots: u64::from(slots),
            max: MAX_IAT_SLOTS,
        });
    }
    checked_va(base, u64::from(iat_rva), "the import address table")?;
    // Read a page at a time, the buffer growing as each page arrives: the
    // size is the directory's (or a scan's) claim inside a `SizeOfImage` the
    // module declares, and reserving it whole before a slot was read held
    // 8 MiB for a module whose memory held its headers only (task FUZZ, the
    // structural guard's review).
    // A page read out of a dump is about 2 µs (task R8): the probe is asked
    // every `PER_READ` pages.
    let mut stride = checkpoint.stride(cancel::PER_READ);
    let bytes = crate::read_in_pieces::read_in_pieces(iat_size as usize, |done, into| {
        if stride.tick() {
            return Err(PeImportsRebuildError::Cancelled);
        }
        // `iat_rva + done` lies below the checked end.
        read_at(source, iat_rva + done as u32, into, &|| {
            "the import address table".to_string()
        })
    })?;
    let mut out = Vec::new();
    for (index, chunk) in bytes.chunks_exact(width.bytes()).enumerate() {
        let mut buf = [0u8; 8];
        buf[..chunk.len()].copy_from_slice(chunk);
        let value = u64::from_le_bytes(buf);
        if value != 0 {
            out.push((iat_rva + index as u32 * width_bytes, value));
        }
    }
    Ok(out)
}

// ===========================================================================
// find_iat_candidates
// ===========================================================================

/// The runs of at least four pointer-sized slots in the module mapped at
/// `base` — any section, headers included — whose values are addresses of
/// the loaded `modules`' exports, as `(va, slots)`: the run's first slot
/// and how many slots it spans (one zero slot between two resolving slots
/// is inside the run, as a library's terminator is inside an IAT). Sorted
/// by VA. The module at `base` itself is not a target: a pointer to its own
/// export is a vtable or a data reference, not an import.
///
/// For an image whose IAT directory is gone with its import descriptors.
/// The scan is `memchr`-accelerated: pointers into one module share their
/// high bytes (the top four of a 64-bit value, the top one of a 32-bit
/// value), so those bytes are searched for with `memchr::memmem` and only
/// the slots they mark are read and looked up. Measured
/// (`tests/imports_rebuild_test.rs`, 2026-09-19): on `clmods.dll` with its
/// IAT directory zeroed the first run is the stub IAT at `0x13c4000`.
pub fn find_iat_candidates(
    memory: &dyn MemoryTrait,
    base: u64,
    modules: &[ModuleInfo],
    exports_of: &ExportsOf<'_>,
) -> Result<Vec<(u64, u32)>> {
    find_iat_candidates_typed(memory, base, modules, exports_of).map_err(anyhow::Error::from)
}

/// [`find_iat_candidates`] with its refusal typed.
pub fn find_iat_candidates_typed(
    memory: &dyn MemoryTrait,
    base: u64,
    modules: &[ModuleInfo],
    exports_of: &ExportsOf<'_>,
) -> RebuildResult<Vec<(u64, u32)>> {
    candidates_under(memory, base, modules, exports_of, &Checkpoint::never())
}

/// [`find_iat_candidates_typed`] under `options` (task R8): the same runs,
/// or [`PeImportsRebuildError::Cancelled`] once the options' probe answers
/// `true` — the scan reads the whole module, 199 ms for `msedge.dll` in a
/// full dump — never a list scanned in part. The probe is asked between
/// the scan's 64 KiB reads and between its passes, not inside the caller's
/// `exports_of`.
pub fn find_iat_candidates_with(
    memory: &dyn MemoryTrait,
    base: u64,
    modules: &[ModuleInfo],
    exports_of: &ExportsOf<'_>,
    options: &ReadOptions,
) -> RebuildResult<Vec<(u64, u32)>> {
    let checkpoint = options.checkpoint();
    let found = candidates_under(memory, base, modules, exports_of, &checkpoint);
    checkpoint.settle(found)
}

/// The body of the candidate doors.
fn candidates_under(
    memory: &dyn MemoryTrait,
    base: u64,
    modules: &[ModuleInfo],
    exports_of: &ExportsOf<'_>,
    checkpoint: &Checkpoint<'_>,
) -> RebuildResult<Vec<(u64, u32)>> {
    let module = module_at(memory, base)?;
    candidates_in(&module, modules, exports_of, checkpoint)
}

/// The scan's window: the `len` bytes at `rva` — the piece the source lends
/// when one covers them all, read in place; otherwise copied chunk by chunk
/// into `buffer`, every byte the source does not hold left zero and its
/// range (offsets into the window) in `absent`, so no slot that touches one
/// is taken for a pointer.
fn window_at<'a, S: ModuleSource + ?Sized>(
    source: &'a S,
    rva: u32,
    len: u32,
    buffer: &'a mut [u8],
    absent: &mut Vec<(usize, usize)>,
) -> &'a [u8] {
    absent.clear();
    let at = u64::from(rva);
    let len = len as usize;
    if let Chunk::Held(Cow::Borrowed(view)) = source.chunk_at(at, len as u64)
        && view.len() >= len
    {
        return &view[..len];
    }
    let buffer = &mut buffer[..len];
    let mut done = 0usize;
    for piece in Chunks::new(source, at, len as u64) {
        let n = piece.len() as usize;
        let into = &mut buffer[done..done + n];
        match piece {
            Chunk::Held(bytes) => into.copy_from_slice(&bytes),
            Chunk::Zero(_) | Chunk::Unmapped(_) | Chunk::Truncated(_) => into.fill(0),
            // `Absent`, and any state a later source measures: not bytes.
            _ => {
                into.fill(0);
                absent.push((done, done + n));
            }
        }
        done += n;
    }
    // The window lies inside `SizeOfImage`, the source's length, so the
    // chunks covered it; anything short is not bytes either.
    if done < len {
        buffer[done..].fill(0);
        absent.push((done, len));
    }
    buffer
}

/// The body of the candidate scan, over the module source.
fn candidates_in<S: ModuleSource + ?Sized>(
    source: &S,
    modules: &[ModuleInfo],
    exports_of: &ExportsOf<'_>,
    checkpoint: &Checkpoint<'_>,
) -> RebuildResult<Vec<(u64, u32)>> {
    let base = source.base();
    let size_of_image = source.size_of_image();
    let width = ThunkWidth::of_source(source);
    let width_bytes = width.bytes();
    let others: Vec<ModuleInfo> = modules
        .iter()
        .filter(|module| module.base_address != base)
        .cloned()
        .collect();
    let table = ModuleTable::new(&others);

    // The needles: the high bytes every pointer into a module shares.
    let (shift, needle_len) = match width {
        ThunkWidth::Bits64 => (32u32, 4usize),
        ThunkWidth::Bits32 => (24u32, 1usize),
    };
    let mut needles: BTreeSet<Vec<u8>> = BTreeSet::new();
    for module in &others {
        let Some(last) = module
            .base_address
            .checked_add(module.size)
            .and_then(|end| end.checked_sub(1))
        else {
            continue;
        };
        let mut high = module.base_address >> shift;
        while high <= last >> shift {
            needles.insert(high.to_le_bytes()[..needle_len].to_vec());
            high += 1;
        }
    }
    let finders: Vec<memchr::memmem::Finder<'static>> = needles
        .into_iter()
        .map(|needle| memchr::memmem::Finder::new(&needle).into_owned())
        .collect();
    let needle_offset = width_bytes - needle_len;

    // Pass 1: the slots the needles mark whose values lie in a module.
    let mut hits: BTreeMap<u32, u64> = BTreeMap::new();
    const CHUNK: u32 = 0x1_0000;
    let mut chunk = vec![0u8; CHUNK as usize];
    let mut absent: Vec<(usize, usize)> = Vec::new();
    let mut rva = 0u32;
    while rva < size_of_image {
        // One 64 KiB window and its needle searches: tens of microseconds.
        checkpoint.check()?;
        let len = (size_of_image - rva).min(CHUNK);
        checked_va(base, u64::from(rva), "the image scan")?;
        // A page the dump did not capture holds no slot (task
        // ARCH-AUDIT-3c: read through the module source, and a slot that
        // touches such a page is never taken for a pointer).
        let buffer = window_at(source, rva, len, &mut chunk, &mut absent);
        for finder in &finders {
            // `find_iter` yields **non-overlapping** matches: a needle found
            // at an unaligned offset consumes the next `needle_len - 1`
            // bytes, so an aligned slot's needle inside that window could be
            // missed. What is guaranteed (fix round 1, L9; narrowed in fix
            // round 2, R4):
            //
            // - the 32-bit needle is **one byte**, so there is no window at
            //   all and no match can be skipped;
            // - a skipped window is at most `needle_len - 1` = 3 bytes,
            //   which is shorter than the 8-byte slot stride, so the *next
            //   aligned slot* always begins after it — only a needle
            //   occurrence inside the window itself is lost, never a slot;
            // - losing one is possible only for a needle with a proper
            //   border, i.e. one that repeats its own first bytes. The
            //   realistic 64-bit needle (`00 00 7f fa`-shaped, a module's
            //   address above 32 bits) has none. The exception is a module
            //   based **below 4 GiB**, whose needle is `00 00 00 00` — all
            //   border. That costs nothing here: a slot pointing into such
            //   a module has a zero high half, and this scan reads the slot
            //   at the aligned offset regardless of which of the four zero
            //   bytes the finder reported, while a slot whose whole value
            //   is zero is skipped below in any case.
            for position in finder.find_iter(buffer) {
                let Some(slot) = position.checked_sub(needle_offset) else {
                    continue;
                };
                if !(rva as usize + slot).is_multiple_of(width_bytes)
                    || slot + width_bytes > buffer.len()
                    || absent
                        .iter()
                        .any(|&(from, to)| slot < to && from < slot + width_bytes)
                {
                    continue;
                }
                let mut buf = [0u8; 8];
                buf[..width_bytes].copy_from_slice(&buffer[slot..slot + width_bytes]);
                let value = u64::from_le_bytes(buf);
                if value != 0 && table.index_of(value).is_some() {
                    hits.insert(rva + slot as u32, value);
                }
            }
        }
        rva += len;
    }

    // Pass 2: confirm each hit against the module's exports (fanned out per
    // module).
    let slots: Vec<(u32, u64)> = hits.into_iter().collect();
    checkpoint.check()?;
    let resolving: Vec<u32> =
        resolve_slots(slots, &table, exports_of, checkpoint, Keep::Verdict, base)?
            .into_iter()
            .filter(|slot| matches!(slot.outcome, Outcome::Resolves(true)))
            .map(|slot| slot.iat_rva)
            .collect();
    checkpoint.check()?;

    // Pass 3: runs. One zero slot joins; anything else ends the run — a
    // gap slot the source does not hold among them.
    let width_u32 = width_bytes as u32;
    let mut runs: Vec<(u64, u32)> = Vec::new();
    let mut current: Option<(u32, u32, u32)> = None; // (first, last, resolving count)
    let zero_at = |slot_rva: u32| -> bool {
        read_slot(source, slot_rva, width, &|| "the gap slot".to_string()).ok() == Some(0)
    };
    for slot in resolving {
        match current {
            Some((first, last, count)) if slot == last + width_u32 => {
                current = Some((first, slot, count + 1));
            }
            Some((first, last, count))
                if slot == last + 2 * width_u32 && zero_at(last + width_u32) =>
            {
                current = Some((first, slot, count + 1));
            }
            Some((first, last, count)) => {
                if count >= MIN_RUN {
                    runs.push((base + u64::from(first), (last - first) / width_u32 + 1));
                }
                current = Some((slot, slot, 1));
            }
            None => current = Some((slot, slot, 1)),
        }
        if runs.len() > MAX_IAT_CANDIDATES {
            return Err(PeImportsRebuildError::TooManyCandidates {
                base,
                max: MAX_IAT_CANDIDATES,
            });
        }
    }
    if let Some((first, last, count)) = current
        && count >= MIN_RUN
    {
        runs.push((base + u64::from(first), (last - first) / width_u32 + 1));
    }
    if runs.len() > MAX_IAT_CANDIDATES {
        return Err(PeImportsRebuildError::TooManyCandidates {
            base,
            max: MAX_IAT_CANDIDATES,
        });
    }
    Ok(runs)
}

/// The fewest resolving slots a run needs to be a candidate.
const MIN_RUN: u32 = 4;

// ===========================================================================
// rebuild_delay_imports_from_memory
// ===========================================================================

/// The delay-load imports of the module mapped at `base`, in the same
/// shape as [`rebuild_imports_from_memory`]: the descriptors are read from
/// the image's delay-load directory (still there — a dumper does not touch
/// it), and each descriptor's IAT slot by slot. A slot the delay helper has
/// already snapped holds an export's address and resolves by address; one
/// it has not holds the address of the helper's thunk inside the image, and
/// the descriptor's own name table says what it will be — so the import is
/// rebuilt under the descriptor's library and the name-table entry, as
/// [`crate::pe_imports::read_pe_delay_imports`] reads it from a file. A
/// slot that is neither is unresolved. An image with no delay-load
/// directory answers two empty lists.
pub fn rebuild_delay_imports_from_memory(
    memory: &dyn MemoryTrait,
    base: u64,
    modules: &[ModuleInfo],
    exports_of: &ExportsOf<'_>,
) -> Result<(Vec<PeImport>, Vec<u32>)> {
    let rebuilt = rebuild_delay_imports_from_memory_typed(memory, base, modules, exports_of)?;
    let unresolved = rebuilt.unresolved_rvas();
    Ok((rebuilt.imports, unresolved))
}

/// [`rebuild_delay_imports_from_memory`] with the refusal typed.
///
/// The directory is read by the import walk
/// ([`crate::pe_imports::read_pe_delay_imports_from_memory_typed`]'s), so a
/// directory the walk refuses is refused with its refusal,
/// [`PeImportsRebuildError::DelayDirectory`] (task ARCH-AUDIT-3c, E3): every
/// descriptor, name and table held to `SizeOfImage`, a string to its NUL
/// within it, an empty import name and a descriptor naming no library
/// refused, the chain ended at its all-zero descriptor, and the slots of the
/// whole directory — not of each descriptor — held to [`MAX_IAT_SLOTS`].
pub fn rebuild_delay_imports_from_memory_typed(
    memory: &dyn MemoryTrait,
    base: u64,
    modules: &[ModuleInfo],
    exports_of: &ExportsOf<'_>,
) -> RebuildResult<RebuiltImports> {
    let module = module_at(memory, base)?;
    rebuild_delay_imports(&module, modules, exports_of, &Checkpoint::never())
}

/// [`rebuild_delay_imports_from_memory_typed`] under `options` (task
/// FACADE4, VectRE's R8 repeat): the same answer, or
/// [`PeImportsRebuildError::Cancelled`] once the options' probe answers
/// `true`, never the imports of a part of the directory. The probe is asked
/// between the delay-load IAT's slot reads and before each owning module's
/// exports are asked of `exports_of`; the directory walk itself is bounded
/// by [`MAX_IAT_SLOTS`] and is not asked inside.
pub fn rebuild_delay_imports_from_memory_with(
    memory: &dyn MemoryTrait,
    base: u64,
    modules: &[ModuleInfo],
    exports_of: &ExportsOf<'_>,
    options: &ReadOptions,
) -> RebuildResult<RebuiltImports> {
    let checkpoint = options.checkpoint();
    let rebuilt = module_at(memory, base)
        .and_then(|module| rebuild_delay_imports(&module, modules, exports_of, &checkpoint));
    checkpoint.settle(rebuilt)
}

/// The body of the delay-load doors, over the module source.
fn rebuild_delay_imports<S: ModuleSource + ?Sized>(
    source: &S,
    modules: &[ModuleInfo],
    exports_of: &ExportsOf<'_>,
    checkpoint: &Checkpoint<'_>,
) -> RebuildResult<RebuiltImports> {
    let base = source.base();
    let Some(directory_rva) = source
        .directory_rva(pe::IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT)
        .map_err(|error| PeImportsRebuildError::Headers {
            base,
            reason: format!("{error:#}"),
        })?
    else {
        return Ok(RebuiltImports::default());
    };
    let width = ThunkWidth::of_source(source);
    // The descriptors, the library names, the name tables and the hint/name
    // entries: the import walk's. Its zero-filled reads are dropped, as its
    // own memory door drops them — a memory answers none (E4). A descriptor
    // the walk leaves out (no library name or no IAT, task R38.2) has no
    // slot here either; `read_pe_delay_imports_from_memory_with_diagnostics`
    // is the door that names it (`PE0122`).
    checkpoint.check()?;
    let walked = walk_delay_imports(source, width, directory_rva)
        .map_err(PeImportsRebuildError::DelayDirectory)?
        .imports;

    // Every slot with its value, and the name the descriptor's own table
    // gives it — the answer for a slot the helper has not snapped.
    let image_end = checked_va(base, u64::from(source.size_of_image()), "SizeOfImage")?;
    let mut slots: Vec<(u32, u64)> = Vec::new();
    let mut fallback: BTreeMap<u32, PeImport> = BTreeMap::new();
    // One slot read out of guest memory per import, about a microsecond.
    let mut stride = checkpoint.stride(cancel::PER_READ);
    for import in walked {
        if stride.tick() {
            return Err(PeImportsRebuildError::Cancelled);
        }
        // The walk held the slot inside `SizeOfImage`.
        let value = read_slot(source, import.iat_rva, width, &|| {
            format!("`{}`'s delay-load IAT", import.library)
        })?;
        let inside_image = value >= base && value < image_end;
        if value != 0 && !inside_image {
            // Snapped: by address first.
            slots.push((import.iat_rva, value));
        }
        fallback.insert(import.iat_rva, import);
    }

    // Snapped slots by address; anything that does not resolve by address
    // falls back to the descriptor's table when it has an entry there.
    let table = ModuleTable::new(modules);
    let mut resolved = resolve_slots(slots, &table, exports_of, checkpoint, Keep::Names, base)?;
    for slot in &mut resolved {
        if !matches!(slot.outcome, Outcome::Import(..))
            && let Some(from_table) = fallback.remove(&slot.iat_rva)
        {
            slot.outcome = Outcome::Import(from_table, Vec::new());
        } else {
            fallback.remove(&slot.iat_rva);
        }
    }
    for (slot_rva, import) in fallback {
        resolved.push(Resolved {
            iat_rva: slot_rva,
            value: 0,
            outcome: Outcome::Import(import, Vec::new()),
        });
    }
    resolved.sort_by_key(|slot| slot.iat_rva);
    Ok(fold(resolved))
}

// ===========================================================================
// ImportDirectoryBuilder
// ===========================================================================

/// `sizeof(IMAGE_IMPORT_DESCRIPTOR)`.
const IMPORT_DESCRIPTOR_SIZE: u32 = 20;

/// A rebuilt import directory: the bytes to place at [`rva`](Self::rva).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RebuiltImportDirectory {
    /// Where the bytes go — what `IMAGE_DIRECTORY_ENTRY_IMPORT` names.
    pub rva: u32,
    /// The bytes: descriptors, lookup tables, hint/name entries, library
    /// names.
    pub bytes: Vec<u8>,
    /// What the directory entry's size is: the descriptor array with its
    /// terminator.
    pub directory_size: u32,
    /// Descriptors emitted (libraries, split where the slots are not
    /// contiguous).
    pub descriptors: usize,
}

/// Builds an import directory out of [`PeImport`]s — a rebuild's, a file
/// reader's — whose `FirstThunk`s point at the imports' own `iat_rva`s.
///
/// Consecutive imports of one library at consecutive slots form one
/// descriptor; a gap or a change of library starts another, so a list
/// read out of a dump whose libraries are interleaved is still a valid
/// directory. `OriginalFirstThunk` is emitted for every descriptor, so the
/// loader reads the names from the built lookup table and writes the
/// image's existing slots; the slot after a run need not be zero.
#[derive(Debug, Clone)]
pub struct ImportDirectoryBuilder {
    imports: Vec<PeImport>,
    width: ThunkWidth,
}

impl ImportDirectoryBuilder {
    /// A builder for `width`-wide thunks — `ThunkWidth::of(&image)`, or the
    /// width [`mapped_headers`](crate::pe_image::mapped_headers) reports.
    pub fn new(width: ThunkWidth) -> Self {
        ImportDirectoryBuilder {
            imports: Vec::new(),
            width,
        }
    }

    /// [`new`](Self::new) with `imports` added.
    pub fn from_imports(imports: &[PeImport], width: ThunkWidth) -> Self {
        Self::new(width).imports(imports)
    }

    /// Add one import.
    pub fn import(mut self, import: PeImport) -> Self {
        self.imports.push(import);
        self
    }

    /// Add imports.
    pub fn imports(mut self, imports: &[PeImport]) -> Self {
        self.imports.extend_from_slice(imports);
        self
    }

    /// The width the thunks are built at.
    pub fn width(&self) -> ThunkWidth {
        self.width
    }

    /// Lay the directory out from `rva`. Two imports on one slot, more
    /// than [`MAX_IMPORT_DESCRIPTORS`] descriptors, or a layout that leaves
    /// the 32-bit RVA space is refused by name. An empty list builds one
    /// terminator descriptor.
    pub fn build(&self, rva: u32) -> RebuildResult<RebuiltImportDirectory> {
        let width = self.width.bytes() as u32;
        let mut sorted: Vec<&PeImport> = self.imports.iter().collect();
        sorted.sort_by_key(|import| import.iat_rva);
        for pair in sorted.windows(2) {
            if pair[0].iat_rva == pair[1].iat_rva {
                return Err(PeImportsRebuildError::SlotOwnedTwice {
                    iat_rva: pair[0].iat_rva,
                });
            }
        }
        // No alignment rule: the loader has none for `FirstThunk` (the
        // hand-built fixtures' IATs follow 20-byte descriptors and are
        // 4-aligned at 64 bits), and a rebuilt directory must write the
        // slots the image has, wherever they are.

        // Group into descriptors.
        let mut groups: Vec<Vec<&PeImport>> = Vec::new();
        for import in sorted {
            match groups.last_mut() {
                Some(group)
                    if group.last().is_some_and(|previous| {
                        previous.library.eq_ignore_ascii_case(&import.library)
                            && previous.iat_rva.checked_add(width) == Some(import.iat_rva)
                    }) =>
                {
                    group.push(import);
                }
                _ => groups.push(vec![import]),
            }
        }
        if groups.len() > MAX_IMPORT_DESCRIPTORS {
            return Err(PeImportsRebuildError::LayoutTooLarge {
                rva,
                what: format!(
                    "{} descriptors, above MAX_IMPORT_DESCRIPTORS ({MAX_IMPORT_DESCRIPTORS})",
                    groups.len()
                ),
            });
        }

        // Layout, every RVA checked.
        let too_large = |what: &str| PeImportsRebuildError::LayoutTooLarge {
            rva,
            what: what.to_string(),
        };
        let descriptors_len = IMPORT_DESCRIPTOR_SIZE
            .checked_mul(groups.len() as u32 + 1)
            .ok_or_else(|| too_large("the descriptor array"))?;
        let mut cursor = rva
            .checked_add(descriptors_len)
            .ok_or_else(|| too_large("the descriptor array"))?;
        let mut lookup_rvas = Vec::with_capacity(groups.len());
        for group in &groups {
            lookup_rvas.push(cursor);
            let len = (group.len() as u32 + 1)
                .checked_mul(width)
                .ok_or_else(|| too_large("a lookup table"))?;
            cursor = cursor
                .checked_add(len)
                .ok_or_else(|| too_large("a lookup table"))?;
        }
        // Hint/name entries: u16 hint (0), the name, NUL, padded to even.
        let hint_name_base = cursor;
        let mut hint_name_bytes: Vec<u8> = Vec::new();
        let mut hint_name_rvas: BTreeMap<(usize, usize), u32> = BTreeMap::new();
        for (g, group) in groups.iter().enumerate() {
            for (i, import) in group.iter().enumerate() {
                if let ImportName::Named(name) = &import.name {
                    let at = hint_name_base
                        .checked_add(
                            u32::try_from(hint_name_bytes.len())
                                .map_err(|_| too_large("the hint/name entries"))?,
                        )
                        .ok_or_else(|| too_large("the hint/name entries"))?;
                    hint_name_rvas.insert((g, i), at);
                    hint_name_bytes.extend_from_slice(&0u16.to_le_bytes());
                    hint_name_bytes.extend_from_slice(name.as_bytes());
                    hint_name_bytes.push(0);
                    if !hint_name_bytes.len().is_multiple_of(2) {
                        hint_name_bytes.push(0);
                    }
                }
            }
        }
        cursor = cursor
            .checked_add(
                u32::try_from(hint_name_bytes.len())
                    .map_err(|_| too_large("the hint/name entries"))?,
            )
            .ok_or_else(|| too_large("the hint/name entries"))?;
        let library_name_base = cursor;
        let mut library_name_bytes: Vec<u8> = Vec::new();
        let mut library_name_rvas = Vec::with_capacity(groups.len());
        for group in &groups {
            let at = library_name_base
                .checked_add(
                    u32::try_from(library_name_bytes.len())
                        .map_err(|_| too_large("the library names"))?,
                )
                .ok_or_else(|| too_large("the library names"))?;
            library_name_rvas.push(at);
            library_name_bytes.extend_from_slice(group[0].library.as_bytes());
            library_name_bytes.push(0);
        }
        cursor = cursor
            .checked_add(
                u32::try_from(library_name_bytes.len())
                    .map_err(|_| too_large("the library names"))?,
            )
            .ok_or_else(|| too_large("the library names"))?;

        let total = (cursor - rva) as usize;
        let mut bytes = vec![0u8; total];
        let put = |bytes: &mut Vec<u8>, at: u32, value: &[u8]| {
            let at = (at - rva) as usize;
            bytes[at..at + value.len()].copy_from_slice(value);
        };
        for (g, group) in groups.iter().enumerate() {
            let descriptor = rva + IMPORT_DESCRIPTOR_SIZE * g as u32;
            put(&mut bytes, descriptor, &lookup_rvas[g].to_le_bytes());
            put(
                &mut bytes,
                descriptor + 12,
                &library_name_rvas[g].to_le_bytes(),
            );
            put(&mut bytes, descriptor + 16, &group[0].iat_rva.to_le_bytes());
            for (i, import) in group.iter().enumerate() {
                let value: u64 = match &import.name {
                    ImportName::Ordinal(ordinal) => self.width.ordinal_flag() | u64::from(*ordinal),
                    ImportName::Named(_) => u64::from(hint_name_rvas[&(g, i)]),
                };
                let encoded = value.to_le_bytes();
                put(
                    &mut bytes,
                    lookup_rvas[g] + i as u32 * width,
                    &encoded[..width as usize],
                );
            }
        }
        put(&mut bytes, hint_name_base, &hint_name_bytes);
        put(&mut bytes, library_name_base, &library_name_bytes);

        Ok(RebuiltImportDirectory {
            rva,
            bytes,
            directory_size: descriptors_len,
            descriptors: groups.len(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn import(library: &str, name: ImportName, iat_rva: u32) -> PeImport {
        PeImport {
            library: library.to_string(),
            name,
            iat_rva,
        }
    }

    #[test]
    fn the_builder_groups_contiguous_slots_of_one_library_and_splits_the_rest() {
        let imports = vec![
            import(
                "KERNEL32.dll",
                ImportName::Named("GetLastError".into()),
                0x2008,
            ),
            import(
                "KERNEL32.dll",
                ImportName::Named("SetLastError".into()),
                0x2000,
            ),
            import("kernel32.DLL", ImportName::Ordinal(7), 0x2010),
            // A gap: new descriptor, same library.
            import("KERNEL32.dll", ImportName::Named("Sleep".into()), 0x2020),
            import(
                "ntdll.dll",
                ImportName::Named("RtlZeroMemory".into()),
                0x2028,
            ),
        ];
        let built = ImportDirectoryBuilder::from_imports(&imports, ThunkWidth::Bits64)
            .build(0x5000)
            .unwrap();
        assert_eq!(built.descriptors, 3);
        assert_eq!(built.directory_size, 20 * 4);
        // Descriptor 0: FirstThunk 0x2000, three thunks then a terminator.
        let d0 = &built.bytes[..20];
        let ilt0 = u32::from_le_bytes(d0[0..4].try_into().unwrap());
        assert_eq!(ilt0, 0x5000 + 80);
        assert_eq!(u32::from_le_bytes(d0[16..20].try_into().unwrap()), 0x2000);
        let thunks = &built.bytes[80..80 + 32];
        let third = u64::from_le_bytes(thunks[16..24].try_into().unwrap());
        assert_eq!(third, (1 << 63) | 7);
        assert_eq!(u64::from_le_bytes(thunks[24..32].try_into().unwrap()), 0);
        // The library name is spelled as the first import of the group spelled it.
        let name_rva = u32::from_le_bytes(d0[12..16].try_into().unwrap());
        let at = (name_rva - 0x5000) as usize;
        assert_eq!(&built.bytes[at..at + 13], b"KERNEL32.dll\0");
        // Descriptor 3 is the terminator.
        assert!(built.bytes[60..80].iter().all(|&b| b == 0));
    }

    #[test]
    fn the_builder_refuses_a_shared_slot_and_a_layout_that_leaves_the_rva_space() {
        let twice = vec![
            import("a.dll", ImportName::Ordinal(1), 0x2000),
            import("a.dll", ImportName::Ordinal(2), 0x2000),
        ];
        assert!(matches!(
            ImportDirectoryBuilder::from_imports(&twice, ThunkWidth::Bits64).build(0x5000),
            Err(PeImportsRebuildError::SlotOwnedTwice { iat_rva: 0x2000 })
        ));
        // An unaligned slot is the image's business, not the builder's.
        let odd = vec![import("a.dll", ImportName::Ordinal(1), 0x2004)];
        assert!(
            ImportDirectoryBuilder::from_imports(&odd, ThunkWidth::Bits64)
                .build(0x5000)
                .is_ok()
        );
        let overflow = ImportDirectoryBuilder::from_imports(&odd, ThunkWidth::Bits32)
            .build(u32::MAX - 8)
            .unwrap_err()
            .to_string();
        assert!(overflow.contains("does not fit"), "{overflow}");
    }

    #[test]
    fn the_address_index_prefers_the_lowest_named_ordinal_and_lists_the_rest() {
        let exports = vec![
            PeExport {
                ordinal: 9,
                name: Some("Late".into()),
                aliases: Vec::new(),
                target: PeExportTarget::Address { rva: 0x10 },
            },
            PeExport {
                ordinal: 3,
                name: None,
                aliases: Vec::new(),
                target: PeExportTarget::Address { rva: 0x10 },
            },
            PeExport {
                ordinal: 5,
                name: Some("Early".into()),
                aliases: Vec::new(),
                target: PeExportTarget::Address { rva: 0x10 },
            },
            PeExport {
                ordinal: 6,
                name: None,
                aliases: Vec::new(),
                target: PeExportTarget::Address { rva: 0x20 },
            },
            PeExport {
                ordinal: 7,
                name: Some("Fwd".into()),
                aliases: Vec::new(),
                target: PeExportTarget::ForwardByName {
                    library: "x".into(),
                    name: "y".into(),
                },
            },
        ];
        let index = AddressIndex::build(exports);
        assert_eq!(
            index.name_at(0x10),
            Some((ImportName::Named("Early".into()), vec!["Late".to_string()]))
        );
        assert_eq!(index.name_at(0x20), Some((ImportName::Ordinal(6), vec![])));
        assert_eq!(index.name_at(0x30), None);
        // What `name_at` copies, counted without copying (task IMPNAME2).
        assert_eq!(index.name_bytes_at(0x10), Some(9));
        assert_eq!(index.name_bytes_at(0x20), Some(0));
        assert_eq!(index.name_bytes_at(0x30), None);
    }

    /// Task IMPNAME2: the names a rebuild copies are charged before they are
    /// made, per slot the module's file name and every name at the address.
    /// At `MAX_IMPORT_NAME_BYTES` exactly the slots, spread over two
    /// modules, are answered; one byte past (a slot in a third module, `c`,
    /// at an address it does not export: its 1-byte file name) the rebuild
    /// is refused naming the bytes and the ceiling and no name, while the
    /// candidate scan's verdicts copy nothing and are not refused. Every
    /// module adds its charge before the ceiling is checked, so the total
    /// does not depend on the order the fan-out runs them in.
    #[test]
    fn the_rebuild_charges_its_name_copies_and_refuses_one_byte_past_the_ceiling() {
        const PER_SLOT: usize = 4096;
        let modules = vec![
            ModuleInfo {
                name: r"C:\x\a.dll".into(),
                base_address: 0x10_0000,
                size: 0x1000,
                path: None,
            },
            ModuleInfo {
                name: "b.dll".into(),
                base_address: 0x20_0000,
                size: 0x1000,
                path: None,
            },
            ModuleInfo {
                name: "c".into(),
                base_address: 0x30_0000,
                size: 0x1000,
                path: None,
            },
        ];
        let table = ModuleTable::new(&modules);
        // `a.dll` and `b.dll` are 5 bytes: one name of 4,091 at 0x10 makes a
        // slot 4,096 bytes; a second export at 0x20 has a 1-byte name.
        let exports_of = |base: u64| {
            (base != 0x30_0000).then(|| {
                vec![
                    PeExport {
                        ordinal: 1,
                        name: Some("n".repeat(PER_SLOT - 5)),
                        aliases: Vec::new(),
                        target: PeExportTarget::Address { rva: 0x10 },
                    },
                    PeExport {
                        ordinal: 2,
                        name: Some("z".into()),
                        aliases: Vec::new(),
                        target: PeExportTarget::Address { rva: 0x20 },
                    },
                ]
            })
        };
        let at_edge = MAX_IMPORT_NAME_BYTES / PER_SLOT;
        // Half the slots in each module.
        let slots = |count: usize| -> Vec<(u32, u64)> {
            (0..count)
                .map(|i| {
                    let base = if i % 2 == 0 { 0x10_0000 } else { 0x20_0000 };
                    (0x1000 + 8 * i as u32, base + 0x10)
                })
                .collect()
        };
        let never = Checkpoint::never();
        let answered = resolve_slots(
            slots(at_edge),
            &table,
            &exports_of,
            &never,
            Keep::Names,
            0x40_0000,
        )
        .expect("at the ceiling the slots are answered");
        assert_eq!(fold(answered).imports.len(), at_edge);
        // One byte past: a slot in `c`, which exports nothing there, holds
        // its 1-byte file name (an unresolved slot's module is a copy too).
        let mut past = slots(at_edge);
        past.push((0x9000, 0x30_0000 + 0x30));
        let past_bytes = (MAX_IMPORT_NAME_BYTES + 1) as u64;
        let refusal = resolve_slots(
            past.clone(),
            &table,
            &exports_of,
            &never,
            Keep::Names,
            0x40_0000,
        )
        .err()
        .expect("one byte past the ceiling is refused");
        assert_eq!(
            refusal,
            PeImportsRebuildError::NameBytesAboveCeiling {
                base: 0x40_0000,
                bytes: past_bytes,
                cap: MAX_IMPORT_NAME_BYTES,
            }
        );
        let text = refusal.to_string();
        assert!(
            text.contains("MAX_IMPORT_NAME_BYTES") && !text.contains("nnnn") && text.len() < 400,
            "{text}"
        );
        let verdicts = resolve_slots(past, &table, &exports_of, &never, Keep::Verdict, 0x40_0000)
            .expect("verdicts copy no name and are not charged");
        assert_eq!(
            verdicts
                .iter()
                .filter(|slot| matches!(slot.outcome, Outcome::Resolves(true)))
                .count(),
            at_edge
        );
    }

    #[test]
    fn the_module_table_answers_by_range() {
        let modules = vec![
            ModuleInfo {
                name: r"C:\a\two.dll".into(),
                base_address: 0x2000,
                size: 0x1000,
                path: None,
            },
            ModuleInfo {
                name: "one.dll".into(),
                base_address: 0x1000,
                size: 0x1000,
                path: None,
            },
        ];
        let table = ModuleTable::new(&modules);
        assert_eq!(
            table.index_of(0x1000).map(|i| bare_name(table.get(i))),
            Some("one.dll".into())
        );
        assert_eq!(
            table.index_of(0x2FFF).map(|i| bare_name(table.get(i))),
            Some("two.dll".into())
        );
        assert_eq!(table.index_of(0x3000), None);
        assert_eq!(table.index_of(0xFFF), None);
    }
}
