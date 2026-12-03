//! One process, as captured (task ARCH-AUDIT-2a1): its memory, modules,
//! threads and environment blocks, whichever producer captured it — a
//! minidump ([`ProcessSnapshot::of_minidump`]), a list of file pieces
//! ([`ProcessSnapshot::from_parts`] over [`PieceMemory`]), and in task 2a2 a
//! dumper's folder. Every byte the snapshot answers carries an [`Origin`]
//! (`crate::origin`), and a consumer asks for memory with the set of origins
//! its question accepts ([`ProcessSnapshot::memory`]).
//!
//! # One rule, in one place
//!
//! [`ProcessSnapshot::origin_at`] is a function of the address over static
//! tables: the captured ranges, the modules, each module's origin table
//! (`origin::OriginTable`, built once from its file on first need) and the
//! memory map. [`SnapshotMemory`]'s reads, its `stretch_at` and `origin_at`
//! are all answered by the same private resolution, so a read succeeds
//! exactly when the set accepts the origin `origin_at` names.
//!
//! # The module's file
//!
//! A module's file is searched for at most once, by whatever first needs it,
//! and kept for the snapshot's life (the old view's rule). Identity is held
//! as the old view holds it, through the producer's declared original when
//! it gave one. Then **layout**: when the producer captured the module's
//! headers, its section table (minus the sections the producer declares it
//! appended) must be the file's, or the file is set aside
//! ([`DiskImageOutcome::SetAsideByLayout`], `PE0262`) and stands in for
//! nothing.

use std::num::NonZeroUsize;
use std::sync::{Arc, OnceLock};

use minidump::{MinidumpMemoryInfoList, MinidumpThreadList, Module};
use remu64::memory::{
    MaterializedRun, MemoryRegionMut, MemoryRegionRef, MemoryTrait, PermissionSpan, Stretch,
};
use remu64::{AccessKind, EmulatorError, Permission};

use crate::cancel::{Cancelled, Checkpoint, ReadOptions};
use crate::diagnostics::{
    DUMP_IMAGE_DIFFERS_FROM_FILE, Diagnostics, Refusal, SNAPSHOT_FACT_UNSETTLED, SNAPSHOT_REFUSED,
};
use crate::disk_image::{
    DiskImageOptions, DiskImageOutcome, ModuleIdentity, NOT_SEARCHED_YET, SearchPlan,
    search_for_identity,
};
use crate::limits::{MAX_MEMORY_INFO_ROWS, MAX_SNAPSHOT_MODULES, MAX_SNAPSHOT_THREADS};
use crate::minidump_loader::{MinidumpLoader, Wow64View};
use crate::module_source::{MappedModule, ModuleSource};
use crate::origin::{
    Origin, OriginSet, OriginSpan, OriginTable, ProducerEdit, ProducerEditKind, TableRefusal,
};
use crate::pe_debug::{DebugPayload, read_pe_debug_directory_from_memory};
use crate::pe_image::{PeImage, characteristics_to_permission};
pub use crate::piece_memory::AddressWidth;
use crate::piece_memory::{PieceMemory, PieceRefusal};
use crate::process_trait::VmMemory;
use crate::teb_worlds::{
    self, MemoryWords, ProcessEnvironmentBlocks, ProvenPeb, ProvenTeb, TebProof, TebRefusal,
    TebWidth,
};
use crate::thread_context::{ProcessArchitecture, ThreadContext};

mod call_source;
pub(crate) mod folder;
mod key;
mod thread_view;
pub use call_source::SnapshotCallSource;

pub use thread_view::ThreadViewRefusal;

pub(crate) use folder::{FolderPassport, KeyFile, KeyInputs, LegacyPlan};
pub use key::{KeyMismatch, KeyRefusal, SnapshotKey, SnapshotKeyVersion};

// ===========================================================================
// The public vocabulary
// ===========================================================================

/// Which groups of registers a thread's context really carries (task
/// ARCH-AUDIT-2a2, design §5.5): what the producer wrote, not what it
/// claims. vex0r lists `floating_point` and writes no FP or XMM value, so a
/// folder's context says `floating_point: false`, and `ThreadContext::xmm`
/// is zero filler it disowns. `None` on `SnapshotThread` when the producer
/// does not say (the minidump producer, for now).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct ContextGroups {
    /// The instruction pointer and flags (`EIP`/`RIP`, `EFLAGS`), and the
    /// stack pointer's group in the producer's terms.
    pub control: bool,
    /// The general-purpose registers.
    pub integer: bool,
    /// The segment selectors.
    pub segments: bool,
    /// The debug registers.
    pub debug: bool,
    /// The x87, MXCSR and XMM state.
    pub floating_point: bool,
}

/// Which producer made a snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum SnapshotProducer {
    /// [`ProcessSnapshot::of_minidump`].
    Minidump,
    /// [`ProcessSnapshot::from_parts`] over pieces.
    Pieces,
    /// A dumper's folder (task 2a2).
    DumpFolder,
}

/// Which worlds a snapshot's process has, and which it holds (task
/// ARCH-AUDIT-2a2, the owner's O6). A world is a property of modules and of
/// process structures (`SnapshotModule::world`, the two PEBs), not of an
/// address range: a WoW64 process's PEB64, TEB64s and `wow64cpu.dll` lie
/// below 4 GiB.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum ProcessWorlds {
    /// One world: a native process (x86 on 32-bit Windows, x64, ARM64).
    Native,
    /// A WoW64 process seen through its 32-bit world only: the 64-bit world
    /// exists and was not captured (a 32-bit writer's minidump, a vex0r v1
    /// folder). `address_width()` is `Bits32`.
    Wow64GuestOnly,
    /// A WoW64 process with both worlds in one address space (a vex0r v2
    /// folder, a 64-bit writer's minidump). `address_width()` is `Bits64`.
    Wow64Both,
}

/// The identity a producer read of a module **before its own edits**.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct DeclaredIdentity {
    /// `TimeDateStamp`.
    pub time_date_stamp: u32,
    /// The original `SizeOfImage`, when the producer knows it.
    pub size_of_image: Option<u32>,
    /// The `RSDS` GUID (file byte order) and age.
    pub rsds: Option<([u8; 16], u32)>,
}

/// How a module's file was held to its layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum LayoutCheck {
    /// The producer captured the module's headers, and the section table
    /// they hold (minus declared appended sections) is the file's.
    AgainstCapturedHeaders,
    /// The headers are not captured (`MiniDumpNormal`): identity alone
    /// decided, the weaker check, visibly.
    NoCapturedHeaders,
}

/// Bytes a producer hands in beside its pieces: today, bytes in memory.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct PieceRef {
    bytes: Arc<[u8]>,
}

impl PieceRef {
    /// The bytes themselves.
    pub fn bytes(bytes: impl Into<Arc<[u8]>>) -> Self {
        PieceRef {
            bytes: bytes.into(),
        }
    }
}

/// One module as a producer knows it. `base` and `size` are where the
/// process mapped it and its `SizeOfImage` **before any producer edit**.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ModulePart {
    base: u64,
    size: u64,
    name: String,
    recorded_path: Option<String>,
    identity: Option<DeclaredIdentity>,
    edits: Vec<ProducerEdit>,
    appendix: Option<(u32, PieceRef)>,
    entry_point: Option<u64>,
    restores: Vec<(u32, PieceRef, ProducerEditKind)>,
    world: Option<TebWidth>,
}

impl ModulePart {
    /// The module at `base`, `size` bytes (its original `SizeOfImage`).
    pub fn new(base: u64, size: u64, name: impl Into<String>) -> Self {
        ModulePart {
            base,
            size,
            name: name.into(),
            recorded_path: None,
            identity: None,
            edits: Vec::new(),
            appendix: None,
            entry_point: None,
            restores: Vec::new(),
            world: None,
        }
    }

    /// The world the module belongs to, as the producer knows it (task
    /// ARCH-AUDIT-2a2, the owner's O6): a 32-bit or a 64-bit PE of a WoW64
    /// process. Without it the world is read from the captured header's
    /// `FileHeader.Machine`, or is `None` when the header is not captured.
    pub fn world(mut self, world: TebWidth) -> Self {
        self.world = Some(world);
        self
    }

    /// The original bytes of part of a producer's edit, at `rva`, that the
    /// producer's own evidence gives (task ARCH-AUDIT-2a2): served over the
    /// captured edit as [`Origin::Restored`]`(kind)`, which
    /// [`OriginSet::IMAGE_STATIC`] and [`OriginSet::IMAGE`] accept and
    /// [`OriginSet::CURRENT`] does not. `[rva, rva + len)` must lie inside a
    /// declared [`edit`](Self::edit) of the same `kind`, or `from_parts`
    /// refuses the parts ([`SnapshotRefusal::RestoreOutsideEdit`]).
    pub fn restore(mut self, rva: u32, bytes: PieceRef, kind: ProducerEditKind) -> Self {
        self.restores.push((rva, bytes, kind));
        self
    }

    /// The path the process loaded it from, for the disk-image search
    /// (subject to `DiskImageOptions::any_recorded_path`, as today).
    pub fn recorded_path(mut self, path: impl Into<String>) -> Self {
        self.recorded_path = Some(path.into());
        self
    }

    /// The identity the producer read **before its edits**. Without it the
    /// identity is read from the captured header, minus the declared edits.
    pub fn identity(
        mut self,
        time_date_stamp: u32,
        size_of_image: Option<u32>,
        rsds: Option<([u8; 16], u32)>,
    ) -> Self {
        self.identity = Some(DeclaredIdentity {
            time_date_stamp,
            size_of_image,
            rsds,
        });
        self
    }

    /// A byte range inside `[base, base + size)` that the producer wrote, not
    /// the process.
    pub fn edit(mut self, edit: ProducerEdit) -> Self {
        self.edits.push(edit);
        self
    }

    /// Bytes the producer appended past the original `SizeOfImage`
    /// (`.idata2`), at `rva`. Kept **outside** the address space and read
    /// through [`SnapshotModule::producer_appendix`].
    pub fn appendix(mut self, rva: u32, bytes: PieceRef) -> Self {
        self.appendix = Some((rva, bytes));
        self
    }

    /// The entry point the loader observed (`LDR_DATA_TABLE_ENTRY.EntryPoint`,
    /// VectRE's amendment 1): distinct from the header's
    /// `AddressOfEntryPoint`, and never replaced by it.
    pub fn entry_point(mut self, entry_point: u64) -> Self {
        self.entry_point = Some(entry_point);
        self
    }
}

/// One thread. Every field the producer may not have is an `Option`:
/// "unknown" is never 0.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ThreadPart {
    id: u32,
    teb: Option<u64>,
    teb64: Option<u64>,
    stack: Option<(u64, u64)>,
    start_address: Option<u64>,
    context: Option<ThreadContext>,
    context_groups: Option<ContextGroups>,
}

impl ThreadPart {
    /// Thread `id`.
    pub fn new(id: u32) -> Self {
        ThreadPart {
            id,
            teb: None,
            teb64: None,
            stack: None,
            start_address: None,
            context: None,
            context_groups: None,
        }
    }

    /// The register groups the context really carries (the folder
    /// producer).
    pub(crate) fn context_groups(mut self, groups: ContextGroups) -> Self {
        self.context_groups = Some(groups);
        self
    }

    /// Its TEB in the snapshot's world (a TEB32 for a 32-bit snapshot).
    pub fn teb(mut self, teb: u64) -> Self {
        self.teb = Some(teb);
        self
    }

    /// The 64-bit TEB of a WoW64 thread of a 32-bit snapshot.
    pub fn teb64(mut self, teb64: u64) -> Self {
        self.teb64 = Some(teb64);
        self
    }

    /// Its stack, `[low, high)`.
    pub fn stack(mut self, low: u64, high: u64) -> Self {
        self.stack = Some((low, high));
        self
    }

    /// Its Win32 start address.
    pub fn start_address(mut self, start_address: u64) -> Self {
        self.start_address = Some(start_address);
        self
    }

    /// Its register context.
    pub fn context(mut self, context: ThreadContext) -> Self {
        self.context = Some(context);
        self
    }
}

/// What a memory-map row says of its range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum RegionState {
    /// `MEM_COMMIT`.
    Committed,
    /// `MEM_RESERVE`.
    Reserved,
    /// `MEM_FREE`.
    Free,
}

/// What backs a memory-map row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum RegionKind {
    /// `MEM_IMAGE`.
    Image,
    /// `MEM_MAPPED`.
    Mapped,
    /// `MEM_PRIVATE`.
    Private,
}

/// One row of the process's memory map.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct SnapshotRegion {
    /// Its first address.
    pub base: u64,
    /// Its length.
    pub size: u64,
    /// Committed, reserved or free.
    pub state: RegionState,
    /// Image, mapped or private; `None` when unknown (and for a free row).
    pub kind: Option<RegionKind>,
    /// The raw `PAGE_*` protection, `PAGE_GUARD` and `PAGE_NOCACHE` included.
    pub protect: Option<u32>,
    /// The allocation it belongs to.
    pub allocation_base: Option<u64>,
}

impl SnapshotRegion {
    /// `size` bytes at `base` in `state`.
    pub fn new(base: u64, size: u64, state: RegionState) -> Self {
        SnapshotRegion {
            base,
            size,
            state,
            kind: None,
            protect: None,
            allocation_base: None,
        }
    }

    /// What backs it.
    pub fn kind(mut self, kind: RegionKind) -> Self {
        self.kind = Some(kind);
        self
    }

    /// Its raw `PAGE_*` protection.
    pub fn protect(mut self, protect: u32) -> Self {
        self.protect = Some(protect);
        self
    }

    /// The allocation it belongs to.
    pub fn allocation_base(mut self, allocation_base: u64) -> Self {
        self.allocation_base = Some(allocation_base);
        self
    }

    fn end(&self) -> u64 {
        self.base.saturating_add(self.size)
    }
}

/// What a producer hands [`ProcessSnapshot::from_parts`]. Built, not spelled
/// out (private fields, builder methods), so it grows additively.
#[derive(Debug)]
#[non_exhaustive]
pub struct SnapshotParts {
    architecture: ProcessArchitecture,
    width: AddressWidth,
    memory: Option<PieceMemory>,
    modules: Vec<ModulePart>,
    threads: Vec<ThreadPart>,
    declared_peb: (Option<u64>, Option<u64>),
    regions: Option<Vec<SnapshotRegion>>,
    files: DiskImageOptions,
    diagnostics: Diagnostics,
    producer: SnapshotProducer,
    worlds: Option<ProcessWorlds>,
    passport: Option<Arc<FolderPassport>>,
    key_inputs: Option<KeyInputs>,
}

impl SnapshotParts {
    /// The folder producer's passport and key inputs, and its name (task
    /// ARCH-AUDIT-2a2): only `dump_folder` builds these.
    pub(crate) fn folder(mut self, passport: FolderPassport, key_inputs: KeyInputs) -> Self {
        self.producer = SnapshotProducer::DumpFolder;
        self.passport = Some(Arc::new(passport));
        self.key_inputs = Some(key_inputs);
        self
    }

    /// Which worlds the process has and the parts hold (task ARCH-AUDIT-2a2,
    /// O6). Without it the parts are [`ProcessWorlds::Native`] and meet the
    /// architecture-and-width check of task 2a1 exactly: x86 is `Bits32`,
    /// every 64-bit architecture `Bits64`. `Wow64GuestOnly` requires `X86` and
    /// `Bits32`; `Wow64Both` requires `Bits64` with `X86` or `X64` contexts.
    /// Anything else is [`SnapshotRefusal::WorldsDisagree`].
    pub fn worlds(mut self, worlds: ProcessWorlds) -> Self {
        self.worlds = Some(worlds);
        self
    }

    /// The parts of a process of `architecture`, its addresses held to
    /// `width`.
    pub fn new(architecture: ProcessArchitecture, width: AddressWidth) -> Self {
        SnapshotParts {
            architecture,
            width,
            memory: None,
            modules: Vec::new(),
            threads: Vec::new(),
            declared_peb: (None, None),
            regions: None,
            files: DiskImageOptions::default(),
            diagnostics: Diagnostics::new(),
            producer: SnapshotProducer::Pieces,
            worlds: None,
            passport: None,
            key_inputs: None,
        }
    }

    /// The captured bytes.
    pub fn memory(mut self, memory: PieceMemory) -> Self {
        self.memory = Some(memory);
        self
    }

    /// One module.
    pub fn module(mut self, module: ModulePart) -> Self {
        self.modules.push(module);
        self
    }

    /// One thread.
    pub fn thread(mut self, thread: ThreadPart) -> Self {
        self.threads.push(thread);
        self
    }

    /// PEB and PEB64 as the producer read them; checked against the TEBs.
    pub fn declared_environment_blocks(mut self, peb32: Option<u64>, peb64: Option<u64>) -> Self {
        self.declared_peb = (peb32, peb64);
        self
    }

    /// The memory map.
    pub fn regions(mut self, regions: Vec<SnapshotRegion>) -> Self {
        self.regions = Some(regions);
        self
    }

    /// The disk-image search every module uses.
    pub fn files(mut self, options: DiskImageOptions) -> Self {
        self.files = options;
        self
    }

    /// What the producer found and refused on the way.
    pub fn diagnostics(mut self, findings: Diagnostics) -> Self {
        self.diagnostics = findings;
        self
    }
}

/// Why a snapshot's parts were refused as a whole. Every variant but
/// `Pieces` is `PE0277`; `Pieces` carries the pieces' own code. Every
/// variant with fields is `#[non_exhaustive]` (review 2a1 A I4): match it as
/// `Variant { field, .. }`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum SnapshotRefusal {
    /// Two modules share an address.
    #[non_exhaustive]
    ModulesOverlap {
        /// The lower module's base.
        first: u64,
        /// The base of the module that starts inside it.
        second: u64,
    },
    /// A module ends past the address width.
    #[non_exhaustive]
    ModuleBeyondAddressWidth {
        /// Its base.
        base: u64,
        /// One past its last byte.
        end: u128,
        /// The width.
        width: AddressWidth,
    },
    /// A thread's stack ends past the address width.
    #[non_exhaustive]
    StackBeyondAddressWidth {
        /// The thread.
        thread: u32,
        /// One past the stack's last byte.
        end: u128,
        /// The width.
        width: AddressWidth,
    },
    /// Two threads have one id.
    #[non_exhaustive]
    DuplicateThread {
        /// The id.
        id: u32,
    },
    /// More modules than [`MAX_SNAPSHOT_MODULES`].
    #[non_exhaustive]
    TooManyModules {
        /// How many were handed in.
        count: usize,
        /// The ceiling.
        limit: usize,
    },
    /// More threads than [`MAX_SNAPSHOT_THREADS`].
    #[non_exhaustive]
    TooManyThreads {
        /// How many were handed in.
        count: usize,
        /// The ceiling.
        limit: usize,
    },
    /// The pieces were refused, or hold an address past the snapshot's
    /// width (`PieceRefusal::BeyondAddressWidth`, the piece by its index in
    /// `PieceMemory::pieces`).
    Pieces(PieceRefusal),
    /// The minidump's memory could not be had.
    #[non_exhaustive]
    DumpMemory {
        /// Why.
        error: String,
    },
    /// A module is larger than `SizeOfImage`, a `u32`, can say (fix round 1,
    /// review A I2: its spans were computed modulo 4 GiB).
    #[non_exhaustive]
    ModuleTooLarge {
        /// Its base.
        base: u64,
        /// The size handed in.
        size: u64,
    },
    /// A module of no bytes.
    #[non_exhaustive]
    ModuleEmpty {
        /// Its base.
        base: u64,
    },
    /// A thread's stack is empty or inverted (`low >= high`).
    #[non_exhaustive]
    StackEmpty {
        /// The thread.
        thread: u32,
        /// The stack's low bound as handed in.
        low: u64,
        /// Its high bound.
        high: u64,
    },
    /// A producer edit is empty or runs past its module's end.
    #[non_exhaustive]
    EditOutsideModule {
        /// The module's base.
        base: u64,
        /// The edit's RVA.
        rva: u32,
        /// Its length.
        len: u32,
    },
    /// Two producer edits of one module share a byte.
    #[non_exhaustive]
    EditsOverlap {
        /// The module's base.
        base: u64,
        /// The lower edit's RVA.
        first: u32,
        /// The RVA of the edit that starts inside it.
        second: u32,
    },
    /// Two memory-map rows share an address.
    #[non_exhaustive]
    RegionsOverlap {
        /// The lower row's base.
        first: u64,
        /// The base of the row that starts inside it.
        second: u64,
    },
    /// The architecture is not one the address width holds: x86 is
    /// `Bits32`, every 64-bit architecture `Bits64`. Parts that say
    /// `.worlds(Wow64Both)` are held to that rule instead (`Bits64`, with
    /// `X86` or `X64` contexts) and refused as `WorldsDisagree` (task
    /// ARCH-AUDIT-2a2); parts that say no worlds meet this check unchanged.
    #[non_exhaustive]
    ArchitectureAndWidthDisagree {
        /// The architecture.
        architecture: ProcessArchitecture,
        /// The width.
        width: AddressWidth,
    },
    /// A declared PEB is at or past its world's address width (a PEB32 at or
    /// past 2^32, a PEB64 at or past 2^57), or is zero.
    #[non_exhaustive]
    DeclaredPebBeyondAddressWidth {
        /// The declared address.
        peb: u64,
        /// The world's width.
        width: AddressWidth,
    },
    /// A restore (`ModulePart::restore`) is empty, or does not lie inside a
    /// declared producer edit of its kind, or shares a byte with another
    /// restore of the module (task ARCH-AUDIT-2a2).
    #[non_exhaustive]
    RestoreOutsideEdit {
        /// The module's base.
        base: u64,
        /// The restore's RVA.
        rva: u32,
        /// Its length.
        len: u32,
    },
    /// The parts' worlds (`SnapshotParts::worlds`) are not ones their
    /// architecture and width hold: a guest-only WoW64 snapshot is `X86` and
    /// `Bits32`, a two-world one `Bits64` with `X86` or `X64` contexts (task
    /// ARCH-AUDIT-2a2).
    #[non_exhaustive]
    WorldsDisagree {
        /// The worlds handed in.
        worlds: ProcessWorlds,
        /// The architecture.
        architecture: ProcessArchitecture,
        /// The width.
        width: AddressWidth,
    },
}

impl SnapshotRefusal {
    /// The diagnostics registry's code.
    pub fn code(&self) -> &'static str {
        match self {
            SnapshotRefusal::Pieces(pieces) => pieces.code(),
            _ => SNAPSHOT_REFUSED,
        }
    }
}

impl std::fmt::Display for SnapshotRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let code = self.code();
        match self {
            SnapshotRefusal::ModulesOverlap { first, second } => write!(
                f,
                "{code}: the module at {second:#x} starts inside the module at {first:#x}"
            ),
            SnapshotRefusal::ModuleBeyondAddressWidth { base, end, width } => write!(
                f,
                "{code}: the module at {base:#x} ends at {end:#x}, past the {width:?} address width"
            ),
            SnapshotRefusal::StackBeyondAddressWidth { thread, end, width } => write!(
                f,
                "{code}: thread {thread}'s stack ends at {end:#x}, past the {width:?} address width"
            ),
            SnapshotRefusal::DuplicateThread { id } => {
                write!(f, "{code}: thread {id} is listed twice")
            }
            SnapshotRefusal::TooManyModules { count, limit } => write!(
                f,
                "{code}: {count} modules, above MAX_SNAPSHOT_MODULES ({limit})"
            ),
            SnapshotRefusal::TooManyThreads { count, limit } => write!(
                f,
                "{code}: {count} threads, above MAX_SNAPSHOT_THREADS ({limit})"
            ),
            SnapshotRefusal::Pieces(pieces) => write!(f, "{pieces}"),
            SnapshotRefusal::DumpMemory { error } => {
                write!(f, "{code}: the dump's memory could not be had: {error}")
            }
            SnapshotRefusal::ModuleTooLarge { base, size } => write!(
                f,
                "{code}: the module at {base:#x} is {size:#x} bytes, more than SizeOfImage (a u32) can say"
            ),
            SnapshotRefusal::ModuleEmpty { base } => {
                write!(f, "{code}: the module at {base:#x} is empty")
            }
            SnapshotRefusal::StackEmpty { thread, low, high } => write!(
                f,
                "{code}: thread {thread}'s stack [{low:#x}, {high:#x}) is empty or inverted"
            ),
            SnapshotRefusal::EditOutsideModule { base, rva, len } => write!(
                f,
                "{code}: the producer edit of {len:#x} bytes at RVA {rva:#x} of the module at {base:#x} is empty or runs past the module's end"
            ),
            SnapshotRefusal::EditsOverlap {
                base,
                first,
                second,
            } => write!(
                f,
                "{code}: the producer edit at RVA {second:#x} of the module at {base:#x} starts inside the edit at RVA {first:#x}"
            ),
            SnapshotRefusal::RegionsOverlap { first, second } => write!(
                f,
                "{code}: the memory-map row at {second:#x} starts inside the row at {first:#x}"
            ),
            SnapshotRefusal::ArchitectureAndWidthDisagree {
                architecture,
                width,
            } => write!(
                f,
                "{code}: a {architecture:?} process is not held to the {width:?} address width (x86 is Bits32, a 64-bit architecture Bits64)"
            ),
            SnapshotRefusal::DeclaredPebBeyondAddressWidth { peb, width } => write!(
                f,
                "{code}: the producer declares a PEB at {peb:#x}, zero or past the {width:?} address width"
            ),
            SnapshotRefusal::RestoreOutsideEdit { base, rva, len } => write!(
                f,
                "{code}: the restore of {len:#x} bytes at RVA {rva:#x} of the module at {base:#x} is empty, lies outside every producer edit of its kind, or shares a byte with another restore"
            ),
            SnapshotRefusal::WorldsDisagree {
                worlds,
                architecture,
                width,
            } => write!(
                f,
                "{code}: a {worlds:?} snapshot is not a {architecture:?} process held to the {width:?} address width (a guest-only WoW64 snapshot is X86 and Bits32, a two-world one Bits64 with X86 or X64 contexts)"
            ),
        }
    }
}

impl std::error::Error for SnapshotRefusal {}

/// One module of a snapshot.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct SnapshotModule {
    /// Where the process mapped it.
    pub base: u64,
    /// The original `SizeOfImage` (before producer edits).
    pub size: u64,
    /// Its name.
    pub name: String,
    /// The path the process loaded it from.
    pub recorded_path: Option<String>,
    /// The ranges the producer wrote, sorted by RVA and disjoint.
    pub edits: Vec<ProducerEdit>,
    /// `Some` when the producer gave its own pre-edit identity.
    pub declared_identity: Option<DeclaredIdentity>,
    /// The entry point the loader observed (`LDR_DATA_TABLE_ENTRY.EntryPoint`),
    /// never the header's `AddressOfEntryPoint` (VectRE's amendment 1).
    pub entry_point: Option<u64>,
    /// The world the module belongs to (task ARCH-AUDIT-2a2, O6): the
    /// producer's statement (`ModulePart::world`), else the captured
    /// header's `FileHeader.Machine` (i386 `Bits32`, AMD64 `Bits64`); `None`
    /// when neither says, or the module is not an x86 world's (ARM64).
    pub world: Option<TebWidth>,
    /// What the search is held to; `None` when nothing gives an identity.
    identity: Option<ModuleIdentity>,
    appendix: Option<(u32, Arc<[u8]>)>,
    /// The producer's restores (`ModulePart::restore`), sorted by RVA and
    /// disjoint, each inside an edit of its kind.
    restores: Vec<Restore>,
    file: OnceLock<ModuleFile>,
}

/// One restore of a module: the original bytes of part of a producer edit.
#[derive(Debug, Clone)]
struct Restore {
    rva: u32,
    bytes: Arc<[u8]>,
    kind: ProducerEditKind,
}

impl Restore {
    fn end(&self) -> u64 {
        u64::from(self.rva) + self.bytes.len() as u64
    }
}

impl SnapshotModule {
    /// What the module's disk-image search answered, without searching
    /// (`NotSearchedYet` until something searched).
    pub fn file_outcome_if_searched(&self) -> &DiskImageOutcome {
        self.file
            .get()
            .map_or(&NOT_SEARCHED_YET, |file| &file.outcome)
    }

    /// The bytes the producer appended past the original `SizeOfImage`, and
    /// the RVA they start at.
    pub fn producer_appendix(&self) -> Option<(u32, &[u8])> {
        self.appendix
            .as_ref()
            .map(|(rva, bytes)| (*rva, &bytes[..]))
    }

    /// Whether the layout check ran against captured headers, or identity
    /// alone decided; `None` until searched, or when no file was found to
    /// check. A file set aside by layout (`SetAsideByLayout`) was checked:
    /// `AgainstCapturedHeaders`.
    pub fn layout_checked(&self) -> Option<LayoutCheck> {
        self.file.get().and_then(|file| file.layout)
    }

    fn end(&self) -> u64 {
        self.base.saturating_add(self.size)
    }
}

/// One thread of a snapshot.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct SnapshotThread {
    /// Its id.
    pub id: u32,
    /// Its TEB in the snapshot's world.
    pub teb: Option<u64>,
    /// The 64-bit TEB of a WoW64 thread of a 32-bit snapshot.
    pub teb64: Option<u64>,
    /// Its stack, `[low, high)`.
    pub stack: Option<(u64, u64)>,
    /// Its Win32 start address.
    pub start_address: Option<u64>,
    /// Its register context.
    pub context: Option<ThreadContext>,
    /// Which register groups the context really carries (task
    /// ARCH-AUDIT-2a2): the folder producer's answer; `None` for the
    /// minidump and pieces producers (unknown).
    pub context_groups: Option<ContextGroups>,
}

// ===========================================================================
// The snapshot
// ===========================================================================

/// One process, as captured: see the module documentation. Owned and cheap
/// to clone (one `Arc`); `Send + Sync + 'static`.
#[derive(Clone)]
pub struct ProcessSnapshot {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for ProcessSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProcessSnapshot")
            .field("producer", &self.inner.producer)
            .field("architecture", &self.inner.architecture)
            .field("modules", &self.inner.modules.len())
            .field("threads", &self.inner.threads.len())
            .field("captured_ranges", &self.inner.captured.len())
            .finish()
    }
}

struct Inner {
    producer: SnapshotProducer,
    architecture: ProcessArchitecture,
    width: AddressWidth,
    /// The captured bytes.
    captured_memory: VmMemory,
    /// Captured protection evidence: None for modelled rights, otherwise the guessed subranges.
    captured_rights: Option<Box<[(u64, usize)]>>,
    /// Captured ranges, sorted and merged.
    captured: Vec<(u64, u64)>,
    /// Sorted by base, one per base.
    modules: Vec<SnapshotModule>,
    threads: Vec<SnapshotThread>,
    environment_blocks: ProcessEnvironmentBlocks,
    /// Sorted by base.
    regions: Option<Vec<SnapshotRegion>>,
    diagnostics: Diagnostics,
    plan: SearchPlan,
    worlds: ProcessWorlds,
    /// The folder producer's passport.
    passport: Option<Arc<FolderPassport>>,
    /// The folder producer's key inputs.
    key_inputs: Option<KeyInputs>,
    /// Each version's key once computed (`V1`, `V2`); a cancelled or
    /// failed computation caches nothing.
    keys: [OnceLock<SnapshotKey>; 3],
    /// Each member file's digest once read, shared by the versions.
    digests: key::DigestCache,
}

/// A module's file as the snapshot uses it, after identity and layout, and
/// the origin table built from it.
#[derive(Debug, Clone)]
struct ModuleFile {
    image: Option<Arc<PeImage>>,
    outcome: DiskImageOutcome,
    layout: Option<LayoutCheck>,
    table: Arc<OriginTable>,
    diagnostics: Diagnostics,
}

/// `ranges` sorted, with the overlapping and adjacent ones merged.
fn merged(mut ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    ranges.retain(|(start, end)| start < end);
    ranges.sort_unstable();
    let mut out: Vec<(u64, u64)> = Vec::new();
    for (start, end) in ranges {
        match out.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => out.push((start, end)),
        }
    }
    out
}

/// The file name of a recorded path.
fn file_name_of(path: &str) -> String {
    path.rsplit_once(['/', '\\'])
        .map_or(path, |(_, name)| name)
        .to_string()
}

impl ProcessSnapshot {
    /// The minidump producer. The loader must own its mapping (or borrow one
    /// that is `'static`), so the snapshot can outlive the borrow. `files` is
    /// the disk-image search every module uses.
    pub fn of_minidump(
        loader: &MinidumpLoader<'static>,
        files: &DiskImageOptions,
    ) -> Result<ProcessSnapshot, SnapshotRefusal> {
        // Use the very same view for bytes, spans and protection provenance.
        let view = loader.shareable_memory();
        let captured = merged(view.memory_ranges());
        let captured_rights = (!view.protections_are_synthetic())
            .then(|| Box::from(view.guessed_protection_regions()));
        let captured_memory: VmMemory = Arc::new(view);
        let architecture = loader.architecture();
        let width = match architecture {
            ProcessArchitecture::X86 => AddressWidth::Bits32,
            _ => AddressWidth::Bits64,
        };
        let mut diagnostics = Diagnostics::new();
        if loader.get_modules().len() > MAX_SNAPSHOT_MODULES {
            return Err(SnapshotRefusal::TooManyModules {
                count: loader.get_modules().len(),
                limit: MAX_SNAPSHOT_MODULES,
            });
        }
        let environment_blocks = loader.process_environment_blocks();
        let entry_points = loader_entry_points(
            &*captured_memory,
            &environment_blocks,
            architecture,
            &mut diagnostics,
        );
        let mut modules: Vec<SnapshotModule> = Vec::new();
        for record in loader.get_modules() {
            let identity = ModuleIdentity::of(record);
            let base = record.base_address();
            let entry_point = match &entry_points {
                // The whole list's absence is one note, made above.
                None => None,
                Some(points) => match points.get(&base) {
                    Some(Ok(point)) => Some(*point),
                    Some(Err(at)) => {
                        diagnostics.push(Refusal::note(
                            identity.file_name.clone(),
                            format!(
                                "the loader-list entry of {} (at {base:#x}) is captured and its EntryPoint word at {at:#x} is not captured: SnapshotModule::entry_point is None, never the header's AddressOfEntryPoint",
                                identity.file_name
                            ),
                            SNAPSHOT_FACT_UNSETTLED,
                        ));
                        None
                    }
                    None => {
                        diagnostics.push(Refusal::note(
                            identity.file_name.clone(),
                            format!(
                                "{} (at {base:#x}) has no entry in the captured loader list (PEB.Ldr's InLoadOrderModuleList), so its loader entry point is not known: SnapshotModule::entry_point is None, never the header's AddressOfEntryPoint",
                                identity.file_name
                            ),
                            SNAPSHOT_FACT_UNSETTLED,
                        ));
                        None
                    }
                },
            };
            modules.push(SnapshotModule {
                base,
                size: record.size(),
                name: identity.file_name.clone(),
                recorded_path: Some(record.code_file().to_string()),
                edits: Vec::new(),
                declared_identity: None,
                entry_point,
                world: header_world(&*captured_memory, base),
                identity: Some(identity),
                appendix: None,
                restores: Vec::new(),
                file: OnceLock::new(),
            });
        }
        modules.sort_by_key(|module| module.base);
        modules.dedup_by_key(|module| module.base);
        // What `from_parts` refuses, a dump is answered with and noted
        // (review A M2): a dump is evidence, not a request.
        for module in &modules {
            let end = u128::from(module.base) + u128::from(module.size);
            if end > width.limit() {
                diagnostics.push(Refusal::note(
                    module.name.clone(),
                    format!(
                        "{} at {:#x} ends at {end:#x}, past the {width:?} address width of the dump's architecture; its bytes outside the width are never answered",
                        module.name, module.base
                    ),
                    SNAPSHOT_FACT_UNSETTLED,
                ));
            }
        }
        for pair in modules.windows(2) {
            if pair[1].base < pair[0].end() {
                diagnostics.push(Refusal::note(
                    pair[1].name.clone(),
                    format!(
                        "{} at {:#x} starts inside {} at {:#x}: the modules overlap, and an address both hold is answered as the higher-based one's",
                        pair[1].name, pair[1].base, pair[0].name, pair[0].base
                    ),
                    SNAPSHOT_FACT_UNSETTLED,
                ));
            }
        }

        let mut threads = Vec::new();
        if let Ok(list) = loader.get_dump().get_stream::<MinidumpThreadList>() {
            if list.threads.len() > MAX_SNAPSHOT_THREADS {
                return Err(SnapshotRefusal::TooManyThreads {
                    count: list.threads.len(),
                    limit: MAX_SNAPSHOT_THREADS,
                });
            }
            let starts: std::collections::HashMap<u32, u64> = loader
                .thread_info()
                .iter()
                .map(|info| (info.thread_id, info.start_address))
                .collect();
            let mut seen = std::collections::HashSet::new();
            for thread in &list.threads {
                let id = thread.raw.thread_id;
                if !seen.insert(id) {
                    diagnostics.push(Refusal::note(
                        format!("thread {id}"),
                        format!(
                            "thread {id} is listed twice in the dump's thread list; both entries are kept, and a lookup by id finds the first"
                        ),
                        SNAPSHOT_FACT_UNSETTLED,
                    ));
                }
                let stack_start = thread.raw.stack.start_of_memory_range;
                let stack_len = u64::from(thread.raw.stack.memory.data_size);
                threads.push(SnapshotThread {
                    id,
                    teb: (thread.raw.teb != 0).then_some(thread.raw.teb),
                    teb64: None,
                    stack: (stack_len != 0)
                        .then(|| (stack_start, stack_start.saturating_add(stack_len))),
                    start_address: starts.get(&id).copied(),
                    context: loader.get_thread_context(id).ok(),
                    context_groups: None,
                });
            }
        }
        let regions = memory_map_of(loader, &mut diagnostics);
        Ok(ProcessSnapshot {
            inner: Arc::new(Inner {
                producer: SnapshotProducer::Minidump,
                captured_rights,
                architecture,
                width,
                captured_memory,
                captured,
                modules,
                threads,
                environment_blocks,
                regions,
                diagnostics,
                plan: SearchPlan::of(files)
                    .redirecting_wow64(architecture == ProcessArchitecture::X86),
                // Which view of a WoW64 process the writer took (task
                // ARCH-AUDIT-2a2, O6): a new answer only; the width, the
                // architecture and the search rule above are 2a1's.
                worlds: match loader.wow64_view() {
                    Wow64View::Emulated32 => ProcessWorlds::Wow64GuestOnly,
                    Wow64View::NativeOfWow64 => ProcessWorlds::Wow64Both,
                    _ => ProcessWorlds::Native,
                },
                passport: None,
                key_inputs: None,
                keys: [OnceLock::new(), OnceLock::new(), OnceLock::new()],
                digests: Default::default(),
            }),
        })
    }

    /// Any other producer: pieces now, the dumper folder in task 2a2.
    /// Validates the parts as a whole: the counts against their ceilings,
    /// modules not overlapping each other and inside the address width,
    /// threads unique by id with their stacks inside the width.
    pub fn from_parts(parts: SnapshotParts) -> Result<ProcessSnapshot, SnapshotRefusal> {
        let SnapshotParts {
            architecture,
            width,
            memory,
            mut modules,
            threads,
            declared_peb,
            regions,
            files,
            mut diagnostics,
            producer,
            worlds,
            passport,
            key_inputs,
        } = parts;
        if modules.len() > MAX_SNAPSHOT_MODULES {
            return Err(SnapshotRefusal::TooManyModules {
                count: modules.len(),
                limit: MAX_SNAPSHOT_MODULES,
            });
        }
        if threads.len() > MAX_SNAPSHOT_THREADS {
            return Err(SnapshotRefusal::TooManyThreads {
                count: threads.len(),
                limit: MAX_SNAPSHOT_THREADS,
            });
        }
        match worlds {
            // Task 2a1's check, exactly, for parts that do not say their
            // worlds (and for `Native`).
            None | Some(ProcessWorlds::Native) => {
                let holds = match architecture {
                    ProcessArchitecture::X86 => width == AddressWidth::Bits32,
                    _ => width == AddressWidth::Bits64,
                };
                if !holds {
                    return Err(SnapshotRefusal::ArchitectureAndWidthDisagree {
                        architecture,
                        width,
                    });
                }
            }
            Some(worlds) => {
                let holds = match worlds {
                    ProcessWorlds::Wow64GuestOnly => {
                        architecture == ProcessArchitecture::X86 && width == AddressWidth::Bits32
                    }
                    ProcessWorlds::Wow64Both => {
                        matches!(
                            architecture,
                            ProcessArchitecture::X86 | ProcessArchitecture::X64
                        ) && width == AddressWidth::Bits64
                    }
                    _ => false,
                };
                if !holds {
                    return Err(SnapshotRefusal::WorldsDisagree {
                        worlds,
                        architecture,
                        width,
                    });
                }
            }
        }
        for module in &mut modules {
            if module.size == 0 {
                return Err(SnapshotRefusal::ModuleEmpty { base: module.base });
            }
            if module.size > u64::from(u32::MAX) {
                return Err(SnapshotRefusal::ModuleTooLarge {
                    base: module.base,
                    size: module.size,
                });
            }
            let end = u128::from(module.base) + u128::from(module.size);
            if end > width.limit() {
                return Err(SnapshotRefusal::ModuleBeyondAddressWidth {
                    base: module.base,
                    end,
                    width,
                });
            }
            // Sorted in place: `differences` finds a byte's edit by a binary
            // search (review 2a1 fix 1 m8).
            module.edits.sort_by_key(|edit| edit.rva);
            let edits = &module.edits;
            for edit in edits {
                if edit.len == 0 || u64::from(edit.rva) + u64::from(edit.len) > module.size {
                    return Err(SnapshotRefusal::EditOutsideModule {
                        base: module.base,
                        rva: edit.rva,
                        len: edit.len,
                    });
                }
            }
            for pair in edits.windows(2) {
                if u64::from(pair[1].rva) < u64::from(pair[0].rva) + u64::from(pair[0].len) {
                    return Err(SnapshotRefusal::EditsOverlap {
                        base: module.base,
                        first: pair[0].rva,
                        second: pair[1].rva,
                    });
                }
            }
            // A restore lies inside an edit of its own kind, and no two
            // share a byte (task ARCH-AUDIT-2a2).
            module.restores.sort_by_key(|(rva, _, _)| *rva);
            let outside = |rva: u32, len: usize| SnapshotRefusal::RestoreOutsideEdit {
                base: module.base,
                rva,
                len: u32::try_from(len).unwrap_or(u32::MAX),
            };
            // Both lists are sorted, and edits are disjoint. Drop only edits
            // ending before or at this restore: a later restore may still use
            // the same edit. Containment is linear after sorting.
            let mut candidates = edits.as_slice();
            for (rva, bytes, kind) in &module.restores {
                while let Some((edit, later)) = candidates.split_first() {
                    if u64::from(edit.rva) + u64::from(edit.len) > u64::from(*rva) {
                        break;
                    }
                    candidates = later;
                }
                let len = bytes.bytes.len();
                let end = u64::from(*rva) + len as u64;
                let inside = len != 0
                    && candidates.first().is_some_and(|edit| {
                        edit.kind == *kind
                            && edit.rva <= *rva
                            && end <= u64::from(edit.rva) + u64::from(edit.len)
                    });
                if !inside {
                    return Err(outside(*rva, len));
                }
            }
            for pair in module.restores.windows(2) {
                if u64::from(pair[1].0) < u64::from(pair[0].0) + pair[0].1.bytes.len() as u64 {
                    return Err(outside(pair[1].0, pair[1].1.bytes.len()));
                }
            }
        }
        modules.sort_by_key(|module| module.base);
        for pair in modules.windows(2) {
            if pair[1].base < pair[0].base + pair[0].size {
                return Err(SnapshotRefusal::ModulesOverlap {
                    first: pair[0].base,
                    second: pair[1].base,
                });
            }
        }
        let mut ids: Vec<u32> = threads.iter().map(|t| t.id).collect();
        ids.sort_unstable();
        if let Some(pair) = ids.windows(2).find(|pair| pair[0] == pair[1]) {
            return Err(SnapshotRefusal::DuplicateThread { id: pair[0] });
        }
        for thread in &threads {
            if let Some((low, high)) = thread.stack {
                if low >= high {
                    return Err(SnapshotRefusal::StackEmpty {
                        thread: thread.id,
                        low,
                        high,
                    });
                }
                if u128::from(high) > width.limit() {
                    return Err(SnapshotRefusal::StackBeyondAddressWidth {
                        thread: thread.id,
                        end: u128::from(high),
                        width,
                    });
                }
            }
        }
        for (peb, world) in [
            (declared_peb.0, AddressWidth::Bits32),
            (declared_peb.1, AddressWidth::Bits64),
        ] {
            if let Some(peb) = peb
                && (peb == 0 || u128::from(peb) >= world.limit())
            {
                return Err(SnapshotRefusal::DeclaredPebBeyondAddressWidth { peb, width: world });
            }
        }
        let regions = match regions {
            Some(mut rows) => {
                rows.retain(|row| row.size != 0);
                rows.sort_by_key(|row| row.base);
                if let Some(pair) = rows.windows(2).find(|pair| pair[1].base < pair[0].end()) {
                    return Err(SnapshotRefusal::RegionsOverlap {
                        first: pair[0].base,
                        second: pair[1].base,
                    });
                }
                Some(rows)
            }
            None => None,
        };
        let memory = match memory {
            Some(memory) => memory,
            None => PieceMemory::map(Vec::new(), width).map_err(SnapshotRefusal::Pieces)?,
        };
        // The pieces were mapped to a width of their own: held to the
        // snapshot's here (review A M3).
        if let Some((index, piece)) = memory
            .pieces()
            .iter()
            .enumerate()
            .find(|(_, piece)| u128::from(piece.base) + u128::from(piece.len) > width.limit())
        {
            return Err(SnapshotRefusal::Pieces(PieceRefusal::BeyondAddressWidth {
                piece: index,
                end: u128::from(piece.base) + u128::from(piece.len),
                width,
            }));
        }
        let captured = merged(
            memory
                .pieces()
                .iter()
                .map(|p| (p.base, p.base + p.len))
                .collect(),
        );
        let captured_memory: VmMemory = Arc::new(memory);

        let listed: Vec<(u32, u64)> = threads
            .iter()
            .filter_map(|thread| Some((thread.id, thread.teb?)))
            .collect();
        let environment_blocks = environment_blocks_of(
            &*captured_memory,
            architecture,
            &listed,
            declared_peb,
            &mut diagnostics,
        );

        let mut snapshot_modules = Vec::new();
        for module in modules {
            note_uncaptured_edits(&module, &captured, &mut diagnostics);
            let identity = identity_of_part(&module, &*captured_memory, &mut diagnostics);
            snapshot_modules.push(SnapshotModule {
                base: module.base,
                size: module.size,
                name: module.name,
                recorded_path: module.recorded_path,
                edits: module.edits,
                declared_identity: module.identity,
                entry_point: module.entry_point,
                world: module
                    .world
                    .or_else(|| header_world(&*captured_memory, module.base)),
                identity,
                appendix: module
                    .appendix
                    .map(|(rva, piece)| (rva, Arc::clone(&piece.bytes))),
                restores: module
                    .restores
                    .into_iter()
                    .map(|(rva, piece, kind)| Restore {
                        rva,
                        bytes: piece.bytes,
                        kind,
                    })
                    .collect(),
                file: OnceLock::new(),
            });
        }
        let threads = threads
            .into_iter()
            .map(|thread| SnapshotThread {
                id: thread.id,
                teb: thread.teb,
                teb64: thread.teb64,
                stack: thread.stack,
                start_address: thread.start_address,
                context: thread.context,
                context_groups: thread.context_groups,
            })
            .collect();
        Ok(ProcessSnapshot {
            inner: Arc::new(Inner {
                captured_rights: (producer == SnapshotProducer::Pieces).then(Box::default),
                producer,
                architecture,
                width,
                captured_memory,
                captured,
                modules: snapshot_modules,
                threads,
                environment_blocks,
                regions,
                diagnostics,
                plan: SearchPlan::of(&files)
                    .redirecting_wow64(architecture == ProcessArchitecture::X86),
                worlds: worlds.unwrap_or(ProcessWorlds::Native),
                passport,
                key_inputs,
                keys: [OnceLock::new(), OnceLock::new(), OnceLock::new()],
                digests: Default::default(),
            }),
        })
    }

    /// Which producer made it.
    pub fn producer(&self) -> SnapshotProducer {
        self.inner.producer
    }

    /// The process's architecture.
    pub fn architecture(&self) -> ProcessArchitecture {
        self.inner.architecture
    }

    /// The address width the snapshot's addresses are held to: `Bits32` for
    /// a native x86 process or a WoW64 guest-only view, `Bits64` for a
    /// 64-bit process and for a WoW64 snapshot that holds both worlds
    /// (`worlds() == Wow64Both`, task ARCH-AUDIT-2a2: "x86 means `Bits32`"
    /// holds unless the snapshot holds both worlds; read `module.world`
    /// there, a folder's `ntdll` of the 64-bit world is a 64-bit PE in an
    /// `X86` snapshot). No snapshot of the minidump producer changed its
    /// answer.
    pub fn address_width(&self) -> AddressWidth {
        self.inner.width
    }

    /// Which worlds the process has and the snapshot holds (task
    /// ARCH-AUDIT-2a2, O6).
    pub fn worlds(&self) -> ProcessWorlds {
        self.inner.worlds
    }

    /// The snapshot's key (V3 for Memory64 folders, otherwise V2): `None`
    /// for the minidump and pieces producers, whose identity is their
    /// file's hash or has no file-level key.
    pub fn key(&self, options: &ReadOptions) -> Result<Option<SnapshotKey>, KeyRefusal> {
        let version = if self
            .inner
            .key_inputs
            .as_ref()
            .is_some_and(|inputs| !inputs.layout.is_empty())
        {
            SnapshotKeyVersion::V3
        } else {
            SnapshotKeyVersion::V2
        };
        self.key_with(version, options)
    }

    /// The snapshot's key of `version` (task ARCH-AUDIT-2a2, VectRE's A4):
    /// one read of every member file, computed once and kept; a cancelled
    /// or failed computation keeps nothing. `None` for a snapshot that is
    /// not a dumper folder's.
    pub fn key_with(
        &self,
        version: SnapshotKeyVersion,
        options: &ReadOptions,
    ) -> Result<Option<SnapshotKey>, KeyRefusal> {
        let Some(inputs) = &self.inner.key_inputs else {
            return Ok(None);
        };
        let slot = match version {
            SnapshotKeyVersion::V1 => &self.inner.keys[0],
            SnapshotKeyVersion::V2 => &self.inner.keys[1],
            SnapshotKeyVersion::V3 => &self.inner.keys[2],
        };
        if let Some(key) = slot.get() {
            return Ok(Some(key.clone()));
        }
        let checkpoint = options.checkpoint();
        let legacy;
        let files = match version {
            SnapshotKeyVersion::V1 => {
                // The replay's only refusals are VectRE's own RGN codes: a
                // folder its plan would not open, not a file that cannot be
                // read.
                legacy = (inputs.v1)().map_err(|rgn| KeyRefusal::NoLegacyKey { rgn })?;
                &legacy.files
            }
            _ => &inputs.v2,
        };
        let key = match key::compute(
            version,
            files,
            &inputs.layout,
            &self.inner.digests,
            &checkpoint,
        ) {
            Ok(key) => key,
            Err(refusal) => {
                // A cancelled or failed key keeps nothing, not even the
                // digests of the files it had read.
                self.inner
                    .digests
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clear();
                return Err(refusal);
            }
        };
        let _ = slot.set(key);
        Ok(slot.get().cloned())
    }

    /// What the dumper said of the capture, for a folder snapshot.
    pub fn folder_passport(&self) -> Option<&FolderPassport> {
        self.inner.passport.as_deref()
    }

    /// VectRE's plan of this folder at 182338d7, replayed: its entries in
    /// VectRE's recorded `P` format and its `RGN` counts. **A test hook** for
    /// the dump folder's parity oracle, `#[doc(hidden)]`, not in
    /// `rdex::facts` and not a supported item.
    #[doc(hidden)]
    #[allow(clippy::type_complexity)]
    pub fn legacy_plan_for_oracle(
        &self,
    ) -> Option<
        Result<
            (
                Vec<String>,
                Vec<(String, u64)>,
                Vec<(u64, u64, std::path::PathBuf, u64)>,
            ),
            String,
        >,
    > {
        let inputs = self.inner.key_inputs.as_ref()?;
        Some((inputs.v1)().map(|plan| (plan.p_lines, plan.rgn.into_iter().collect(), plan.pieces)))
    }

    /// The `V2` key's member files, `(base, size, path)`, as the key sorts
    /// them. **A test hook** for the parity oracle, `#[doc(hidden)]`.
    #[doc(hidden)]
    pub fn key_members_for_oracle(&self) -> Option<Vec<(u64, u64, std::path::PathBuf)>> {
        let inputs = self.inner.key_inputs.as_ref()?;
        let mut out: Vec<_> = inputs
            .v2
            .iter()
            .map(|f| (f.base, f.size, f.path.clone()))
            .collect();
        out.sort();
        Some(out)
    }

    /// The modules of one world (`SnapshotModule::world == Some(world)`),
    /// sorted by base.
    pub fn modules_in(&self, world: TebWidth) -> impl Iterator<Item = &SnapshotModule> {
        self.inner
            .modules
            .iter()
            .filter(move |module| module.world == Some(world))
    }

    /// [`memory`](Self::memory) as the world can address it (task
    /// ARCH-AUDIT-2a2, O6). For a two-world snapshot (`Wow64Both`), `Bits32`
    /// answers every address at or past 2^32 as unmapped, and its
    /// `stretch_at` is `Absent` to `u64::MAX` there: exactly the old 32-bit
    /// view, the PEB64 and TEB64 bytes below 4 GiB included, which are real
    /// memory there; `Bits64` is `memory(accept)` itself. For a one-world
    /// snapshot, the world of its width is `memory(accept)` and the other
    /// refuses everything.
    pub fn memory_in(&self, world: TebWidth, accept: OriginSet) -> SnapshotMemory {
        let held = match self.inner.width {
            AddressWidth::Bits32 => TebWidth::Bits32,
            _ => TebWidth::Bits64,
        };
        let below = match (self.inner.worlds, world) {
            (ProcessWorlds::Wow64Both, TebWidth::Bits32) => 1 << 32,
            (ProcessWorlds::Wow64Both, TebWidth::Bits64) => u64::MAX,
            _ if world == held => u64::MAX,
            _ => 0,
        };
        SnapshotMemory {
            snapshot: self.clone(),
            accept,
            below,
        }
    }

    /// Memory that answers a byte only when its origin is in `accept`,
    /// refuses every other byte as unmapped, and says the same through
    /// `stretch_at` without reading.
    pub fn memory(&self, accept: OriginSet) -> SnapshotMemory {
        SnapshotMemory {
            snapshot: self.clone(),
            accept,
            below: u64::MAX,
        }
    }

    /// [`memory`](Self::memory) as the executor's [`VmMemory`].
    pub fn vm_memory(&self, accept: OriginSet) -> VmMemory {
        Arc::new(self.memory(accept))
    }

    /// What lies at `addr` and how far it runs, by range tables alone,
    /// **reading no byte of the snapshot's memory** but one: it may make the
    /// module's one disk-image search, as the first read inside that module
    /// would, and that search reads the module's captured header page once
    /// (its section table, for the layout check) when the producer captured
    /// it (review 2a1 A M1). Every later answer for the module reads nothing.
    ///
    /// A captured byte is `Captured` only while its backing holds it: a
    /// piece a read of which has failed (a file on a share changed under
    /// it) is answered as not captured from then on, as its reads are (fix
    /// round 2, review m4). Before any read of it fails it is `Captured`:
    /// the failure is found by reading, which this answer does not do.
    pub fn origin_at(&self, addr: u64) -> OriginSpan {
        self.resolve(addr, Search::Yes).span
    }

    /// [`origin_at`](Self::origin_at) without searching: for an uncaptured
    /// byte inside a module whose search has not run yet,
    /// `Origin::FileNotSearchedYet`.
    pub fn origin_at_if_searched(&self, addr: u64) -> OriginSpan {
        self.resolve(addr, Search::No).span
    }

    /// Make every module's disk-image search now, under a cancel probe.
    pub fn resolve_files(&self, options: &ReadOptions) -> Result<(), Cancelled> {
        let checkpoint = options.checkpoint();
        for index in 0..self.inner.modules.len() {
            self.file_of(index, &checkpoint)?;
        }
        Ok(())
    }

    /// Modules as the producer listed them, sorted by base, one per base.
    pub fn modules(&self) -> &[SnapshotModule] {
        &self.inner.modules
    }

    /// The module whose base is `base`.
    pub fn module_at(&self, base: u64) -> Option<&SnapshotModule> {
        let index = self
            .inner
            .modules
            .binary_search_by_key(&base, |module| module.base)
            .ok()?;
        Some(&self.inner.modules[index])
    }

    /// The module's file after identity and layout, searching if needed;
    /// `Ok(None)` with the reason in
    /// [`SnapshotModule::file_outcome_if_searched`]. A file found whose
    /// loader-written ranges cannot be derived is returned and **stands in
    /// for nothing**: the view serves none of its bytes (`Origin::NoFile`),
    /// `differences` leaves its captured changes undecided, and
    /// [`module_diagnostics`](Self::module_diagnostics) holds the `PE0278`
    /// saying why.
    pub fn module_file(
        &self,
        base: u64,
        options: &ReadOptions,
    ) -> Result<Option<&PeImage>, Cancelled> {
        let Ok(index) = self
            .inner
            .modules
            .binary_search_by_key(&base, |module| module.base)
        else {
            return Ok(None);
        };
        let file = self.file_of(index, &options.checkpoint())?;
        Ok(file.image.as_deref())
    }

    /// The snapshot's threads.
    pub fn threads(&self) -> &[SnapshotThread] {
        &self.inner.threads
    }

    /// The PEB of each world, proven by a captured TEB's self-pointer; a
    /// producer's declaration stands only where no captured TEB proves either
    /// way ([`TebProof::DeclaredByProducer`]).
    pub fn environment_blocks(&self) -> &ProcessEnvironmentBlocks {
        &self.inner.environment_blocks
    }

    /// The memory map, when the producer has one.
    pub fn regions(&self) -> Option<&[SnapshotRegion]> {
        self.inner.regions.as_deref()
    }

    /// The captured ranges, sorted and merged: `(start, end)`.
    pub fn captured_ranges(&self) -> &[(u64, u64)] {
        &self.inner.captured
    }

    /// What the producer found and refused on the way, by code. A module's
    /// own findings (its search, its layout) are in
    /// [`module_diagnostics`](Self::module_diagnostics).
    pub fn diagnostics(&self) -> &Diagnostics {
        &self.inner.diagnostics
    }

    /// The findings of the module at `base`'s search and layout check, once
    /// searched.
    pub fn module_diagnostics(&self, base: u64) -> Option<&Diagnostics> {
        self.module_at(base)?
            .file
            .get()
            .map(|file| &file.diagnostics)
    }
}

impl MinidumpLoader<'static> {
    /// [`ProcessSnapshot::of_minidump`] of this loader.
    pub fn snapshot(&self, files: &DiskImageOptions) -> Result<ProcessSnapshot, SnapshotRefusal> {
        ProcessSnapshot::of_minidump(self, files)
    }
}

// ===========================================================================
// Producer helpers
// ===========================================================================

/// The loader-observed entry point of every module the captured PEB's
/// `InLoadOrder` list holds, by `DllBase`: `Ok(EntryPoint)`, or `Err(at)`
/// when the entry's `EntryPoint` word at `at` is not captured (the caller
/// names that module by `PE0278`, as it names a module the list does not
/// hold); `None` with one `PE0278` when the list itself is not captured.
///
/// The list is walked to `MAX_LDR_ENTRIES` (4,096) entries, far below
/// `MAX_SNAPSHOT_MODULES` (2^17): a dump listing more modules than the walk
/// reaches gets the whole-list note (the walk refuses past its ceiling), and
/// every module's entry point is `None` — the two ceilings bound different
/// things (a walk over pointers the dump holds, and a list the producer
/// hands over), and the first is the one a hostile list can make expensive.
fn loader_entry_points(
    memory: &dyn MemoryTrait,
    blocks: &ProcessEnvironmentBlocks,
    architecture: ProcessArchitecture,
    diagnostics: &mut Diagnostics,
) -> Option<std::collections::HashMap<u64, Result<u64, u64>>> {
    let (peb, entry_offset, wide) = match architecture {
        ProcessArchitecture::X86 => (blocks.peb32(), 0x1C, false),
        ProcessArchitecture::X64 => (blocks.peb64(), 0x38, true),
        _ => (None, 0, true),
    };
    let unsettled = |why: String| {
        Refusal::note(
            "loader entry points",
            format!(
                "the loader's entry point of each module (LDR_DATA_TABLE_ENTRY.EntryPoint) is not known: {why}; SnapshotModule::entry_point is None, never the header's AddressOfEntryPoint"
            ),
            SNAPSHOT_FACT_UNSETTLED,
        )
    };
    let Some(peb) = peb else {
        diagnostics.push(unsettled("no captured TEB proves the PEB".into()));
        return None;
    };
    let ldr = match crate::peb::ldr_pointer(memory, peb, architecture) {
        Ok(ldr) => ldr,
        Err(error) => {
            diagnostics.push(unsettled(format!("{error:#}")));
            return None;
        }
    };
    let entries = match crate::peb::walk_ldr_list(
        memory,
        ldr,
        architecture,
        crate::peb::LdrList::InLoadOrder,
    ) {
        Ok(entries) => entries,
        Err(error) => {
            diagnostics.push(unsettled(format!("{error:#}")));
            return None;
        }
    };
    let mut points = std::collections::HashMap::new();
    for entry in entries {
        let at = entry.entry.saturating_add(entry_offset);
        let point = if wide {
            memory.read_u64(at).ok()
        } else {
            memory.read_u32(at).ok().map(u64::from)
        };
        // The first entry of a base wins, as the module list's does.
        points.entry(entry.base).or_insert(point.ok_or(at));
    }
    Some(points)
}

/// A `PE0278` for each of `module`'s edits whose bytes are not all
/// captured: an uncaptured edit byte is the file's origin (or `NoFile`),
/// never the producer's, because the producer's bytes are not there (review
/// 2a1 A I1).
fn note_uncaptured_edits(
    module: &ModulePart,
    captured: &[(u64, u64)],
    diagnostics: &mut Diagnostics,
) {
    for edit in &module.edits {
        let from = module.base + u64::from(edit.rva);
        let to = from + u64::from(edit.len);
        // `captured` is sorted and disjoint: only the ranges from the first
        // that ends past `from` to the last that starts before `to` (review
        // 2a1 fix 1 m8: not every range per edit).
        let first = captured.partition_point(|&(_, end)| end <= from);
        let held: u64 = captured[first..]
            .iter()
            .take_while(|&&(start, _)| start < to)
            .map(|&(start, end)| end.min(to).saturating_sub(start.max(from)))
            .sum();
        let missing = u64::from(edit.len) - held;
        if missing != 0 {
            diagnostics.push(Refusal::note(
                module.name.clone(),
                format!(
                    "the producer declares a {:?} edit of {:#x} bytes at RVA {:#x} of {}, and {missing:#x} of its bytes are not captured: those bytes are the file's origin (or NoFile without a file), never the producer's",
                    edit.kind, edit.len, edit.rva, module.name
                ),
                SNAPSHOT_FACT_UNSETTLED,
            ));
        }
    }
}

/// The memory map of a dump, when it carries one.
fn memory_map_of(
    loader: &MinidumpLoader<'_>,
    diagnostics: &mut Diagnostics,
) -> Option<Vec<SnapshotRegion>> {
    let list = loader
        .get_dump()
        .get_stream::<MinidumpMemoryInfoList>()
        .ok()?;
    let mut rows = Vec::new();
    for info in list.iter() {
        if rows.len() == MAX_MEMORY_INFO_ROWS {
            diagnostics.push(Refusal::degraded(
                "memory map",
                format!(
                    "the dump's memory-info list has more than MAX_MEMORY_INFO_ROWS ({MAX_MEMORY_INFO_ROWS}) rows; the rest are left out, and their addresses read as Unknown"
                ),
                SNAPSHOT_FACT_UNSETTLED,
            ));
            break;
        }
        let raw = &info.raw;
        let state = match raw.state {
            0x1000 => RegionState::Committed,
            0x2000 => RegionState::Reserved,
            0x1_0000 => RegionState::Free,
            _ => continue,
        };
        let kind = match raw._type {
            0x100_0000 => Some(RegionKind::Image),
            0x4_0000 => Some(RegionKind::Mapped),
            0x2_0000 => Some(RegionKind::Private),
            _ => None,
        };
        let mut row = SnapshotRegion::new(raw.base_address, raw.region_size, state);
        row.kind = kind;
        if state != RegionState::Free {
            row.protect = Some(raw.protection);
            row.allocation_base = Some(raw.allocation_base);
        }
        if row.size != 0 {
            rows.push(row);
        }
    }
    rows.sort_by_key(|row| row.base);
    Some(rows)
}

/// The environment blocks of a pieces snapshot: proven by the listed TEBs
/// over the captured bytes; a declaration stands only where nothing proves.
fn environment_blocks_of(
    memory: &dyn MemoryTrait,
    architecture: ProcessArchitecture,
    listed: &[(u32, u64)],
    declared: (Option<u64>, Option<u64>),
    diagnostics: &mut Diagnostics,
) -> ProcessEnvironmentBlocks {
    let mut blocks = if TebWidth::of(architecture).is_none() {
        ProcessEnvironmentBlocks {
            bits32: Err(TebRefusal::UnsupportedArchitecture),
            bits64: Err(TebRefusal::UnsupportedArchitecture),
        }
    } else if listed.is_empty() {
        ProcessEnvironmentBlocks {
            bits32: Err(TebRefusal::NoThreads),
            bits64: Err(TebRefusal::NoThreads),
        }
    } else {
        teb_worlds::environment_blocks(&MemoryWords(memory), listed)
    };
    for (width, declared) in [
        (TebWidth::Bits32, declared.0),
        (TebWidth::Bits64, declared.1),
    ] {
        let Some(declared) = declared else {
            continue;
        };
        let world = match width {
            TebWidth::Bits32 => &mut blocks.bits32,
            TebWidth::Bits64 => &mut blocks.bits64,
        };
        match world {
            Ok(proven) if proven.address != declared => diagnostics.push(Refusal::degraded(
                "environment blocks",
                format!(
                    "the producer declares the {}-bit PEB at {declared:#x}, and the captured TEB of thread {} proves it at {:#x}: the proof wins",
                    width.bits(),
                    proven.teb.thread_id,
                    proven.address
                ),
                SNAPSHOT_FACT_UNSETTLED,
            )),
            Ok(_) => {}
            // Nothing proves either way: the declaration stands, and names
            // no TEB (review A I3: the first listed thread's TEB proved
            // nothing, so naming it would invent a fact). `thread_id` and
            // `address` are 0 for this tier, as `TebProof::DeclaredByProducer`
            // documents.
            Err(
                refusal @ (TebRefusal::NoThreads
                | TebRefusal::NotCaptured { .. }
                | TebRefusal::PebNotCaptured { .. }
                | TebRefusal::SiblingNotProven { .. }
                | TebRefusal::Ambiguous { .. }),
            ) => {
                // Review 2a1 fix 1 N2: the sentinel is said where it is
                // used, not only in the docs.
                diagnostics.push(Refusal::note(
                    "environment blocks",
                    format!(
                        "the producer declares the {}-bit PEB at {declared:#x} and no captured TEB proves or refuses it ({refusal}): the declaration is used, and its `teb` names no TEB (thread id 0, address 0, TebProof::DeclaredByProducer)",
                        width.bits(),
                    ),
                    SNAPSHOT_FACT_UNSETTLED,
                ));
                *world = Ok(ProvenPeb {
                    address: declared,
                    teb: ProvenTeb {
                        thread_id: 0,
                        width,
                        address: 0,
                        proof: TebProof::DeclaredByProducer,
                    },
                });
            }
            // A proof (no such world, a zero PEB, a listed TEB that is not
            // one, listed widths that disagree, an architecture with no TEB):
            // the refusal stands, and the declaration is a finding.
            Err(refusal) => diagnostics.push(Refusal::degraded(
                "environment blocks",
                format!(
                    "the producer declares the {}-bit PEB at {declared:#x}, and the capture proves otherwise ({refusal}): the proof wins and the declaration is not used",
                    width.bits()
                ),
                SNAPSHOT_FACT_UNSETTLED,
            )),
        }
    }
    blocks
}

/// What a pieces module's file search is held to: the producer's declared
/// identity, or the captured header's, minus the producer's edits.
fn identity_of_part(
    module: &ModulePart,
    captured: &dyn MemoryTrait,
    diagnostics: &mut Diagnostics,
) -> Option<ModuleIdentity> {
    let path = module
        .recorded_path
        .clone()
        .unwrap_or_else(|| module.name.clone());
    let file_name = file_name_of(&path);
    let size_edit = module
        .edits
        .iter()
        .any(|edit| edit.kind == ProducerEditKind::SizeOfImage);
    let size = u32::try_from(module.size).unwrap_or(u32::MAX);
    if let Some(declared) = &module.identity {
        return Some(ModuleIdentity {
            path,
            file_name,
            base: module.base,
            size_of_image: declared.size_of_image.unwrap_or(size),
            time_date_stamp: declared.time_date_stamp,
            pdb: declared.rsds,
            size_edited: (size_edit && declared.size_of_image.is_none())
                .then_some(ProducerEditKind::SizeOfImage),
        });
    }
    // The captured header's identity.
    let headers = match MappedModule::new(captured, module.base) {
        Ok(headers) => headers,
        Err(error) => {
            diagnostics.push(Refusal::note(
                module.name.clone(),
                format!(
                    "the module at {:#x} has no identity to check a file against: the producer declared none and its headers are not captured ({error:#}); no file stands in for it",
                    module.base
                ),
                SNAPSHOT_FACT_UNSETTLED,
            ));
            return None;
        }
    };
    let Some(time_date_stamp) = header_time_date_stamp(captured, module.base) else {
        diagnostics.push(Refusal::note(
            module.name.clone(),
            format!(
                "the module at {:#x} has no identity to check a file against: its headers are captured and their FileHeader.TimeDateStamp cannot be read; no file stands in for it",
                module.base
            ),
            SNAPSHOT_FACT_UNSETTLED,
        ));
        return None;
    };
    let pdb = read_pe_debug_directory_from_memory(captured, module.base)
        .ok()
        .and_then(|entries| {
            entries.into_iter().find_map(|entry| match entry.payload {
                DebugPayload::CodeView(info) => Some((info.guid, info.age)),
                _ => None,
            })
        });
    Some(ModuleIdentity {
        path,
        file_name,
        base: module.base,
        size_of_image: if size_edit {
            size
        } else {
            ModuleSource::size_of_image(&headers)
        },
        time_date_stamp,
        pdb,
        size_edited: size_edit.then_some(ProducerEditKind::SizeOfImage),
    })
}

/// The world of the module whose headers are at `base` in `memory`, by its
/// `FileHeader.Machine` (task ARCH-AUDIT-2a2): i386 is `Bits32`, AMD64
/// `Bits64`; any other machine, or headers not captured, `None`.
pub(crate) fn header_world(memory: &dyn MemoryTrait, base: u64) -> Option<TebWidth> {
    let e_lfanew = memory.read_u32(base.checked_add(0x3c)?).ok()?;
    let nt = base.checked_add(u64::from(e_lfanew))?;
    if memory.read_u32(nt).ok()? != 0x0000_4550 {
        return None;
    }
    match memory.read_u16(nt.checked_add(4)?).ok()? {
        0x014c => Some(TebWidth::Bits32),
        0x8664 => Some(TebWidth::Bits64),
        _ => None,
    }
}

/// `IMAGE_FILE_HEADER.TimeDateStamp` of the module whose headers are at
/// `base` in `memory`.
fn header_time_date_stamp(memory: &dyn MemoryTrait, base: u64) -> Option<u32> {
    let e_lfanew = memory.read_u32(base.checked_add(0x3c)?).ok()?;
    memory
        .read_u32(base.checked_add(u64::from(e_lfanew))?.checked_add(8)?)
        .ok()
}

// ===========================================================================
// The module's file: search, layout, table
// ===========================================================================

/// Whether a resolution may make a module's search.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Search {
    Yes,
    No,
}

impl ProcessSnapshot {
    /// The file of module `index`, searched and checked on first need.
    fn file_of(&self, index: usize, checkpoint: &Checkpoint<'_>) -> Result<&ModuleFile, Cancelled> {
        let module = &self.inner.modules[index];
        if let Some(file) = module.file.get() {
            return Ok(file);
        }
        let file = self.build_file(module, checkpoint)?;
        // Another thread may have answered first: its answer is kept.
        let _ = module.file.set(file);
        Ok(module.file.get().expect("set above or by another thread"))
    }

    fn build_file(
        &self,
        module: &SnapshotModule,
        checkpoint: &Checkpoint<'_>,
    ) -> Result<ModuleFile, Cancelled> {
        let size = u32::try_from(module.size).unwrap_or(u32::MAX);
        let mut diagnostics = Diagnostics::new();
        let no_file = |outcome: DiskImageOutcome,
                       layout: Option<LayoutCheck>,
                       diagnostics: Diagnostics| ModuleFile {
            image: None,
            outcome,
            layout,
            table: Arc::new(OriginTable::without_file(size, Origin::NoFile)),
            diagnostics,
        };
        let Some(identity) = &module.identity else {
            return Ok(no_file(DiskImageOutcome::NoIdentity, None, diagnostics));
        };
        // A two-world snapshot of the pieces producers searches each module
        // where its own world's loader found it (task ARCH-AUDIT-2a2, O6):
        // a 32-bit module's `System32` path under `SysWOW64` first, a 64-bit
        // module's as recorded. Every other snapshot, the minidump's
        // `NativeOfWow64` included, keeps the snapshot-wide rule of task 2a1.
        let per_world;
        let plan = if self.inner.worlds == ProcessWorlds::Wow64Both
            && self.inner.producer != SnapshotProducer::Minidump
        {
            per_world = self
                .inner
                .plan
                .clone()
                .redirecting_wow64(module.world != Some(TebWidth::Bits64));
            &per_world
        } else {
            &self.inner.plan
        };
        let search = search_for_identity(identity, plan, checkpoint)?;
        diagnostics = search.diagnostics;
        let image = match search.image {
            Ok(Some(image)) => image,
            _ => return Ok(no_file(search.outcome, None, diagnostics)),
        };
        let (path, identity_checked) = match &search.outcome {
            DiskImageOutcome::Found {
                path,
                identity_checked,
            } => (path.clone(), *identity_checked),
            other => return Ok(no_file(other.clone(), None, diagnostics)),
        };
        let layout = match self.layout_difference(module, &image) {
            Ok(None) => LayoutCheck::AgainstCapturedHeaders,
            Err(()) => LayoutCheck::NoCapturedHeaders,
            Ok(Some(difference)) => {
                diagnostics.push(Refusal::degraded(
                    module.name.clone(),
                    format!(
                        "the section table the producer captured for the module at {:#x} differs from its file {} ({difference}): the file is not the image the process had, so it is set aside and stands in for nothing",
                        module.base,
                        path.display()
                    ),
                    DUMP_IMAGE_DIFFERS_FROM_FILE,
                ));
                checkpoint.release(image);
                return Ok(no_file(
                    DiskImageOutcome::SetAsideByLayout {
                        path,
                        identity_checked,
                        difference,
                    },
                    Some(LayoutCheck::AgainstCapturedHeaders),
                    diagnostics,
                ));
            }
        };
        let table = match OriginTable::with_file(&image, size, checkpoint) {
            Ok(table) => table,
            Err(TableRefusal::Cancelled(cancelled)) => {
                checkpoint.release(image);
                return Err(cancelled);
            }
            Err(TableRefusal::Underivable(error)) => {
                diagnostics.push(Refusal::degraded(
                    module.name.clone(),
                    format!(
                        "the ranges the loader writes in {} cannot be derived from it ({error:#}): no byte of it can be told inferred from initial, so it stands in for nothing",
                        path.display()
                    ),
                    SNAPSHOT_FACT_UNSETTLED,
                ));
                OriginTable::without_file(size, Origin::NoFile)
            }
        };
        Ok(ModuleFile {
            image: Some(Arc::new(image)),
            outcome: search.outcome,
            layout: Some(layout),
            table: Arc::new(table),
            diagnostics,
        })
    }

    /// The first difference between the section table the producer captured
    /// for `module` and `file`'s, by count, then per section by name, RVA,
    /// virtual size and characteristics (the data map's `PE0262` rule); the
    /// sections the producer declares it appended past the original
    /// `SizeOfImage` are left out. `Err(())` when the headers are not
    /// captured.
    fn layout_difference(
        &self,
        module: &SnapshotModule,
        file: &PeImage,
    ) -> Result<Option<String>, ()> {
        let appended = module
            .edits
            .iter()
            .any(|edit| edit.kind == ProducerEditKind::AppendedSectionHeader);
        captured_layout_difference(
            &*self.inner.captured_memory,
            module.base,
            module.size,
            appended,
            file,
        )
    }
}

/// The first difference between the section table captured for the module
/// at `base` in `captured` and `file`'s (by count, then per section by name,
/// RVA, virtual size and characteristics, the data map's `PE0262` rule), the
/// sections at or past `size` left out when `drop_appended` (a producer's
/// declared appended sections). `Err(())` when the headers are not captured.
/// Shared by the snapshot and the old doors' layout check (task
/// ARCH-AUDIT-2a1, D1 and D2).
pub(crate) fn captured_layout_difference(
    captured: &dyn MemoryTrait,
    base: u64,
    size: u64,
    drop_appended: bool,
    file: &PeImage,
) -> Result<Option<String>, ()> {
    {
        let headers = MappedModule::new(captured, base).map_err(|_| ())?;
        let mut ours: Vec<_> = headers.sections().map_err(|_| ())?.into_owned();
        if drop_appended {
            ours.retain(|section| u64::from(section.rva) < size);
        }
        let theirs = file.sections();
        if ours.len() != theirs.len() {
            return Ok(Some(format!(
                "{} sections captured, {} in the file",
                ours.len(),
                theirs.len()
            )));
        }
        Ok(ours.iter().zip(theirs).enumerate().find_map(|(index, (a, b))| {
            let (what, captured, file) = if a.name != b.name {
                ("name", format!("{:?}", a.name), format!("{:?}", b.name))
            } else if a.rva != b.rva {
                ("RVA", format!("{:#x}", a.rva), format!("{:#x}", b.rva))
            } else if a.virtual_size != b.virtual_size {
                (
                    "virtual size",
                    format!("{:#x}", a.virtual_size),
                    format!("{:#x}", b.virtual_size),
                )
            } else if a.characteristics != b.characteristics {
                (
                    "characteristics",
                    format!("{:#x}", a.characteristics),
                    format!("{:#x}", b.characteristics),
                )
            } else {
                return None;
            };
            Some(format!(
                "section {index}, at RVA {:#x}: its {what} is {captured} captured and {file} in the file",
                a.rva
            ))
        }))
    }
}

// ===========================================================================
// Differences: captured bytes against the module's file
// ===========================================================================

/// What a run of captured bytes that differs from the module's relocated
/// file is (door-shape §3.6; crate-private in task 2a1, public in FACADE4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Inside a range the loader writes.
    LoaderWritten(crate::origin::LoaderWrittenKind),
    /// Inside a range the producer declares it wrote.
    ProducerEdit(ProducerEditKind),
    /// In a writable section that is not executable: data the process
    /// changed.
    Data,
    /// Anywhere else — read-only bytes, the headers, or a section both
    /// writable and executable (fix round 1 of task 2a0): a patch, a hook,
    /// or a write no table of the image accounts for.
    Modified,
    /// Not decided: the module's file is found and its loader-written
    /// ranges cannot be derived (no table tells a loader's write from a
    /// patch), or the captured bytes could not be read (review 2a1 A I10,
    /// M11).
    Undecided,
}

/// One run of differing captured bytes, `[rva, rva + len)` of the module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Difference {
    pub rva: u32,
    pub len: u32,
    pub verdict: Verdict,
}

/// `IMAGE_SCN_MEM_EXECUTE`.
const SECTION_EXECUTE: u32 = 0x2000_0000;

impl ProcessSnapshot {
    /// Every run of captured bytes of the module at `base` that differs from
    /// its file, with a verdict read off the module's origin table. Empty
    /// when the module has no file. Reads, so takes a cancel probe.
    pub(crate) fn differences(
        &self,
        base: u64,
        options: &ReadOptions,
    ) -> Result<Vec<Difference>, Cancelled> {
        let Ok(index) = self
            .inner
            .modules
            .binary_search_by_key(&base, |module| module.base)
        else {
            return Ok(Vec::new());
        };
        let checkpoint = options.checkpoint();
        let file = self.file_of(index, &checkpoint)?;
        let module = &self.inner.modules[index];
        let Some(image) = file.image.as_deref() else {
            return Ok(Vec::new());
        };
        let mut out: Vec<Difference> = Vec::new();
        let push = |out: &mut Vec<Difference>, rva: u32, len: u32, verdict: Verdict| match out
            .last_mut()
        {
            Some(run) if run.verdict == verdict && run.rva + run.len == rva => run.len += len,
            _ => out.push(Difference { rva, len, verdict }),
        };
        let end = module.end();
        for &(start, stop) in &self.inner.captured {
            let (from, to) = (start.max(base), stop.min(end));
            if from >= to {
                continue;
            }
            let mut at = from;
            while at < to {
                checkpoint.check()?;
                let len = (to - at).min(0x1_0000) as usize;
                let rva = (at - base) as usize;
                let mut live = vec![0u8; len];
                if self.inner.captured_memory.read(at, &mut live).is_err() {
                    // Captured and unreadable (a piece the fallback could not
                    // read): not compared, and said so (review A M11).
                    push(&mut out, rva as u32, len as u32, Verdict::Undecided);
                    at += len as u64;
                    continue;
                }
                let Some(stored) = image.image().get(rva..rva + len) else {
                    break;
                };
                for (offset, (&a, &b)) in live.iter().zip(stored.iter()).enumerate() {
                    if a == b {
                        continue;
                    }
                    let byte_rva = (rva + offset) as u32;
                    // A declared edit over captured bytes is the producer's
                    // (the table holds no edits, review A I1).
                    // `edits` is sorted and disjoint (from_parts): the one
                    // that starts last at or before the byte, if it holds it.
                    let edit = module
                        .edits
                        .partition_point(|edit| edit.rva <= byte_rva)
                        .checked_sub(1)
                        .map(|index| &module.edits[index])
                        .filter(|edit| {
                            u64::from(byte_rva) < u64::from(edit.rva) + u64::from(edit.len)
                        });
                    let verdict = match (edit, file.table.span_at(byte_rva).map(|span| span.2)) {
                        (Some(edit), _) => Verdict::ProducerEdit(edit.kind),
                        (None, Some(Origin::NoFile)) => Verdict::Undecided,
                        (
                            None,
                            Some(Origin::FileInitial(crate::origin::InitialKind::LoaderWritten(
                                kind,
                            ))),
                        ) => Verdict::LoaderWritten(kind),
                        (None, Some(Origin::FileInitial(crate::origin::InitialKind::Writable))) => {
                            let executable = image.sections().iter().any(|section| {
                                section.rva <= byte_rva
                                    && byte_rva < section.rva.saturating_add(section.mapped_size)
                                    && section.characteristics & SECTION_EXECUTE != 0
                            });
                            if executable {
                                Verdict::Modified
                            } else {
                                Verdict::Data
                            }
                        }
                        _ => Verdict::Modified,
                    };
                    push(&mut out, byte_rva, 1, verdict);
                }
                at += len as u64;
            }
        }
        Ok(out)
    }

    /// [`differences`](Self::differences) as `(rva, len, verdict)`, the
    /// verdict spelled `explained: <kind>`, `explained: producer edit
    /// <kind>`, `data`, `modified` or `undecided`: **a test hook** for the parity and
    /// cross-capture oracles, `#[doc(hidden)]`, not in `rdex::facts` and not
    /// a supported item (the public shape is task FACADE4's).
    #[doc(hidden)]
    pub fn differences_for_oracle(&self, base: u64) -> Vec<(u32, u32, String)> {
        crate::cancel::uncancelled(self.differences(base, &ReadOptions::new()))
            .into_iter()
            .map(|difference| {
                let verdict = match difference.verdict {
                    Verdict::LoaderWritten(kind) => format!("explained: {}", kind.name()),
                    Verdict::ProducerEdit(kind) => format!("explained: producer edit {kind:?}"),
                    Verdict::Data => "data".to_string(),
                    Verdict::Modified => "modified".to_string(),
                    Verdict::Undecided => "undecided".to_string(),
                };
                (difference.rva, difference.len, verdict)
            })
            .collect()
    }
}

// ===========================================================================
// The one resolution
// ===========================================================================

/// What [`ProcessSnapshot::resolve`] answers: the span, and where its bytes
/// come from.
struct Resolved {
    span: OriginSpan,
    /// Where a byte-bearing span's bytes are read.
    source: Source,
}

/// Where the bytes of a resolved span are read.
#[derive(Clone, Copy)]
enum Source {
    /// The captured memory (a captured byte, or a producer's edit over one;
    /// also the answer for a span that bears no bytes).
    Captured,
    /// The file of module `index`.
    File(usize),
    /// Restore `restore` of module `module` (task ARCH-AUDIT-2a2).
    Restored { module: usize, restore: usize },
}

impl ProcessSnapshot {
    /// The memory-map row holding `addr`, and the bounds the map puts on a
    /// span there: `(row, start, end)`.
    fn row_at(&self, addr: u64) -> (Option<&SnapshotRegion>, u64, u64) {
        let Some(rows) = &self.inner.regions else {
            return (None, 0, u64::MAX);
        };
        let index = rows.partition_point(|row| row.base <= addr);
        let next = rows.get(index).map_or(u64::MAX, |row| row.base);
        match index.checked_sub(1).map(|i| &rows[i]) {
            Some(row) if addr < row.end() => (Some(row), row.base, row.end().min(next)),
            Some(row) => (None, row.end(), next),
            None => (None, 0, next),
        }
    }

    fn resolve(&self, addr: u64, search: Search) -> Resolved {
        let inner = &*self.inner;
        // The captured range at or after `addr`.
        let at = inner.captured.partition_point(|&(start, _)| start <= addr);
        let captured = at
            .checked_sub(1)
            .map(|i| inner.captured[i])
            .filter(|&(_, end)| addr < end);
        let prev_captured_end = at
            .checked_sub(1)
            .map_or(0, |i| inner.captured[i].1.min(addr));
        let next_captured = inner.captured.get(at).map_or(u64::MAX, |&(start, _)| start);
        // Origin and read agree (review 2a1 fix 1 m4): a captured range is
        // `Captured` only as far as its backing holds it. A piece a read of
        // which failed is `Absent` there, and is then not captured to its
        // end; a held stretch ends the span where the backing's stretch does.
        let (captured, prev_captured_end, next_captured) = match captured {
            Some((start, end)) => match inner.captured_memory.stretch_at(addr) {
                Stretch::Absent { end: absent } => (None, addr, absent.min(end).max(addr + 1)),
                Stretch::Held { end: held } if held > addr => (
                    Some((start, end.min(held))),
                    prev_captured_end,
                    next_captured,
                ),
                _ => (captured, prev_captured_end, next_captured),
            },
            None => (None, prev_captured_end, next_captured),
        };
        // One partition locates the containing module or both neighbours in a gap.
        let next = inner.modules.partition_point(|m| m.base <= addr);
        let previous = next.checked_sub(1);
        let module = previous.filter(|&i| addr < inner.modules[i].end());
        let span = |start: u64, end: u64, origin: Origin, module: Option<u64>| OriginSpan {
            start,
            end,
            origin,
            module,
        };

        let Some(index) = module else {
            // Outside every module.
            let prev_module_end = previous.map_or(0, |i| inner.modules[i].end().min(addr));
            let next_module = inner.modules.get(next).map_or(u64::MAX, |m| m.base);
            if let Some((start, end)) = captured {
                return Resolved {
                    span: span(
                        start.max(prev_module_end),
                        end.min(next_module),
                        Origin::Captured,
                        None,
                    ),
                    source: Source::Captured,
                };
            }
            let (row, row_start, row_end) = self.row_at(addr);
            let origin = match row.map(|row| row.state) {
                Some(RegionState::Committed) => Origin::NotCaptured,
                Some(RegionState::Reserved) => Origin::Reserved,
                Some(RegionState::Free) => Origin::Free,
                None => Origin::Unknown,
            };
            let start = prev_captured_end.max(prev_module_end).max(row_start);
            let end = next_captured.min(next_module).min(row_end);
            return Resolved {
                span: span(start, end, origin, None),
                source: Source::Captured,
            };
        };

        let module = &inner.modules[index];
        let (base, end) = (module.base, module.end());
        let rva = addr - base;
        // Producer edits over captured bytes. Validated edits are disjoint
        // and sorted: their exclusive ends are also in increasing order.
        let (before, rest) = module.edits.split_at(
            module
                .edits
                .partition_point(|edit| u64::from(edit.rva) + u64::from(edit.len) <= rva),
        );
        let mut later = rest.iter().peekable();
        let edit_at = later.next_if(|edit| u64::from(edit.rva) <= rva);
        if let (Some(edit), Some((cap_start, cap_end))) = (edit_at, captured) {
            let mut edit_start = base + u64::from(edit.rva);
            let mut edit_end = (edit_start + u64::from(edit.len)).min(end);
            // A restore inside the edit is served as the original (task
            // ARCH-AUDIT-2a2); the rest of the edit is the producer's, cut
            // at the restores around `addr`. Restores are sorted, disjoint,
            // and each inside an edit (from_parts).
            let at = module.restores.partition_point(|r| u64::from(r.rva) <= rva);
            if let Some(which) = at.checked_sub(1)
                && rva < module.restores[which].end()
            {
                let restore = &module.restores[which];
                let from = base + u64::from(restore.rva);
                return Resolved {
                    span: span(
                        from.max(cap_start),
                        (base + restore.end()).min(cap_end),
                        Origin::Restored(restore.kind),
                        Some(base),
                    ),
                    source: Source::Restored {
                        module: index,
                        restore: which,
                    },
                };
            }
            if let Some(before) = at.checked_sub(1) {
                edit_start = edit_start.max(base + module.restores[before].end());
            }
            if let Some(after) = module.restores.get(at) {
                edit_end = edit_end.min(base + u64::from(after.rva));
            }
            return Resolved {
                span: span(
                    edit_start.max(cap_start),
                    edit_end.min(cap_end),
                    Origin::ProducerEdit(edit.kind),
                    Some(base),
                ),
                source: Source::Captured,
            };
        }
        // The edits' bounds around an unedited byte. In a capture hole the
        // covering edit is not evidence: use the neighbours on either side,
        // not the boundaries of that edit.
        let left = before.last().map_or(base, |edit| {
            (base + u64::from(edit.rva))
                .saturating_add(u64::from(edit.len))
                .min(end)
        });
        let right = later.next().map_or(end, |edit| base + u64::from(edit.rva));
        if let Some((cap_start, cap_end)) = captured {
            return Resolved {
                span: span(
                    cap_start.max(left),
                    cap_end.min(right),
                    Origin::Captured,
                    Some(base),
                ),
                source: Source::Captured,
            };
        }
        let left = left.max(prev_captured_end);
        let right = right.min(next_captured);
        let (row, row_start, row_end) = self.row_at(addr);
        match row.map(|row| row.state) {
            Some(RegionState::Reserved) => {
                return Resolved {
                    span: span(
                        left.max(row_start),
                        right.min(row_end),
                        Origin::Reserved,
                        Some(base),
                    ),
                    source: Source::Captured,
                };
            }
            Some(RegionState::Free) => {
                return Resolved {
                    span: span(
                        left.max(row_start),
                        right.min(row_end),
                        Origin::Free,
                        Some(base),
                    ),
                    source: Source::Captured,
                };
            }
            _ => {}
        }
        let (left, right) = if row.is_some() {
            (left.max(row_start), right.min(row_end))
        } else {
            (left, right)
        };
        let file = match search {
            Search::Yes => self.file_of(index, &Checkpoint::never()).ok(),
            Search::No => module.file.get(),
        };
        let Some(file) = file else {
            return Resolved {
                span: span(left, right, Origin::FileNotSearchedYet, Some(base)),
                source: Source::Captured,
            };
        };
        let (table_start, table_end, origin) = file.table.span_at(rva as u32).unwrap_or((
            rva as u32,
            (end - base) as u32,
            Origin::NoFile,
        ));
        let start = left.max(base + u64::from(table_start));
        let stop = right.min(base + u64::from(table_end));
        Resolved {
            span: span(start, stop, origin, Some(base)),
            source: if file.image.is_some() && origin.has_bytes() {
                Source::File(index)
            } else {
                Source::Captured
            },
        }
    }
}

// ===========================================================================
// The memory
// ===========================================================================

/// [`ProcessSnapshot::memory`]: the snapshot's bytes whose origin is in the
/// set, read-only. A read is answered per chunk, by the snapshot's one
/// resolution: the captured ranges, then the module's origin table, then the
/// file or the zero fill when the origin is accepted. There is no work per
/// byte.
///
/// * `read` of a byte whose origin is not accepted fails as unmapped, the
///   way the engine faults; `origin_at` says why.
/// * `stretch_at`: `Held` over accepted captured or file bytes, `Zero` over
///   accepted `ZeroFill`, and `Absent` over the rest of the span. A walk
///   steps over holes without reading.
/// * `permissions`: a captured range's own; the section's for a file byte.
/// * `map`, `unmap`, `protect`, `write` refused; `find_region_mut` is `None`.
#[derive(Clone)]
pub struct SnapshotMemory {
    snapshot: ProcessSnapshot,
    accept: OriginSet,
    /// Every address at or past this is unmapped (`memory_in`'s world):
    /// `u64::MAX` for the whole snapshot, 2^32 for the 32-bit world of a
    /// two-world snapshot, 0 for a world the snapshot does not hold.
    below: u64,
}

impl std::fmt::Debug for SnapshotMemory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SnapshotMemory")
            .field("accept", &self.accept)
            .field("snapshot", &self.snapshot)
            .finish()
    }
}

impl SnapshotMemory {
    /// The origins this memory answers.
    pub fn accepts(&self) -> OriginSet {
        self.accept
    }

    /// The snapshot it reads.
    pub fn snapshot(&self) -> &ProcessSnapshot {
        &self.snapshot
    }

    /// Rights for the file already selected by a resolver, independent of
    /// storage chunks and of origin runs that can cross a section boundary.
    fn selected_file_run(
        &self,
        index: usize,
        addr: u64,
    ) -> Option<(&PeImage, u32, u64, Permission)> {
        let module = &self.snapshot.inner.modules[index];
        let image = module.file.get()?.image.as_deref()?;
        let rva = u32::try_from(addr.checked_sub(module.base)?).ok()?;
        let end_rva = image
            .sections()
            .iter()
            .flat_map(|section| [section.rva, section.end_rva()])
            .filter(|&boundary| boundary > rva)
            .map(u64::from)
            .fold(image.image().len() as u64, u64::min);
        let end = module.base.saturating_add(end_rva);
        (end > addr).then(|| (image, rva, end, section_permissions(image, rva)))
    }

    /// Where the byte at `addr` comes from. Looks for a module's file only
    /// when this view could answer with its bytes.
    fn resolve(&self, addr: u64) -> Resolved {
        let search = if self.accept.reads_files() {
            Search::Yes
        } else {
            Search::No
        };
        self.snapshot.resolve(addr, search)
    }

    /// The region at `addr` the set accepts, cut at its span's end.
    fn region(&self, addr: u64) -> Option<MemoryRegionRef<'_>> {
        if addr >= self.below {
            return None;
        }
        let resolved = self.resolve(addr);
        let span = resolved.span;
        if !(span.origin.has_bytes() && self.accept.accepts(span.origin)) {
            return None;
        }
        let limit = usize::try_from(span.end.min(self.below) - addr).unwrap_or(usize::MAX);
        let inner = &*self.snapshot.inner;
        match resolved.source {
            Source::Captured => {
                // Captured bytes (or a producer's edit over them).
                let region = inner.captured_memory.find_region(addr)?;
                let offset = region.offset(addr);
                let data = &region.data[offset..];
                Some(MemoryRegionRef {
                    address: addr,
                    data: &data[..data.len().min(limit)],
                    permissions: region.permissions,
                })
            }
            Source::Restored { module, restore } => {
                // The original bytes, with the captured page's rights.
                let module = &inner.modules[module];
                let restore = &module.restores[restore];
                let offset = usize::try_from(addr - module.base - u64::from(restore.rva)).ok()?;
                let data = restore.bytes.get(offset..)?;
                Some(MemoryRegionRef {
                    address: addr,
                    data: &data[..data.len().min(limit)],
                    permissions: inner.captured_memory.permissions(addr).ok()?,
                })
            }
            Source::File(index) => {
                let module = &inner.modules[index];
                let file = module.file.get()?;
                let image = file.image.as_deref()?;
                let offset = usize::try_from(addr - module.base).ok()?;
                let chunk = image.image().view_at(offset)?;
                let permissions = section_permissions(image, (addr - module.base) as u32);
                Some(MemoryRegionRef {
                    address: addr,
                    data: &chunk[..chunk.len().min(limit)],
                    permissions,
                })
            }
        }
    }
}

/// The permissions of the section holding `rva` of `image`; `READ` for the
/// headers.
fn section_permissions(image: &PeImage, rva: u32) -> Permission {
    image
        .sections()
        .iter()
        .find(|section| section.rva <= rva && rva < section.rva.saturating_add(section.mapped_size))
        .map_or(Permission::READ, |section| {
            characteristics_to_permission(section.characteristics)
        })
}

impl MemoryTrait for SnapshotMemory {
    /// Lends what can be lent: a file's bytes, and captured bytes whose
    /// backing lends them (a mapped piece, a dump's range). A piece read
    /// through windows lends nothing (`None`); `read` copies it.
    fn find_region(&self, addr: u64) -> Option<MemoryRegionRef<'_>> {
        self.region(addr)
    }

    /// Span by span: captured bytes through the captured memory's own
    /// `read` (so a backing that lends nothing is read by copy, fix round
    /// 2), a file's through its image. Fails as unmapped at the first byte
    /// whose origin the set does not accept, or that the backing cannot
    /// read; as denied at a file byte whose section is not readable.
    fn read(&self, addr: u64, buf: &mut [u8]) -> remu64::Result<()> {
        let inner = &*self.snapshot.inner;
        let mut done = 0usize;
        while done < buf.len() {
            let at = addr.wrapping_add(done as u64);
            let rest = buf.len() - done;
            let unmapped = || EmulatorError::UnmappedMemory {
                address: at,
                size: rest,
                kind: AccessKind::Read,
            };
            if at >= self.below {
                return Err(unmapped());
            }
            let resolved = self.resolve(at);
            let span = resolved.span;
            if !(span.origin.has_bytes() && self.accept.accepts(span.origin)) || span.end <= at {
                return Err(unmapped());
            }
            let n = usize::try_from(span.end.min(self.below) - at)
                .unwrap_or(usize::MAX)
                .min(rest);
            match resolved.source {
                Source::Captured => inner.captured_memory.read(at, &mut buf[done..done + n])?,
                Source::Restored { .. } | Source::File(_) => {
                    let region = self.region(at).ok_or_else(unmapped)?;
                    if !region.permissions.contains(Permission::READ) {
                        return Err(EmulatorError::PermissionDenied {
                            address: at,
                            size: rest,
                            kind: AccessKind::Read,
                        });
                    }
                    let n = n.min(region.data.len());
                    if n == 0 {
                        return Err(unmapped());
                    }
                    buf[done..done + n].copy_from_slice(&region.data[..n]);
                    done += n;
                    continue;
                }
            }
            done += n;
        }
        Ok(())
    }

    fn stretch_at(&self, addr: u64) -> Stretch {
        if addr >= self.below {
            return Stretch::Absent { end: u64::MAX };
        }
        let span = self.resolve(addr).span;
        let end = span.end.min(self.below);
        if span.origin.has_bytes() && self.accept.accepts(span.origin) {
            if span.origin == Origin::ZeroFill {
                Stretch::Zero { end }
            } else {
                Stretch::Held { end }
            }
        } else {
            Stretch::Absent { end }
        }
    }

    fn find_region_mut(&mut self, _addr: u64) -> Option<MemoryRegionMut<'_>> {
        None
    }

    /// Prove a run without making the snapshot's lazy disk-image search.
    fn permission_span(&self, addr: u64) -> PermissionSpan {
        if addr == u64::MAX {
            return PermissionSpan::Unknown;
        }
        if addr >= self.below {
            return PermissionSpan::Unmapped { end: u64::MAX };
        }
        let resolved = self.snapshot.resolve(addr, Search::No);
        let span = resolved.span;
        let limit = span.end.min(self.below);
        if limit <= addr
            || (matches!(span.origin, Origin::FileNotSearchedYet) && self.accept.reads_files())
        {
            // A later ordinary lookup may search and find a backing file.
            return PermissionSpan::Unknown;
        }
        if !(span.origin.has_bytes() && self.accept.accepts(span.origin)) {
            return PermissionSpan::Unmapped { end: limit };
        }

        let inner = &self.snapshot.inner;
        match resolved.source {
            Source::Captured | Source::Restored { .. } => {
                match inner.captured_memory.permission_span(addr) {
                    PermissionSpan::Mapped { end, permissions } if end > addr => {
                        PermissionSpan::Mapped {
                            end: end.min(limit),
                            permissions,
                        }
                    }
                    // A window failure may have become sticky since `resolve`
                    // chose the capture. A new lookup might find file bytes.
                    _ => PermissionSpan::Unknown,
                }
            }
            Source::File(index) => self.selected_file_run(index, addr).map_or(
                PermissionSpan::Unknown,
                |(_, _, end, permissions)| PermissionSpan::Mapped {
                    end: end.min(limit),
                    permissions,
                },
            ),
        }
    }

    fn materialize_run(&self, addr: u64, dst: &mut [u8]) -> remu64::Result<MaterializedRun> {
        if dst.is_empty() || addr == u64::MAX {
            return Ok(MaterializedRun::Unsupported);
        }
        let cap = dst.len();
        let len_to = |end: u64| {
            NonZeroUsize::new(
                cap.min(usize::try_from(end.saturating_sub(addr)).unwrap_or(usize::MAX)),
            )
        };
        if addr >= self.below {
            let len = len_to(u64::MAX).expect("nonempty representable run");
            return Ok(MaterializedRun::Unmapped { len });
        }

        // Select origin and provider once. Ordinary read resolves again on
        // every call and may choose file bytes after a shared window failed.
        let resolved = self.resolve(addr);
        let span = resolved.span;
        let limit = span.end.min(self.below);
        let changed = |provider: &str| {
            EmulatorError::InternalError(format!(
                "could not materialize snapshot's selected {provider} source at {addr:#x}"
            ))
        };
        let Some(wanted) = len_to(limit) else {
            return Err(changed("origin"));
        };
        if matches!(span.origin, Origin::FileNotSearchedYet) && self.accept.reads_files() {
            return Err(changed("disk-image"));
        }
        if !(span.origin.has_bytes() && self.accept.accepts(span.origin)) {
            return Ok(MaterializedRun::Unmapped { len: wanted });
        }
        let read_rights = |permissions: Permission| {
            if permissions.contains(Permission::READ) {
                Ok(())
            } else {
                Err(EmulatorError::PermissionDenied {
                    address: addr,
                    size: cap,
                    kind: AccessKind::Read,
                })
            }
        };
        let inner = &self.snapshot.inner;
        match resolved.source {
            Source::Captured => {
                // The backing returns bytes and rights from one original piece
                // or dump region. A sticky loss here is not a guest hole: the
                // same logical address may now have an accepted file fallback.
                match inner
                    .captured_memory
                    .materialize_run(addr, &mut dst[..wanted.get()])
                {
                    Ok(MaterializedRun::Mapped { len, permissions })
                        if len <= wanted && permissions.contains(Permission::READ) =>
                    {
                        Ok(MaterializedRun::Mapped { len, permissions })
                    }
                    Ok(_) | Err(EmulatorError::UnmappedMemory { .. }) => Err(changed("captured")),
                    Err(error) => Err(error),
                }
            }
            Source::Restored { module, restore } => {
                // Restoration bytes are immutable. A live captured run gives
                // this selected restoration its rights, never its raw bytes.
                let PermissionSpan::Mapped { end, permissions } =
                    inner.captured_memory.permission_span(addr)
                else {
                    return Err(changed("restored"));
                };
                let module = &inner.modules[module];
                let restore = &module.restores[restore];
                let restore_start = module.base + u64::from(restore.rva);
                let Some(bytes) = addr
                    .checked_sub(restore_start)
                    .and_then(|n| usize::try_from(n).ok())
                    .and_then(|offset| restore.bytes.get(offset..))
                else {
                    return Err(changed("restored"));
                };
                let Some(len) = len_to(end.min(limit))
                    .and_then(|len| NonZeroUsize::new(len.get().min(bytes.len())))
                else {
                    return Err(changed("restored"));
                };
                read_rights(permissions)?;
                dst[..len.get()].copy_from_slice(&bytes[..len.get()]);
                Ok(MaterializedRun::Mapped { len, permissions })
            }
            Source::File(index) => {
                let (image, rva, end, permissions) = self
                    .selected_file_run(index, addr)
                    .ok_or_else(|| changed("file"))?;
                let len = len_to(end.min(limit)).ok_or_else(|| changed("file"))?;
                read_rights(permissions)?;
                // Read the selected relocated image, not a fresh resolution
                // and not zeros invented from an origin classification.
                crate::byte_source::ByteSource::read_into(
                    image,
                    u64::from(rva),
                    &mut dst[..len.get()],
                )
                .map_err(|error| {
                    EmulatorError::InternalError(format!(
                        "could not read snapshot's selected file at {addr:#x}: {error}"
                    ))
                })?;
                Ok(MaterializedRun::Mapped { len, permissions })
            }
        }
    }

    /// A captured byte's rights are its backing's (asked, not lent: fix
    /// round 2); a file byte's its section's.
    fn permissions(&self, addr: u64) -> remu64::Result<Permission> {
        let unmapped = || EmulatorError::UnmappedMemory {
            address: addr,
            size: 1,
            kind: AccessKind::Read,
        };
        if addr >= self.below {
            return Err(unmapped());
        }
        let resolved = self.resolve(addr);
        let span = resolved.span;
        if !(span.origin.has_bytes() && self.accept.accepts(span.origin)) {
            return Err(unmapped());
        }
        match resolved.source {
            Source::Captured | Source::Restored { .. } => {
                self.snapshot.inner.captured_memory.permissions(addr)
            }
            Source::File(_) => self
                .region(addr)
                .map(|region| region.permissions)
                .ok_or_else(unmapped),
        }
    }

    fn map(&mut self, _addr: u64, _size: usize, _perms: Permission) -> remu64::Result<()> {
        Err(EmulatorError::InvalidArgument(
            "SnapshotMemory is a read-only view of a process snapshot; nothing can be mapped into it".into(),
        ))
    }

    fn unmap(&mut self, _addr: u64, _size: usize) -> remu64::Result<()> {
        Err(EmulatorError::InvalidArgument(
            "SnapshotMemory is a read-only view of a process snapshot; nothing can be unmapped from it".into(),
        ))
    }

    fn protect(&mut self, addr: u64, size: usize, _perms: Permission) -> remu64::Result<()> {
        Err(EmulatorError::PermissionDenied {
            address: addr,
            size,
            kind: AccessKind::Write,
        })
    }
}

/// The snapshot, and every view of it, cross threads and live in shared
/// state: pinned here, at compile time.
const _: () = {
    const fn assert_send_sync<T: Send + Sync + 'static>() {}
    assert_send_sync::<ProcessSnapshot>();
    assert_send_sync::<SnapshotMemory>();
};

#[test]
fn a_permission_span_does_not_search_a_cold_module_file() {
    let base = 0x30_0000;
    let size = 0x2000;
    let snapshot = ProcessSnapshot::from_parts(
        SnapshotParts::new(ProcessArchitecture::X64, AddressWidth::Bits64)
            .module(ModulePart::new(base, size, "cold.dll")),
    )
    .unwrap();
    let view = snapshot.memory(OriginSet::IMAGE);
    assert_eq!(
        snapshot.origin_at_if_searched(base).origin,
        Origin::FileNotSearchedYet
    );
    assert!(matches!(
        view.permission_span(base),
        PermissionSpan::Unknown
    ));
    assert_eq!(
        snapshot.origin_at_if_searched(base).origin,
        Origin::FileNotSearchedYet
    );
    assert!(
        view.permissions(base).is_err(),
        "ordinary lookup finds no usable file"
    );
    assert_eq!(snapshot.origin_at_if_searched(base).origin, Origin::NoFile);
    assert!(matches!(view.permission_span(base),
        PermissionSpan::Unmapped { end } if end == base + size));
}

/// The path in a dump is its author's. Nothing on this machine's disk is
/// asked about until the caller asks, and a view that accepts captured bytes
/// only never has a reason to.
#[cfg(test)]
#[test]
fn the_disk_is_not_touched_unless_the_caller_asks_for_file_bytes() {
    use crate::disk_image::test_hooks::PROBES;
    let base = 0x30_0000;
    let probes_of = |options: DiskImageOptions, accept: OriginSet| {
        let module = ModulePart::new(base, 0x2000, "ntdll.dll")
            .recorded_path(r"C:\no such directory\ntdll.dll")
            .identity(1, Some(0x2000), None);
        let snapshot = ProcessSnapshot::from_parts(
            SnapshotParts::new(ProcessArchitecture::X64, AddressWidth::Bits64)
                .files(options)
                .module(module),
        )
        .unwrap();
        let view = snapshot.memory(accept);
        PROBES.with(|probes| probes.set(0));
        let mut byte = [0u8];
        assert!(view.read(base, &mut byte).is_err());
        assert!(view.find_region(base).is_none());
        assert!(view.permissions(base).is_err());
        assert!(matches!(view.stretch_at(base), Stretch::Absent { .. }));
        assert!(matches!(
            view.materialize_run(base, &mut byte),
            Ok(MaterializedRun::Unmapped { .. })
        ));
        PROBES.with(|probes| probes.get())
    };
    let asked = || DiskImageOptions::new().recorded_path(true);
    assert_eq!(probes_of(DiskImageOptions::default(), OriginSet::IMAGE), 0);
    assert_eq!(probes_of(asked(), OriginSet::CURRENT), 0);
    // The control: the same module, asked for, is looked for.
    assert!(probes_of(asked(), OriginSet::IMAGE) > 0);
}

/// The snapshot over pieces the safe backing reads (task ARCH-AUDIT-2a1 fix
/// round 2): a backing that lends nothing, and one whose read failed.
#[cfg(all(test, windows))]
mod windowed_tests {
    use super::*;
    use crate::piece_memory::Piece;

    /// A file of `len` bytes, byte `i` being `i ^ 0x5A`, in a directory of
    /// its own under the host's temp directory, and the directory.
    fn file(name: &str, len: usize) -> (std::path::PathBuf, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "rdex-snapshot-windowed-{}-{name}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        let bytes: Vec<u8> = (0..len).map(|i| (i as u8) ^ 0x5A).collect();
        std::fs::write(&path, bytes).unwrap();
        (path, dir)
    }

    fn snapshot_of(memory: PieceMemory) -> ProcessSnapshot {
        ProcessSnapshot::from_parts(
            SnapshotParts::new(ProcessArchitecture::X64, AddressWidth::Bits64).memory(memory),
        )
        .unwrap()
    }

    #[test]
    fn coupled_snapshot_copy_refuses_a_capture_lost_after_selection() {
        use crate::parsed_image::pe_fixture::{
            Fixture, PREFERRED_BASE_64, SIZE_OF_HEADERS, Section, TEXT_RVA,
        };
        use remu64::CowMemory;
        use std::sync::atomic::{AtomicBool, Ordering};

        const PAGE: usize = 0x1000;
        const CAPTURE_BYTE: u8 = 0xa5;
        const FILE_BYTE: u8 = 0x6e;
        const GUEST_BYTE: u8 = 0x3c;
        const BASE: u64 = PREFERRED_BASE_64;
        const TEXT: u64 = BASE + TEXT_RVA as u64;
        const TARGET: u64 = TEXT + 0x20;
        const NEIGHBOR: u64 = TARGET + 1;
        const MISSING_WINDOW: u64 = TEXT + PAGE as u64;

        // Reaching this hook means Snapshot selected its captured source: it
        // calls here after resolution, immediately before reading that source.
        struct FailAfterCaptureSelection {
            capture: VmMemory,
            switched: AtomicBool,
        }
        impl MemoryTrait for FailAfterCaptureSelection {
            fn find_region(&self, addr: u64) -> Option<MemoryRegionRef<'_>> {
                self.capture.find_region(addr)
            }
            fn find_region_mut(&mut self, addr: u64) -> Option<MemoryRegionMut<'_>> {
                self.capture.find_region_mut(addr)
            }
            fn permissions(&self, addr: u64) -> remu64::Result<Permission> {
                self.capture.permissions(addr)
            }
            fn stretch_at(&self, addr: u64) -> Stretch {
                self.capture.stretch_at(addr)
            }
            fn permission_span(&self, addr: u64) -> PermissionSpan {
                self.capture.permission_span(addr)
            }
            fn read(&self, addr: u64, dst: &mut [u8]) -> remu64::Result<()> {
                self.capture.read(addr, dst)
            }
            fn materialize_run(
                &self,
                addr: u64,
                dst: &mut [u8],
            ) -> remu64::Result<MaterializedRun> {
                if addr == TEXT && !self.switched.swap(true, Ordering::SeqCst) {
                    assert!(matches!(self.capture.permission_span(addr),
                        PermissionSpan::Mapped { end, permissions }
                            if end >= MISSING_WINDOW
                                && permissions.bits() == (Permission::READ | Permission::WRITE).bits()));
                    assert!(matches!(self.capture.read_u8(MISSING_WINDOW),
                        Err(EmulatorError::UnmappedMemory { address, .. }) if address == MISSING_WINDOW));
                    assert!(!self.capture.is_mapped(TEXT));
                }
                self.capture.materialize_run(addr, dst)
            }
            fn map(&mut self, addr: u64, size: usize, perms: Permission) -> remu64::Result<()> {
                self.capture.map(addr, size, perms)
            }
            fn unmap(&mut self, addr: u64, size: usize) -> remu64::Result<()> {
                self.capture.unmap(addr, size)
            }
            fn protect(&mut self, addr: u64, size: usize, perms: Permission) -> remu64::Result<()> {
                self.capture.protect(addr, size, perms)
            }
        }

        let (capture_path, dir) = file("cow-sticky-race.bin", 2 * PAGE);
        let fallback_path = dir.join("fallback.dll");
        let pe_bytes = Fixture::x64()
            .host_loadable()
            .section(Section::text(vec![FILE_BYTE; PAGE]))
            .build();
        let disk = PeImage::load(&pe_bytes).expect("the fixture's on-disk PE");
        let size = u32::try_from(disk.size_of_image()).unwrap();
        let timestamp = disk.time_date_stamp();
        std::fs::write(&fallback_path, &pe_bytes).unwrap();
        let mut captured_bytes = vec![CAPTURE_BYTE; 2 * PAGE];
        let headers = SIZE_OF_HEADERS as usize;
        captured_bytes[..headers].copy_from_slice(&pe_bytes[..headers]);
        std::fs::write(&capture_path, captured_bytes).unwrap();

        // Headers are in their own live piece. The text piece's first window
        // really exists, the second one does not. The regular windowed read of
        // the latter latches a real failure without truncating a live mapping.
        let capture = PieceMemory::windowed_shape_for_tests(
            vec![
                Piece::new(BASE, PAGE as u64, &capture_path, 0, Permission::READ),
                Piece::new(
                    TEXT,
                    2 * PAGE as u64,
                    &capture_path,
                    PAGE as u64,
                    Permission::READ | Permission::WRITE,
                ),
            ],
            &capture_path,
            3 * PAGE as u64,
            PAGE as u64,
            2,
        );
        assert!(capture.find_region(TEXT).is_none());
        let recorded = fallback_path.canonicalize().unwrap();
        let module = ModulePart::new(BASE, u64::from(size), "fallback.dll")
            .recorded_path(recorded.to_string_lossy().into_owned())
            .identity(timestamp, Some(size), None);
        let mut snapshot = ProcessSnapshot::from_parts(
            SnapshotParts::new(ProcessArchitecture::X64, AddressWidth::Bits64)
                .memory(capture)
                .files(DiskImageOptions::new().recorded_path(true))
                .module(module),
        )
        .unwrap();
        let hook = Arc::new(FailAfterCaptureSelection {
            capture: Arc::clone(&snapshot.inner.captured_memory),
            switched: AtomicBool::new(false),
        });
        Arc::get_mut(&mut snapshot.inner).unwrap().captured_memory = hook.clone();
        snapshot.resolve_files(&ReadOptions::new()).unwrap();
        let module = snapshot.module_at(BASE).unwrap();
        assert!(
            matches!(module.file_outcome_if_searched(), DiskImageOutcome::Found { path, .. }
            if path == &recorded)
        );
        assert_eq!(
            module.layout_checked(),
            Some(LayoutCheck::AgainstCapturedHeaders)
        );
        let view = snapshot.memory(OriginSet::IMAGE_STATIC);
        assert_eq!(snapshot.origin_at(TARGET).origin, Origin::Captured);
        assert_eq!(view.read_u8(TARGET).unwrap(), CAPTURE_BYTE);
        assert_eq!(
            view.permissions(TARGET).unwrap().bits(),
            (Permission::READ | Permission::WRITE).bits()
        );

        let mut cow = CowMemory::new(snapshot.vm_memory(OriginSet::IMAGE_STATIC));
        let write = cow.write_u8(TARGET, GUEST_BYTE);
        assert!(
            hook.switched.load(Ordering::SeqCst),
            "the selected provider was actually exercised"
        );
        assert!(
            matches!(write, Err(EmulatorError::InternalError(ref why))
            if why.contains("selected captured source")),
            "not a guest-repairable fault or success: {write:?}"
        );
        assert!(
            cow.overlay_regions().next().is_none(),
            "a failed selected source must not publish bytes"
        );
        assert_eq!(snapshot.origin_at(TARGET).origin, Origin::FileInferred);
        assert!(matches!(
            snapshot.memory(OriginSet::CURRENT).read_u8(TARGET),
            Err(EmulatorError::UnmappedMemory { .. })
        ));
        assert_eq!(view.read_u8(TARGET).unwrap(), FILE_BYTE);
        let file_rights = (Permission::READ | Permission::EXEC).bits();
        assert_eq!(view.permissions(TARGET).unwrap().bits(), file_rights);
        assert_eq!(cow.read_u8(TARGET).unwrap(), FILE_BYTE);
        assert_eq!(cow.read_u8(NEIGHBOR).unwrap(), FILE_BYTE);
        assert_eq!(cow.permissions(TARGET).unwrap().bits(), file_rights);

        // The next, fresh selection may copy the verified file coherently, but
        // the guest store still cannot use the old capture's write permission.
        assert!(matches!(cow.write_u8(TARGET, GUEST_BYTE),
            Err(EmulatorError::PermissionDenied { address, .. }) if address == TARGET));
        assert_eq!(cow.permissions(TARGET).unwrap().bits(), file_rights);
        assert_eq!(cow.read_u8(TARGET).unwrap(), FILE_BYTE);
        assert_eq!(cow.read_u8(NEIGHBOR).unwrap(), FILE_BYTE);
        drop((cow, view, snapshot, hook));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A piece the windows read lends nothing, and the snapshot over it still
    /// reads it (`SnapshotMemory::read` asks the backing's `read`, not its
    /// `find_region`), with the piece's rights.
    #[test]
    fn a_snapshot_reads_a_windowed_piece_that_lends_nothing() {
        let (path, dir) = file("lends-nothing.bin", 0x3000);
        let base = 0x30_0000u64;
        let memory = PieceMemory::windowed_shape_for_tests(
            vec![
                Piece::new(base, 0x17f0, &path, 0, Permission::READ),
                Piece::new(
                    base + 0x17f0,
                    0x1810,
                    &path,
                    0x17f0,
                    Permission::READ | Permission::EXEC,
                ),
            ],
            &path,
            0x3000,
            0x1000,
            2,
        );
        assert!(memory.find_region(base).is_none(), "a windowed piece lent");
        let snapshot = snapshot_of(memory);
        let current = snapshot.memory(OriginSet::CURRENT);
        assert!(
            current.find_region(base).is_none(),
            "windowed bytes are not lent"
        );
        assert!(matches!(current.permission_span(base + 0x8),
            PermissionSpan::Mapped { end, permissions }
                if end == base + 0x17f0 && permissions.bits() == Permission::READ.bits()));
        assert!(matches!(current.permission_span(base + 0x17f0),
            PermissionSpan::Mapped { end, permissions }
                if end == base + 0x3000 && permissions.bits() == (Permission::READ | Permission::EXEC).bits()));
        let mut got = vec![0u8; 0x2ff0];
        current.read(base + 0x8, &mut got).unwrap();
        let want: Vec<u8> = (0x8..0x2ff8usize).map(|i| (i as u8) ^ 0x5A).collect();
        assert!(got == want, "the snapshot's bytes are not the file's");
        assert_eq!(
            current.permissions(base + 0x2fff).unwrap().bits(),
            (Permission::READ | Permission::EXEC).bits()
        );
        assert!(current.is_mapped(base));
        drop(current);
        drop(snapshot);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn snapshot_permission_spans_respect_world_and_accepted_origin_boundaries() {
        let (path, dir) = file("span-worlds.bin", 0x1000);
        const WORLD_LIMIT: u64 = 1 << 32;
        let base = WORLD_LIMIT - 0x40;
        let rights = Permission::READ | Permission::WRITE;
        let memory = PieceMemory::windowed_shape_for_tests(
            vec![
                Piece::new(base, 0x80, &path, 0, rights),
                Piece::new(base + 0x80, 0x20, &path, 0x80, Permission::empty()),
            ],
            &path,
            0x1000,
            0x1000,
            2,
        );
        let kind = ProducerEditKind::SizeOfImage;
        let module = ModulePart::new(base, 0x20, "edit.dll")
            .world(TebWidth::Bits32)
            .edit(ProducerEdit::new(8, 8, kind))
            .restore(8, PieceRef::bytes(vec![0xa1, 0xa2, 0xa3, 0xa4]), kind);
        let snapshot = ProcessSnapshot::from_parts(
            SnapshotParts::new(ProcessArchitecture::X86, AddressWidth::Bits64)
                .worlds(ProcessWorlds::Wow64Both)
                .memory(memory)
                .module(module),
        )
        .unwrap();
        let guest = snapshot.memory_in(TebWidth::Bits32, OriginSet::CURRENT);
        let host = snapshot.memory_in(TebWidth::Bits64, OriginSet::CURRENT);
        let image = snapshot.memory_in(TebWidth::Bits32, OriginSet::IMAGE);
        let restored = base + 8;
        let edit_tail = base + 12;
        assert!(matches!(guest.permission_span(restored),
            PermissionSpan::Unmapped { end } if end == edit_tail));
        assert!(matches!(guest.permission_span(edit_tail),
            PermissionSpan::Unmapped { end } if end == base + 16));
        assert!(matches!(image.permission_span(restored),
            PermissionSpan::Mapped { end, permissions } if end == edit_tail && permissions.bits() == rights.bits()));
        assert!(matches!(image.permission_span(edit_tail),
            PermissionSpan::Mapped { end, permissions } if end == base + 16 && permissions.bits() == rights.bits()));
        assert!(matches!(
            guest.read_u8(restored),
            Err(EmulatorError::UnmappedMemory { .. })
        ));
        let mut material = [0xcc; 8];
        assert!(
            matches!(guest.materialize_run(restored, &mut material).unwrap(),
            MaterializedRun::Unmapped { len } if len.get() == 4)
        );
        assert_eq!(material, [0xcc; 8]);
        assert!(
            matches!(image.materialize_run(restored, &mut material).unwrap(),
            MaterializedRun::Mapped { len, permissions }
                if len.get() == 4 && permissions.bits() == rights.bits())
        );
        assert_eq!(material, [0xa1, 0xa2, 0xa3, 0xa4, 0xcc, 0xcc, 0xcc, 0xcc]);
        assert_eq!(image.read_u8(restored).unwrap(), 0xa1);
        assert_eq!(image.read_u8(edit_tail).unwrap(), 0x0c ^ 0x5a);
        assert!(matches!(guest.permission_span(WORLD_LIMIT - 1),
            PermissionSpan::Mapped { end, permissions } if end == WORLD_LIMIT && permissions.bits() == rights.bits()));
        assert!(matches!(
            guest.permission_span(WORLD_LIMIT),
            PermissionSpan::Unmapped { end: u64::MAX }
        ));
        assert!(matches!(
            guest.permission_span(u64::MAX),
            PermissionSpan::Unknown
        ));
        assert!(matches!(host.permission_span(WORLD_LIMIT),
            PermissionSpan::Mapped { end, permissions } if end == base + 0x80 && permissions.bits() == rights.bits()));
        assert!(matches!(
            guest.read_u8(WORLD_LIMIT),
            Err(EmulatorError::UnmappedMemory { .. })
        ));
        assert_eq!(host.read_u8(WORLD_LIMIT).unwrap(), 0x40 ^ 0x5a);
        let denied = base + 0x80;
        assert!(matches!(host.permission_span(denied),
            PermissionSpan::Mapped { end, permissions } if end == base + 0xa0 && permissions.is_empty()));
        assert!(host.is_mapped(denied));
        assert!(matches!(host.read_u8(denied),
            Err(EmulatorError::PermissionDenied { address, .. }) if address == denied));
        drop((guest, host, image, snapshot));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Review 2a1 fix 1 m4: origin agrees with read over a piece whose read
    /// failed (the file ends before the piece does, as after a writer the
    /// volume did not hold off truncated it): it is not `Captured`.
    #[test]
    fn origin_and_read_agree_over_a_piece_whose_read_failed() {
        let (path, dir) = file("short.bin", 0x800);
        let base = 0x20_0000u64;
        let memory = PieceMemory::windowed_shape_for_tests(
            vec![Piece::new(base, 0x1000, &path, 0, Permission::READ)],
            &path,
            0x1000,
            0x1_0000,
            4,
        );
        let snapshot = snapshot_of(memory);
        let current = snapshot.memory(OriginSet::CURRENT);
        assert!(matches!(current.permission_span(base),
            PermissionSpan::Mapped { end, permissions }
                if end == base + 0x1000 && permissions.bits() == Permission::READ.bits()));
        assert_eq!(
            snapshot.origin_at_if_searched(base).origin,
            Origin::Captured
        );
        let mut byte = [0u8; 1];
        assert!(matches!(current.read(base, &mut byte),
            Err(EmulatorError::UnmappedMemory { address, .. }) if address == base));
        let span = snapshot.origin_at(base);
        assert_ne!(
            span.origin,
            Origin::Captured,
            "{span:x?}: origin says Captured where every read fails"
        );
        assert!(current.read(base, &mut byte).is_err());
        assert!(matches!(current.stretch_at(base), Stretch::Absent { .. }));
        assert!(matches!(current.permission_span(base),
            PermissionSpan::Unmapped { end } if end == base + 0x1000));
        assert!(!current.is_mapped(base));
        drop(current);
        drop(snapshot);
        let _ = std::fs::remove_dir_all(dir);
    }
}
