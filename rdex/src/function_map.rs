//! The symbol map without a PDB — wave 6 task 11.
//!
//! # Why
//!
//! The owner's workload, stated 2026-09-21: *"PDB is plainly absent in 90% of
//! cases — samples, release builds, dumps."* Before this module
//! [`PeSymbolizer`](crate::pe_symbolizer::PeSymbolizer) took point symbols
//! from the export and import tables and function **extents** only from a
//! PDB, so on the files the owner opens it answered a module and an offset
//! for nearly every address. Everything that says where a function is —
//! without a PDB — was already read by this crate; [`FunctionMap::of`]
//! assembles it.
//!
//! # What the image says, and what each table gives
//!
//! | evidence | gives | read by |
//! |---|---|---|
//! | `.pdata` (x64) | the **extent** `Begin..End` of every function that unwinds, and its chained fragments ([`UNW_FLAG_CHAININFO`], `RUNTIME_FUNCTION_INDIRECT`) joined to their primary | [`read_pe_exception_directory`], [`chain_parent`] |
//! | the entry point, TLS callbacks | starts, named by the header ([`Name::HeaderDerived`], [`Name::TlsCallback`]) | [`PeImage::entry_point_rva`], [`PeImage::tls_callbacks`] |
//! | Guard CF function table | a start per address-taken function | [`read_guard_table`] |
//! | SafeSEH table (x86) | starts — the one list x86 has, where there is no `.pdata` | [`read_se_handler_table`] |
//! | scope tables, C++ `FuncInfo` | the `__except` filters, `__finally` and `catch` funclets, unwind actions | [`scope_seeds`], [`cxx_seeds`] |
//! | an `UNWIND_INFO`'s handler | a start (the language handler, often an import thunk) | [`read_unwind_info`] |
//! | exports | starts **with names**; a data export is a data symbol | [`read_pe_exports`] |
//! | import thunks (`FF 25`) | a start that is exactly one `jmp [slot]`, named by the import the slot is | [`read_pe_imports`] |
//! | RTTI vtables | starts, and `Class::vftable[n]` for a method only one class hierarchy claims | [`TypeInfo`] |
//!
//! Each start carries every piece of [`Evidence`] that named it, so a
//! consumer can see *why* this crate calls an address a function.
//!
//! # Names: which one wins, and who said so
//!
//! [`Name::Exported`] > [`Name::ExportedOrdinal`] > [`Name::HeaderDerived`] >
//! [`Name::TlsCallback`] >
//! [`Name::ImportThunk`] > [`Name::VtableSlot`] > [`Name::Synthetic`]: a
//! name the file records outranks one this crate derives, and the address
//! itself (`sub_<VA>`, IDA's spelling, so a consumer comparing listings sees
//! the same word) is what is left when no table names it. Every name carries
//! its [`NameSource`], never blank — [`NameSource::Address`] for
//! `sub_<VA>`. A PDB outranks all of them; that is the symbolizer's rule
//! ([`crate::pe_symbolizer`]), not this module's.
//!
//! **Every name is kept** (fix round 1, the controller's addition):
//! [`Function::name`] is the primary and [`Function::aliases`] holds every
//! other name a table gives the start — the export aliases of an
//! identical-code-folded body (`NtClose`/`ZwClose`, `lstrlen`/`lstrlenA`),
//! and a header, TLS, import-thunk or vtable name a higher rank outranked.
//! Among several exports the primary is the one with the **highest
//! ordinal**, chosen by measurement, not taste: on the eight reference
//! DLLs of `tests/function_map_host_oracle.rs`, of the 740 addresses that
//! several export names share and the PDB names by one of them
//! (2026-09-22), the highest ordinal is the PDB's name at 726, the lowest
//! at 670, the lexically first at 678, the lexically last at 724, the
//! longest at 714. (Microsoft assigns a DLL's ordinals alphabetically and
//! a compatibility alias usually sorts before the name it aliases; the
//! rule is kept because it measured best, and the oracle's floor on
//! primary-name agreement goes red if it changes.) **The rule was fitted on
//! the same eight DLLs its floor is measured on**: the floor holds it
//! against a regression, it is not evidence of how well it generalises;
//! highest ordinal and lexically last differ by 2 of 740 there, a near-tie
//! Microsoft's alphabetical ordinals explain.
//!
//! # What is not guessed
//!
//! **An extent this crate did not measure is `None`, never an estimate.**
//! On x86 there is no `.pdata`, so every x86 function has `extent: None`;
//! on x64 a leaf function without an unwind entry has none either (it may
//! legitimately carry no `.pdata` entry: no prologue, no frame, no
//! handler). "From the next start to this one" would be a guess, and a
//! consumer that asked "which function is this address in" would get a
//! confident wrong answer for every address in the padding or the tail of
//! a function a table did not name. Finding function starts by following
//! calls from the known ones (recursive descent) would raise the count on
//! x86 and is deliberately **not** here: it needs the decoder and an
//! oracle of its own.
//!
//! # Degraded, never silent, never all-or-nothing
//!
//! Every table above is read through the crate's one reader for it, with
//! that reader's ceilings and refusals. A table a reader refuses is left
//! out of the map and named — a `PE0091` [`Severity::Degraded`] entry
//! quoting the refusal — and the map is built from the rest: a sample
//! whose export directory is hostile still gets its `.pdata` extents. The
//! map is bounded by the ceilings of the readers it is built from
//! (`.pdata` by [`crate::pe_exception::MAX_EXCEPTION_DIRECTORY_SIZE`], each
//! Guard table and SafeSEH by [`crate::limits::MAX_GUARD_CF_ENTRIES`],
//! exports by [`crate::limits::MAX_EXPORT_ENTRIES`], imports by
//! [`crate::limits::MAX_IAT_SLOTS`], vtable slots by
//! [`crate::limits::MAX_RTTI_SLOTS_PER_IMAGE`]): nothing here allocates by
//! a number read from the file. The **work** is bounded too, which those
//! ceilings alone do not give (fix round 1, I2): every start is resolved
//! against the extents and the fragments by binary search, the fragment
//! chains by one memoised pass, and the data lookup by one search over
//! disjoint segments — `O(n log n)` in the tables' sizes. The vtable-slot
//! names intersect base sets of at most
//! [`crate::limits::MAX_RTTI_BASES_PER_CLASS`] + 1 per claiming vtable:
//! bounded by the RTTI ceilings **multiplied** (slots ×
//! `MAX_RTTI_BASES_PER_CLASS`, about 4·10⁹ membership tests for a hostile
//! hierarchy where every class shares one deep root — not measured), not by
//! `O(n log n)`. Every comparison is counted where it is made, in
//! [`FunctionMap::build_work`], and a test holds the start resolution by
//! that count and by a clock ratio taken in one process (fix round 2).
//!
//! # A managed image
//!
//! A .NET image has no native functions to find: `PeImage::load` refuses
//! it (`PE0006`), its entry point is a stub that hands control to the
//! runtime, and its program is IL. Its functions are its `MethodDef` rows,
//! and their names are complete — the compiler wrote them down.
//! [`FunctionMap::of_file`] reads such a file through
//! [`crate::clr_metadata`] ([`FunctionMap::of_managed`]): every method with
//! an RVA is a [`Function`] at that RVA named
//! [`Name::ManagedMethod`] (`Namespace.Type+Nested::Method`) from
//! [`NameSource::ClrMetadata`], with [`Evidence::MethodDef`] naming its
//! token; an IL method's extent is its header and code as the method
//! header states them (measured, not estimated), a native method
//! (`MethodImplAttributes.Native`, C++/CLI) has none. A method with no RVA
//! — abstract, P/Invoke, runtime-implemented — has no start, so it is not a
//! [`Function`]; it is in [`FunctionMap::managed`], with every type, field
//! and parameter the metadata holds. The map says it is a managed image
//! (`PE0103`) rather than pretend it found native code. A mixed-mode
//! image's native half is not mapped here: the loader refuses the image,
//! and so `.pdata` and the other native tables are not read. That is a
//! **named limitation**, not a claim about the image (re-review N5): a
//! C++/CLI binary's native-only functions — CRT helpers, native exports,
//! `.pdata` entries with no `MethodDef` row — are in no map this crate
//! builds today, and the `PE0103` note says so. Mapping both halves needs
//! the loader to map a managed image, which it refuses (`PE0006`); until
//! then a consumer that needs the native half of a mixed-mode image has to
//! map it itself.
//!
//! # Data symbols
//!
//! [`DataSymbol`]s name what is not code where it sits: vtables (`??_7…`,
//! `_ZTV…`) and every RTTI object (`??_R0`..`??_R4`, `_ZTI`, `_ZTS`, …) with
//! the names type recovery computes, the Guard tables and the SafeSEH table
//! under the MSVC linker's own symbol names (`__guard_fids_table`, …), each
//! IAT slot as `__imp_<name>`, the TLS directory (`_tls_used`) and its
//! callback array, the load config (`_load_config_used`), the export
//! directory, and every export that names data. [`FunctionMap::lookup`]
//! answers for both and says which ([`Hit`]).

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use anyhow::Result;
use object::pe;
use remu64::memory::MemoryTrait;

use crate::clr_metadata::{ClrMetadataError, IlBody, ManagedImage, Token};
use crate::diagnostics::{self, Diagnostics, Refusal};
use crate::pe_exception::{
    HandlerNames, PeRuntimeFunction, RUNTIME_FUNCTION_INDIRECT, UNW_FLAG_CHAININFO,
    UNW_FLAG_EHANDLER, UNW_FLAG_UHANDLER, chain_parent, read_pe_exception_directory,
    read_unwind_info,
};
use crate::pe_exports::{PeExport, PeExportTarget, read_pe_exports};
use crate::pe_image::PeImage;
use crate::pe_imports::{ImportName, PeImport, read_pe_imports};
use crate::pe_load_config::{
    GuardTable, guard_table_stride, read_guard_table, read_guard_table_declaration,
    read_pe_load_config, read_se_handler_table,
};
use crate::pe_seeds::{CxxFuncletKind, EntryKind, cxx_seeds, scope_seeds};
use crate::rtti::{ClassId, SlotKind, TypeInfo, VTable};

// ===========================================================================
// The vocabulary
// ===========================================================================

/// What a function is called.
///
/// `#[non_exhaustive]`: a later source of names (a recursive-descent pass,
/// a signature library) adds a variant without breaking a match.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum Name {
    /// An export's name. When several names export one address the
    /// primary is the one with the **highest ordinal** and the others are
    /// [`Function::aliases`] — see the module doc for the measurement that
    /// chose the rule.
    Exported(String),
    /// An export with no name, only an ordinal: `#<ordinal>`, the spelling
    /// `GetProcAddress(module, MAKEINTRESOURCE(ordinal))` answers to and the
    /// one this crate's symbolizer has always printed.
    ExportedOrdinal(u16),
    /// Named by the optional header: `DllEntryPoint` for a DLL's
    /// `AddressOfEntryPoint`, `start` for an executable's — IDA's words.
    HeaderDerived(HeaderName),
    /// Entry `index` of the TLS callback array: `TlsCallback_<index>`.
    TlsCallback {
        /// Its position in the array.
        index: u32,
    },
    /// A one-instruction `jmp [slot]` whose slot is this import's.
    ImportThunk {
        /// The library the descriptor names, as spelled there.
        library: String,
        /// The import.
        name: ImportName,
    },
    /// The method in slot `slot` of `class`'s vtable — only when every
    /// vtable naming this function is of that class, or of classes that
    /// all derive from it with the method at the same slot (an inherited,
    /// not overridden, method). A function two unrelated hierarchies
    /// share (`_purecall`, an identical-code-folded body) is not named
    /// this way; its [`Evidence::VtableSlot`] entries say where it is.
    VtableSlot {
        /// The class, demangled (`ns::Widget`).
        class: String,
        /// The MSVC `{for `Base'}` qualifier, when the vtable is the one a
        /// base subobject uses.
        for_base: Option<String>,
        /// The slot index from the address point.
        slot: u16,
    },
    /// No table names it: rendered `sub_<VA>` (upper-case hex, no `0x`),
    /// IDA's spelling.
    Synthetic,
    /// A managed method, from its `MethodDef` row: rendered
    /// `Namespace.Type+Nested::Method`, the owning type in reflection's
    /// spelling and the method as the metadata spells it (`.ctor`,
    /// `System.IDisposable.Dispose` for an explicit implementation).
    ManagedMethod {
        /// The owning type's full name.
        type_name: String,
        /// The method's name.
        method: String,
    },
}

/// The names the optional header gives a function.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum HeaderName {
    /// A DLL's `AddressOfEntryPoint`: `DllEntryPoint`.
    DllEntryPoint,
    /// An executable's `AddressOfEntryPoint`: `start`.
    Start,
}

impl HeaderName {
    /// The word IDA prints.
    pub fn as_str(self) -> &'static str {
        match self {
            HeaderName::DllEntryPoint => "DllEntryPoint",
            HeaderName::Start => "start",
        }
    }
}

impl Name {
    /// The name as a listing prints it, for a function at virtual address
    /// `va`.
    pub fn render(&self, va: u64) -> String {
        match self {
            Name::Exported(name) => name.clone(),
            Name::ExportedOrdinal(ordinal) => format!("#{ordinal}"),
            Name::HeaderDerived(name) => name.as_str().to_string(),
            Name::TlsCallback { index } => format!("TlsCallback_{index}"),
            Name::ImportThunk { library, name } => import_spelling(library, name),
            Name::VtableSlot {
                class,
                for_base,
                slot,
            } => match for_base {
                Some(base) => format!("{class}::vftable{{for `{base}'}}[{slot}]"),
                None => format!("{class}::vftable[{slot}]"),
            },
            Name::Synthetic => format!("sub_{va:X}"),
            Name::ManagedMethod { type_name, method } => format!("{type_name}::{method}"),
        }
    }
}

/// How an import is spelled wherever this crate names one: its name, or
/// `LIBRARY#ordinal` for an import by ordinal — the spelling
/// [`crate::pe_imports::PeImport::trampoline_name`] uses, and the one the
/// symbolizer's IAT-value symbols use too (fix round 1, M3).
pub fn import_spelling(library: &str, name: &ImportName) -> String {
    match name {
        ImportName::Named(name) => name.clone(),
        ImportName::Ordinal(ordinal) => format!("{library}#{ordinal}"),
    }
}

/// Which table a name came from — never blank.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum NameSource {
    /// The export directory.
    ExportTable,
    /// `AddressOfEntryPoint` in the optional header.
    EntryPoint,
    /// The TLS directory (a callback, the directory itself, the array).
    TlsDirectory,
    /// The import directory: the import an import thunk jumps through, or
    /// an IAT slot.
    ImportDirectory,
    /// Type recovery ([`crate::rtti`]): a vtable slot, a vtable, an RTTI
    /// object — names computed by the compiler's rule, not read.
    Rtti,
    /// The load configuration directory (the Guard tables, the SafeSEH
    /// table, the structure itself).
    LoadConfig,
    /// The optional header's data-directory array (the export directory's
    /// extent).
    DataDirectory,
    /// No table: the name is the address ([`Name::Synthetic`]).
    Address,
    /// The .NET metadata tables ([`crate::clr_metadata`]): a `MethodDef`
    /// row's name and its type's.
    ClrMetadata,
}

impl NameSource {
    /// A short word for messages and listings.
    pub fn label(self) -> &'static str {
        match self {
            NameSource::ExportTable => "export table",
            NameSource::EntryPoint => "entry point",
            NameSource::TlsDirectory => "TLS directory",
            NameSource::ImportDirectory => "import directory",
            NameSource::Rtti => "RTTI",
            NameSource::LoadConfig => "load config",
            NameSource::DataDirectory => "data directory",
            NameSource::Address => "address",
            NameSource::ClrMetadata => "CLR metadata",
        }
    }
}

/// One reason this crate calls an address a function start.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum Evidence {
    /// A primary `RUNTIME_FUNCTION`: its `Begin` is this start.
    Pdata {
        /// `BeginAddress`.
        begin: u32,
        /// `EndAddress`.
        end: u32,
    },
    /// A chained fragment of this function (`UNW_FLAG_CHAININFO`, or a
    /// `RUNTIME_FUNCTION_INDIRECT` entry naming it).
    Fragment {
        /// The fragment's `BeginAddress`.
        begin: u32,
        /// Its `EndAddress`.
        end: u32,
    },
    /// A seed a header or table names ([`crate::pe_seeds::EntryKind`]):
    /// the entry point, a TLS callback, a Guard CF entry, a SafeSEH
    /// handler, an export, a scope or C++ EH funclet.
    Seed(EntryKind),
    /// The language-specific handler an `UNWIND_INFO` names.
    ExceptionHandler,
    /// Slot `slot` of the vtable at `vtable`, of `class` when type
    /// recovery knows it.
    VtableSlot {
        /// The vtable's address point.
        vtable: u64,
        /// The class, demangled.
        class: Option<String>,
        /// The slot index.
        slot: u16,
    },
    /// The start is a `jmp [slot]` through the IAT slot at `iat_rva`.
    ImportThunk {
        /// The slot's RVA.
        iat_rva: u32,
    },
    /// A managed method's `MethodDef` row names this RVA as its body.
    MethodDef {
        /// The row's token.
        token: Token,
    },
}

/// What a function's bytes are: machine code for the image's architecture,
/// or .NET IL, which a disassembler for the machine must not decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum FunctionCode {
    /// Machine code: every function of a native map, and a managed
    /// method whose `MethodImplAttributes` code type is `Native` (C++/CLI).
    Native,
    /// An IL method body: the start is its method header, not an
    /// instruction.
    Il,
}

/// One function the image's tables know.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct Function {
    /// Its first byte, as an RVA.
    pub start: u32,
    /// `start..end` from its primary `RUNTIME_FUNCTION` — `None` when this
    /// crate measured no extent (x86; an x64 function without `.pdata`; a
    /// start a table names inside another function's extent). Never an
    /// estimate.
    pub extent: Option<Range<u32>>,
    /// The chained fragments `.pdata` joins to it (a hot/cold split, a
    /// separated epilogue), in address order. An address inside one is
    /// this function's.
    pub fragments: Vec<Range<u32>>,
    /// Its name.
    pub name: Name,
    /// Which table the name came from.
    pub source: NameSource,
    /// Every other name a table gives the same start — export aliases
    /// (identical-code folding, `NtClose`/`ZwClose`), and a header, TLS,
    /// import-thunk or vtable name that a higher-ranked name outranked —
    /// each with its source, in rank order. [`name`](Self::name) is never
    /// repeated here.
    pub aliases: Vec<(Name, NameSource)>,
    /// Every reason it is a start, in the order the tables were read.
    pub evidence: Vec<Evidence>,
    /// What its bytes are: [`FunctionCode::Il`] for a managed image's IL
    /// method, [`FunctionCode::Native`] otherwise. A consumer that
    /// disassembles function starts decodes only the native ones.
    pub code: FunctionCode,
}

impl Function {
    /// Every name, the primary first, as a listing prints them.
    pub fn names_at(&self, base: u64) -> Vec<String> {
        let va = base.saturating_add(u64::from(self.start));
        std::iter::once(self.name.render(va))
            .chain(self.aliases.iter().map(|(name, _)| name.render(va)))
            .collect()
    }

    /// The name as a listing prints it, for the image mapped at `base`.
    pub fn name_at(&self, base: u64) -> String {
        self.name.render(base.saturating_add(u64::from(self.start)))
    }

    /// Whether `rva` is inside the extent or a fragment.
    pub fn contains(&self, rva: u32) -> bool {
        self.extent.as_ref().is_some_and(|e| e.contains(&rva))
            || self.fragments.iter().any(|f| f.contains(&rva))
    }
}

/// What a data symbol names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum DataKind {
    /// A vtable (MSVC `??_7`: the address point; Itanium `_ZTV`: the group
    /// from its first word).
    VTable,
    /// An RTTI object: `??_R0`..`??_R4`, `_ZTI`, `_ZTS`, `_ZTT`, `_ZTC`.
    Rtti,
    /// A type descriptor no class owns (`.H`, `_ZTIi`).
    TypeDescriptor,
    /// A Guard table or the SafeSEH table.
    GuardTable,
    /// One IAT slot.
    IatSlot,
    /// The TLS directory.
    TlsDirectory,
    /// The TLS callback array.
    TlsCallbackArray,
    /// The load configuration structure.
    LoadConfig,
    /// The export directory.
    ExportDirectory,
    /// An export that names data.
    ExportedData,
}

/// One data symbol.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct DataSymbol {
    /// Where it starts, as an RVA.
    pub start: u32,
    /// `start..end`, or `None` when its size is not stated anywhere (an
    /// exported variable, an Itanium type descriptor of a non-class type).
    pub extent: Option<Range<u32>>,
    /// Its name, in the spelling the linker or the RTTI uses where there is
    /// one (`??_7Foo@@6B@`, `__guard_fids_table`, `__imp_CreateFileW`,
    /// `_tls_used`), a descriptive one where there is none
    /// (`ExportDirectory`, `TlsCallbackArray`).
    pub name: String,
    /// Which table the name came from.
    pub source: NameSource,
    /// What it is.
    pub kind: DataKind,
}

/// What [`FunctionMap::lookup`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hit<'a> {
    /// A function: `rva` is inside its extent or a fragment, or is its
    /// start.
    Function(&'a Function),
    /// A data symbol: `rva` is inside its extent, or is its start.
    Data(&'a DataSymbol),
}

/// [`Hit`] as indices, for the symbolizer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IndexedHit {
    /// A function, and the RVA an offset is measured from: the function's
    /// start, or — for an address in a chained fragment placed **below**
    /// the start, which `.pdata` allows — that fragment's own begin.
    Function {
        index: usize,
        from: u32,
    },
    Data(usize),
}

/// Every function and data symbol an image's own tables know — see the
/// module doc.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct FunctionMap {
    base: u64,
    is_64_bit: bool,
    functions: Vec<Function>,
    data: Vec<DataSymbol>,
    /// `(begin, end, index into functions)` of every extent and fragment,
    /// sorted by `begin`.
    ranges: Vec<(u32, u32, u32)>,
    /// Disjoint `(begin, end, index into data)` segments, sorted: in each,
    /// the data symbol with the greatest start among those covering it —
    /// built once by a sweep, so a lookup is one binary search whatever the
    /// symbols' overlap (fix round 1, M7: a hostile export-directory size
    /// covering the image no longer turns each lookup into a walk).
    data_segments: Vec<(u32, u32, u32)>,
    /// Comparisons and steps the build made resolving starts against
    /// extents and fragments, following chains and naming vtable slots —
    /// what [`build_work`](Self::build_work) reports.
    work: u64,
    diagnostics: Diagnostics,
    /// The metadata of a managed image ([`FunctionMap::of_managed`]);
    /// `None` for a native one.
    managed: Option<Box<ManagedImage>>,
}

// ===========================================================================
// Building
// ===========================================================================

/// The x64 `jmp [rip+disp32]` / x86 `jmp [disp32]` opcode, with an optional
/// REX.W prefix on x64 (MSVC emits `48 FF 25` for hot-patchable thunks;
/// `crate::unwind` measured the prefix range).
fn thunk_slot(image: &PeImage, rva: u32) -> Option<u32> {
    let bytes = image.image();
    let start = rva as usize;
    let mut at = start;
    if image.is_64_bit() && bytes.get(at).is_some_and(|b| (0x48..=0x4f).contains(b)) {
        at += 1;
    }
    let op = bytes.get(at..at.checked_add(6)?)?;
    if op[0] != 0xFF || op[1] != 0x25 {
        return None;
    }
    let disp = i32::from_le_bytes([op[2], op[3], op[4], op[5]]);
    let next = u32::try_from(at.checked_add(6)?).ok()?;
    if image.is_64_bit() {
        u32::try_from(i64::from(next) + i64::from(disp)).ok()
    } else {
        u32::try_from(u64::from(disp as u32).checked_sub(image.base())?).ok()
    }
}

/// `va` as an RVA of `image`, when it lies inside it.
fn rva_of(image: &PeImage, va: u64) -> Option<u32> {
    va.checked_sub(image.base())
        .filter(|rva| *rva < image.size_of_image())
        .and_then(|rva| u32::try_from(rva).ok())
}

/// The collector the sources write into.
struct Builder<'a> {
    image: &'a PeImage,
    starts: BTreeMap<u32, Vec<Evidence>>,
    data: Vec<DataSymbol>,
    diagnostics: Diagnostics,
    /// See [`FunctionMap::build_work`].
    work: u64,
}

impl Builder<'_> {
    /// A table the map reads was refused: named, and the map goes on.
    fn refused(&mut self, what: &str, error: &anyhow::Error) {
        self.diagnostics.push(Refusal::degraded(
            what.to_string(),
            format!(
                "the {what} was refused by its reader and the function map is built without it: {error:#}"
            ),
            diagnostics::FUNCTION_MAP_SOURCE_REFUSED,
        ));
    }

    /// A start `what` names at `rva`, held to a code section like every
    /// seed ([`crate::pe_seeds`]'s `PE0018`).
    fn start(&mut self, rva: Option<u32>, va: u64, evidence: Evidence, what: &str) {
        match rva.filter(|&rva| self.image.is_code_rva(rva)) {
            Some(rva) => self.starts.entry(rva).or_default().push(evidence),
            None => self.diagnostics.push(Refusal::degraded(
                what.to_string(),
                format!(
                    "the {what} at {va:#x} lies outside every executable section of the image mapped at {:#x}; it is not a function start",
                    self.image.base()
                ),
                diagnostics::SEED_OUTSIDE_CODE,
            )),
        }
    }

    fn data(
        &mut self,
        start: u32,
        len: Option<u32>,
        name: String,
        source: NameSource,
        kind: DataKind,
    ) {
        let extent = len.and_then(|len| start.checked_add(len).map(|end| start..end));
        self.data.push(DataSymbol {
            start,
            extent,
            name,
            source,
            kind,
        });
    }
}

/// `.pdata`'s primaries and the fragments joined to each, by the rule
/// `crate::pointer_tables` uses (task 6b, fix round 1, review I-7): a
/// `UNW_FLAG_CHAININFO` entry is a fragment of what [`chain_parent`]
/// answers; a `RUNTIME_FUNCTION_INDIRECT` entry is a fragment of the entry
/// its `UnwindData` names (`RtlLookupFunctionEntry` answers that entry for
/// any address in the indirect one's range). A chain that cannot be
/// resolved leaves the entry a function of its own, named (`PE0094`).
fn primaries(
    table: &[PeRuntimeFunction],
    memory: &dyn MemoryTrait,
    base: u64,
    diagnostics: &mut Diagnostics,
    work: &mut u64,
) -> Vec<usize> {
    let mut primary_of: Vec<usize> = (0..table.len()).collect();
    let unjoined = |diagnostics: &mut Diagnostics, entry: &PeRuntimeFunction, why: String| {
        diagnostics.push(Refusal::degraded(
            format!("RUNTIME_FUNCTION at RVA {:#x}", entry.begin),
            format!(
                "the chain of the entry (begin {:#x}, end {:#x}) could not be resolved, so the function map lists it as a function of its own: {why}",
                entry.begin, entry.end
            ),
            diagnostics::FUNCTION_MAP_FRAGMENT_UNJOINED,
        ))
    };
    let index_of = |begin: u32| table.binary_search_by_key(&begin, |e| e.begin).ok();
    for (index, entry) in table.iter().enumerate() {
        let from = if entry.unwind_info & RUNTIME_FUNCTION_INDIRECT != 0 {
            let target_rva = entry.unwind_info & !RUNTIME_FUNCTION_INDIRECT;
            let mut raw = [0u8; 12];
            let read = base
                .checked_add(u64::from(target_rva))
                .is_some_and(|va| memory.read(va, &mut raw).is_ok());
            let target = PeRuntimeFunction::from_bytes(&raw);
            match index_of(target.begin).filter(|&i| read && table[i] == target) {
                Some(i) if i != index => i,
                _ => {
                    unjoined(
                        diagnostics,
                        entry,
                        format!(
                            "its UnwindData is RUNTIME_FUNCTION_INDIRECT to RVA {target_rva:#x}, which holds no entry of the exception directory"
                        ),
                    );
                    continue;
                }
            }
        } else {
            index
        };
        let from_entry = table[from];
        let chained = from_entry.unwind_info & RUNTIME_FUNCTION_INDIRECT != 0
            || read_unwind_info(memory, base, from_entry.unwind_info)
                .is_ok_and(|info| info.flags & UNW_FLAG_CHAININFO != 0);
        let primary = if chained {
            match chain_parent(table, memory, base, from) {
                Ok(parent) => parent.unwrap_or(from),
                Err(error) => {
                    unjoined(diagnostics, entry, format!("{error:#}"));
                    continue;
                }
            }
        } else {
            from
        };
        primary_of[index] = primary;
    }
    // An indirect entry may name an entry that is itself a fragment: follow
    // to the root. Each entry is resolved once (its root memoised), so the
    // whole pass is linear in the table (fix round 1, M6); a loop is refused.
    let direct = primary_of.clone();
    // 0 = unresolved, 1 = on the current path, 2 = resolved.
    let mut state = vec![0u8; table.len()];
    for start in 0..table.len() {
        if state[start] == 2 {
            continue;
        }
        let mut path = Vec::new();
        let mut at = start;
        let root = loop {
            *work += 1;
            match state[at] {
                2 => break Some(primary_of[at]),
                1 => break None,
                _ => {}
            }
            if direct[at] == at {
                state[at] = 2;
                break Some(at);
            }
            state[at] = 1;
            path.push(at);
            at = direct[at];
        };
        for &entry in &path {
            state[entry] = 2;
            match root {
                Some(root) => primary_of[entry] = root,
                None => {
                    unjoined(
                        diagnostics,
                        &table[entry],
                        "its chain of indirect and chained entries loops".to_string(),
                    );
                    primary_of[entry] = entry;
                }
            }
        }
    }
    primary_of
}

impl FunctionMap {
    /// The map of `image`, from its own tables and — when the caller has
    /// run type recovery — its vtables (`types`). Never fails: a table a
    /// reader refuses is left out and named (`PE0091`), see the module doc.
    pub fn of(image: &PeImage, types: Option<&TypeInfo>) -> FunctionMap {
        let base = image.base();
        let memory = image.as_memory();
        let mut b = Builder {
            image,
            starts: BTreeMap::new(),
            data: Vec::new(),
            diagnostics: Diagnostics::new(),
            work: 0,
        };
        let va = |rva: u32| base.saturating_add(u64::from(rva));

        // --- `.pdata`: extents, and fragments joined to their primary.
        let table = match read_pe_exception_directory(image) {
            Ok(table) => table,
            Err(error) => {
                b.refused("exception directory", &error);
                Vec::new()
            }
        };
        let primary_of = primaries(&table, &memory, base, &mut b.diagnostics, &mut b.work);
        // begin -> end of every primary; primary begin -> its fragments.
        let mut extents: BTreeMap<u32, u32> = BTreeMap::new();
        let mut fragments: BTreeMap<u32, Vec<Range<u32>>> = BTreeMap::new();
        let mut fragment_begins: BTreeMap<u32, u32> = BTreeMap::new();
        for (index, entry) in table.iter().enumerate() {
            let primary = table[primary_of[index]];
            if primary_of[index] == index {
                extents.insert(entry.begin, entry.end);
                b.starts
                    .entry(entry.begin)
                    .or_default()
                    .push(Evidence::Pdata {
                        begin: entry.begin,
                        end: entry.end,
                    });
            } else {
                fragments
                    .entry(primary.begin)
                    .or_default()
                    .push(entry.begin..entry.end);
                fragment_begins.insert(entry.begin, primary.begin);
            }
        }
        // The handler every primary's `UNWIND_INFO` names.
        for (index, entry) in table.iter().enumerate() {
            if primary_of[index] != index || entry.unwind_info & RUNTIME_FUNCTION_INDIRECT != 0 {
                continue;
            }
            if let Ok(info) = read_unwind_info(&memory, base, entry.unwind_info)
                && info.flags & UNW_FLAG_CHAININFO == 0
                && info.flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER) != 0
                && let Some(handler) = info.handler_rva
            {
                b.start(
                    Some(handler),
                    va(handler),
                    Evidence::ExceptionHandler,
                    "exception handler",
                );
            }
        }

        // --- The header: the entry point and the TLS callbacks.
        if let Some(entry) = image.entry_point_rva() {
            let kind = if image.is_dll() {
                EntryKind::DllMain
            } else {
                EntryKind::EntryPoint
            };
            b.start(Some(entry), va(entry), Evidence::Seed(kind), "entry point");
        }
        let callbacks = match image.tls_callbacks() {
            Ok(callbacks) => callbacks,
            Err(error) => {
                b.refused("TLS directory", &error);
                Vec::new()
            }
        };
        let mut tls_index: BTreeMap<u32, u32> = BTreeMap::new();
        for (index, callback) in callbacks.iter().enumerate() {
            let rva = rva_of(image, *callback);
            if let Some(rva) = rva {
                tls_index
                    .entry(rva)
                    .or_insert(u32::try_from(index).unwrap_or(u32::MAX));
            }
            b.start(
                rva,
                *callback,
                Evidence::Seed(EntryKind::TlsCallback),
                "TLS callback",
            );
        }

        // --- The load config: Guard CF and SafeSEH.
        match read_guard_table(image, GuardTable::CfFunction) {
            Ok(entries) => {
                for entry in entries {
                    b.start(
                        Some(entry.rva),
                        va(entry.rva),
                        Evidence::Seed(EntryKind::GuardCfFunction {
                            flags: entry.flags,
                            xfg_hash: None,
                        }),
                        "GuardCFFunctionTable entry",
                    );
                }
            }
            Err(error) => b.refused("GuardCFFunctionTable", &error),
        }
        match read_se_handler_table(image) {
            Ok(handlers) => {
                for rva in handlers {
                    b.start(
                        Some(rva),
                        va(rva),
                        Evidence::Seed(EntryKind::SeHandler),
                        "SEHandlerTable entry",
                    );
                }
            }
            Err(error) => b.refused("SEHandlerTable", &error),
        }

        // --- Exports: starts with names; a data export is data.
        let exports: Vec<PeExport> = match read_pe_exports(image) {
            Ok(exports) => exports,
            Err(error) => {
                b.refused("export directory", &error);
                Vec::new()
            }
        };
        let mut export_names: BTreeMap<u32, BTreeSet<(std::cmp::Reverse<u16>, String)>> =
            BTreeMap::new();
        let mut export_ordinals: BTreeMap<u32, u16> = BTreeMap::new();
        for export in &exports {
            let PeExportTarget::Address { rva } = export.target else {
                continue;
            };
            if rva == 0 {
                continue;
            }
            if image.is_code_rva(rva) {
                b.starts
                    .entry(rva)
                    .or_default()
                    .push(Evidence::Seed(EntryKind::Export {
                        ordinal: u32::from(export.ordinal),
                    }));
                match &export.name {
                    Some(name) => {
                        export_names
                            .entry(rva)
                            .or_default()
                            .insert((std::cmp::Reverse(export.ordinal), name.clone()));
                    }
                    None => {
                        let lowest = export_ordinals.entry(rva).or_insert(export.ordinal);
                        *lowest = (*lowest).min(export.ordinal);
                    }
                }
            } else if let Some(name) = &export.name
                && u64::from(rva) < image.size_of_image()
            {
                b.data(
                    rva,
                    None,
                    name.clone(),
                    NameSource::ExportTable,
                    DataKind::ExportedData,
                );
            }
        }
        if let Some((rva, size)) = image.data_directory(pe::IMAGE_DIRECTORY_ENTRY_EXPORT)
            && !exports.is_empty()
        {
            b.data(
                rva,
                Some(size),
                "ExportDirectory".to_string(),
                NameSource::DataDirectory,
                DataKind::ExportDirectory,
            );
        }

        // --- Imports: the thunks' names, and the IAT slots as data.
        let imports: Vec<PeImport> = match read_pe_imports(image) {
            Ok(imports) => imports,
            Err(error) => {
                b.refused("import directory", &error);
                Vec::new()
            }
        };
        let width: u32 = if image.is_64_bit() { 8 } else { 4 };
        let mut imports_by_slot: BTreeMap<u32, &PeImport> = BTreeMap::new();
        for import in &imports {
            imports_by_slot.insert(import.iat_rva, import);
            let name = match &import.name {
                ImportName::Named(name) => format!("__imp_{name}"),
                ImportName::Ordinal(ordinal) => format!("__imp_{}#{ordinal}", import.library),
            };
            b.data(
                import.iat_rva,
                Some(width),
                name,
                NameSource::ImportDirectory,
                DataKind::IatSlot,
            );
        }

        // --- Funclets: scope tables and C++ FuncInfo (x64 only; both are
        // empty without `.pdata`).
        if !table.is_empty() {
            let names = HandlerNames::new(image, &imports, &exports);
            let resolve = |va: u64| names.resolve(va);
            for (what, seeds) in [
                ("scope tables", scope_seeds(image, &resolve)),
                ("C++ FuncInfo", cxx_seeds(image, &resolve)),
            ] {
                match seeds {
                    Ok((seeds, _)) => {
                        for seed in seeds {
                            let is_start = matches!(
                                seed.kind,
                                EntryKind::ScopeFilter
                                    | EntryKind::ScopeHandler
                                    | EntryKind::CxxFunclet {
                                        kind: CxxFuncletKind::Catch | CxxFuncletKind::UnwindAction
                                    }
                            );
                            if is_start {
                                b.start(
                                    rva_of(image, seed.va),
                                    seed.va,
                                    Evidence::Seed(seed.kind),
                                    seed.kind.label(),
                                );
                            }
                        }
                    }
                    Err(error) => b.refused(what, &error),
                }
            }
        }

        // --- RTTI: vtable slots are starts; vtables and RTTI objects data.
        let mut vtable_claims: BTreeMap<u32, Vec<VtableClaim>> = BTreeMap::new();
        if let Some(types) = types {
            if types.image_base != base {
                b.diagnostics.push(Refusal::degraded(
                    "RTTI",
                    format!(
                        "the type recovery handed in is of an image mapped at {:#x}, not {base:#x}; its vtables are not used",
                        types.image_base
                    ),
                    diagnostics::FUNCTION_MAP_SOURCE_REFUSED,
                ));
            } else {
                // What type recovery itself left out or degraded is part of
                // what this map is missing: carried over, not dropped.
                for entry in types
                    .diagnostics
                    .iter()
                    .filter(|e| e.severity >= crate::diagnostics::Severity::Degraded)
                {
                    b.diagnostics.push(entry.clone());
                }
                for vtable in &types.vtables {
                    vtable_evidence(&mut b, types, vtable, &mut vtable_claims);
                }
                rtti_data(&mut b, types, width);
            }
        }

        // --- The load config, the Guard tables and SafeSEH, and TLS, as data.
        structure_data(&mut b, width);

        // --- Import thunks: a start that is one `jmp [slot]` of an import.
        let mut thunk_of: BTreeMap<u32, u32> = BTreeMap::new();
        for &start in b.starts.keys() {
            if let Some(slot) = thunk_slot(image, start)
                && imports_by_slot.contains_key(&slot)
            {
                thunk_of.insert(start, slot);
            }
        }
        for (&start, &slot) in &thunk_of {
            if let Some(evidence) = b.starts.get_mut(&start) {
                evidence.push(Evidence::ImportThunk { iat_rva: slot });
            }
        }

        // --- Resolve every start into a function. Every fragment range,
        // sorted, so "inside a fragment" is one binary search (fix round 1,
        // I2: it was a scan of every fragment per start, quadratic).
        let mut fragment_index: Vec<(u32, u32, u32)> = fragments
            .iter()
            .flat_map(|(&primary, list)| list.iter().map(move |f| (f.start, f.end, primary)))
            .collect();
        fragment_index.sort_unstable();
        let extent_index: Vec<(u32, u32)> = extents.iter().map(|(&b, &e)| (b, e)).collect();
        let starts = std::mem::take(&mut b.starts);
        let mut functions: Vec<Function> = Vec::with_capacity(starts.len());
        let mut joined: Vec<(u32, Vec<Evidence>)> = Vec::new();
        for (start, evidence) in starts {
            if let Some(&primary) = fragment_begins.get(&start) {
                // A table named a fragment's first byte: it is a chunk of
                // the primary's function, not a function.
                if evidence
                    .iter()
                    .any(|e| !matches!(e, Evidence::Pdata { .. }))
                {
                    b.diagnostics.push(Refusal::note(
                        format!("RVA {start:#x}"),
                        format!(
                            "a table names RVA {start:#x} ({}), which is the first byte of a chained fragment of the function at RVA {primary:#x}; it is joined to that function, not listed as one",
                            describe(&evidence)
                        ),
                        diagnostics::FUNCTION_MAP_START_INSIDE_FUNCTION,
                    ));
                }
                joined.push((primary, evidence));
                continue;
            }
            let extent = extents.get(&start).map(|&end| start..end);
            if extent.is_none() {
                // Inside another function's extent or fragment? Every
                // comparison the two searches make is counted where it is
                // made (fix round 2: the count was a formula charged per
                // start, so a scan put back beside it went unseen).
                let compared = std::cell::Cell::new(0u64);
                let at = extent_index.partition_point(|&(begin, _)| {
                    compared.set(compared.get() + 1);
                    begin < start
                });
                let inside = at
                    .checked_sub(1)
                    .map(|i| extent_index[i])
                    .filter(|&(_, end)| start < end)
                    .map(|(begin, _)| begin)
                    .or_else(|| {
                        let at = fragment_index.partition_point(|&(begin, _, _)| {
                            compared.set(compared.get() + 1);
                            begin <= start
                        });
                        at.checked_sub(1)
                            .map(|i| fragment_index[i])
                            .filter(|&(_, end, _)| start < end)
                            .map(|(_, _, primary)| primary)
                    });
                b.work += compared.get();
                if let Some(enclosing) = inside {
                    b.diagnostics.push(Refusal::note(
                        format!("RVA {start:#x}"),
                        format!(
                            "a table names RVA {start:#x} ({}) as a function start, and it lies inside the extent `.pdata` gives the function at RVA {enclosing:#x}; it is listed with no extent of its own, and an address there is answered as the enclosing function's",
                            describe(&evidence)
                        ),
                        diagnostics::FUNCTION_MAP_START_INSIDE_FUNCTION,
                    ));
                }
            }
            functions.push(Function {
                start,
                extent,
                fragments: fragments.get(&start).cloned().unwrap_or_default(),
                name: Name::Synthetic,
                source: NameSource::Address,
                aliases: Vec::new(),
                evidence,
                code: FunctionCode::Native,
            });
        }
        for (primary, evidence) in joined {
            if let Ok(index) = functions.binary_search_by_key(&primary, |f| f.start) {
                functions[index].evidence.extend(evidence);
            }
        }
        for function in &mut functions {
            function.fragments.sort_by_key(|f| f.start);
            for fragment in &function.fragments {
                function.evidence.push(Evidence::Fragment {
                    begin: fragment.start,
                    end: fragment.end,
                });
            }
        }

        // --- Names, by the rule in the module doc: every name a table gives
        // the start, in rank order; the first is the primary, the rest are
        // aliases.
        let mut ambiguous_vtable = 0usize;
        for function in &mut functions {
            let start = function.start;
            let mut names: Vec<(Name, NameSource)> = Vec::new();
            if let Some(exported) = export_names.get(&start) {
                // Highest ordinal first (the set is ordered by
                // `Reverse(ordinal)`).
                for (_, name) in exported {
                    names.push((Name::Exported(name.clone()), NameSource::ExportTable));
                }
            } else if let Some(&ordinal) = export_ordinals.get(&start) {
                names.push((Name::ExportedOrdinal(ordinal), NameSource::ExportTable));
            }
            if function
                .evidence
                .iter()
                .any(|e| matches!(e, Evidence::Seed(EntryKind::DllMain)))
            {
                names.push((
                    Name::HeaderDerived(HeaderName::DllEntryPoint),
                    NameSource::EntryPoint,
                ));
            } else if function
                .evidence
                .iter()
                .any(|e| matches!(e, Evidence::Seed(EntryKind::EntryPoint)))
            {
                names.push((
                    Name::HeaderDerived(HeaderName::Start),
                    NameSource::EntryPoint,
                ));
            }
            if let Some(&index) = tls_index.get(&start) {
                names.push((Name::TlsCallback { index }, NameSource::TlsDirectory));
            }
            if let Some(import) = thunk_of.get(&start).and_then(|s| imports_by_slot.get(s)) {
                names.push((
                    Name::ImportThunk {
                        library: import.library.clone(),
                        name: import.name.clone(),
                    },
                    NameSource::ImportDirectory,
                ));
            }
            if let Some(claims) = vtable_claims.get(&start) {
                match types.and_then(|t| vtable_name(t, claims, &mut b.work)) {
                    Some(name) => names.push((name, NameSource::Rtti)),
                    None => ambiguous_vtable += 1,
                }
            }
            let mut names = names.into_iter();
            let (name, source) = names
                .next()
                .unwrap_or((Name::Synthetic, NameSource::Address));
            function.name = name;
            function.source = source;
            function.aliases = names.collect();
        }
        if ambiguous_vtable > 0 {
            b.diagnostics.push(Refusal::note(
                "RTTI",
                format!(
                    "{ambiguous_vtable} function(s) sit in vtables of classes no one of which is a base of the others (a shared `_purecall`, an identical-code-folded body): not named after any one vtable; their Evidence::VtableSlot entries list every slot"
                ),
                diagnostics::FUNCTION_MAP_VTABLE_NAME_AMBIGUOUS,
            ));
        }

        // --- The lookup index.
        let mut ranges: Vec<(u32, u32, u32)> = Vec::new();
        for (index, function) in functions.iter().enumerate() {
            let index = u32::try_from(index).unwrap_or(u32::MAX);
            if let Some(extent) = &function.extent {
                ranges.push((extent.start, extent.end, index));
            }
            for fragment in &function.fragments {
                ranges.push((fragment.start, fragment.end, index));
            }
        }
        ranges.sort_unstable();
        let mut data = std::mem::take(&mut b.data);
        data.sort_by(|a, b| (a.start, &a.name).cmp(&(b.start, &b.name)));
        data.dedup_by(|a, b| a.start == b.start && a.name == b.name);
        let data_segments = data_segments(&data);

        // --- The summary.
        let with_extent = functions.iter().filter(|f| f.extent.is_some()).count();
        let named = functions
            .iter()
            .filter(|f| f.name != Name::Synthetic)
            .count();
        let mut by_source: BTreeMap<&'static str, usize> = BTreeMap::new();
        for function in &functions {
            *by_source.entry(function.source.label()).or_default() += 1;
        }
        b.diagnostics.push(Refusal::note(
            "function map",
            format!(
                "{} functions ({with_extent} with an extent from `.pdata`, {} without — {}), {named} named by a table ({}), {} data symbols; fragments joined: {}",
                functions.len(),
                functions.len() - with_extent,
                if image.is_64_bit() {
                    "an x64 function without `.pdata` has no measured extent"
                } else {
                    "a PE32 image has no `.pdata`, so no extent is measured"
                },
                by_source
                    .iter()
                    .map(|(source, count)| format!("{source} {count}"))
                    .collect::<Vec<_>>()
                    .join(", "),
                data.len(),
                fragment_begins.len()
            ),
            diagnostics::FUNCTION_MAP_SUMMARY,
        ));

        FunctionMap {
            base,
            is_64_bit: image.is_64_bit(),
            functions,
            data,
            ranges,
            data_segments,
            work: b.work,
            diagnostics: b.diagnostics,
            managed: None,
        }
    }

    /// The map of `image` with its type recovery run here
    /// ([`crate::rtti::recover_types`], no symbols) for the vtable-slot
    /// names and the RTTI data symbols. A refusal of type recovery
    /// (`TooManyClasses`, `TooManyVTables`, …) is a `PE0091` naming it, and
    /// the map is built without vtables — never a silent loss of those
    /// names (fix round 1, I5). What `PeSymbolizer` builds per module.
    pub fn of_with_type_recovery(image: &PeImage) -> FunctionMap {
        Self::of_with_types_result(image, crate::rtti::recover_types_typed(image, None))
    }

    /// [`of`](Self::of) over a type recovery's result, its refusal named.
    pub(crate) fn of_with_types_result(
        image: &PeImage,
        types: std::result::Result<TypeInfo, crate::rtti::PeRttiError>,
    ) -> FunctionMap {
        match types {
            Ok(types) => Self::of(image, Some(&types)),
            Err(error) => {
                let mut map = Self::of(image, None);
                map.diagnostics.push(Refusal::degraded(
                    "RTTI",
                    format!(
                        "type recovery was refused and the function map is built without vtables — no vtable-slot name and no RTTI data symbol: {error}"
                    ),
                    diagnostics::FUNCTION_MAP_SOURCE_REFUSED,
                ));
                map
            }
        }
    }

    /// The map of the module mapped at `base` in guest memory — a dump's
    /// module, or one an engine holds: [`PeImage::from_mapped_memory`], then
    /// [`of`](Self::of). An error only when the module's headers cannot be
    /// read as a PE's, or the loader refuses the image they describe.
    pub fn of_mapped_memory(
        memory: &dyn MemoryTrait,
        base: u64,
        types: Option<&TypeInfo>,
    ) -> Result<FunctionMap> {
        let image = PeImage::from_mapped_memory(memory, base)?;
        let mut map = FunctionMap::of(&image, types);
        let mut diagnostics = image.diagnostics().clone();
        diagnostics.entries.append(&mut map.diagnostics.entries);
        map.diagnostics = diagnostics;
        Ok(map)
    }

    /// The map of the image in `file`, whatever it is: a managed image's
    /// methods ([`of_managed`](Self::of_managed)), or a native image loaded
    /// at its preferred base ([`PeImage::load`]) and mapped with its type
    /// recovery ([`of_with_type_recovery`](Self::of_with_type_recovery)).
    /// An error when the loader refuses the native image, or the metadata
    /// reader the managed one.
    pub fn of_file(file: &[u8]) -> Result<FunctionMap> {
        if let Some(map) = Self::of_managed(file)? {
            return Ok(map);
        }
        let image = PeImage::load(file)?;
        let mut map = Self::of_with_type_recovery(&image);
        let mut diagnostics = image.diagnostics().clone();
        diagnostics.entries.append(&mut map.diagnostics.entries);
        map.diagnostics = diagnostics;
        Ok(map)
    }

    /// The map of a managed image — see the module doc's "A managed image":
    /// `Ok(None)` when `file` is a native image (no COM descriptor), the
    /// methods of its metadata otherwise, or the metadata reader's refusal.
    /// Nothing native is read: the loader refuses a managed image, and its
    /// only native code is the runtime's entry stub.
    pub fn of_managed(file: &[u8]) -> std::result::Result<Option<FunctionMap>, ClrMetadataError> {
        let Some(header) = crate::pe_clr::read_clr_header_typed(file)? else {
            return Ok(None);
        };
        let image = header.read_metadata(file)?;
        let (base, is_64_bit) = image_base_of(file)?;
        // Every method with an RVA, by start; several rows naming one RVA
        // (hostile, or a writer that shares bodies) give one function with
        // the others as aliases, the lowest token primary.
        let mut starts: BTreeMap<u32, Vec<ManagedStart>> = BTreeMap::new();
        let mut without_rva = 0usize;
        let mut native = 0usize;
        let mut unreadable = 0usize;
        let mut work: u64 = 0;
        for (ty, method) in image.methods() {
            work = work.saturating_add(1);
            let Some(rva) = method.rva else {
                without_rva += 1;
                continue;
            };
            let code = if method.is_native() {
                native += 1;
                FunctionCode::Native
            } else {
                FunctionCode::Il
            };
            if matches!(method.il_body, Some(Err(_))) {
                unreadable += 1;
            }
            let name = Name::ManagedMethod {
                type_name: ty.full_name.clone(),
                method: method.name.clone(),
            };
            // An unreadable header has no extent: nothing measured it.
            let len = method.il().map(IlBody::len);
            starts
                .entry(rva)
                .or_default()
                .push((method.token, name, len, code));
        }
        let mut functions = Vec::with_capacity(starts.len());
        for (start, mut rows) in starts {
            rows.sort_by_key(|(token, _, _, _)| *token);
            let extent = rows
                .iter()
                .filter_map(|(_, _, len, _)| *len)
                .max()
                .and_then(|len| start.checked_add(len))
                .map(|end| start..end);
            let evidence = rows
                .iter()
                .map(|(token, _, _, _)| Evidence::MethodDef { token: *token })
                .collect();
            // The primary row's code type: rows sharing a start with
            // different code types are hostile, and the lowest token wins
            // as it does for the name.
            let code = rows.first().map_or(FunctionCode::Il, |row| row.3);
            let mut names = rows.into_iter().map(|(_, name, _, _)| name);
            let name = names.next().unwrap_or(Name::Synthetic);
            functions.push(Function {
                start,
                extent,
                fragments: Vec::new(),
                name,
                source: NameSource::ClrMetadata,
                aliases: names.map(|n| (n, NameSource::ClrMetadata)).collect(),
                evidence,
                code,
            });
        }
        let mut ranges: Vec<(u32, u32, u32)> = functions
            .iter()
            .enumerate()
            .filter_map(|(index, f)| {
                let extent = f.extent.as_ref()?;
                Some((extent.start, extent.end, u32::try_from(index).ok()?))
            })
            .collect();
        ranges.sort_unstable();
        let methods = image.methods().count();
        let mut diagnostics = image.diagnostics.clone();
        diagnostics.push(Refusal::note(
            "function map",
            format!(
                "a managed image (metadata {}): {} types, {methods} methods — {} functions at an RVA ({} IL bodies with the extent their method header states, {unreadable} IL bodies whose header could not be read and so without one, {native} native methods without one), {without_rva} methods without an RVA (abstract, P/Invoke, runtime-implemented) in `managed()` only; every function's `code` says IL or native; the native entry point is the runtime's stub, not the program. This map is the metadata's rows and nothing else: a mixed-mode image's native-only functions (CRT helpers, native exports, .pdata entries with no MethodDef row) are not here, because the loader refuses a managed image and the native tables are not read",
                image.version,
                image.types.len(),
                functions.len(),
                functions.iter().filter(|f| f.extent.is_some()).count(),
            ),
            diagnostics::MANAGED_FUNCTION_MAP,
        ));
        Ok(Some(FunctionMap {
            base,
            is_64_bit,
            functions,
            data: Vec::new(),
            ranges,
            data_segments: Vec::new(),
            work,
            diagnostics,
            managed: Some(Box::new(image)),
        }))
    }

    /// The metadata of a managed image, when this map is one
    /// ([`of_managed`](Self::of_managed)): every type, method, field and
    /// parameter, the methods without an RVA among them.
    pub fn managed(&self) -> Option<&ManagedImage> {
        self.managed.as_deref()
    }

    /// The base the image was mapped at; every RVA here is above it.
    pub fn base(&self) -> u64 {
        self.base
    }

    /// PE32+ (`true`) or PE32.
    pub fn is_64_bit(&self) -> bool {
        self.is_64_bit
    }

    /// Every function, sorted by start.
    pub fn functions(&self) -> &[Function] {
        &self.functions
    }

    /// Every data symbol, sorted by start.
    pub fn data(&self) -> &[DataSymbol] {
        &self.data
    }

    /// What was refused, joined, left unnamed, and the summary (`PE0093`).
    pub fn diagnostics(&self) -> &Diagnostics {
        &self.diagnostics
    }

    /// The function that starts exactly at `rva`.
    pub fn function_starting_at(&self, rva: u32) -> Option<&Function> {
        self.functions
            .binary_search_by_key(&rva, |f| f.start)
            .ok()
            .map(|index| &self.functions[index])
    }

    /// The function `rva` is in: the one starting exactly there, else the
    /// one whose extent or fragment holds it (the entry with the greatest
    /// begin at or below `rva`, `RtlLookupFunctionEntry`'s rule).
    pub fn function_at(&self, rva: u32) -> Option<&Function> {
        self.functions
            .binary_search_by_key(&rva, |f| f.start)
            .ok()
            .or_else(|| self.containing_function(rva))
            .map(|index| &self.functions[index])
    }

    /// The function whose `.pdata` extent or fragment holds `rva`, ignoring
    /// starts — what `RtlLookupFunctionEntry` would answer.
    pub fn function_containing(&self, rva: u32) -> Option<&Function> {
        self.containing_function(rva)
            .map(|index| &self.functions[index])
    }

    /// The index of the function whose extent or fragment holds `rva`,
    /// and the begin of the range that holds it.
    fn containing_range(&self, rva: u32) -> Option<(usize, u32)> {
        let at = self.ranges.partition_point(|&(begin, _, _)| begin <= rva);
        let &(begin, end, index) = at.checked_sub(1).and_then(|i| self.ranges.get(i))?;
        (rva < end).then_some((index as usize, begin))
    }

    /// The index of the function whose extent or fragment holds `rva`.
    fn containing_function(&self, rva: u32) -> Option<usize> {
        self.containing_range(rva).map(|(index, _)| index)
    }

    /// The index of the data symbol `rva` is in (the one with the greatest
    /// start, when two overlap), or of the point symbol starting exactly
    /// there. One binary search over the disjoint segments, one over the
    /// symbols.
    fn containing_data(&self, rva: u32) -> Option<usize> {
        let exact = self.data.partition_point(|symbol| symbol.start < rva);
        let point = (exact..self.data.len())
            .take_while(|&i| self.data[i].start == rva)
            .find(|&i| self.data[i].extent.is_none());
        let at = self
            .data_segments
            .partition_point(|&(begin, _, _)| begin <= rva);
        let segment = at
            .checked_sub(1)
            .map(|i| self.data_segments[i])
            .filter(|&(_, end, _)| rva < end)
            .map(|(_, _, index)| index as usize);
        match (point, segment) {
            // The greater start wins; a point symbol at `rva` has the
            // greatest start there is.
            (Some(point), Some(segment)) if self.data[segment].start == rva => {
                Some(segment.min(point))
            }
            (Some(point), _) => Some(point),
            (None, segment) => segment,
        }
    }

    /// The data symbol `rva` is in (the one with the greatest start, when
    /// two overlap), or the one starting exactly there.
    pub fn data_at(&self, rva: u32) -> Option<&DataSymbol> {
        self.containing_data(rva).map(|index| &self.data[index])
    }

    /// What `rva` is: the function a table says **starts** exactly there
    /// (an export inside another function's extent — `ntdll`'s
    /// `ExpInterlockedPopEntrySListEnd`, a label inside
    /// `RtlInterlockedPopEntrySList` — is itself at its own address), else
    /// the function whose extent or fragment holds it, else the data symbol
    /// that holds it (or starts there).
    pub fn lookup(&self, rva: u32) -> Option<Hit<'_>> {
        Some(match self.lookup_indexed(rva)? {
            IndexedHit::Function { index, .. } => Hit::Function(&self.functions[index]),
            IndexedHit::Data(index) => Hit::Data(&self.data[index]),
        })
    }

    /// [`lookup`](Self::lookup) as indices into [`functions`](Self::functions)
    /// and [`data`](Self::data) — for the symbolizer, which keeps one
    /// `SymbolInfo` per entry.
    pub(crate) fn lookup_indexed(&self, rva: u32) -> Option<IndexedHit> {
        if let Ok(index) = self.functions.binary_search_by_key(&rva, |f| f.start) {
            return Some(IndexedHit::Function { index, from: rva });
        }
        if let Some((index, begin)) = self.containing_range(rva) {
            let start = self.functions[index].start;
            let from = if rva >= start { start } else { begin };
            return Some(IndexedHit::Function { index, from });
        }
        self.containing_data(rva).map(IndexedHit::Data)
    }

    /// How many comparisons and steps the build made resolving starts
    /// against `.pdata`'s extents and fragments (every comparison the binary
    /// searches make, counted inside them), following fragment chains, and
    /// naming vtable slots (every base-set membership test). The start
    /// resolution is `O(n log n)` (fix round 1, I2: a start inside nothing
    /// used to scan every fragment); the vtable naming is bounded by the
    /// slots times [`crate::limits::MAX_RTTI_BASES_PER_CLASS`] + 1, the RTTI
    /// ceilings multiplied — not `O(n log n)`. Reported so a test can hold
    /// the bound by count as well as by a clock ratio.
    pub fn build_work(&self) -> u64 {
        self.work
    }

    /// `function`'s name as a listing prints it.
    pub fn name_of(&self, function: &Function) -> String {
        function.name_at(self.base)
    }
}

/// One `MethodDef` row naming a start: its token, name, IL extent length and
/// code type.
type ManagedStart = (Token, Name, Option<u32>, FunctionCode);

/// `ImageBase` and PE32+-ness of `file`, from its optional header — the
/// base a managed image's RVAs are rendered against.
fn image_base_of(file: &[u8]) -> std::result::Result<(u64, bool), ClrMetadataError> {
    use object::read::pe::{ImageNtHeaders as _, ImageOptionalHeader as _, PeFile32, PeFile64};
    let not_pe = |error: object::Error| {
        ClrMetadataError::Header(crate::pe_provenance::PeProvenanceError::NtHeaders {
            detail: error.to_string(),
        })
    };
    match object::read::pe::optional_header_magic(file).map_err(not_pe)? {
        pe::IMAGE_NT_OPTIONAL_HDR64_MAGIC => {
            let parsed = PeFile64::parse(file).map_err(not_pe)?;
            Ok((parsed.nt_headers().optional_header().image_base(), true))
        }
        _ => {
            let parsed = PeFile32::parse(file).map_err(not_pe)?;
            Ok((parsed.nt_headers().optional_header().image_base(), false))
        }
    }
}

/// The disjoint segments of `data` (sorted by start): at every point, the
/// symbol with the greatest start among those whose extent covers it. A
/// sweep over the sorted starts with a heap of the open symbols, keyed by
/// start: `O(n log n)`, and `O(n)` segments.
fn data_segments(data: &[DataSymbol]) -> Vec<(u32, u32, u32)> {
    use std::collections::BinaryHeap;
    let mut boundaries: Vec<u32> = Vec::with_capacity(data.len() * 2);
    for symbol in data {
        if let Some(extent) = &symbol.extent
            && extent.start < extent.end
        {
            boundaries.push(extent.start);
            boundaries.push(extent.end);
        }
    }
    boundaries.sort_unstable();
    boundaries.dedup();
    let mut segments: Vec<(u32, u32, u32)> = Vec::new();
    // (start, index, end), greatest start on top.
    let mut open: BinaryHeap<(u32, u32, u32)> = BinaryHeap::new();
    let mut next = 0usize;
    for window in boundaries.windows(2) {
        let (from, to) = (window[0], window[1]);
        while next < data.len() && data[next].start <= from {
            if let Some(extent) = &data[next].extent
                && extent.start < extent.end
            {
                open.push((
                    extent.start,
                    u32::try_from(next).unwrap_or(u32::MAX),
                    extent.end,
                ));
            }
            next += 1;
        }
        while open.peek().is_some_and(|&(_, _, end)| end <= from) {
            open.pop();
        }
        // A symbol with a greater start that already ended may sit above
        // one still open: pop until the top covers `from`.
        let top = loop {
            match open.peek() {
                Some(&(_, _, end)) if end <= from => {
                    open.pop();
                }
                other => break other.copied(),
            }
        };
        if let Some((_, index, _)) = top {
            match segments.last_mut() {
                Some(last) if last.1 == from && last.2 == index => last.1 = to,
                _ => segments.push((from, to, index)),
            }
        }
    }
    segments
}

/// The evidence as a short list, for a message.
fn describe(evidence: &[Evidence]) -> String {
    evidence
        .iter()
        .map(|e| match e {
            Evidence::Pdata { .. } => "a .pdata entry".to_string(),
            Evidence::Fragment { .. } => "a chained fragment".to_string(),
            Evidence::Seed(kind) => kind.label().to_string(),
            Evidence::ExceptionHandler => "an exception handler".to_string(),
            Evidence::VtableSlot { .. } => "a vtable slot".to_string(),
            Evidence::ImportThunk { .. } => "an import thunk".to_string(),
            Evidence::MethodDef { .. } => "a MethodDef row".to_string(),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// One vtable's claim on a function: the vtable's class, its MSVC
/// `{for `Base'}` class, and the slot.
type VtableClaim = (Option<ClassId>, Option<ClassId>, u16);

/// Record every code slot of `vtable` as a start, and its claim.
fn vtable_evidence(
    b: &mut Builder<'_>,
    types: &TypeInfo,
    vtable: &VTable,
    claims: &mut BTreeMap<u32, Vec<VtableClaim>>,
) {
    let class_name = vtable
        .class
        .and_then(|id| types.try_class(id))
        .map(|c| c.name.clone());
    for (index, slot) in vtable.slots.iter().enumerate() {
        if !matches!(
            slot.kind,
            SlotKind::FunctionEntry | SlotKind::Code | SlotKind::Thunk
        ) {
            continue;
        }
        let Ok(index) = u16::try_from(index) else {
            break;
        };
        let rva = rva_of(b.image, slot.va);
        b.start(
            rva,
            slot.va,
            Evidence::VtableSlot {
                vtable: vtable.va,
                class: class_name.clone(),
                slot: index,
            },
            "vtable slot",
        );
        if let Some(rva) = rva.filter(|&rva| b.image.is_code_rva(rva)) {
            claims
                .entry(rva)
                .or_default()
                .push((vtable.class, vtable.for_base, index));
        }
    }
}

/// The vtable name of a function every claim of which is one class, or
/// classes all deriving from one of them at the same slot. The claims are
/// deduplicated first, and the root is found by intersecting each claiming
/// class's `{itself} ∪ all_bases` — at most
/// [`crate::limits::MAX_RTTI_BASES_PER_CLASS`] + 1 per class, stopping as
/// soon as the intersection is empty (fix round 1, M6: it was every
/// candidate against every claim against every base).
fn vtable_name(types: &TypeInfo, claims: &[VtableClaim], work: &mut u64) -> Option<Name> {
    let (_, first_base, first_slot) = *claims.first()?;
    let mut distinct: Vec<VtableClaim> = claims.to_vec();
    distinct.sort_unstable();
    distinct.dedup();
    *work += distinct.len() as u64;
    let classes: Vec<ClassId> = distinct
        .iter()
        .map(|&(class, _, _)| class)
        .collect::<Option<Vec<_>>>()?;
    let (class, for_base) = if distinct.len() == 1 {
        (classes[0], first_base)
    } else if distinct.iter().all(|&(_, _, slot)| slot == first_slot) {
        let with_bases = |class: ClassId| -> BTreeSet<ClassId> {
            let mut set: BTreeSet<ClassId> = types
                .hierarchy
                .try_all_bases(class)
                .map(|bases| bases.iter().map(|b| b.base).collect())
                .unwrap_or_default();
            set.insert(class);
            set
        };
        let mut common = with_bases(classes[0]);
        for &class in &classes[1..] {
            let bases = with_bases(class);
            *work += bases.len() as u64;
            common.retain(|candidate| {
                *work += 1;
                bases.contains(candidate)
            });
            if common.is_empty() {
                return None;
            }
        }
        // The root: the common class every claiming class is, or derives
        // from — one of the claimants.
        let root = classes.iter().copied().find(|c| common.contains(c))?;
        (root, None)
    } else {
        return None;
    };
    Some(Name::VtableSlot {
        class: types.try_class(class)?.name.clone(),
        for_base: for_base
            .and_then(|b| types.try_class(b))
            .map(|c| c.name.clone()),
        slot: first_slot,
    })
}

/// The vtables and RTTI objects as data symbols.
fn rtti_data(b: &mut Builder<'_>, types: &TypeInfo, width: u32) {
    for vtable in &types.vtables {
        let (Some(symbol), Some(start)) = (&vtable.symbol, rva_of(b.image, vtable.symbol_va))
        else {
            continue;
        };
        let slots = u32::try_from(vtable.slots.len()).unwrap_or(u32::MAX);
        let end = rva_of(b.image, vtable.va)
            .and_then(|point| point.checked_add(slots.checked_mul(width)?))
            .filter(|&end| end > start);
        b.data(
            start,
            end.map(|end| end - start),
            symbol.clone(),
            NameSource::Rtti,
            DataKind::VTable,
        );
    }
    let mut owned: BTreeSet<u64> = BTreeSet::new();
    for class in &types.classes {
        for object in &class.rtti_objects {
            owned.insert(object.va);
            if let Some(start) = rva_of(b.image, object.va) {
                b.data(
                    start,
                    Some(object.len),
                    object.symbol.clone(),
                    NameSource::Rtti,
                    DataKind::Rtti,
                );
            }
        }
    }
    for descriptor in &types.type_descriptors {
        if owned.contains(&descriptor.va) {
            continue;
        }
        let Some(start) = rva_of(b.image, descriptor.va) else {
            continue;
        };
        // MSVC's `TypeDescriptor` is `pVFTable`, `spare`, then `name[]` with
        // its NUL: its length is stated by its own name. An Itanium
        // `type_info`'s is its class's, which a non-class one does not say.
        let len = match descriptor.abi {
            crate::rtti::Abi::Msvc => u32::try_from(descriptor.raw_name.len())
                .ok()
                .and_then(|n| n.checked_add(1)?.checked_add(2 * width)),
            _ => None,
        };
        b.data(
            start,
            len,
            descriptor.symbol.clone(),
            NameSource::Rtti,
            DataKind::TypeDescriptor,
        );
    }
}

/// The load config, the Guard tables, SafeSEH and TLS as data symbols —
/// only what their readers read without refusal (a refusal was already
/// named when the table was read as a source of starts).
fn structure_data(b: &mut Builder<'_>, width: u32) {
    let image = b.image;
    if let Some((rva, _)) = image.data_directory(pe::IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG)
        && let Ok(Some(config)) = read_pe_load_config(image)
    {
        b.data(
            rva,
            Some(config.size),
            "_load_config_used".to_string(),
            NameSource::LoadConfig,
            DataKind::LoadConfig,
        );
        let stride = config
            .guard_flags
            .map(guard_table_stride)
            .and_then(|s| u32::try_from(s).ok());
        for (table, name) in [
            (GuardTable::CfFunction, "__guard_fids_table"),
            (GuardTable::AddressTakenIatEntry, "__guard_iat_table"),
            (GuardTable::LongJumpTarget, "__guard_longjmp_table"),
            (GuardTable::EhContinuation, "__guard_eh_cont_table"),
        ] {
            let (Ok(Some((va, count))), Some(stride)) =
                (read_guard_table_declaration(image, table), stride)
            else {
                continue;
            };
            if va == 0 || count == 0 || read_guard_table(image, table).is_err() {
                continue;
            }
            let Some(start) = rva_of(image, va) else {
                continue;
            };
            let len = u32::try_from(count)
                .ok()
                .and_then(|count| count.checked_mul(stride));
            b.data(
                start,
                len,
                name.to_string(),
                NameSource::LoadConfig,
                DataKind::GuardTable,
            );
        }
        if let Some((va, count)) = config.se_handler_table
            && va != 0
            && count != 0
            && read_se_handler_table(image).is_ok()
            && let Some(start) = rva_of(image, va)
        {
            let len = u32::try_from(count).ok().and_then(|c| c.checked_mul(4));
            b.data(
                start,
                len,
                "__safe_se_handler_table".to_string(),
                NameSource::LoadConfig,
                DataKind::GuardTable,
            );
        }
    }
    if let Some((rva, _)) = image.data_directory(pe::IMAGE_DIRECTORY_ENTRY_TLS)
        && let Ok(Some(tls)) = image.tls_directory()
    {
        b.data(
            rva,
            Some(if image.is_64_bit() { 0x28 } else { 0x18 }),
            "_tls_used".to_string(),
            NameSource::TlsDirectory,
            DataKind::TlsDirectory,
        );
        if tls.callbacks_address != 0
            && let Some(start) = rva_of(image, tls.callbacks_address)
        {
            let entries = u32::try_from(tls.callbacks.len())
                .ok()
                .and_then(|n| n.checked_add(1)?.checked_mul(width));
            b.data(
                start,
                entries,
                "TlsCallbackArray".to_string(),
                NameSource::TlsDirectory,
                DataKind::TlsCallbackArray,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A PE32+ image with nothing in it but a `.text`.
    fn bare_image() -> PeImage {
        let mut file = vec![0u8; 0x600];
        file[0..2].copy_from_slice(b"MZ");
        file[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        file[0x40..0x44].copy_from_slice(b"PE\0\0");
        let coff = 0x44;
        file[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
        file[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
        file[coff + 16..coff + 18].copy_from_slice(&0xF0u16.to_le_bytes());
        let optional = coff + 20;
        file[optional..optional + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        file[optional + 24..optional + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
        file[optional + 32..optional + 36].copy_from_slice(&0x1000u32.to_le_bytes());
        file[optional + 36..optional + 40].copy_from_slice(&0x200u32.to_le_bytes());
        file[optional + 56..optional + 60].copy_from_slice(&0x2000u32.to_le_bytes());
        file[optional + 60..optional + 64].copy_from_slice(&0x400u32.to_le_bytes());
        file[optional + 108..optional + 112].copy_from_slice(&16u32.to_le_bytes());
        let section = optional + 0xF0;
        file[section..section + 5].copy_from_slice(b".text");
        file[section + 8..section + 12].copy_from_slice(&0x100u32.to_le_bytes());
        file[section + 12..section + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        file[section + 16..section + 20].copy_from_slice(&0x200u32.to_le_bytes());
        file[section + 20..section + 24].copy_from_slice(&0x400u32.to_le_bytes());
        file[section + 36..section + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
        PeImage::load(&file).expect("the bare image loads")
    }

    /// Fix round 1, I5: a refused type recovery is named on the map, never
    /// swallowed (`recover_types(..).ok()` dropped every vtable name and
    /// RTTI data symbol and said nothing).
    #[test]
    fn a_refused_type_recovery_is_named_on_the_map() {
        let image = bare_image();
        let refused = crate::rtti::PeRttiError::TooManyVTables {
            count: 500_001,
            cap: 500_000,
        };
        let map = FunctionMap::of_with_types_result(&image, Err(refused));
        let named = map
            .diagnostics()
            .by_code(diagnostics::FUNCTION_MAP_SOURCE_REFUSED);
        assert_eq!(named.len(), 1, "{}", map.diagnostics());
        assert!(
            named[0].message.contains("type recovery was refused")
                && named[0].message.contains("500000"),
            "{}",
            named[0]
        );
    }

    /// Fix round 1, I5: what type recovery itself left out (its `Degraded`
    /// entries) is carried onto the map.
    #[test]
    fn type_recoverys_own_degradations_are_carried_onto_the_map() {
        let image = bare_image();
        let mut types =
            crate::rtti::recover_types_typed(&image, None).expect("a bare image recovers");
        types.diagnostics.push(Refusal::degraded(
            "section .rdata",
            "an injected degradation",
            diagnostics::RTTI_SCAN_SUMMARY,
        ));
        let map = FunctionMap::of(&image, Some(&types));
        assert!(
            map.diagnostics()
                .iter()
                .any(|e| e.message == "an injected degradation"),
            "{}",
            map.diagnostics()
        );
    }
}
