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
//! | `.pdata` (x64) | the **extent** `Begin..End` of every function that unwinds, and its chained fragments ([`UNW_FLAG_CHAININFO`](crate::pe_exception::UNW_FLAG_CHAININFO), `RUNTIME_FUNCTION_INDIRECT`) joined to their primary. The **start** is `Begin` unless `Begin` is inside the `int3` alignment filler between functions, when it is the first byte after that filler and the extent is left as read ("A `BeginAddress` in the filler", below) | [`read_pe_exception_directory`](crate::pe_exception::read_pe_exception_directory), [`chain_parent`](crate::pe_exception::chain_parent), [`discovery::pdata_start`] |
//! | the entry point, TLS callbacks | starts, named by the header ([`Name::HeaderDerived`], [`Name::TlsCallback`]) | [`PeImage::entry_point_rva`], [`PeImage::tls_callbacks`] |
//! | Guard CF function table | a start per address-taken function | [`read_guard_table`] |
//! | SafeSEH table (x86) | starts — the one list x86 has, where there is no `.pdata` | [`read_se_handler_table`] |
//! | scope tables, C++ `FuncInfo` | the `__except` filters, `__finally` and `catch` funclets, unwind actions | [`crate::pe_seh`] (a scope table by the handler's name — an export, or a thunk through an import or, since task FACADE2, a delay-load import slot — its code shape or its structure), [`cxx_seeds`](crate::pe_seeds::cxx_seeds) |
//! | an `UNWIND_INFO`'s handler | a start (the language handler, often an import thunk) — [`EntryKind::ExceptionHandler`] | [`crate::pe_seh::read_pe_seh_targets`] |
//! | exports | starts **with names**; a data export is a data symbol | [`read_pe_exports`](crate::pe_exports::read_pe_exports) |
//! | import thunks (`FF 25`) | a start that is exactly one `jmp [slot]`, named by the import the slot is | [`read_pe_imports`](crate::pe_imports::read_pe_imports) |
//! | RTTI vtables | starts, and `Class::vftable[n]` for a method only one class hierarchy claims | [`TypeInfo`] |
//! | `call rel32` inside `.pdata`'s extents (x64) | starts — module doc, "Discovery" | the call walk |
//! | `DIR64` relocations outside code (x64) | starts — module doc, "Discovery" | [`crate::pe_relocations::relocation_blocks`] |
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
//! a function a table did not name. The starts discovery adds (below) have
//! no extent either: a call target is where a function begins, not how long
//! it is.
//!
//! # A `BeginAddress` in the filler (wave 6 task PAD)
//!
//! A `.pdata` `BeginAddress` is not guaranteed to be an instruction
//! boundary. On Chromium x64 **658** primary `RUNTIME_FUNCTION`s name an
//! address one to eight bytes inside the `int3` run a linker writes between
//! functions (task 11d, defect D1) — the whole of them in the statically
//! linked runtime at the tail of `.text`. Taken literally, those are 658
//! starts a consumer would disassemble as `int3`, and 658 bodies the call
//! walk never entered, because an `int3` ends a walked path.
//!
//! The rule, in [`discovery::pdata_start`]: **where `Begin` opens a run of
//! `int3` that ends on a 16-byte boundary more aligned than `Begin` —
//! alignment filler — the start is the first byte after the run; the extent
//! is left exactly as the table holds it.** The run is read to a fixed
//! ceiling (`MAX_PDATA_FILLER_RUN`, 64 bytes; the longest measured in front
//! of code is 5), and the `nop`s decoded after it to find an entry of filler
//! alone are charged to the image's discovery budget (`PE0115` when it runs
//! out), because `EndAddress` is the file's word. The alignment half is not
//! decoration:
//! `int3` *is* a real first instruction in `ntdll.dll` x64, whose
//! `DbgBreakPoint`, `DbgUserBreakPoint` and `DbgBreakPointWithStatus` are
//! `int3; ret` at a 16-byte boundary with `.pdata` entries of their own. The
//! run there ends at `…1`, less aligned than where it began, so it is not
//! padding and the table is right; the first cut of this rule, which moved
//! every `int3` begin, moved all three (task PAD report §7). Three things
//! follow, and each is the reason for a choice that was open:
//!
//! * **The extent is not narrowed**, so every address that belonged to a
//!   *moved* function before the rule still does — `lookup`,
//!   [`FunctionMap::function_at`] and [`Function::contains`] answer what they
//!   answered, and a stack walk or a dump's instruction pointer cannot fall
//!   into a hole this crate invented there. The price is that `extent.start`
//!   may be a few bytes below [`Function::start`]: the bytes to decode are
//!   `start..extent.end`, and both numbers are documented on the struct. The
//!   same shape already existed for a chained fragment placed below its
//!   function's start. The symbolizer answers an address in those filler
//!   bytes as `<function>$filler_<VA>`, never as the function's `+0`.
//!   **The claim is scoped to moved entries.** An entry that is filler end to
//!   end (the next point) is not listed, so its range belongs to **no**
//!   function here, while the host's `RtlLookupFunctionEntry` still answers
//!   an address in it with that entry — three ranges on Chromium x64, eight
//!   bytes each at most.
//! * **The entry is not refused where it holds code.** Refusing all 658
//!   would drop that many real functions — the bytes after the filler are
//!   prologues and thunk heads — and with them the only record that `.pdata`
//!   named them. An entry that is filler from `Begin` to `End` — `int3`,
//!   and any `nop` among it — is the one case with no code to keep: nothing
//!   in it does anything but trap or fall out of the entry, so it is named
//!   in `PE0116` and **not listed**. Chromium x64 has three of those (one
//!   all `int3`, two `cc cc cc cc cc 90 66 90`) and 655 of the other kind.
//! * **The rule starts at `int3` and nowhere else.** `0x90`, `66 90` and the
//!   `0f 1f` multi-byte NOPs are filler too, but they are legal *first*
//!   instructions, and MSVC's `/hotpatch` puts one at the top of a function
//!   on purpose. Measured over the FuncPEval corpus — Chromium x64 and x86
//!   and 68 MSVC ByteWeight x64 images — **no** `.pdata` primary in it
//!   begins at a NOP and **46** ground-truth function starts do. Skipping
//!   NOP filler would have nothing to gain and 46 correct starts to lose.
//!   A `nop` counts as filler only inside an entry that begins at `int3`,
//!   and only to find an entry that holds no code at all.
//!
//! The rule is the `.pdata` primary source's alone. A start another table
//! names is left where that table put it, because `int3` *can* be a real
//! function's first byte: Chromium x64 has two ground-truth functions whose
//! bodies are `cc 0f 0b cc e9 …` and `cc c3`, and neither has a `.pdata`
//! entry. The one exception is the moved entry's own `BeginAddress`: a table
//! that names exactly that address (an export, a Guard CF entry, a handler)
//! names the function the entry is, so its evidence is **joined** to that
//! function — as a table naming a chained fragment's first byte already is —
//! and so is any **name** that table gives the address: an export's name at
//! the old begin is a name of the moved function, ranked exactly as the same
//! export at the start would be (after the start's own names within that
//! rank), so a function with no stronger name takes it and one with a
//! stronger name keeps it as an alias. `PE0116` names each hit and what the
//! function is then called.
//!
//! **Not measured:** a chained fragment whose own `BeginAddress` is in
//! `int3` filler. The rule reads primaries only; such a fragment keeps its
//! begin, and the call walk still stops at its `int3`.
//!
//! # Discovery (wave 6 task 11b)
//!
//! Three sources beyond the tables, each measured against the PDBs the map
//! does not need (`tests/function_map_host_oracle.rs`, the outside seat's
//! study `grok-map-misses.md` re-measured there), and each shipped only
//! where a rule keeps it free of false starts:
//!
//! * **x64, direct calls** ([`Evidence::DirectCall`]). Every `.pdata`
//!   function's ranges — its extent and its chained fragments — are walked
//!   along their own control flow from each range's first byte:
//!   fall-through, conditional branches and jumps that stay inside the
//!   ranges are followed; a jump out of them ends the path; `ret`, an
//!   indirect jump, an interrupt and an invalid instruction end it too. The
//!   target of every `call rel32` met is a start **unless `.pdata` already
//!   places it inside a function** — a call to the next instruction (`call
//!   $+5`, which pushes an address), a retpoline thunk's call to its own
//!   tail, the kernel's RSB-fill chains and any other call into a body are
//!   not starts, because the table says where that function begins (fix
//!   round 1, review C1: 2,312 such targets on `ntoskrnl.exe`, one every 9
//!   bytes of one RSB chain, and one in every `__x86_indirect_thunk_*`).
//!   Walking the control flow rather than decoding the bytes linearly keeps
//!   it meaningful on an image whose `.text` holds data. Measured 2026-09-22
//!   on the eight reference DLLs: **1,715 PDB functions only this names, 0
//!   false starts**, and 0 false on the five held-out images.
//! * **x64, relocated code pointers** ([`Evidence::RelocatedPointer`]). A
//!   `DIR64` base relocation whose slot lies in a **read-only** data section
//!   and whose pointer names code. A slot the loader or the process rewrites
//!   is not a source at all: the IAT, a delay-load IAT slot and every Load
//!   Config function-pointer slot (a CFG process's loader writes `ntdll`'s
//!   validator into the check and dispatch slots — measured in
//!   `explorer.exe`), and any slot in a writable section (fix round 1,
//!   review C3 and I1: a dump would disagree with its file, measured on
//!   `ntdll`'s and `user32`'s `.data` and on combase's `.didat`). The
//!   structural rules then reject what the image itself says is not a
//!   function: a target at or past its section's `VirtualSize` (in the page
//!   the loader rounds the section up to — an end pointer); a target that is
//!   a section's first byte whose next relocated slot is that section's end
//!   (a `[begin, end)` pair naming the whole section — `ntdll`'s `SCPCFG*`
//!   pages, whose characteristics are `.text`'s own and whose first bytes
//!   are an offset table: measured, and no section **name** is consulted); a
//!   target inside a data directory or a data symbol this map names; a
//!   target strictly inside a range `.pdata` gives a function (41 on
//!   `wow64cpu.dll`). What is left is a **start only when the image's own
//!   Guard CF function table lists the target** — every function whose
//!   address is stored in data is address-taken, so the linker lists it —
//!   and a [`Candidate`] otherwise, on a CFG image and on an image with no
//!   such table alike (fix round 1, review C2: code sections that hold
//!   merged strings are pointed at too — `ntoskrnl` 886, `tpm.sys` 86,
//!   `mscories.dll` 74, `tcblaunch.exe` 16, each measured against that
//!   image's PDB).
//!   Since a listed target is already a start by that table, this source
//!   adds evidence rather than starts: **0 PDB functions only it names, 0
//!   false**, and it is the source that offers VectRE's seven as
//!   candidates.
//! * **x64, delay-load stubs** ([`Evidence::DelayLoadStub`]) — below.
//!
//!   The delay-load stubs: the `__imp_load_<name>` thunk per delay-loaded
//!   import, `lea rax, [rip + slot]; jmp __tailMerge_<dll>`, where `slot` is
//!   a slot the delay-import directory declares — read from the code, which
//!   a dump and its file share, and rejected like a call target when
//!   `.pdata` places it inside a function. Measured: **743 PDB functions
//!   only this names, 0 false** — the outside seat's "745
//!   relocation-derived" misses were these, all but two.
//! * **x86, structural direct-call discovery**. Both conditional arms,
//!   direct jumps and relocated jump tables are followed in immutable rounds.
//!   Union ownership, instruction and relocation consistency, anchored EH4/
//!   C++ funclets and proposer support decide which calls become starts.
//!   Refused or incomplete proposals remain [`Candidate`]s with a reason.
//!   Images without usable HIGHLOW relocations promote nothing (PE0376).
//!   Discovery and code-shape starts are Inferred; [`Function::tier`] lets a
//!   consumer keep only the Proven table starts. Padding is never a rule.
//!
//! **Tail jumps are not a source**: a `jmp` out of a function to a place no
//! table names measured 64 true starts against 137 false on the reference
//! DLLs, and no rule found separates them.
//!
//! **Where "0 false" was measured**: the eight `System32` DLLs the rules were
//! fitted to *and* five held-out Microsoft images whose public PDBs the
//! symbol server has — `ntoskrnl.exe`, `tpm.sys`, `tcblaunch.exe`,
//! `wow64cpu.dll`, `mscories.dll` (`tests/function_map_host_oracle.rs`,
//! `held_out_images_hold_every_discovery_source_at_zero_false_starts`) — plus
//! the clang and Rust fixtures and `vectre.exe`. A rule that has not been run
//! on an image it was not fitted to is a hypothesis; that is what fix round 1
//! of this task was about.
//!
//! # Degraded, never silent, never all-or-nothing
//!
//! Every table above is read through the crate's one reader for it, with
//! that reader's ceilings and refusals. A table a reader refuses is left
//! out of the map and named — a `PE0091` [`Severity::Degraded`](crate::Severity::Degraded) entry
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

use crate::cancel::{self, Cancelled, Checkpoint};
use crate::clr_metadata::{ClrMetadataError, IlBody, ManagedImage, Token};
use crate::diagnostics::{self, Diagnostics, Refusal};
use crate::limits::MAX_FUNCTION_DECODE_BYTES;
use crate::parsed_image::ParsedImage;
use crate::pe_exception::{HandlerNames, PeRuntimeFunction};
use crate::pe_exports::{PeExport, PeExportTarget};
use crate::pe_image::{LoadOptions, PeImage};
use crate::pe_imports::{ImportName, PeImport};
use crate::pe_load_config::{
    GuardTable, guard_table_stride, read_guard_table, read_guard_table_declaration,
    read_pe_load_config, read_se_handler_table,
};
use crate::pe_seeds::{CxxFuncletKind, EntryKind, handler_data_seeds};
use crate::pe_seh::primaries;
use crate::rtti::{ClassId, SlotKind, TypeInfo, VTable};

pub(crate) mod discovery;
mod x86;
// Where a `.pdata` primary's code begins, the rule this map applies to
// every x64 `.pdata` primary (public since task FACADE3, VectRE request R15).
pub use discovery::{PdataStart, pdata_start};
mod fingerprint;
#[cfg(test)]
mod parsed_tests;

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
    /// A primary `RUNTIME_FUNCTION` names this function. Its `Begin` is the
    /// start, except where `Begin` is inside the `int3` alignment filler
    /// between functions and the start is the first byte after it (wave 6
    /// task PAD); `begin` here is always the table's own
    /// number, which is what the unwind codes' offsets are measured from.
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
    /// handler, an export, a scope or C++ EH funclet, the language handler
    /// an `UNWIND_INFO` names ([`EntryKind::ExceptionHandler`]; wave 6
    /// task 11b folded the map's own `ExceptionHandler` variant into it —
    /// one word for one fact).
    Seed(EntryKind),
    /// A `call rel32` whose target is this start (wave 6 task 11b): on
    /// x64, found by walking a `.pdata` extent's control flow; on x86, by
    /// the control-flow descent: a start when its structural refusals pass,
    /// and a [`Candidate`] otherwise. `site` is the
    /// lowest call site the walk met.
    DirectCall {
        /// The RVA of the `call` instruction.
        site: u32,
    },
    /// An x64 delay-load stub (`__imp_load_<name>`: `lea rax, [slot]; jmp
    /// __tailMerge_<dll>`) whose `lea` names this delay-load IAT slot (wave 6
    /// task 11b) — read from the code, so a dump whose slot is already bound
    /// finds it as the file does.
    DelayLoadStub {
        /// The delay-load IAT slot's RVA.
        iat_rva: u32,
    },
    /// A base-relocated pointer (`DIR64` on x64, `HIGHLOW` on x86) in a
    /// non-executable section whose value is this start (wave 6 task 11b),
    /// held to the structural rules of the module doc. `site` is the lowest
    /// such slot.
    RelocatedPointer {
        /// The RVA of the pointer.
        site: u32,
    },
    /// A relocated immediate in a walked push or move instruction names this
    /// start; on x86 since X86-NOCF-D2 also the relocated absolute
    /// displacement of a walked `lea r32,[disp32]` (no base, no index), whose
    /// `site` is then the displacement field.
    CodeImmediate {
        /// The RVA of the immediate field.
        site: u32,
    },
    /// A proposal forwarded through a direct jump thunk names this start.
    JumpThunkTarget {
        /// The RVA of the original proposing site.
        site: u32,
    },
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

/// One function identified by the image's tables or structural discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct Function {
    /// Its first byte, as an RVA — the address to disassemble from, and an
    /// instruction boundary. Where a primary `RUNTIME_FUNCTION`'s
    /// `BeginAddress` is inside the `int3` alignment filler between
    /// functions, this is the first byte after the filler rather than
    /// `BeginAddress` itself (wave 6 task PAD; 655 entries on Chromium x64,
    /// none anywhere else measured). `BeginAddress` is kept, unchanged, in
    /// [`Evidence::Pdata`] and in [`extent`](Self::extent).
    pub start: u32,
    /// `Begin..End` as the primary `RUNTIME_FUNCTION` holds them — `None`
    /// when this crate measured no extent (x86; an x64 function without
    /// `.pdata`; a start a table names inside another function's extent).
    /// Never an estimate, and never narrowed: where the table's
    /// `BeginAddress` is inside the `int3` filler, `extent.start` is that
    /// address and is a few bytes **below** [`start`](Self::start), so that
    /// every address the entry covers is still answered by this function.
    /// The bytes to decode are `start..extent.end`.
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
    /// Confidence by evidence kind: Proven when any piece of the function's
    /// evidence is a Proven kind. Exception-directory extents, table seeds,
    /// RTTI vtable slots and CLR methods are Proven; code-shape import thunks
    /// (`ImportThunk`), delay-load stubs and discovery (`DirectCall`,
    /// `RelocatedPointer`, `CodeImmediate`, `JumpThunkTarget`) are Inferred.
    /// An import thunk is Inferred by its own evidence, and Proven only when a
    /// table also names its address (an export, a Guard CF entry). Guard
    /// EH/long-jump continuations and address-taken IAT slots never supply
    /// start evidence (interior addresses or data).
    pub fn tier(&self) -> crate::evidence::Tier {
        use crate::evidence::Tier;
        if self.evidence.iter().any(|e| match e {
            Evidence::Pdata { .. }
            | Evidence::Fragment { .. }
            | Evidence::VtableSlot { .. }
            | Evidence::MethodDef { .. } => true,
            Evidence::Seed(kind) => match kind {
                EntryKind::EntryPoint
                | EntryKind::DllMain
                | EntryKind::TlsCallback
                | EntryKind::GuardCfFunction { .. }
                | EntryKind::SeHandler
                | EntryKind::Export { .. }
                | EntryKind::ScopeFilter
                | EntryKind::ScopeHandler
                | EntryKind::CxxFunclet { .. }
                | EntryKind::ExceptionHandler => true,
                EntryKind::GuardEhContinuation
                | EntryKind::GuardLongJumpTarget
                | EntryKind::GuardAddressTakenIatEntry => false,
            },
            Evidence::DirectCall { .. }
            | Evidence::RelocatedPointer { .. }
            | Evidence::CodeImmediate { .. }
            | Evidence::JumpThunkTarget { .. }
            | Evidence::ImportThunk { .. }
            | Evidence::DelayLoadStub { .. } => false,
        }) {
            Tier::Proven
        } else {
            Tier::Inferred
        }
    }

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

/// A refused or unjudged proposal — see [`FunctionMap::candidates`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct Candidate {
    /// The address the evidence names, as an RVA.
    pub start: u32,
    /// The evidence that offered it: a direct call, a relocated pointer, a
    /// code immediate or a jump thunk's target, each with the lowest site
    /// naming the address.
    pub evidence: Vec<Evidence>,
    /// Why the structural discovery rules did not publish this start.
    #[cfg_attr(feature = "serde", serde(default))]
    pub reason: CandidateReason,
}

/// A discovery refusal. Addresses are image RVAs; no padding or alignment
/// heuristic participates. Old serialized candidates default to Unproven.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum CandidateReason {
    /// No rule judged it: an x64 relocated pointer on an image with no Guard
    /// CF table, and every x86 candidate of a map built without x86 discovery
    /// ([`FunctionMapOptions::without_x86_discovery`], or a PE32 image whose
    /// Guard CF table was refused); also the serde default.
    #[default]
    Unproven,
    /// Another surviving body's ownership refutes this entry.
    InsideBody {
        /// The witness address, as an RVA.
        owner: u32,
    },
    /// No surviving path of proposers supports this entry.
    ProposerDemoted {
        /// The witness address, as an RVA.
        proposer: u32,
    },
    /// An anchored scope record names a funclet, rather than a function.
    ScopeFunclet {
        /// The witness address, as an RVA.
        owner: u32,
    },
    /// The proposed entry is a lone five-byte jump thunk.
    JumpThunkTarget {
        /// The witness address, as an RVA.
        target: u32,
    },
    /// The proposed entry jumps through this IAT slot.
    ImportThunk {
        /// The witness address, as an RVA.
        iat_rva: u32,
    },
    /// The entry is inside this decoded instruction.
    Overlap {
        /// The witness address, as an RVA.
        instruction: u32,
    },
    /// Decode, overlap or relocation consistency failed at this address.
    BodyInconsistent {
        /// The witness address, as an RVA.
        at: u32,
    },
    /// A work ceiling prevented a complete judgement.
    NotJudged,
    /// A relocated pointer is absent from the image's Guard CF table: on
    /// x64, and on x86 for a pointer x86 discovery reads on an image that
    /// has the table.
    NotInGuardTable,
    /// No usable relocations: x86 discovery cannot establish its data defences.
    NoRelocations,
    /// Promotion is defined only for IMAGE_FILE_MACHINE_I386.
    MachineNotI386,
    /// The entry is in a resolved jump table.
    Data,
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
///
/// `#[non_exhaustive]` since task R7 fix round 1 (a declared break, facade
/// version 3): a later kind of hit (a candidate, say) is then not a break.
/// Match it with a wildcard arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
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
///
/// # As an analysis input (task R7, VectRE request R7)
///
/// `FunctionMap` is `Send + Sync`, and meant to be shared as
/// `Arc<FunctionMap>`: `Arc<T>`'s `Eq` compares pointers first when `T: Eq`,
/// and forwards `Hash`, so an `Arc` needs no wrapper to be a salsa input.
///
/// **`==` means "the same facts"**: the same `base` and width, and the same
/// [`functions`](Self::functions), [`candidates`](Self::candidates),
/// [`data`](Self::data) and [`managed`](Self::managed) metadata, each in the
/// order this map documents (sorted by start; evidence in the order the
/// tables were read; aliases in rank order). **Not** compared:
/// [`diagnostics`](Self::diagnostics), carried beside the facts rather than
/// in them (the loader's notes are prepended after the build by
/// [`of_file`](Self::of_file) and [`of_mapped_memory`](Self::of_mapped_memory),
/// so the same facts read two ways would otherwise differ), and the build's
/// accounting ([`build_work`](Self::build_work)). The lookup indexes are
/// built from the facts, so they cannot differ where the facts do not.
///
/// `==` compares [`fingerprint`](Self::fingerprint)s first — two maps with
/// different facts are told apart in one comparison of 32 bytes — and, when
/// they are equal, the facts themselves, so equality never rests on the
/// hash. [`Hash`] hashes the fingerprint. Both are consistent with `==`.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(from = "FunctionMapWire"))]
pub struct FunctionMap {
    base: u64,
    is_64_bit: bool,
    functions: Vec<Function>,
    /// The x86 call-target candidates, unproven (wave 6 task 11b).
    candidates: Vec<Candidate>,
    data: Vec<DataSymbol>,
    /// `(begin, end, index into functions)` of every extent and fragment,
    /// sorted by `begin`. Built from `functions`, never serialised.
    #[cfg_attr(feature = "serde", serde(skip_serializing))]
    ranges: Vec<(u32, u32, u32)>,
    /// Disjoint `(begin, end, index into data)` segments, sorted: in each,
    /// the data symbol with the greatest start among those covering it —
    /// built once by a sweep, so a lookup is one binary search whatever the
    /// symbols' overlap (fix round 1, M7: a hostile export-directory size
    /// covering the image no longer turns each lookup into a walk).
    #[cfg_attr(feature = "serde", serde(skip_serializing))]
    data_segments: Vec<(u32, u32, u32)>,
    /// Comparisons and steps the build made resolving starts against
    /// extents and fragments, following chains and naming vtable slots —
    /// what [`build_work`](Self::build_work) reports.
    work: u64,
    diagnostics: Diagnostics,
    /// The metadata of a managed image ([`FunctionMap::of_managed`]);
    /// `None` for a native one.
    managed: Option<Box<ManagedImage>>,
    /// [`fingerprint`](Self::fingerprint): taken at the end of every build
    /// ([`sealed`](Self::sealed)). Not serialised: a map read back through
    /// `serde` takes its own (`FunctionMapWire`) rather than trusting one it
    /// was handed. A plain value, not a lazy cell: a type with interior
    /// mutability as a `HashMap` key is what clippy's `mutable_key_type`
    /// refuses, in this crate's tests and in a consumer's code alike.
    #[cfg_attr(feature = "serde", serde(skip_serializing))]
    fingerprint: FunctionMapFingerprint,
    /// Fresh-build accounting only; a serialized facts map cannot forge it.
    #[cfg_attr(feature = "serde", serde(skip_serializing))]
    x86_discovery: Option<X86DiscoveryTrace>,
}

/// What `serde` reads a [`FunctionMap`] from: the facts, the build's
/// accounting and the diagnostics. **Not** the lookup indexes and not the
/// fingerprint: [`From`] builds both afresh from the facts read
/// (`function_ranges`, `data_segments`, `sealed`), so a blob carrying stale
/// or edited indexes (an older rdex's, a hand-edited one; serde ignores the
/// fields it does not name) cannot make two `==` maps answer a lookup
/// differently (task R7 fix round 1, M2).
#[cfg(feature = "serde")]
#[derive(serde::Deserialize)]
struct FunctionMapWire {
    base: u64,
    is_64_bit: bool,
    functions: Vec<Function>,
    candidates: Vec<Candidate>,
    data: Vec<DataSymbol>,
    work: u64,
    diagnostics: Diagnostics,
    managed: Option<Box<ManagedImage>>,
}

#[cfg(feature = "serde")]
impl From<FunctionMapWire> for FunctionMap {
    fn from(wire: FunctionMapWire) -> FunctionMap {
        let FunctionMapWire {
            base,
            is_64_bit,
            functions,
            candidates,
            data,
            work,
            diagnostics,
            managed,
        } = wire;
        FunctionMap {
            base,
            is_64_bit,
            ranges: function_ranges(&functions, &Checkpoint::never()),
            data_segments: data_segments(&data),
            functions,
            candidates,
            data,
            work,
            diagnostics,
            managed,
            fingerprint: FunctionMapFingerprint::UNSET,
            x86_discovery: None,
        }
        .sealed()
    }
}

/// The content fingerprint of a [`FunctionMap`]'s facts: SHA-256 over a fixed
/// byte encoding of `base`, the width, every function, candidate and data
/// symbol, and the managed metadata — never the diagnostics or the build's
/// accounting ([`FunctionMap`]'s `==` says the same). Stable across runs,
/// threads, platforms and Rust versions: the encoding is written out field by
/// field and variant by variant (`function_map/fingerprint.rs`), never
/// `std::hash::Hash`, and it opens with a string naming its version, so a
/// change to it is a new version and the recorded fingerprints in rdex's tests
/// go red until they are re-taken.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct FunctionMapFingerprint([u8; 32]);

impl FunctionMapFingerprint {
    /// What a map holds between being assembled and being
    /// [`sealed`](FunctionMap::sealed) — never what `fingerprint` answers.
    const UNSET: FunctionMapFingerprint = FunctionMapFingerprint([0; 32]);

    /// The 32 bytes of the SHA-256 digest.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Display for FunctionMapFingerprint {
    /// Lower-case hex, 64 digits: what `sha256sum` would print.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl std::fmt::Debug for FunctionMapFingerprint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "FunctionMapFingerprint({self})")
    }
}

impl PartialEq for FunctionMap {
    fn eq(&self, other: &Self) -> bool {
        let same_hash = self.fingerprint() == other.fingerprint();
        // In a debug build both halves always run and must agree: a
        // fingerprint that differs where the facts do not, or agrees where
        // they differ, is an encoding that hashes more or less than
        // `facts_eq` compares — a bug in one of the two, not a collision.
        // Each half runs at most once either way.
        if cfg!(debug_assertions) {
            let same_facts = self.facts_eq(other);
            assert_eq!(
                same_hash, same_facts,
                "FunctionMap's fingerprint and its facts disagree: fingerprint.rs and facts_eq list different fields"
            );
            same_facts
        } else {
            same_hash && self.facts_eq(other)
        }
    }
}

impl Eq for FunctionMap {}

impl std::hash::Hash for FunctionMap {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.fingerprint().hash(state);
    }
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
    if image.is_64_bit()
        && bytes
            .read_array::<1>(at)
            .is_some_and(|[b]| (0x48..=0x4f).contains(&b))
    {
        at += 1;
    }
    let op = bytes.read_array::<6>(at)?;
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

/// The imports and then the delay-load imports, each slot RVA once: the
/// first listing of a slot is kept and a later one dropped, so on a slot both
/// tables list the import-table name names the handler (task FACADE2 fix
/// round 1, M1). Borrowed as is when there is nothing to add.
fn first_listing_per_slot<'a>(
    imports: &'a [PeImport],
    delay: &[PeImport],
) -> std::borrow::Cow<'a, [PeImport]> {
    let mut seen: BTreeSet<u32> = BTreeSet::new();
    let unique = imports.iter().all(|import| seen.insert(import.iat_rva));
    if unique && delay.is_empty() {
        return std::borrow::Cow::Borrowed(imports);
    }
    let mut seen: BTreeSet<u32> = BTreeSet::new();
    std::borrow::Cow::Owned(
        imports
            .iter()
            .chain(delay)
            .filter(|import| seen.insert(import.iat_rva))
            .cloned()
            .collect(),
    )
}

/// `va` as an RVA of `image`, when it lies inside it.
fn rva_of(image: &PeImage, va: u64) -> Option<u32> {
    va.checked_sub(image.base())
        .filter(|rva| *rva < image.size_of_image())
        .and_then(|rva| u32::try_from(rva).ok())
}

/// The collector the sources write into.
struct Builder<'a, 'c, 'p> {
    image: &'a PeImage,
    starts: BTreeMap<u32, Vec<Evidence>>,
    /// A parsed nonempty CF table restricts pointer proposals even when no
    /// entry qualifies as a code seed.
    has_cf: bool,
    /// The Guard CF function table's reader refused it (`PE0091`): x86
    /// discovery cannot tell a listed target from an unlisted one, so it is
    /// not run, as the decision laboratory refuses such an image (task
    /// X86-REVIEWFIX, adversarial review Low 3).
    cf_refused: bool,
    data: Vec<DataSymbol>,
    diagnostics: Diagnostics,
    /// See [`FunctionMap::build_work`].
    work: u64,
    /// The build's checkpoint: a cancelled build buries what it collected
    /// (task R8, [`Checkpoint::bury`]).
    checkpoint: &'c Checkpoint<'p>,
}

impl Drop for Builder<'_, '_, '_> {
    fn drop(&mut self) {
        let collected = (
            std::mem::take(&mut self.starts),
            std::mem::take(&mut self.data),
            std::mem::take(&mut self.diagnostics),
        );
        if self.checkpoint.was_cancelled() {
            self.checkpoint.bury(collected);
        } else {
            // A finished build frees its evidence lists too: on the reaper
            // thread when the call has a probe (task K2 fix round G5b — freed
            // here, on the building thread, they were the census's largest
            // stretch without an ask: located by `cancel_latency` under
            // RDEX_LATENCY_WHERE=1, from the fingerprint's last ask to the
            // next, 33-57 ms on a shared host).
            self.checkpoint.release(collected);
        }
    }
}

impl Builder<'_, '_, '_> {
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

/// The `PE0116` notes for the primaries whose `BeginAddress` is inside the
/// `int3` filler between functions (wave 6 task PAD). Two notes — the entries
/// whose start moved, and the entries that hold no instruction at all — each
/// naming a bounded sample rather than every address, because on Chromium x64
/// the first kind has 655 members.
fn pdata_filler_notes(
    diagnostics: &mut Diagnostics,
    in_filler: &[(u32, u32, u32)],
    no_instruction: &[(u32, u32)],
    kept: usize,
) {
    /// How many entries a note spells out before saying how many are left.
    const NAMED: usize = 8;
    let and_more = |listed: usize, total: usize| {
        if total > listed {
            format!(", and {} more", total - listed)
        } else {
            String::new()
        }
    };
    if !in_filler.is_empty() {
        let sample = in_filler
            .iter()
            .take(NAMED)
            .map(|(begin, start, filler)| {
                format!("{begin:#x} -> {start:#x} ({filler} byte(s) of int3)")
            })
            .collect::<Vec<_>>()
            .join(", ");
        diagnostics.push(Refusal::note(
            "exception directory",
            format!(
                "{} primary RUNTIME_FUNCTION(s) have a BeginAddress inside the int3 filler a linker writes between functions, which is not an instruction boundary: the start is the first byte after the run of int3, which ends on a 16-byte boundary more aligned than BeginAddress, and the extent is left exactly as the table holds it, so no address of these entries changes which function it belongs to (the unwind codes and any chained fragments are keyed to BeginAddress, which Evidence::Pdata keeps). {sample}{}",
                in_filler.len(),
                and_more(NAMED.min(in_filler.len()), in_filler.len())
            ),
            diagnostics::PDATA_BEGIN_IN_FILLER,
        ));
    }
    if !no_instruction.is_empty() {
        let sample = no_instruction
            .iter()
            .take(NAMED)
            .map(|(begin, end)| format!("{begin:#x}..{end:#x}"))
            .collect::<Vec<_>>()
            .join(", ");
        diagnostics.push(Refusal::note(
            "exception directory",
            format!(
                "{} primary RUNTIME_FUNCTION(s) are filler (int3, and any nops among it) from BeginAddress to EndAddress and so hold no instruction at all: they are named here and not listed as functions, because there is no address in them to call a function's first byte, so their ranges belong to no function in this map although the host's RtlLookupFunctionEntry still answers them. {kept} of them are listed all the same, being the primary a chained fragment is joined to, so the function's code is in that fragment. {sample}{}",
                no_instruction.len(),
                and_more(NAMED.min(no_instruction.len()), no_instruction.len())
            ),
            diagnostics::PDATA_BEGIN_IN_FILLER,
        ));
    }
}

/// One measured discovery bound. `used` is its per-image peak (or total for
/// cumulative budgets); `bound` distinguishes exact exhaustion from a cut.
#[derive(Debug, Clone, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[non_exhaustive]
pub struct DiscoveryBound {
    /// Peak consumption in the named bound's units.
    pub used: u64,
    /// The applied allowance, zero when no such operation was needed. The
    /// row `invariant_checks` is the exception: its zero is an allowance of
    /// none, in every build, for no check may fail.
    pub limit: u64,
    /// Work was refused at this bound.
    pub bound: bool,
}
/// Build accounting for independent discovery validation. This is not a fact:
/// it is excluded from map equality, serialization and fingerprints. A map
/// deserialized from facts has no build trace. Seed evidence is captured before
/// discovery; rules come from the engine's decisions, never a second decoder.
#[derive(Debug, Clone, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[non_exhaustive]
pub struct X86DiscoveryTrace {
    /// Pre-discovery table roots and their independently read evidence.
    pub seeds: BTreeMap<u32, Vec<Evidence>>,
    /// Actual final refusal rules. Domain refusals have no rule entry.
    pub rules: BTreeMap<u32, &'static str>,
    /// Per-row peak use, applied allowance and binding status.
    pub bounds: BTreeMap<&'static str, DiscoveryBound>,
    /// Scope visits spent by the initial C++ and EH4 immediate scans.
    pub scan_scope: [u64; 2],
    /// All scope visits, including anchors met in walks.
    pub scope_visits: u64,
    /// Distinct RVAs which collided in the frozen lab's mixed cache.
    pub l1_collisions: usize,
    /// Peak stored interval/group entries, never materialized owner pairs.
    pub relation_entries: usize,
    /// Shared decode charges by actual auxiliary decoder stage.
    pub auxiliary_bytes: BTreeMap<&'static str, u64>,
    /// Auxiliary decoder visits, including cached results.
    pub auxiliary_visits: BTreeMap<&'static str, u64>,
    /// Scope visits spent by the initial scan, including failed EH4 reads.
    pub scan_spending: BTreeMap<&'static str, u64>,
    /// Actual dispatch-slot reads; overlapping starts and rounds share them.
    pub table_slot_reads: u64,
    /// Walks cut at `MAX_FUNCTION_DECODE_BYTES`, the summary's `walk=`.
    pub long_walks: usize,
    /// The start RVAs of those walks in the order they were cut, the first
    /// 64 of them.
    pub long_walk_starts: Vec<u32>,
    /// Jump tables cut at their 1,024 entries, each counted once however many
    /// jumps read it; the row `jump_entries_per_table` says only that one was.
    pub jump_table_cuts: usize,
    /// The RVAs of those tables in ascending order, the first 64 of them.
    pub jump_table_cut_starts: Vec<u32>,
    /// The caller's work scale this build ran at, one by default
    /// ([`FunctionMapOptions::with_x86_work_scale`]); [`bounds`](Self::bounds)
    /// shows the limits after it.
    pub work_scale: u32,
    /// Filled by the private validation build and the lib's own tests only,
    /// read through [`validation_fields`](Self::validation_fields); empty in
    /// every other build. Private and present in every build (task
    /// X86-RECALL C1, A1), so the public shape does not follow a `--cfg`.
    #[cfg_attr(feature = "serde", serde(skip))]
    pub(crate) validation_call_viable: BTreeMap<u32, (bool, bool)>,
    #[cfg_attr(feature = "serde", serde(skip))]
    pub(crate) validation_cycles: usize,
    #[cfg_attr(feature = "serde", serde(skip))]
    pub(crate) validation_residue: usize,
}

impl X86DiscoveryTrace {
    /// The private validation build's call and viable flags by start, its
    /// containment cycles and its support residue, for the comparison
    /// runner; empty and zero in every other build. Not a fact and not a
    /// contract.
    #[doc(hidden)]
    pub fn validation_fields(&self) -> (&BTreeMap<u32, (bool, bool)>, usize, usize) {
        (
            &self.validation_call_viable,
            self.validation_cycles,
            self.validation_residue,
        )
    }
}

/// Test seam (task X86-RECALL C1c part 3), not a supported item: `probe`
/// is told, on this thread, the bytes x86 discovery's retained-bytes
/// ceiling counts, their peak since it was last told (C1d) and the count by
/// kind (decode cache, body arena, walk buffers, proposals, containment
/// index, dispatch and EH caches, nodes, relocations, selection, component
/// plans), when discovery starts, once its relocation facts are made, once
/// its metadata scan is done and at every round boundary, so a test can
/// hold them against what a counting allocator sees live
/// (`rdex/tests/x86_counted_bytes.rs`). `None` clears it.
#[doc(hidden)]
pub fn x86_counted_bytes_probe(probe: Option<fn(u64, u64, &[u64])>) {
    x86::set_round_probe(probe);
}

/// How a [`FunctionMap`] is built — the options of the `_with` builders
/// ([`FunctionMap::of_with`], [`FunctionMap::of_parsed_with`],
/// [`FunctionMap::of_mapped_memory_with`],
/// [`FunctionMap::of_with_type_recovery_with`], [`FunctionMap::of_file_with`]).
/// Owned (`'static + Send + Sync + Clone`), built with [`new`](Self::new) and
/// the builder methods (task R8; the shape is the R9 design's I12). The
/// default asks no probe: the `_with` builders then return exactly what
/// their doors without options return, wrapped in `Ok`.
#[non_exhaustive]
#[derive(Clone, Default)]
pub struct FunctionMapOptions {
    cancel: Option<crate::cancel::HeldProbe>,
    x86_trace: bool,
    x86_discovery_off: bool,
    /// The caller's work scale; zero, the derived default, is one.
    x86_work_scale: u32,
}

/// What a build's x86 discovery does: whether its trace is kept, whether it
/// runs at all ([`FunctionMapOptions::without_x86_discovery`]) and the
/// caller's work scale ([`FunctionMapOptions::with_x86_work_scale`]; zero,
/// the derived default, is one). The doors without options take the default:
/// discovery on, no trace, the limits as they are.
#[derive(Clone, Copy, Default)]
struct X86Build {
    trace: bool,
    off: bool,
    work_scale: u32,
}

impl FunctionMapOptions {
    /// No probe: the build runs to the end.
    pub fn new() -> Self {
        Self::default()
    }

    /// Ask `probe` between pieces of the build, and return
    /// [`Cancelled`](crate::cancel::Cancelled) once it answers `true` — see
    /// [`crate::cancel`] for the contract.
    pub fn with_cancel(mut self, probe: crate::cancel::CancelProbe) -> Self {
        self.cancel = Some(crate::cancel::HeldProbe(probe));
        self
    }

    /// The probe, if one was given.
    pub fn cancel(&self) -> Option<&crate::cancel::CancelProbe> {
        self.cancel.as_ref().map(crate::cancel::HeldProbe::get)
    }

    /// Also keep the x86 discovery's build accounting
    /// ([`FunctionMap::x86_discovery_trace`]): the pre-discovery seed table
    /// and every bound's use. A validation aid, built only when asked for:
    /// without it a map holds no trace and its build pays nothing for one.
    pub fn with_x86_discovery_trace(mut self) -> Self {
        self.x86_trace = true;
        self
    }

    /// Whether the x86 discovery trace is kept.
    pub fn x86_discovery_trace(&self) -> bool {
        self.x86_trace
    }

    /// Build the map of a PE32 image without x86 discovery: the same
    /// functions and candidates as FACTS 29 (its fingerprint follows this
    /// version's DOMAIN, and each candidate's `reason` is new). No
    /// direct-call target becomes a start; each is
    /// offered as a [`Candidate`] (reason [`CandidateReason::Unproven`],
    /// evidence [`Evidence::DirectCall`]) from the straight-line descent,
    /// and none of the PE0370–PE0376 diagnostics is made. Discovery is on
    /// by default; this is the consumer's escape hatch when a map's time or
    /// memory must stay at FACTS 29's (an x86 discovery build of a
    /// chrome.dll-sized image takes about 3.6 times as long and about 2.2 GB
    /// more at its peak, 2.7 GB private in all for a map built alone,
    /// measured exactly after the process exits). It changes nothing on a PE32+ image, and no x86 discovery
    /// trace is kept ([`FunctionMap::x86_discovery_trace`] is `None`). A PE32
    /// image whose Guard CF function table the reader refuses gets this map
    /// without asking, with a PE0370 note saying why (task X86-REVIEWFIX).
    pub fn without_x86_discovery(mut self) -> Self {
        self.x86_discovery_off = true;
        self
    }

    /// Whether x86 discovery runs: `true` unless
    /// [`without_x86_discovery`](Self::without_x86_discovery) was asked.
    pub fn x86_discovery(&self) -> bool {
        !self.x86_discovery_off
    }

    /// Let this build's x86 discovery spend `scale` times its work limits,
    /// for a caller analysing off-line who can pay for a deeper map. `scale`
    /// is held to `1..=`[`MAX_X86_WORK_SCALE`](crate::limits::MAX_X86_WORK_SCALE):
    /// below it is one, above it is the maximum, and
    /// [`x86_work_scale`](Self::x86_work_scale) says which was taken. Without
    /// this call, and at a scale of one, the limits are the default's and the
    /// map is the default's.
    ///
    /// It multiplies the work limits as a set: instruction visits, relation
    /// visits, relation entries, proposals, dispatch-slot reads and the SCC
    /// allowance. The retained-bytes ceiling, the decode-cache allowance, the
    /// shared decode budget and the library's fixed shape ceilings do not
    /// move, so a scaled run that would hold more refuses by name instead.
    ///
    /// **That ceiling bounds what discovery counts, not the process.** It is
    /// a limit on discovery's counted retention, and discovery may hold 4 MiB
    /// more that it does not count (`X86_UNCOUNTED_BYTES`). Whatever the
    /// caller holds, the image's backing, the other maps of the build and
    /// what the allocator keeps are outside both, so no whole-process bound
    /// follows from either figure, at any scale.
    ///
    /// **The time is the caller's.** Work and wall grow with the scale: a
    /// map that took a minute can take hours, so give such a build a probe
    /// ([`with_cancel`](Self::with_cancel)). A scaled map can still be cut:
    /// every cut is a `Degraded` diagnostic as at the default, and the
    /// `PE0370` summary names the scale. A scaled map has other functions, so
    /// another fingerprint; a cache of maps keys on the scale too. It changes
    /// nothing on a PE32+ image or without x86 discovery.
    pub fn with_x86_work_scale(mut self, scale: u32) -> Self {
        self.x86_work_scale = scale.clamp(1, crate::limits::MAX_X86_WORK_SCALE);
        self
    }

    /// The work scale x86 discovery runs at: one unless
    /// [`with_x86_work_scale`](Self::with_x86_work_scale) asked for more.
    pub fn x86_work_scale(&self) -> u32 {
        self.x86_work_scale.max(1)
    }

    fn x86(&self) -> X86Build {
        X86Build {
            trace: self.x86_trace,
            off: self.x86_discovery_off,
            work_scale: self.x86_work_scale(),
        }
    }

    fn checkpoint(&self) -> Checkpoint<'_> {
        Checkpoint::new(self.cancel.as_ref().map(crate::cancel::HeldProbe::get))
    }
}

impl std::fmt::Debug for FunctionMapOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FunctionMapOptions")
            .field(
                "cancel",
                &crate::cancel::probe_label(
                    self.cancel.as_ref().map(crate::cancel::HeldProbe::get),
                ),
            )
            .field("x86_trace", &self.x86_trace)
            .field("x86_discovery", &!self.x86_discovery_off)
            .field("x86_work_scale", &self.x86_work_scale())
            .finish()
    }
}

impl FunctionMap {
    /// The map of `image`, from its own tables and — when the caller has
    /// run type recovery — its vtables (`types`). Never fails: a table a
    /// reader refuses is left out and named (`PE0091`), see the module doc.
    ///
    /// [`of_parsed`](Self::of_parsed) over a fresh [`ParsedImage`]: the same
    /// map, each directory read once.
    pub fn of(image: &PeImage, types: Option<&TypeInfo>) -> FunctionMap {
        Self::of_parsed(&ParsedImage::new(image), types)
    }

    /// [`of`](Self::of) under `options`: the same map, or
    /// [`Cancelled`](crate::cancel::Cancelled) once the options' probe
    /// answers `true` (task R8) — never a map built in part.
    pub fn of_with(
        image: &PeImage,
        types: Option<&TypeInfo>,
        options: &FunctionMapOptions,
    ) -> std::result::Result<FunctionMap, crate::cancel::Cancelled> {
        Self::of_parsed_with(&ParsedImage::new(image), types, options)
    }

    /// [`of_parsed`](Self::of_parsed) under `options`: the same map, or
    /// [`Cancelled`](crate::cancel::Cancelled) once the options' probe
    /// answers `true` (task R8) — never a map built in part. A cancel leaves
    /// `parsed` as it found it or with whole directories read: nothing
    /// cached in the context is read under the probe.
    pub fn of_parsed_with(
        parsed: &ParsedImage<'_>,
        types: Option<&TypeInfo>,
        options: &FunctionMapOptions,
    ) -> std::result::Result<FunctionMap, crate::cancel::Cancelled> {
        let image = parsed.image();
        let checkpoint = options.checkpoint();
        let map = Self::of_parsed_with_budgets(
            parsed,
            types,
            discovery::Budget::for_image(image),
            crate::limits::MAX_SCOPE_RECORDS_PER_IMAGE,
            &checkpoint,
            options.x86(),
        )?;
        checkpoint.finish(map)
    }

    /// The map of `parsed.image()`, taking the exception directory, the
    /// exports, the imports (with their notes) and the delay-load imports
    /// from `parsed` (task FACADE2, the follow-up of R1 and R7): each is read
    /// at most once per context — `.pdata` included, which the builder read
    /// itself and then [`cxx_seeds`](crate::pe_seeds::cxx_seeds) read again before — and not at all when
    /// the caller handed it in, as VectRE's `open_pe` can. So one context
    /// serves [`crate::pe_seeds::scope_seeds_from_parsed`],
    /// [`crate::pe_seeds::cxx_seeds_from_parsed`],
    /// [`crate::pointer_tables::pointer_tables_from_parsed`] and this map.
    ///
    /// The same map as [`of`](Self::of) — `==`, the same fingerprint and the
    /// same diagnostics — whenever what was handed in is what the typed
    /// readers return for this image (the contract of
    /// [`ParsedImage::with_exports`] and the other `with_*` methods). A
    /// directory's refusal, read or handed in, is named as `PE0091` exactly
    /// as [`of`](Self::of) names it. Handing in the imports **with their
    /// notes** matters for an image read back from memory
    /// (`ImageSource::Mapped` or `Dump`), and for any image whose import chain
    /// ends at a descriptor short of its terminator: each note is a `PE0120`
    /// (names the loader overwrote) or a `PE0121` (the chain ended, task
    /// R38.2) here, and
    /// notes dropped on the way in are entries lost. What a handed-in
    /// import table cannot carry: the `PE0016` entries of the walk's reads
    /// from a zeroed tail, over an image loaded under
    /// `TruncatedFilePolicy::MapWhatIsThere` ([`ParsedImage::with_imports`]).
    ///
    /// Still read here, once per call, because no other reader over a
    /// context reads them: the TLS directory, the load config with its Guard
    /// and SafeSEH tables, and the relocations discovery follows.
    pub fn of_parsed(parsed: &ParsedImage<'_>, types: Option<&TypeInfo>) -> FunctionMap {
        let image = parsed.image();
        crate::cancel::uncancelled(Self::of_parsed_with_budgets(
            parsed,
            types,
            discovery::Budget::for_image(image),
            crate::limits::MAX_SCOPE_RECORDS_PER_IMAGE,
            &Checkpoint::never(),
            X86Build::default(),
        ))
    }

    /// [`of`](Self::of) with the discovery budget and the scope-record
    /// budget given — the ceilings' own tests set them small.
    #[cfg(test)]
    pub(crate) fn of_with_budgets(
        image: &PeImage,
        types: Option<&TypeInfo>,
        discovery_budget: discovery::Budget,
        scope_records: u64,
    ) -> FunctionMap {
        crate::cancel::uncancelled(Self::of_parsed_with_budgets(
            &ParsedImage::new(image),
            types,
            discovery_budget,
            scope_records,
            &Checkpoint::never(),
            X86Build::default(),
        ))
    }

    /// [`of_parsed`](Self::of_parsed) with the two budgets given; the x86
    /// discovery runs unless `x86` turns it off, and its trace is built only
    /// when `x86` asks for it.
    fn of_parsed_with_budgets(
        parsed: &ParsedImage<'_>,
        types: Option<&TypeInfo>,
        mut discovery_budget: discovery::Budget,
        scope_records: u64,
        checkpoint: &Checkpoint<'_>,
        x86: X86Build,
    ) -> std::result::Result<FunctionMap, Cancelled> {
        let keep_trace = x86.trace && !x86.off;
        let image = parsed.image();
        let base = image.base();
        let memory = image.as_memory();
        let mut b = Builder {
            image,
            starts: BTreeMap::new(),
            has_cf: false,
            cf_refused: false,
            data: Vec::new(),
            diagnostics: Diagnostics::new(),
            work: 0,
            checkpoint,
        };
        let va = |rva: u32| base.saturating_add(u64::from(rva));

        // --- `.pdata`: extents, and fragments joined to their primary.
        // A refusal is named as the `anyhow` door
        // (`read_pe_exception_directory`) words it: the same typed error.
        let table: &[PeRuntimeFunction] = match parsed.exception_directory() {
            Ok(table) => table,
            Err(error) => {
                b.refused("exception directory", &anyhow::Error::from(error.clone()));
                &[]
            }
        };
        let primary_of = primaries(
            table,
            &memory,
            base,
            &mut b.diagnostics,
            &mut b.work,
            checkpoint,
        );
        checkpoint.check()?;
        // Where each primary's code begins: its `BeginAddress`, or the first
        // byte after the `int3` alignment filler when the linker named the
        // filler run in front of the function instead (wave 6 task PAD,
        // task 11d defect D1 — 655 entries on Chromium x64). The extent is
        // not touched: it is the table's, and moving it would change which
        // function an address belongs to, which this fix must not do.
        let mut start_of: Vec<u32> = table.iter().map(|entry| entry.begin).collect();
        let mut in_filler: Vec<(u32, u32, u32)> = Vec::new();
        let mut no_instruction: Vec<(u32, u32)> = Vec::new();
        // A primary that a chained fragment is joined to has code in that
        // fragment even when its own range holds none, so it is listed
        // whatever its own bytes are.
        let mut chained_to = vec![false; table.len()];
        for index in 0..table.len() {
            if primary_of[index] != index {
                chained_to[primary_of[index]] = true;
            }
        }
        let mut names_no_code = vec![false; table.len()];
        let mut stride = checkpoint.stride(cancel::PER_READ);
        for (index, entry) in table.iter().enumerate() {
            if primary_of[index] != index {
                continue;
            }
            if stride.tick() {
                break;
            }
            match discovery::pdata_start_charged(
                image,
                entry.begin,
                entry.end,
                &mut discovery_budget,
            ) {
                discovery::PdataStart::AtBegin => {}
                discovery::PdataStart::AfterFiller { start, filler } => {
                    start_of[index] = start;
                    in_filler.push((entry.begin, start, filler));
                }
                discovery::PdataStart::AllFiller => {
                    no_instruction.push((entry.begin, entry.end));
                    names_no_code[index] = !chained_to[index];
                }
            }
        }
        checkpoint.check()?;
        let kept = no_instruction.len() - names_no_code.iter().filter(|x| **x).count();
        pdata_filler_notes(&mut b.diagnostics, &in_filler, &no_instruction, kept);
        // The table's own `BeginAddress` of every moved primary -> the start
        // it moved to (fix round 1, I3): another table naming that address
        // names this function, not a second one in the filler.
        let moved_begins = checkpoint.heavy(
            in_filler
                .iter()
                .map(|&(begin, start, _)| (begin, start))
                .collect::<BTreeMap<u32, u32>>(),
        );
        // start -> the extent `.pdata` holds for it; start -> its fragments.
        let mut extents = checkpoint.heavy(BTreeMap::<u32, Range<u32>>::new());
        let mut fragments = checkpoint.heavy(BTreeMap::<u32, Vec<Range<u32>>>::new());
        let mut fragment_begins = checkpoint.heavy(BTreeMap::<u32, u32>::new());
        let mut stride = checkpoint.stride(cancel::PER_ITEM);
        for (index, entry) in table.iter().enumerate() {
            if stride.tick() {
                break;
            }
            let primary_start = start_of[primary_of[index]];
            if primary_of[index] == index {
                if names_no_code[index] {
                    continue;
                }
                extents.insert(primary_start, entry.begin..entry.end);
                b.starts
                    .entry(primary_start)
                    .or_default()
                    .push(Evidence::Pdata {
                        begin: entry.begin,
                        end: entry.end,
                    });
            } else {
                fragments
                    .entry(primary_start)
                    .or_default()
                    .push(entry.begin..entry.end);
                fragment_begins.insert(entry.begin, primary_start);
            }
        }
        checkpoint.check()?;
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
                b.has_cf = !entries.is_empty();
                let mut stride = checkpoint.stride(cancel::PER_ITEM);
                for entry in entries {
                    if stride.tick() {
                        break;
                    }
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
            Err(error) => {
                b.cf_refused = true;
                b.refused("GuardCFFunctionTable", &error);
            }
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
        checkpoint.check()?;

        // --- Exports: starts with names; a data export is data.
        let exports: &[PeExport] = match parsed.exports() {
            Ok(exports) => exports,
            Err(error) => {
                b.refused("export directory", &anyhow::Error::from(error.clone()));
                &[]
            }
        };
        // `(Reverse(ordinal), position among the slot's names, name)`: the
        // highest ordinal first, and within a slot its primary name, then its
        // aliases in table order (task R25.3).
        type ExportNameKey = (std::cmp::Reverse<u16>, usize, String);
        let mut export_names: BTreeMap<u32, BTreeSet<ExportNameKey>> = BTreeMap::new();
        let mut export_ordinals: BTreeMap<u32, u16> = BTreeMap::new();
        let mut stride = checkpoint.stride(cancel::PER_ITEM);
        for export in exports {
            if stride.tick() {
                break;
            }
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
                    Some(_) => {
                        let set = export_names.entry(rva).or_default();
                        for (position, name) in export.names().enumerate() {
                            set.insert((
                                std::cmp::Reverse(export.ordinal),
                                position,
                                name.to_string(),
                            ));
                        }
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
            // Its size as a range of data: `data_directory_extent`.
            let size = data_directory_extent(image, pe::IMAGE_DIRECTORY_ENTRY_EXPORT)
                .map_or(size, |(_, size)| size);
            b.data(
                rva,
                Some(size),
                "ExportDirectory".to_string(),
                NameSource::DataDirectory,
                DataKind::ExportDirectory,
            );
        }
        checkpoint.check()?;

        // --- Imports: the thunks' names, and the IAT slots as data.
        // Through the diagnostics door: an image read back from memory can
        // have a descriptor whose names the loader overwrote, and the map says
        // which (`PE0120`, R2 fix round 1) rather than reading names out of an
        // address.
        // Taken from the context with its notes, which say what
        // `read_pe_imports_with_diagnostics` says (task FACADE2).
        let imports: &[PeImport] = match parsed.imports_with_diagnostics() {
            Ok((imports, mut found)) => {
                b.diagnostics.entries.append(&mut found.entries);
                imports
            }
            Err(error) => {
                b.refused("import directory", &anyhow::Error::from(error.clone()));
                &[]
            }
        };
        let width: u32 = if image.is_64_bit() { 8 } else { 4 };
        let mut imports_by_slot: BTreeMap<u32, &PeImport> = BTreeMap::new();
        let mut stride = checkpoint.stride(cancel::PER_ITEM);
        for import in imports {
            if stride.tick() {
                break;
            }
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
        checkpoint.check()?;

        // --- Handlers, scope tables and C++ FuncInfo (x64 only; all are
        // empty without `.pdata`). The handlers and the scope tables come
        // from `pe_seh` (wave 6 task 11b): a scope table is read when the
        // handler's name, its code shape or — when neither knows it — the
        // data's structure says it is one; a `JumpTarget` is never a start.
        if !table.is_empty() {
            // A handler is named through an import thunk's slot, an
            // ordinary IAT slot **or a delay-load one** (task FACADE2 B2,
            // R7's gap 5: VectRE's IMG-3 names them so, and a thunk through
            // a delay-load slot is a `jmp [slot]` like any other). The
            // imports come first and the delay-load imports after, and on a
            // slot RVA listed twice (hostile input only, in one table or in
            // both) the **first** listing names it, so an import-table name
            // wins over a delay-load one (fix round 1, M1: `HandlerNames`
            // keeps the last value it is given, so the duplicates are
            // dropped here). A refused delay-load directory names nothing
            // here and is named once, by discovery, as `PE0091`.
            let delay: &[PeImport] = parsed.delay_imports().unwrap_or(&[]);
            let slots = first_listing_per_slot(imports, delay);
            let names = HandlerNames::new(image, &slots, exports);
            let resolve = |va: u64| names.resolve(va);
            let seh = crate::pe_seh::seh_targets_of(
                image,
                table,
                &primary_of,
                &resolve,
                scope_records,
                checkpoint,
            );
            checkpoint.check()?;
            for &handler in &seh.handlers {
                b.start(
                    Some(handler),
                    va(handler),
                    Evidence::Seed(EntryKind::ExceptionHandler),
                    "exception handler",
                );
            }
            for function in &seh.functions {
                if let Some(scopes) = &function.scope_table {
                    for seed in handler_data_seeds(scopes, base) {
                        b.start(
                            rva_of(image, seed.va),
                            seed.va,
                            Evidence::Seed(seed.kind),
                            seed.kind.label(),
                        );
                    }
                }
            }
            b.diagnostics.entries.extend(seh.diagnostics.entries);
            match crate::pe_seeds::cxx_seeds_under(parsed, &resolve, checkpoint) {
                Ok((seeds, findings)) => {
                    // As with RTTI, carry incomplete-source diagnostics into the
                    // map; leave informational provenance with the source reader.
                    b.diagnostics.entries.extend(
                        findings.entries.into_iter().filter(|entry| {
                            entry.severity >= crate::diagnostics::Severity::Degraded
                        }),
                    );
                    for seed in seeds {
                        let is_start = matches!(
                            seed.kind,
                            EntryKind::CxxFunclet {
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
                Err(error) => b.refused("C++ FuncInfo", &error),
            }
            checkpoint.check()?;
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
                let mut stride = checkpoint.stride(cancel::PER_READ);
                for vtable in &types.vtables {
                    if stride.tick() {
                        break;
                    }
                    vtable_evidence(&mut b, types, vtable, &mut vtable_claims);
                }
                checkpoint.check()?;
                rtti_data(&mut b, types, width);
            }
        }
        checkpoint.check()?;

        // --- The load config, the Guard tables and SafeSEH, and TLS, as data.
        structure_data(&mut b, width);
        checkpoint.check()?;

        // --- Discovery (wave 6 task 11b): direct calls inside `.pdata`'s
        // extents and relocated code pointers on x64; structural direct-call
        // discovery and explicit candidate refusals on x86. See the module doc.
        let mut x86_trace = X86DiscoveryTrace {
            work_scale: x86.work_scale.max(1),
            ..X86DiscoveryTrace::default()
        };
        // Review L-f: the seed table (one row per pre-discovery start) is
        // built only for a caller that asked for the trace.
        if keep_trace && !image.is_64_bit() {
            let mut stride = checkpoint.stride(cancel::PER_ITEM);
            for (&start, evidence) in &b.starts {
                if stride.tick() {
                    break;
                }
                let mut seed = evidence.clone();
                if let Some(slot) = thunk_slot(image, start)
                    && imports_by_slot.contains_key(&slot)
                {
                    seed.push(Evidence::ImportThunk { iat_rva: slot });
                }
                x86_trace.seeds.insert(start, seed);
            }
        }
        // Low 3 (task X86-REVIEWFIX): a refused Guard CF table refuses x86
        // discovery, as the decision laboratory refuses the image: the map
        // is the one without it, and the note says why.
        let cf_refuses_discovery = !x86.off && b.cf_refused && !image.is_64_bit();
        if cf_refuses_discovery {
            b.diagnostics.push(Refusal::note(
                "x86 discovery",
                "x86 discovery was not run: the Guard CF function table was refused (PE0091), so a relocated pointer listed in it cannot be told from one that is not; the functions and candidates are those of the map without x86 discovery",
                diagnostics::X86_DISCOVERY_SUMMARY,
            ));
        }
        let mut discovered = discover(
            &mut b,
            &extents,
            &fragments,
            parsed,
            discovery_budget,
            checkpoint,
            (!x86.off && !cf_refuses_discovery).then_some(&mut x86_trace),
        );
        checkpoint.check()?;

        // --- Import thunks: a start that is one `jmp [slot]` of an import.
        let mut thunk_of: BTreeMap<u32, u32> = BTreeMap::new();
        let mut stride = checkpoint.stride(cancel::PER_READ);
        for &start in b.starts.keys() {
            if stride.tick() {
                break;
            }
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
        checkpoint.check()?;

        // --- Resolve every start into a function. Every fragment range,
        // sorted, so "inside a fragment" is one binary search (fix round 1,
        // I2: it was a scan of every fragment per start, quadratic).
        let mut fragment_index: Vec<(u32, u32, u32)> = fragments
            .iter()
            .flat_map(|(&primary, list)| list.iter().map(move |f| (f.start, f.end, primary)))
            .collect();
        fragment_index.sort_unstable();
        checkpoint.check()?;
        // `(the extent's first byte, its end, the function's start)` — the
        // first two are `.pdata`'s and the third is where the code begins,
        // which task PAD's rule can put a few filler bytes later.
        let mut extent_index: Vec<(u32, u32, u32)> = extents
            .iter()
            .map(|(&start, extent)| (extent.start, extent.end, start))
            .collect();
        extent_index.sort_unstable();
        let starts = std::mem::take(&mut b.starts);
        let mut functions = checkpoint.heavy(Vec::<Function>::with_capacity(starts.len()));
        let mut joined = checkpoint.heavy(Vec::<(u32, Vec<Evidence>)>::new());
        let mut old_begin_hits: Vec<(u32, u32, String)> = Vec::new();
        let mut stride = checkpoint.stride(cancel::PER_ITEM);
        let mut starts = starts.into_iter();
        while let Some((start, evidence)) = starts.next() {
            if stride.tick() {
                // What is left of the starts is freed with the rest.
                checkpoint.bury(starts);
                break;
            }
            if let Some(&moved) = moved_begins.get(&start) {
                // A table named the `.pdata` entry's own `BeginAddress`,
                // which is filler: its evidence joins the function the entry
                // is, and PE0116 says so below.
                old_begin_hits.push((start, moved, describe(&evidence)));
                joined.push((moved, evidence));
                continue;
            }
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
            let extent = extents.get(&start).cloned();
            if extent.is_none() {
                // Inside another function's extent or fragment? Every
                // comparison the two searches make is counted where it is
                // made (fix round 2: the count was a formula charged per
                // start, so a scan put back beside it went unseen).
                let compared = std::cell::Cell::new(0u64);
                let at = extent_index.partition_point(|&(begin, _, _)| {
                    compared.set(compared.get() + 1);
                    begin < start
                });
                let inside = at
                    .checked_sub(1)
                    .map(|i| extent_index[i])
                    .filter(|&(_, end, _)| start < end)
                    .map(|(_, _, enclosing)| enclosing)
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
        checkpoint.check()?;
        // A candidate is an address this crate could **not** prove; one the
        // map already has as a start is not a candidate at all (fix round 2,
        // re-review N1: 1,303 of `vectre.exe`'s 2,111 were starts, and the
        // tier's measured precision counted them). Filtered here, where
        // every source has had its say.
        discovered.retain(|candidate| {
            functions
                .binary_search_by_key(&candidate.start, |f| f.start)
                .is_err()
        });

        for (primary, evidence) in joined.into_inner() {
            if let Ok(index) = functions.binary_search_by_key(&primary, |f| f.start) {
                functions[index].evidence.extend(evidence);
            }
        }
        let mut stride = checkpoint.stride(cancel::PER_ITEM);
        for function in functions.iter_mut() {
            if stride.tick() {
                break;
            }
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
        // A moved start's old `BeginAddress` (task PAD fix round 2, item 3):
        // a name a table gives that address is a name of this function,
        // ranked exactly as the same table's name at the start would be, and
        // after it within its rank. Its evidence is already joined above.
        let old_begin_of: BTreeMap<u32, u32> = moved_begins
            .iter()
            .map(|(&begin, &start)| (start, begin))
            .collect();
        checkpoint.check()?;
        let mut stride = checkpoint.stride(cancel::PER_ITEM);
        for function in functions.iter_mut() {
            if stride.tick() {
                break;
            }
            let start = function.start;
            let keys: Vec<u32> = std::iter::once(start)
                .chain(old_begin_of.get(&start).copied())
                .collect();
            let mut names: Vec<(Name, NameSource)> = Vec::new();
            let exported: Vec<&String> = keys
                .iter()
                .filter_map(|key| export_names.get(key))
                .flat_map(|set| set.iter().map(|(_, _, name)| name))
                .collect();
            if !exported.is_empty() {
                // Highest ordinal first at each address (the set is ordered
                // by `Reverse(ordinal)`), the start's before the old begin's.
                // A name twice (a hostile table naming one slot twice by one
                // string) is one name: `aliases` never repeats.
                let mut seen = std::collections::HashSet::new();
                for name in exported {
                    if seen.insert(name) {
                        names.push((Name::Exported(name.clone()), NameSource::ExportTable));
                    }
                }
            } else if let Some(&ordinal) = keys.iter().find_map(|key| export_ordinals.get(key)) {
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
            for key in &keys {
                if let Some(&index) = tls_index.get(key) {
                    names.push((Name::TlsCallback { index }, NameSource::TlsDirectory));
                }
            }
            for key in &keys {
                if let Some(import) = thunk_of.get(key).and_then(|s| imports_by_slot.get(s)) {
                    names.push((
                        Name::ImportThunk {
                            library: import.library.clone(),
                            name: import.name.clone(),
                        },
                        NameSource::ImportDirectory,
                    ));
                }
            }
            for key in &keys {
                if let Some(claims) = vtable_claims.get(key) {
                    match types.and_then(|t| vtable_name(t, claims, &mut b.work)) {
                        Some(name) => names.push((name, NameSource::Rtti)),
                        None => ambiguous_vtable += 1,
                    }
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
        checkpoint.check()?;
        if !old_begin_hits.is_empty() {
            const NAMED: usize = 8;
            let named_now = |start: u32| {
                functions
                    .binary_search_by_key(&start, |f| f.start)
                    .ok()
                    .map_or_else(String::new, |i| functions[i].name_at(base))
            };
            let sample = old_begin_hits
                .iter()
                .take(NAMED)
                .map(|(begin, start, what)| {
                    format!(
                        "{begin:#x} ({what}) -> {start:#x} (now named {})",
                        named_now(*start)
                    )
                })
                .collect::<Vec<_>>()
                .join(", ");
            let more = old_begin_hits.len().saturating_sub(NAMED);
            b.diagnostics.push(Refusal::note(
                "exception directory",
                format!(
                    "{} address(es) another table names are the BeginAddress of a .pdata entry whose start moved over int3 filler: each is joined to the function that entry is and is not listed as a function of its own; its evidence joins that function, and a name the table gives it (an export's, the entry point's) is a name of that function, ranked as the same table's name at the start would be. Each hit below says what the function is now named. {sample}{}",
                    old_begin_hits.len(),
                    if more > 0 {
                        format!(", and {more} more")
                    } else {
                        String::new()
                    }
                ),
                diagnostics::PDATA_BEGIN_IN_FILLER,
            ));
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
        checkpoint.check()?;
        // Three sorts over every function and data symbol (task R8: 60 ms
        // from here to the fingerprint on Chromium x64 before these asks).
        let ranges = function_ranges(&functions, checkpoint);
        checkpoint.check()?;
        let mut data = std::mem::take(&mut b.data);
        data.sort_by(|a, b| (a.start, &a.name).cmp(&(b.start, &b.name)));
        checkpoint.check()?;
        data.dedup_by(|a, b| a.start == b.start && a.name == b.name);
        let data_segments = data_segments(&data);
        checkpoint.check()?;

        // --- The summary: one pass over the functions (task R8: three
        // passes and no ask were 25 ms on Chromium x64).
        let mut with_extent = 0usize;
        let mut named = 0usize;
        let mut by_source: BTreeMap<&'static str, usize> = BTreeMap::new();
        let mut stride = checkpoint.stride(cancel::PER_ITEM);
        for function in functions.iter() {
            if stride.tick() {
                return Err(Cancelled);
            }
            with_extent += usize::from(function.extent.is_some());
            named += usize::from(function.name != Name::Synthetic);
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
            functions: functions.into_inner(),
            candidates: discovered,
            data,
            ranges,
            data_segments,
            work: b.work,
            diagnostics: std::mem::take(&mut b.diagnostics),
            managed: None,
            fingerprint: FunctionMapFingerprint::UNSET,
            x86_discovery: (keep_trace && !image.is_64_bit() && !cf_refuses_discovery)
                .then_some(x86_trace),
        }
        .sealed_with(checkpoint)
    }

    /// The map with its fingerprint taken — the last step of every build (and
    /// of a `serde` read), so the hashing is paid once, where the map is made.
    fn sealed(mut self) -> FunctionMap {
        self.fingerprint = fingerprint::fingerprint(&self);
        self
    }

    /// [`sealed`](Self::sealed) under a build's checkpoint (task R8).
    fn sealed_with(
        mut self,
        checkpoint: &Checkpoint<'_>,
    ) -> std::result::Result<FunctionMap, Cancelled> {
        match fingerprint::fingerprint_with(&self, checkpoint) {
            Ok(fingerprint) => {
                self.fingerprint = fingerprint;
                Ok(self)
            }
            Err(cancelled) => {
                checkpoint.bury(self);
                Err(cancelled)
            }
        }
    }

    /// Independent x86 discovery accounting from this fresh build, when the
    /// build asked for it ([`FunctionMapOptions::with_x86_discovery_trace`]).
    /// `None` on x64, on facts deserialized without executing discovery, on
    /// a build without x86 discovery
    /// ([`FunctionMapOptions::without_x86_discovery`]), on a PE32 image whose
    /// Guard CF function table was refused (discovery is not run there, see
    /// the PE0370 note), and on every build that did not ask.
    pub fn x86_discovery_trace(&self) -> Option<&X86DiscoveryTrace> {
        self.x86_discovery.as_ref()
    }

    /// The content fingerprint of this map's facts — see
    /// [`FunctionMapFingerprint`] and `==` on [`FunctionMap`]. Taken at the
    /// end of the build, so this is a copy of 32 bytes.
    pub fn fingerprint(&self) -> FunctionMapFingerprint {
        self.fingerprint
    }

    /// The same facts as `other` — `==` without the fingerprint, field by
    /// field. Every field is named here, so a new one does not compile until
    /// someone decides whether it is a fact (and says so in
    /// `fingerprint.rs` too).
    fn facts_eq(&self, other: &FunctionMap) -> bool {
        let FunctionMap {
            base,
            is_64_bit,
            functions,
            candidates,
            data,
            ranges: _,
            data_segments: _,
            work: _,
            diagnostics: _,
            managed,
            fingerprint: _,
            x86_discovery: _,
        } = self;
        *base == other.base
            && *is_64_bit == other.is_64_bit
            && *functions == other.functions
            && *candidates == other.candidates
            && *data == other.data
            && match (managed, &other.managed) {
                (None, None) => true,
                (Some(a), Some(b)) => fingerprint::managed_facts_eq(a, b),
                _ => false,
            }
    }

    /// The map of `image` with its type recovery run here
    /// ([`crate::rtti::recover_types`], no symbols) for the vtable-slot
    /// names and the RTTI data symbols. A refusal of type recovery
    /// (`TooManyClasses`, `TooManyVTables`, …) is a `PE0091` naming it, and
    /// the map is built without vtables — never a silent loss of those
    /// names (fix round 1, I5). What `PeSymbolizer` builds per module.
    pub fn of_with_type_recovery(image: &PeImage) -> FunctionMap {
        cancel::uncancelled(Self::recovering_under(
            image,
            &Checkpoint::never(),
            X86Build::default(),
        ))
    }

    /// [`of_with_type_recovery`](Self::of_with_type_recovery) under
    /// `options` (task R8): the same map, or
    /// [`Cancelled`](crate::cancel::Cancelled) once the options' probe
    /// answers `true` — during the type recovery or the build — never a map
    /// built in part, and never a map "built without vtables" because the
    /// recovery was cancelled.
    pub fn of_with_type_recovery_with(
        image: &PeImage,
        options: &FunctionMapOptions,
    ) -> std::result::Result<FunctionMap, Cancelled> {
        let checkpoint = options.checkpoint();
        let map = Self::recovering_under(image, &checkpoint, options.x86());
        checkpoint.settle(map)
    }

    /// The body of the two type-recovering doors.
    fn recovering_under(
        image: &PeImage,
        checkpoint: &Checkpoint<'_>,
        keep_trace: X86Build,
    ) -> std::result::Result<FunctionMap, Cancelled> {
        // The map reads `vtables` only: the vtables without RTTI are left
        // out, the scan's cuts kept (task P2 fix round 1, review I5c).
        let types = crate::rtti::recover_types_under(
            image,
            None,
            &crate::rtti::RecoverOptions::default().without_rttiless(),
            checkpoint,
        );
        if checkpoint.was_cancelled() {
            // A refusal here is the cancel's, not the image's: never a
            // `PE0091` naming it.
            checkpoint.bury(types);
            return Err(Cancelled);
        }
        Self::with_types_result_under(image, types, checkpoint, keep_trace)
    }

    /// [`of`](Self::of) over a type recovery's result, its refusal named —
    /// the test's door to a refusal no real image produces.
    #[cfg(test)]
    pub(crate) fn of_with_types_result(
        image: &PeImage,
        types: std::result::Result<TypeInfo, crate::rtti::PeRttiError>,
    ) -> FunctionMap {
        cancel::uncancelled(Self::with_types_result_under(
            image,
            types,
            &Checkpoint::never(),
            X86Build::default(),
        ))
    }

    fn with_types_result_under(
        image: &PeImage,
        types: std::result::Result<TypeInfo, crate::rtti::PeRttiError>,
        checkpoint: &Checkpoint<'_>,
        keep_trace: X86Build,
    ) -> std::result::Result<FunctionMap, Cancelled> {
        let parsed = ParsedImage::new(image);
        let budget = || discovery::Budget::for_image(image);
        let scope_records = crate::limits::MAX_SCOPE_RECORDS_PER_IMAGE;
        match types {
            Ok(types) => {
                let map = Self::of_parsed_with_budgets(
                    &parsed,
                    Some(&types),
                    budget(),
                    scope_records,
                    checkpoint,
                    keep_trace,
                );
                if checkpoint.was_cancelled() {
                    checkpoint.bury(types);
                }
                map
            }
            Err(error) => {
                let mut map = Self::of_parsed_with_budgets(
                    &parsed,
                    None,
                    budget(),
                    scope_records,
                    checkpoint,
                    keep_trace,
                )?;
                map.diagnostics.push(Refusal::degraded(
                    "RTTI",
                    format!(
                        "type recovery was refused and the function map is built without vtables — no vtable-slot name and no RTTI data symbol: {error}"
                    ),
                    diagnostics::FUNCTION_MAP_SOURCE_REFUSED,
                ));
                Ok(map)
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
        Self::mapped_under(
            memory,
            base,
            types,
            &Checkpoint::never(),
            X86Build::default(),
        )
    }

    /// [`of_mapped_memory`](Self::of_mapped_memory) under `options` (task
    /// R8): the same map, or an error whose root is
    /// [`Cancelled`](crate::cancel::Cancelled) once the options' probe
    /// answers `true` — while the module's pages are read back, or during
    /// the build — never a map built in part.
    pub fn of_mapped_memory_with(
        memory: &dyn MemoryTrait,
        base: u64,
        types: Option<&TypeInfo>,
        options: &FunctionMapOptions,
    ) -> Result<FunctionMap> {
        let checkpoint = options.checkpoint();
        let map = Self::mapped_under(memory, base, types, &checkpoint, options.x86());
        checkpoint.settle(map)
    }

    fn mapped_under(
        memory: &dyn MemoryTrait,
        base: u64,
        types: Option<&TypeInfo>,
        checkpoint: &Checkpoint<'_>,
        keep_trace: X86Build,
    ) -> Result<FunctionMap> {
        let image = PeImage::from_mapped_memory_under(memory, base, checkpoint)?;
        let built = Self::of_parsed_with_budgets(
            &ParsedImage::new(&image),
            types,
            discovery::Budget::for_image(&image),
            crate::limits::MAX_SCOPE_RECORDS_PER_IMAGE,
            checkpoint,
            keep_trace,
        );
        let mut map = match built {
            Ok(map) => map,
            Err(cancelled) => {
                // A third of a gigabyte of pages to free (task R8).
                checkpoint.bury(image);
                return Err(cancelled.into());
            }
        };
        let mut diagnostics = image.diagnostics().clone();
        diagnostics.entries.append(&mut map.diagnostics.entries);
        map.diagnostics = diagnostics;
        // After the last ask, so a free here is a cancel that waits for the
        // finished map, and it grows with the pages the image holds.
        checkpoint.release(image);
        Ok(map)
    }

    /// The map of the image in `file`, whatever it is: a managed image's
    /// methods ([`of_managed`](Self::of_managed)), or a native image loaded
    /// at its preferred base ([`PeImage::load`]) and mapped with its type
    /// recovery ([`of_with_type_recovery`](Self::of_with_type_recovery)).
    /// An error when the loader refuses the native image, or the metadata
    /// reader the managed one.
    pub fn of_file(file: &[u8]) -> Result<FunctionMap> {
        Self::file_under(file, &Checkpoint::never(), X86Build::default())
    }

    /// [`of_file`](Self::of_file) under `options` (task R8): the same map,
    /// or an error whose root is [`Cancelled`](crate::cancel::Cancelled)
    /// once the options' probe answers `true` — while the metadata or the
    /// image is read, during the type recovery or the build — never a map
    /// built in part.
    pub fn of_file_with(file: &[u8], options: &FunctionMapOptions) -> Result<FunctionMap> {
        let checkpoint = options.checkpoint();
        let map = Self::file_under(file, &checkpoint, options.x86());
        checkpoint.settle(map)
    }

    fn file_under(
        file: &[u8],
        checkpoint: &Checkpoint<'_>,
        keep_trace: X86Build,
    ) -> Result<FunctionMap> {
        if let Some(map) = Self::managed_under(file, checkpoint)?? {
            return Ok(map);
        }
        checkpoint.check()?;
        let loaded = PeImage::load_under(file, LoadOptions::strict(), checkpoint);
        if checkpoint.was_cancelled() {
            checkpoint.bury(loaded);
            return Err(Cancelled.into());
        }
        let (image, _) = loaded?;
        let mut map = match Self::recovering_under(&image, checkpoint, keep_trace) {
            Ok(map) => map,
            Err(cancelled) => {
                checkpoint.bury(image);
                return Err(cancelled.into());
            }
        };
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
        cancel::uncancelled(Self::managed_under(file, &Checkpoint::never()))
    }

    /// The body of [`of_managed`](Self::of_managed), asking `checkpoint`
    /// between the metadata read and the build and every
    /// [`cancel::PER_ITEM`] methods (task R8: 74 ms for
    /// `System.Private.CoreLib.dll`, 29 of them the metadata read, which is
    /// one piece). Once cancelled it refuses — the outer `Err` — whatever it
    /// had built, and buries that (fix round 1, F3: it used to hand back a
    /// map built in part and unsealed, and one `settle` at the door was all
    /// that stood between it and the caller). The inner result is the
    /// metadata reader's own answer. Once the probe has said `true` no work
    /// runs after it (fix round 3, R3): the metadata is buried, not freed
    /// inline (10.8 ms on `mscorlib.dll`), and the loops refuse as soon as
    /// they stop, before the summary and the map are built (2–6 ms).
    ///
    /// The outer `Result` is the cancel, the inner the metadata reader's own
    /// answer: a caller must be able to tell them apart. (Round 1 carried an
    /// `#[allow(clippy::type_complexity)]` here; the lint never fires on
    /// this signature, so fix round 3 removed it rather than `expect` it.)
    fn managed_under(
        file: &[u8],
        checkpoint: &Checkpoint<'_>,
    ) -> std::result::Result<std::result::Result<Option<FunctionMap>, ClrMetadataError>, Cancelled>
    {
        let header = match crate::pe_clr::read_clr_header_typed(file) {
            Ok(Some(header)) => header,
            Ok(None) => return Ok(Ok(None)),
            Err(error) => return Ok(Err(error.into())),
        };
        let image = match header.read_metadata(file) {
            Ok(image) => image,
            Err(error) => return Ok(Err(error)),
        };
        if checkpoint.poll() {
            checkpoint.bury(image);
            return Err(Cancelled);
        }
        let (base, is_64_bit) = match image_base_of(file) {
            Ok(found) => found,
            Err(error) => return Ok(Err(error)),
        };
        let mut stride = checkpoint.stride(cancel::PER_ITEM);
        // Every method with an RVA, by start; several rows naming one RVA
        // (hostile, or a writer that shares bodies) give one function with
        // the others as aliases, the lowest token primary.
        let mut starts: BTreeMap<u32, Vec<ManagedStart>> = BTreeMap::new();
        let mut without_rva = 0usize;
        let mut native = 0usize;
        let mut unreadable = 0usize;
        let mut work: u64 = 0;
        for (ty, method) in image.methods() {
            if stride.tick() {
                break;
            }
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
        if checkpoint.was_cancelled() {
            checkpoint.bury((starts, image));
            return Err(Cancelled);
        }
        let mut functions = Vec::with_capacity(starts.len());
        let mut starts = starts.into_iter();
        while let Some((start, mut rows)) = starts.next() {
            if stride.tick() {
                // What is left of the starts is freed with the rest.
                checkpoint.bury((starts, functions, image));
                return Err(Cancelled);
            }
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
        // The same index a native map builds: a managed function has no
        // fragments, so it is its extents.
        let ranges = function_ranges(&functions, &Checkpoint::never());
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
        let map = FunctionMap {
            base,
            is_64_bit,
            functions,
            // A managed map is the metadata's rows: discovery does not run
            // on it, so there is nothing unproven to offer (wave 6, the
            // union of tasks 11b and 12).
            candidates: Vec::new(),
            data: Vec::new(),
            ranges,
            data_segments: Vec::new(),
            work,
            diagnostics,
            managed: Some(Box::new(image)),
            fingerprint: FunctionMapFingerprint::UNSET,
            x86_discovery: None,
        };
        if checkpoint.was_cancelled() {
            checkpoint.bury(map);
            return Err(Cancelled);
        }
        Ok(Ok(Some(map.sealed())))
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

    /// Refused and unjudged discovery proposals, sorted by start. Each has
    /// its evidence and a [`CandidateReason`]. No candidate is in
    /// [`functions`](Self::functions) or answered as a start by lookup.
    /// On x86 the structural direct-call refusals apply; x64 relocated
    /// pointers remain Unproven without a Guard CF table and NotInGuardTable
    /// when that table exists and omits them.
    pub fn candidates(&self) -> &[Candidate] {
        &self.candidates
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

/// Function discovery (wave 6 task 11b) — module doc, "Discovery": the
/// Accepted starts go into `b`, refused candidates are returned. `parsed`'s
/// delay-load directory is used only for x64 stubs; x86's IAT refusal uses
/// the lower-layer loader-written reader, including delay IAT slots.
fn discover(
    b: &mut Builder<'_, '_, '_>,
    extents: &BTreeMap<u32, Range<u32>>,
    fragments: &BTreeMap<u32, Vec<Range<u32>>>,
    parsed: &ParsedImage<'_>,
    mut budget: discovery::Budget,
    checkpoint: &Checkpoint<'_>,
    // `None`: without x86 discovery (`FunctionMapOptions::without_x86_discovery`).
    x86_trace: Option<&mut X86DiscoveryTrace>,
) -> Vec<Candidate> {
    // Cancelled (task R8), each phase stops and returns what it has; the
    // build that called refuses its call on the same checkpoint.
    let image = b.image;
    let base = image.base();
    let va = |rva: u32| base.saturating_add(u64::from(rva));
    let mut summary: Vec<String> = Vec::new();
    let mut candidates = Vec::new();
    if image.is_64_bit() {
        // Every primary's ranges: its extent and its fragments, sorted. The
        // walk begins at the function's **start**, not at the extent's first
        // byte: where task PAD's rule moved the start over `int3` filler,
        // starting at the extent would decode an `int3`, which ends a path —
        // the whole body would go unwalked (Chromium x64: 658 functions).
        // One fragment lookup per `.pdata` function, half a million on
        // Chromium x64 (task R8: 107 ms between two asks before this loop
        // counted), into one flat list: a list per function was half a
        // million allocations to make and to free.
        let mut functions = discovery::FunctionRanges::with_capacity(extents.len());
        let mut stride = checkpoint.stride(cancel::PER_ITEM);
        for (&start, extent) in extents.iter() {
            if stride.tick() {
                return candidates;
            }
            functions.push(
                std::iter::once(start..extent.end)
                    .chain(fragments.get(&start).into_iter().flatten().cloned()),
            );
        }
        // Every `.pdata` range, merged, and the primaries' first bytes: an
        // address strictly inside a range — a fragment's first byte
        // included — is inside a function `.pdata` says begins elsewhere
        // (review C1, M3, M4: a retpoline's and an RSB-fill chain's calls
        // land there, measured on ntoskrnl — 2,312). The ranges are the
        // table's own, filler and all, so the rejection covers exactly what
        // it covered before task PAD; the exempt addresses are the starts.
        // Three passes over the half-million extents (the ranges, the
        // primaries' set, the merge), each asked every `PER_ITEM` — the three
        // in one piece were 12, 12 and 31 ms between two asks on Chromium
        // x64, 107 ms on a loaded host (fix round 2, measured).
        let mut ranges: Vec<(u32, u32)> =
            Vec::with_capacity(extents.len() + fragments.values().map(Vec::len).sum::<usize>());
        let mut primary_begins = checkpoint.heavy(BTreeSet::<u32>::new());
        let mut stride = checkpoint.stride(cancel::PER_ITEM);
        for (&start, extent) in extents.iter() {
            if stride.tick() {
                return candidates;
            }
            ranges.push((extent.start, extent.end));
            primary_begins.insert(start);
        }
        for list in fragments.values() {
            if stride.tick() {
                return candidates;
            }
            ranges.extend(list.iter().map(|f| (f.start, f.end)));
        }
        let merged_ranges = discovery::merged_under(ranges, checkpoint);
        if checkpoint.poll() {
            return candidates;
        }
        let inside_a_function =
            |rva: u32| discovery::in_merged(&merged_ranges, rva) && !primary_begins.contains(&rva);
        let mut calls = discovery::call_targets(image, &functions, &mut budget, checkpoint);
        if checkpoint.was_cancelled() {
            return candidates;
        }
        let reached = calls.len();
        // A binary search and a set lookup per target (task R8: with the
        // count below, 77 ms between two asks on Chromium x64). Once
        // cancelled, every target is kept without a lookup: the build is
        // refused anyway.
        let mut stride = checkpoint.stride(cancel::PER_ITEM);
        let mut stopped = false;
        calls.retain(|&target, _| {
            stopped = stopped || stride.tick();
            stopped || !inside_a_function(target)
        });
        if stopped {
            return candidates;
        }
        let mut new = 0usize;
        for target in calls.keys() {
            if stride.tick() {
                return candidates;
            }
            new += usize::from(!b.starts.contains_key(target));
        }
        summary.push(format!(
            "{} call rel32 target(s) reached by the walk of {} .pdata function(s) ({new} named by no table); {} call target(s) strictly inside a .pdata range rejected",
            calls.len(),
            functions.len(),
            reached - calls.len()
        ));
        let mut stride = checkpoint.stride(cancel::PER_ITEM);
        for (target, site) in calls {
            if stride.tick() {
                return candidates;
            }
            b.start(
                Some(target),
                va(target),
                Evidence::DirectCall { site },
                "direct call target",
            );
        }

        // What the image's metadata calls data.
        let mut data: Vec<(u32, u32)> = Vec::new();
        for index in 0..16 {
            if index == pe::IMAGE_DIRECTORY_ENTRY_SECURITY {
                continue; // a file offset, not an RVA
            }
            if let Some((rva, size)) = data_directory_extent(image, index)
                && size > 0
            {
                data.push((rva, rva.saturating_add(size)));
            }
        }
        for symbol in &b.data {
            let end = symbol
                .extent
                .as_ref()
                .map_or(symbol.start.saturating_add(1), |e| e.end);
            data.push((symbol.start, end));
        }
        let data = discovery::merged(data);
        if checkpoint.poll() {
            return candidates;
        }
        // The slots the loader rewrites: a delay-load IAT slot holds the
        // file's stub until the import is bound and another module's
        // address after, so a dump's value is not the file's (measured:
        // combase's `.didat`, four stubs, once this process had called them).
        let mut loader_written: Vec<(u32, u32)> = Vec::new();
        if let Some((rva, size)) = image.data_directory(pe::IMAGE_DIRECTORY_ENTRY_IAT)
            && size > 0
        {
            loader_written.push((rva, rva.saturating_add(size)));
        }
        // The Load Config's function-pointer slots: a CFG process's loader
        // writes ntdll's validator and dispatcher there (review C3,
        // measured in explorer.exe: every module's check slot holds
        // 0x7ffaa8e27140).
        for slot in load_config_pointer_slots(image) {
            loader_written.push((slot, slot.saturating_add(8)));
        }
        match parsed.delay_imports_with_diagnostics() {
            Ok((delay, found)) => {
                // A descriptor the walk left out (`PE0122`, task R38.2) and
                // a table read from a zeroed tail (`PE0016`) are said here,
                // where a refused directory is.
                b.diagnostics.entries.extend(found.entries.iter().cloned());
                loader_written.extend(
                    delay
                        .iter()
                        .map(|i| (i.iat_rva, i.iat_rva.saturating_add(8))),
                );
                let slots: BTreeSet<u32> = delay.iter().map(|i| i.iat_rva).collect();
                let mut stubs = discovery::delay_load_stubs(image, &slots, checkpoint);
                if checkpoint.was_cancelled() {
                    return candidates;
                }
                let found = stubs.len();
                stubs.retain(|&stub, _| !inside_a_function(stub));
                let new = stubs.keys().filter(|t| !b.starts.contains_key(t)).count();
                summary.push(format!(
                    "{} delay-load stub(s) of {} delay-load IAT slot(s) ({new} named by nothing before); {} strictly inside a .pdata range rejected",
                    stubs.len(),
                    slots.len(),
                    found - stubs.len()
                ));
                for (stub, iat_rva) in stubs {
                    b.start(
                        Some(stub),
                        va(stub),
                        Evidence::DelayLoadStub { iat_rva },
                        "delay-load stub",
                    );
                }
            }
            Err(error) => b.refused(
                "delay-load import directory",
                &anyhow::Error::from(error.clone()),
            ),
        }
        let loader_written = discovery::merged(loader_written);
        // A relocated pointer is proven a function only by the image's own
        // list of address-taken functions (review C2: text merged into a
        // code section is pointed at too — tpm 86, ntoskrnl 886, mscories
        // 74, tcblaunch 16, each measured against that image's own PDB). With a Guard CF table, a pointer it lists is a
        // start and one it does not is a candidate; without one, every
        // pointer is a candidate.
        let listed: Option<BTreeSet<u32>> = read_guard_table(image, GuardTable::CfFunction)
            .ok()
            .filter(|entries| !entries.is_empty())
            .map(|entries| entries.iter().map(|e| e.rva).collect());
        if checkpoint.poll() {
            return candidates;
        }
        match discovery::relocated_code_pointers(
            image,
            &loader_written,
            &data,
            &merged_ranges,
            &primary_begins,
            checkpoint,
        ) {
            Ok(_) if checkpoint.was_cancelled() => return candidates,
            Ok(found) => {
                // What the walk left out, the map is missing too: carried
                // over, as type recovery's are (R26 fix round 1, M3).
                for entry in &found.degraded {
                    b.diagnostics.push(entry.clone());
                }
                // A set lookup per pointer and per proven one (task R8: with
                // the starts below, 62 ms between two asks on Chromium x64).
                let mut stride = checkpoint.stride(cancel::PER_ITEM);
                let mut proven: PointerSlots = Vec::new();
                let mut unproven: PointerSlots = Vec::new();
                for (&target, &site) in &found.found {
                    if stride.tick() {
                        return candidates;
                    }
                    if listed.as_ref().is_some_and(|l| l.contains(&target)) {
                        proven.push((target, site));
                    } else {
                        unproven.push((target, site));
                    }
                }
                let mut new = 0usize;
                for (target, _) in &proven {
                    if stride.tick() {
                        return candidates;
                    }
                    new += usize::from(!b.starts.contains_key(target));
                }
                summary.push(format!(
                    "{} relocated code pointer(s) of {} DIR64 slot(s) outside code naming code: {} proven by the Guard CF table ({new} named by nothing before), {} candidate(s) ({}); rejected: {}",
                    found.found.len(),
                    found.into_code,
                    proven.len(),
                    unproven.len(),
                    if listed.is_some() {
                        "not in the Guard CF table"
                    } else {
                        "the image has no Guard CF table"
                    },
                    if found.rejected.is_empty() {
                        "none".to_string()
                    } else {
                        found
                            .rejected
                            .iter()
                            .map(|(rule, count)| format!("{count} — {rule}"))
                            .collect::<Vec<_>>()
                            .join("; ")
                    }
                ));
                for (target, site) in proven {
                    if stride.tick() {
                        return candidates;
                    }
                    b.start(
                        Some(target),
                        va(target),
                        Evidence::RelocatedPointer { site },
                        "relocated code pointer",
                    );
                }
                candidates.extend(unproven.into_iter().map(|(start, site)| Candidate {
                    start,
                    evidence: vec![Evidence::RelocatedPointer { site }],
                    reason: if listed.is_some() {
                        CandidateReason::NotInGuardTable
                    } else {
                        CandidateReason::Unproven
                    },
                }));
            }
            Err(error) => b.refused("base relocation directory", &error),
        }
    } else if let Some(trace) = x86_trace {
        let known: BTreeSet<u32> = b.starts.keys().copied().collect();
        let found = x86::discover_scaled(
            image,
            &known,
            &mut budget,
            checkpoint,
            &b.data,
            b.has_cf,
            trace.work_scale,
        );
        let seeds = std::mem::take(&mut trace.seeds);
        *trace = found.usage;
        trace.seeds = seeds;
        if checkpoint.was_cancelled() {
            return found.candidates;
        }
        let mut stride = checkpoint.stride(cancel::PER_ITEM);
        for (target, evidence) in found.accepted {
            if stride.tick() {
                return found.candidates;
            }
            b.start(Some(target), va(target), evidence, "x86 discovery target");
        }
        b.diagnostics.entries.extend(found.diagnostics.entries);
        return found.candidates;
    } else {
        // FunctionMapOptions::without_x86_discovery (task X86-RECALL C1):
        // FACTS 29's x86 discovery, unchanged — the straight-line descent's
        // call targets, candidates only, never starts.
        let known: BTreeSet<u32> = b.starts.keys().copied().collect();
        let found = discovery::x86_candidates(image, &known, &mut budget, checkpoint);
        if checkpoint.was_cancelled() {
            return candidates;
        }
        summary.push(format!(
            "{} unproven x86 call-target candidate(s) from the straight-line descent over {} start(s) — published beside the map, never starts",
            found.len(),
            known.len()
        ));
        candidates = found
            .into_iter()
            .map(|(start, site)| Candidate {
                start,
                evidence: vec![Evidence::DirectCall { site }],
                reason: CandidateReason::Unproven,
            })
            .collect();
    }
    if budget.long_walks > 0
        || budget.walks_not_made > 0
        || budget.candidates_capped
        || budget.filler_scans_cut > 0
    {
        b.diagnostics.push(Refusal::degraded(
            "function discovery",
            format!(
                "function discovery reached a ceiling: {} walk(s) cut at MAX_FUNCTION_DECODE_BYTES ({MAX_FUNCTION_DECODE_BYTES}), {} walk(s) not made or cut once {} ({}) was spent, and {} .pdata filler decode(s) cut there (each such entry taken to hold code){}",
                budget.long_walks,
                budget.walks_not_made,
                if budget.proportional {
                    "the image's decode budget, 4 × the image's executable bytes + 1 MiB"
                } else {
                    "MAX_DISCOVERY_DECODE_BYTES_PER_IMAGE"
                },
                budget.byte_limit,
                budget.filler_scans_cut,
                if budget.candidates_capped {
                    format!(
                        "; MAX_FUNCTION_CANDIDATES ({}) candidates held and the rest dropped",
                        budget.candidate_limit
                    )
                } else {
                    String::new()
                }
            ),
            diagnostics::FUNCTION_DISCOVERY_CEILING,
        ));
    }
    summary.push(format!("{} byte(s) decoded", budget.decoded));
    b.diagnostics.push(Refusal::note(
        "function discovery",
        summary.join("; "),
        diagnostics::FUNCTION_DISCOVERY_SUMMARY,
    ));
    candidates
}

/// `(target, the lowest slot naming it)` pairs, as the relocated-pointer
/// source hands them on.
type PointerSlots = Vec<(u32, u32)>;

/// The Load Config's function-pointer slots (PE32+) the loader writes: the
/// RVAs the fields `GuardCFCheckFunctionPointer` (+0x70),
/// `GuardCFDispatchFunctionPointer` (+0x78),
/// `GuardRFFailureRoutineFunctionPointer` (+0xD8),
/// `GuardRFVerifyStackPointerFunctionPointer` (+0xE8), the three XFG
/// pointers (+0x118, +0x120, +0x128) and `GuardMemcpyFunctionPointer`
/// (+0x138) name — each only when the structure's own `Size` covers it and
/// the VA lies in the image.
fn load_config_pointer_slots(image: &PeImage) -> Vec<u32> {
    const FIELDS: [usize; 8] = [0x70, 0x78, 0xD8, 0xE8, 0x118, 0x120, 0x128, 0x138];
    let Some((rva, dir_size)) = image.data_directory(pe::IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG) else {
        return Vec::new();
    };
    if !image.is_64_bit() {
        return Vec::new();
    }
    let bytes = image.image();
    let at = rva as usize;
    let Some(size) = bytes.read_u32(at) else {
        return Vec::new();
    };
    // The structure's own `Size` bounds it — the data directory's size is
    // not a second bound, and `bytes.get` is what makes the read safe.
    let _ = dir_size;
    let limit = size as usize;
    FIELDS
        .iter()
        .filter(|&&field| field + 8 <= limit)
        .filter_map(|&field| {
            let va = bytes.read_u64(at.checked_add(field)?)?;
            rva_of(image, va)
        })
        .collect()
}

/// `(begin, end, index into functions)` of every extent and fragment, sorted
/// — the function half of the lookup index, built from the facts alone, by
/// every constructor and by a `serde` read (which never takes an index it is
/// handed; task R7 fix round 1, M2).
///
/// Asks `checkpoint` every [`cancel::PER_ITEM`] functions (task R8: 30 ms
/// between two asks on Chromium x64 before it did) and inside the sort
/// ([`cancel::sort_by_key_under`] by the whole triple — the order
/// `sort_unstable` gave, equal triples being indistinguishable; fix round 2:
/// the sort of a million triples in one piece was 31 ms between two asks);
/// stopped, the index is partial and the build refuses its call.
fn function_ranges(functions: &[Function], checkpoint: &Checkpoint<'_>) -> Vec<(u32, u32, u32)> {
    let mut ranges: Vec<(u32, u32, u32)> = Vec::new();
    let mut stride = checkpoint.stride(cancel::PER_ITEM);
    for (index, function) in functions.iter().enumerate() {
        if stride.tick() {
            return ranges;
        }
        let index = u32::try_from(index).unwrap_or(u32::MAX);
        if let Some(extent) = &function.extent {
            ranges.push((extent.start, extent.end, index));
        }
        for fragment in &function.fragments {
            ranges.push((fragment.start, fragment.end, index));
        }
    }
    if !cancel::sort_by_key_under(&mut ranges, |&range| range, checkpoint) {
        return Vec::new();
    }
    ranges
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
            Evidence::DirectCall { .. } => "a direct call target".to_string(),
            Evidence::RelocatedPointer { .. } => "a relocated code pointer".to_string(),
            Evidence::CodeImmediate { .. } => "a relocated code immediate".to_string(),
            Evidence::JumpThunkTarget { .. } => "a forwarded jump thunk target".to_string(),
            Evidence::DelayLoadStub { .. } => "a delay-load stub".to_string(),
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
    b: &mut Builder<'_, '_, '_>,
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
fn rtti_data(b: &mut Builder<'_, '_, '_>, types: &TypeInfo, width: u32) {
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
fn structure_data(b: &mut Builder<'_, '_, '_>, width: u32) {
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

/// A hand-laid PE for the in-crate tests of the ceilings: sections at the
/// caller's RVAs, data directories as given, file alignment 0x200, section
/// alignment 0x1000. What the integration tests' fixture builder does, kept
/// small, because a ceiling test has to set a budget no public door takes.
#[cfg(test)]
pub(crate) mod test_image {
    use crate::pe_image::PeImage;

    /// One section: name, RVA, characteristics, bytes.
    pub(crate) type Section<'a> = (&'a str, u32, u32, Vec<u8>);

    /// Code: `IMAGE_SCN_CNT_CODE | MEM_EXECUTE | MEM_READ`.
    pub(crate) const CODE: u32 = 0x6000_0020;
    /// Read-only data.
    pub(crate) const RDATA: u32 = 0x4000_0040;

    /// The image: PE32+ when `wide`, else PE32; `entry` its entry point.
    pub(crate) fn build(
        wide: bool,
        sections: &[Section<'_>],
        directories: &[(usize, u32, u32)],
        entry: u32,
    ) -> PeImage {
        PeImage::load(&build_file(wide, sections, directories, entry))
            .expect("the test image loads")
    }

    /// [`build`]'s file bytes, for a test that edits the headers first.
    /// The section table starts at [`SECTION_TABLE`] (PE32+) and the
    /// optional header at [`OPTIONAL_HEADER`].
    pub(crate) fn build_file(
        wide: bool,
        sections: &[Section<'_>],
        directories: &[(usize, u32, u32)],
        entry: u32,
    ) -> Vec<u8> {
        let optional_size: usize = if wide { 0xF0 } else { 0xE0 };
        let coff = 0x44usize;
        let optional = coff + 20;
        let table = optional + optional_size;
        let headers = 0x400usize;
        let mut file = vec![0u8; headers];
        file[0..2].copy_from_slice(b"MZ");
        file[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        file[0x40..0x44].copy_from_slice(b"PE\0\0");
        let machine: u16 = if wide { 0x8664 } else { 0x14c };
        file[coff..coff + 2].copy_from_slice(&machine.to_le_bytes());
        file[coff + 2..coff + 4].copy_from_slice(&(sections.len() as u16).to_le_bytes());
        file[coff + 16..coff + 18].copy_from_slice(&(optional_size as u16).to_le_bytes());
        file[coff + 18..coff + 20].copy_from_slice(&0x0022u16.to_le_bytes());
        let magic: u16 = if wide { 0x20b } else { 0x10b };
        file[optional..optional + 2].copy_from_slice(&magic.to_le_bytes());
        file[optional + 16..optional + 20].copy_from_slice(&entry.to_le_bytes());
        if wide {
            file[optional + 24..optional + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
        } else {
            file[optional + 28..optional + 32].copy_from_slice(&0x1000_0000u32.to_le_bytes());
        }
        file[optional + 32..optional + 36].copy_from_slice(&0x1000u32.to_le_bytes());
        file[optional + 36..optional + 40].copy_from_slice(&0x200u32.to_le_bytes());
        let end = sections
            .iter()
            .map(|(_, rva, _, data)| rva + (data.len() as u32).div_ceil(0x1000).max(1) * 0x1000)
            .max()
            .unwrap_or(0x1000);
        file[optional + 56..optional + 60].copy_from_slice(&end.to_le_bytes());
        file[optional + 60..optional + 64].copy_from_slice(&(headers as u32).to_le_bytes());
        file[optional + 68..optional + 70].copy_from_slice(&2u16.to_le_bytes());
        let count_at = if wide { optional + 108 } else { optional + 92 };
        file[count_at..count_at + 4].copy_from_slice(&16u32.to_le_bytes());
        for &(index, rva, size) in directories {
            let at = count_at + 4 + index * 8;
            file[at..at + 4].copy_from_slice(&rva.to_le_bytes());
            file[at + 4..at + 8].copy_from_slice(&size.to_le_bytes());
        }
        let mut raw = headers;
        for (i, (name, rva, characteristics, data)) in sections.iter().enumerate() {
            let header = table + i * 40;
            let bytes = name.as_bytes();
            file[header..header + bytes.len().min(8)].copy_from_slice(&bytes[..bytes.len().min(8)]);
            let size = (data.len() as u32).div_ceil(0x200).max(1) * 0x200;
            file[header + 8..header + 12]
                .copy_from_slice(&(data.len() as u32).max(1).to_le_bytes());
            file[header + 12..header + 16].copy_from_slice(&rva.to_le_bytes());
            file[header + 16..header + 20].copy_from_slice(&size.to_le_bytes());
            file[header + 20..header + 24].copy_from_slice(&(raw as u32).to_le_bytes());
            file[header + 36..header + 40].copy_from_slice(&characteristics.to_le_bytes());
            file.resize(raw + size as usize, 0);
            file[raw..raw + data.len()].copy_from_slice(data);
            raw += size as usize;
        }
        file
    }

    /// Where [`build_file`] puts the optional header.
    pub(crate) const OPTIONAL_HEADER: usize = 0x58;
    /// Where [`build_file`] puts a PE32+ image's section table.
    pub(crate) const SECTION_TABLE: usize = OPTIONAL_HEADER + 0xF0;

    /// `.pdata` bytes for `(begin, end, unwind_info)` entries.
    pub(crate) fn pdata(entries: &[(u32, u32, u32)]) -> Vec<u8> {
        entries
            .iter()
            .flat_map(|&(b, e, u)| [b, e, u])
            .flat_map(u32::to_le_bytes)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- Wave 6 task 11b: the discovery ceilings bound the work, by name.

    use super::test_image::{self, CODE, RDATA};

    /// `count` `.pdata` functions of 0x20 bytes at 0x1000, each `call`ing a
    /// one-byte leaf at 0x3000 + 0x10·i, then NOPs and a `ret`.
    fn calling_functions(count: u32) -> PeImage {
        let mut code = vec![0xC3u8; (count * 0x20) as usize];
        let mut leaves = vec![0xC3u8; (count * 0x10) as usize];
        leaves.resize(leaves.len().max(0x10), 0xC3);
        let mut unwind = vec![0u8; 0x10];
        unwind[..4].copy_from_slice(&[1, 0, 0, 0]);
        let mut entries = Vec::new();
        for i in 0..count {
            let at = 0x1000 + i * 0x20;
            let o = (i * 0x20) as usize;
            code[o] = 0xE8;
            let target = 0x3000 + i * 0x10;
            let rel = (i64::from(target) - i64::from(at + 5)) as i32;
            code[o + 1..o + 5].copy_from_slice(&rel.to_le_bytes());
            for byte in &mut code[o + 5..o + 0x1F] {
                *byte = 0x90;
            }
            entries.push((at, at + 0x20, 0x2000));
        }
        leaves[0] = 0xC3;
        let pdata = test_image::pdata(&entries);
        let pdata_rva = 0x4000 + ((count * 0x10) / 0x1000) * 0x1000;
        test_image::build(
            true,
            &[
                (".text", 0x1000, CODE, code),
                (".xdata", 0x2000, RDATA, unwind),
                (".leaves", 0x3000, CODE, leaves),
                (".pdata", pdata_rva, RDATA, pdata.clone()),
            ],
            &[(3, pdata_rva, pdata.len() as u32)],
            0,
        )
    }

    fn decoded(map: &FunctionMap) -> u64 {
        let summary = &map
            .diagnostics()
            .by_code(diagnostics::FUNCTION_DISCOVERY_SUMMARY)[0];
        let text = &summary.message;
        let end = text
            .find(" byte(s) decoded")
            .expect("the summary says what it decoded");
        let start = text[..end].rfind(' ').map_or(0, |i| i + 1);
        text[start..end].parse().expect("a number")
    }

    /// Review I2: `count` `.pdata` entries, each a `len`-byte range over one
    /// NOP sled, offset by 4 bytes — every range walks (almost) the whole
    /// sled again, so the work is `count × len` while the code is `len`.
    fn overlapping_extents(count: u32, len: u32) -> PeImage {
        let sled = len + count * 4 + 1;
        let mut code = vec![0x90u8; sled as usize];
        *code.last_mut().unwrap() = 0xC3;
        let mut unwind = vec![0u8; 0x10];
        unwind[..4].copy_from_slice(&[1, 0, 0, 0]);
        let text_end = 0x1000 + sled.div_ceil(0x1000) * 0x1000;
        let entries: Vec<(u32, u32, u32)> = (0..count)
            .map(|i| (0x1000 + i * 4, 0x1000 + i * 4 + len, text_end))
            .collect();
        let pdata = test_image::pdata(&entries);
        test_image::build(
            true,
            &[
                (".text", 0x1000, CODE, code),
                (".xdata", text_end, RDATA, unwind),
                (".pdata", text_end + 0x1000, RDATA, pdata.clone()),
            ],
            &[(3, text_end + 0x1000, pdata.len() as u32)],
            0,
        )
    }

    /// Item (c) of task ARCH-AUDIT-2a1: a `.pdata` entry whose `UNWIND_INFO`
    /// lies on a page the memory did not hold has a chain nobody can read;
    /// the map lists it as a function of its own (as it did) and says why,
    /// by `PE0279` — it said nothing before.
    #[test]
    fn an_unwind_info_on_an_absent_page_is_named_not_silently_unchained() {
        use crate::parsed_image::pe_fixture::{Fixture, Section, build_exception_blob};
        use remu64::memory::{MemoryTrait as _, OwnedMemory};
        let mut rdata = vec![0u8; 0x100];
        rdata[..4].copy_from_slice(&[1, 0, 0, 0]);
        let file = Fixture::x64()
            .section(Section::text(vec![0xC3; 0x100]))
            .section(Section::rdata(rdata))
            .exception_directory(0x4000, &build_exception_blob(&[(0x1000, 0x1010, 0x2000)]))
            .build();
        let image = PeImage::load(&file).unwrap();
        let mut memory = OwnedMemory::new();
        image.map_into(&mut memory).unwrap();
        let base = image.base();
        memory.unmap(base + 0x2000, 0x1000).unwrap();
        let read_back = PeImage::from_mapped_memory(&memory, base).unwrap();
        let map = FunctionMap::of(&read_back, None);
        let notes = map.diagnostics().by_code("PE0279");
        assert!(
            notes
                .iter()
                .any(|note| note.message.contains("UNWIND_INFO")),
            "no PE0279 for the UNWIND_INFO on the absent page: {}",
            map.diagnostics()
        );
    }

    /// Review I2: the decode work is bounded by the image's own executable
    /// bytes — `4 × code + 1 MiB` — not only by the 256 MiB ceiling, and
    /// reaching it is named. The review's image (4,096 × 1 MiB) decoded
    /// 268,435,456 bytes in 63 s release; this one is the same recipe at
    /// 64 × 256 KiB, 16 MiB of work over 256 KiB of code before the fix.
    #[test]
    fn the_decode_budget_is_proportional_to_the_code_and_named_when_reached() {
        let image = overlapping_extents(64, 256 << 10);
        let code: u64 = image
            .sections()
            .iter()
            .filter(|s| image.is_code_rva(s.rva))
            .map(|s| u64::from(s.virtual_size.max(s.raw_size)))
            .sum();
        let map = FunctionMap::of(&image, None);
        let bound = 4 * code + (1 << 20);
        assert!(
            decoded(&map) <= bound,
            "{} bytes decoded over {code} bytes of code, above 4 × code + 1 MiB = {bound}",
            decoded(&map)
        );
        let ceiling = map.diagnostics().by_code("PE0115");
        assert_eq!(ceiling.len(), 1, "{}", map.diagnostics());
        assert!(
            ceiling[0]
                .message
                .contains("4 × the image's executable bytes + 1 MiB"),
            "{}",
            ceiling[0]
        );
    }

    #[test]
    fn the_call_walk_stops_at_its_image_budget_and_names_it() {
        let image = calling_functions(8);
        let whole = FunctionMap::of(&image, None);
        let leaves =
            |map: &FunctionMap| map.functions().iter().filter(|f| f.start >= 0x3000).count();
        assert_eq!(leaves(&whole), 8, "{}", whole.diagnostics());
        assert!(whole.diagnostics().by_code("PE0115").is_empty());
        let spent = FunctionMap::of_with_budgets(
            &image,
            None,
            discovery::Budget::with_limits(64, 1 << 20),
            crate::limits::MAX_SCOPE_RECORDS_PER_IMAGE,
        );
        assert!(decoded(&spent) <= 64, "{}", spent.diagnostics());
        assert!(leaves(&spent) < 8, "{}", spent.diagnostics());
        let ceiling = spent.diagnostics().by_code("PE0115");
        assert_eq!(ceiling.len(), 1, "{}", spent.diagnostics());
        assert!(
            ceiling[0]
                .message
                .contains("not made or cut once MAX_DISCOVERY_DECODE_BYTES_PER_IMAGE (64)"),
            "{}",
            ceiling[0]
        );
    }

    #[test]
    fn a_walk_longer_than_max_function_decode_bytes_is_cut_and_named() {
        let len = crate::limits::MAX_FUNCTION_DECODE_BYTES + 0x100;
        let mut code = vec![0x90u8; len as usize];
        *code.last_mut().unwrap() = 0xC3;
        let mut unwind = vec![0u8; 0x10];
        unwind[..4].copy_from_slice(&[1, 0, 0, 0]);
        let text_end = 0x1000 + len.div_ceil(0x1000) * 0x1000;
        let pdata = test_image::pdata(&[(0x1000, 0x1000 + len, text_end)]);
        let image = test_image::build(
            true,
            &[
                (".text", 0x1000, CODE, code),
                (".xdata", text_end, RDATA, unwind),
                (".pdata", text_end + 0x1000, RDATA, pdata.clone()),
            ],
            &[(3, text_end + 0x1000, pdata.len() as u32)],
            0,
        );
        let map = FunctionMap::of(&image, None);
        assert!(
            decoded(&map) <= u64::from(crate::limits::MAX_FUNCTION_DECODE_BYTES),
            "{}",
            map.diagnostics()
        );
        let ceiling = map.diagnostics().by_code("PE0115");
        assert_eq!(ceiling.len(), 1, "{}", map.diagnostics());
        assert!(
            ceiling[0]
                .message
                .contains("1 walk(s) cut at MAX_FUNCTION_DECODE_BYTES"),
            "{}",
            ceiling[0]
        );
    }

    #[test]
    fn the_x86_candidates_stop_at_their_ceiling_and_name_it() {
        // The entry point calls eight one-byte functions.
        let mut code = vec![0xC3u8; 0x200];
        for i in 0..8u32 {
            let at = 0x1000 + i * 5;
            let target = 0x1100 + i * 0x10;
            let o = (i * 5) as usize;
            code[o] = 0xE8;
            let rel = (i64::from(target) - i64::from(at + 5)) as i32;
            code[o + 1..o + 5].copy_from_slice(&rel.to_le_bytes());
        }
        let image = test_image::build(false, &[(".text", 0x1000, CODE, code)], &[], 0x1000);
        let whole = FunctionMap::of(&image, None);
        assert_eq!(whole.candidates().len(), 8, "{}", whole.diagnostics());
        let capped = FunctionMap::of_with_budgets(
            &image,
            None,
            discovery::Budget::with_limits(1 << 20, 3),
            crate::limits::MAX_SCOPE_RECORDS_PER_IMAGE,
        );
        assert_eq!(
            capped.candidates().len(),
            2,
            "the node ceiling includes the table root"
        );
        let ceiling = capped.diagnostics().by_code("PE0115");
        assert!(
            ceiling.len() == 1 && ceiling[0].message.contains("MAX_FUNCTION_CANDIDATES (3)"),
            "{}",
            capped.diagnostics()
        );
    }

    /// Task X86-RECALL C1 (V1): without x86 discovery, FACTS 29's numbers for
    /// the fixture above, from its test at 2b477cdd: eight candidates, three
    /// under a ceiling of three (no table root counted), and the ceiling
    /// named; no x86 discovery diagnostic.
    #[test]
    fn without_x86_discovery_the_candidate_ceiling_is_facts_29s() {
        let mut code = vec![0xC3u8; 0x200];
        for i in 0..8u32 {
            let at = 0x1000 + i * 5;
            let target = 0x1100 + i * 0x10;
            let o = (i * 5) as usize;
            code[o] = 0xE8;
            let rel = (i64::from(target) - i64::from(at + 5)) as i32;
            code[o + 1..o + 5].copy_from_slice(&rel.to_le_bytes());
        }
        let image = test_image::build(false, &[(".text", 0x1000, CODE, code)], &[], 0x1000);
        let off = X86Build {
            trace: false,
            off: true,
            work_scale: 1,
        };
        let build = |budget| {
            cancel::uncancelled(FunctionMap::of_parsed_with_budgets(
                &ParsedImage::new(&image),
                None,
                budget,
                crate::limits::MAX_SCOPE_RECORDS_PER_IMAGE,
                &Checkpoint::never(),
                off,
            ))
        };
        let whole = build(discovery::Budget::for_image(&image));
        assert_eq!(whole.candidates().len(), 8, "{}", whole.diagnostics());
        assert!(
            whole
                .candidates()
                .iter()
                .all(|c| c.reason == CandidateReason::Unproven
                    && matches!(c.evidence[..], [Evidence::DirectCall { .. }]))
        );
        let capped = build(discovery::Budget::with_limits(1 << 20, 3));
        assert_eq!(capped.candidates().len(), 3);
        let ceiling = capped.diagnostics().by_code("PE0115");
        assert!(
            ceiling.len() == 1 && ceiling[0].message.contains("MAX_FUNCTION_CANDIDATES (3)"),
            "{}",
            capped.diagnostics()
        );
        assert!(whole.diagnostics().by_code("PE0370").is_empty());
    }

    // --- Wave 6 task PAD: a `.pdata` `BeginAddress` inside the `int3` filler.

    /// An image whose `.pdata` names eight ranges, three of which say
    /// something the bytes do not agree with (task PAD, defect D1):
    ///
    /// | RVA | what `.pdata` says | what the bytes are |
    /// |---|---|---|
    /// | `0x1000..0x1010` | a function | a prologue: the table is right |
    /// | `0x101c..0x1030` | a function | four `int3` up to the 16-byte boundary, then a `call` at `0x1020` (Chromium x64's shape: `…bc` → `…c0`) |
    /// | `0x1040..0x1048` | a function | `int3` to the end: no instruction at all |
    /// | `0x1050..0x1060` | a function | `66 90` — a **nop**, which is a legal first instruction |
    /// | `0x1090..0x1092` | a function | `int3; ret` at a 16-byte boundary — `ntdll`'s `DbgBreakPoint`: the table is right |
    /// | `0x10ac..0x10b4` | a function | five `int3`, `nop`, `66 90`: filler end to end, no code (Chromium x64 has two) |
    /// | `0x10c1..0x10c3` | a function | `int3; ret` at an odd address: the run ends at `0x10c2`, not a 16-byte boundary — the table is right |
    /// | `0x10d4..0x10e0` | a function | four `int3`, then `sub rsp, 0x28; ret` at `0x10d8`: the run ends 8-aligned (more aligned than `0x10d4`) but not on a 16-byte boundary — the table is right |
    ///
    /// Beside them, two starts that are **not** `.pdata` primaries: the
    /// entry point at `0x1070`, whose first byte is an `int3` and whose body
    /// is `int3; ret` (Chromium x64 has two real functions of exactly that
    /// shape), and the leaf at `0x1080` that only the call at `0x1014`
    /// reaches.
    fn pdata_naming_filler() -> PeImage {
        let mut code = vec![0xCCu8; 0x100];
        // 0x1000: sub rsp, 0x28; ret — the control, a begin the bytes agree with.
        code[0x00..0x05].copy_from_slice(&[0x48, 0x83, 0xEC, 0x28, 0xC3]);
        // 0x1020: call 0x1080; ret. 0x1010..0x1020 stays `int3`.
        let rel = 0x1080i64 - (0x1020i64 + 5);
        code[0x20] = 0xE8;
        code[0x21..0x25].copy_from_slice(&(rel as i32).to_le_bytes());
        code[0x25] = 0xC3;
        // 0x1040..0x1048 stays `int3` from end to end.
        // 0x1050: nop; ret.
        code[0x50..0x53].copy_from_slice(&[0x66, 0x90, 0xC3]);
        // 0x1070: int3; ret — a whole function, and its first byte is filler.
        code[0x71] = 0xC3;
        // 0x1080: the leaf the call reaches.
        code[0x80] = 0xC3;
        // 0x1090: int3; ret — `DbgBreakPoint`, and `.pdata` names it.
        code[0x91] = 0xC3;
        // 0x10ac..0x10b4: five int3, nop, 66 90 — nothing but filler.
        code[0xB1..0xB4].copy_from_slice(&[0x90, 0x66, 0x90]);
        // 0x10c1: int3; ret — the run ends at 0x10c2, more aligned than
        // 0x10c1 but not on a 16-byte boundary.
        code[0xC2] = 0xC3;
        // 0x10d4..0x10d8 stays int3; 0x10d8: sub rsp, 0x28; ret — the run
        // ends on 8, not 16 (fix round 3: the case "more aligned" alone and
        // an 8-byte boundary would both move).
        code[0xD8..0xDD].copy_from_slice(&[0x48, 0x83, 0xEC, 0x28, 0xC3]);
        let mut unwind = vec![0u8; 0x10];
        unwind[..4].copy_from_slice(&[1, 0, 0, 0]);
        let pdata = test_image::pdata(&[
            (0x1000, 0x1010, 0x2000),
            (0x101c, 0x1030, 0x2000),
            (0x1040, 0x1048, 0x2000),
            (0x1050, 0x1060, 0x2000),
            (0x1090, 0x1092, 0x2000),
            (0x10ac, 0x10b4, 0x2000),
            (0x10c1, 0x10c3, 0x2000),
            (0x10d4, 0x10e0, 0x2000),
        ]);
        test_image::build(
            true,
            &[
                (".text", 0x1000, CODE, code),
                (".xdata", 0x2000, RDATA, unwind),
                (".pdata", 0x3000, RDATA, pdata.clone()),
            ],
            &[(3, 0x3000, pdata.len() as u32)],
            0x1070,
        )
    }

    fn starts_of(map: &FunctionMap) -> Vec<u32> {
        map.functions().iter().map(|f| f.start).collect()
    }

    /// Task PAD / T11d defect D1: the start is the first instruction, and the
    /// extent stays the one `.pdata` was read to hold — so no address changes
    /// which function it belongs to.
    #[test]
    fn a_pdata_begin_inside_int3_filler_starts_at_the_first_instruction() {
        let image = pdata_naming_filler();
        let map = FunctionMap::of(&image, None);
        let starts = starts_of(&map);
        assert!(
            !starts.contains(&0x101c),
            "0x101c is four int3 bytes, not a function start: {starts:#x?} — {}",
            map.diagnostics()
        );
        let moved = map
            .functions()
            .iter()
            .find(|f| f.start == 0x1020)
            .unwrap_or_else(|| {
                panic!(
                    "the function .pdata names at 0x101c starts at its first instruction, 0x1020: {starts:#x?}"
                )
            });
        assert_eq!(
            moved.extent,
            Some(0x101c..0x1030),
            "the extent is .pdata's own Begin..End, unchanged by the move"
        );
        assert!(
            moved.evidence.contains(&Evidence::Pdata {
                begin: 0x101c,
                end: 0x1030
            }),
            "the table's own numbers are kept: {:#x?}",
            moved.evidence
        );
        // Coverage is unchanged: every address the entry covered before the
        // move is still answered by the same function.
        for rva in [0x101cu32, 0x101d, 0x1020, 0x102f] {
            assert_eq!(
                map.function_containing(rva).map(|f| f.start),
                Some(0x1020),
                "the filler byte {rva:#x} is still inside the function .pdata puts there"
            );
        }
        let note = map
            .diagnostics()
            .by_code(diagnostics::PDATA_BEGIN_IN_FILLER);
        assert!(
            note.iter().any(|e| e.message.contains("0x101c")
                && e.message.contains("0x1020")
                && e.message.contains("4 byte")),
            "a note names the entry, the filler run and the instruction it moved to: {}",
            map.diagnostics()
        );
    }

    /// The rule reaches `int3` and stops there. A `nop` — `90`, `66 90`, the
    /// `0f 1f` forms — is a legal first instruction, and MSVC's `/hotpatch`
    /// puts one at the top of a function on purpose: measured over the
    /// FuncPEval corpus, **no** `.pdata` primary begins at one and 46
    /// ground-truth function starts do, so skipping it would only ever move
    /// a correct start.
    #[test]
    fn a_pdata_begin_at_a_nop_is_left_where_the_table_put_it() {
        let image = pdata_naming_filler();
        let map = FunctionMap::of(&image, None);
        let starts = starts_of(&map);
        assert!(
            starts.contains(&0x1050),
            "0x1050 begins with `66 90`, a nop, which is an instruction: {starts:#x?}"
        );
        assert_eq!(
            map.function_at(0x1050).and_then(|f| f.extent.clone()),
            Some(0x1050..0x1060)
        );
    }

    /// An entry that is `int3` from end to end holds no instruction, so there
    /// is no address in it that could be a function's first byte: it is named
    /// rather than listed. (Chromium x64 has one, `0x091411bc..0x091411c4`.)
    #[test]
    fn a_pdata_entry_that_is_filler_end_to_end_is_named_and_not_listed() {
        let image = pdata_naming_filler();
        let map = FunctionMap::of(&image, None);
        let starts = starts_of(&map);
        assert!(
            !starts.contains(&0x1040),
            "0x1040..0x1048 is int3 end to end: there is no function there: {starts:#x?}"
        );
        assert_eq!(map.function_containing(0x1044).map(|f| f.start), None);
        let note = map
            .diagnostics()
            .by_code(diagnostics::PDATA_BEGIN_IN_FILLER);
        assert!(
            note.iter()
                .any(|e| e.message.contains("0x1040") && e.message.contains("no instruction")),
            "a note says the entry holds no instruction: {}",
            map.diagnostics()
        );
    }

    /// The rule is the `.pdata` primary source's, not the map's. Chromium x64
    /// has two ground-truth functions whose first byte is an `int3`
    /// (`cc 0f 0b …` and `cc c3`), and neither has a `.pdata` entry: a start
    /// another table names is left exactly where that table put it.
    #[test]
    fn a_start_no_pdata_entry_names_is_never_moved_off_an_int3() {
        let image = pdata_naming_filler();
        let map = FunctionMap::of(&image, None);
        let starts = starts_of(&map);
        assert!(
            starts.contains(&0x1070),
            "the entry point is `int3; ret` and stays at 0x1070: {starts:#x?}"
        );
    }

    /// The second cost of the defect, and the one nothing was watching: the
    /// call walk starts at each extent's first byte, an `int3` ends a path,
    /// so the whole body of every one of those functions went unwalked.
    #[test]
    fn the_call_walk_reaches_the_body_behind_the_filler() {
        let image = pdata_naming_filler();
        let map = FunctionMap::of(&image, None);
        let starts = starts_of(&map);
        assert!(
            starts.contains(&0x1080),
            "the leaf is reached only by the call at 0x1020, behind four int3 bytes: {starts:#x?} — {}",
            map.diagnostics()
        );
    }

    /// `int3` **can** be the first instruction of a function `.pdata` names:
    /// `ntdll.dll` x64's `DbgBreakPoint`, `DbgUserBreakPoint` and
    /// `DbgBreakPointWithStatus` are each `int3; ret` at a 16-byte boundary,
    /// with a two-byte `RUNTIME_FUNCTION` of their own. The run of `int3`
    /// there ends on an address *less* aligned than the one it began at, so
    /// it is not alignment filler, and the table is right.
    #[test]
    fn an_int3_that_is_not_alignment_filler_is_the_functions_first_instruction() {
        let image = pdata_naming_filler();
        let map = FunctionMap::of(&image, None);
        let starts = starts_of(&map);
        assert!(
            starts.contains(&0x1090) && !starts.contains(&0x1091),
            "0x1090 is `int3; ret` at a 16-byte boundary, DbgBreakPoint's shape, and .pdata is right to name it: {starts:#x?} — {}",
            map.diagnostics()
        );
        assert_eq!(
            map.function_at(0x1090).and_then(|f| f.extent.clone()),
            Some(0x1090..0x1092)
        );
    }

    /// An entry that holds nothing but filler — `int3` and `nop`s, end to end —
    /// holds no code, whatever the filler's mix: Chromium x64 has two,
    /// `cc cc cc cc cc 90 66 90`. Moving its start to the `nop` would list a
    /// function that is a nop and then falls out of its own entry.
    #[test]
    fn a_pdata_entry_of_int3_and_nops_alone_is_named_and_not_listed() {
        let image = pdata_naming_filler();
        let map = FunctionMap::of(&image, None);
        let starts = starts_of(&map);
        assert!(
            !(0x10ac..0x10b4).any(|rva| starts.contains(&rva)),
            "0x10ac..0x10b4 is int3 and nops end to end: there is no function there: {starts:#x?}"
        );
        let note = map
            .diagnostics()
            .by_code(diagnostics::PDATA_BEGIN_IN_FILLER);
        assert!(
            note.iter()
                .any(|e| e.message.contains("0x10ac") && e.message.contains("no instruction")),
            "a note names the entry: {}",
            map.diagnostics()
        );
    }

    /// Fix round 1, m5: a run of `int3` is alignment filler only when it ends
    /// on a 16-byte boundary — all 655 runs measured on Chromium x64 do.
    /// "More trailing zero bits" alone would move an odd `int3; ret` to its
    /// `ret`.
    #[test]
    fn an_int3_run_that_does_not_end_on_16_bytes_is_not_alignment_filler() {
        let image = pdata_naming_filler();
        let map = FunctionMap::of(&image, None);
        let starts = starts_of(&map);
        assert!(
            starts.contains(&0x10c1) && !starts.contains(&0x10c2),
            "0x10c1 is `int3; ret`; the run ends at 0x10c2, which is not a 16-byte boundary, so the table is right: {starts:#x?}"
        );
    }

    /// Fix round 3: the 16 is pinned, not only "some alignment". An `int3`
    /// run from `0x10d4` (4 mod 16) to `0x10d8` (8 mod 16) ends more aligned
    /// than it began, and on an 8-byte boundary — but not on 16, where every
    /// one of the 655 runs measured on Chromium x64 ends. The start stays at
    /// `BeginAddress`, and PE0116 does not name the entry as moved.
    #[test]
    fn an_int3_run_that_ends_8_aligned_but_not_16_is_not_alignment_filler() {
        let image = pdata_naming_filler();
        let map = FunctionMap::of(&image, None);
        let starts = starts_of(&map);
        assert!(
            starts.contains(&0x10d4) && !starts.contains(&0x10d8),
            "0x10d4..0x10d8 is four int3 ending on an 8-byte boundary, not 16: the start stays at 0x10d4: {starts:#x?}"
        );
        let note = map
            .diagnostics()
            .by_code(diagnostics::PDATA_BEGIN_IN_FILLER);
        assert!(
            note.iter().all(|e| !e.message.contains("0x10d4")),
            "PE0116 does not name 0x10d4 as moved: {}",
            map.diagnostics()
        );
    }

    /// An image whose `.pdata` names two entries a hostile file could
    /// multiply (fix round 1, I1): `0x1204..0x1290`, 124 bytes of `int3`
    /// before a `ret` at `0x1280`, and `0x1304..0x1400`, twelve `int3` then
    /// 240 one-byte `nop`s to `EndAddress`.
    fn pdata_naming_long_filler() -> PeImage {
        let mut code = vec![0xCCu8; 0x400];
        code[0x280] = 0xC3;
        code[0x310..0x400].fill(0x90);
        let mut unwind = vec![0u8; 0x10];
        unwind[..4].copy_from_slice(&[1, 0, 0, 0]);
        let pdata = test_image::pdata(&[(0x1204, 0x1290, 0x2000), (0x1304, 0x1400, 0x2000)]);
        test_image::build(
            true,
            &[
                (".text", 0x1000, CODE, code),
                (".xdata", 0x2000, RDATA, unwind),
                (".pdata", 0x3000, RDATA, pdata.clone()),
            ],
            &[(3, 0x3000, pdata.len() as u32)],
            0x1000,
        )
    }

    /// Fix round 1, I1: the `int3` run is read to a fixed ceiling
    /// (`MAX_PDATA_FILLER_RUN`, 64 bytes; the longest run measured in front
    /// of code is 5), not to the file's `EndAddress`. A run still `int3` at
    /// the ceiling is not alignment filler by any measurement, so the table's
    /// `BeginAddress` stands.
    #[test]
    fn an_int3_run_longer_than_the_ceiling_leaves_the_begin_where_the_table_put_it() {
        let image = pdata_naming_long_filler();
        let map = FunctionMap::of(&image, None);
        let starts = starts_of(&map);
        assert!(
            starts.contains(&0x1204) && !starts.contains(&0x1280),
            "124 bytes of int3 are not a filler run: {starts:#x?}"
        );
    }

    /// Fix round 1, I1: the `nop`s decoded after the run, to tell an entry of
    /// filler alone, are charged to the image's discovery budget, and a
    /// budget that runs out says so in `PE0115`. Before, the decode ran to
    /// the file's `EndAddress`, per entry, charged to nothing.
    #[test]
    fn the_filler_decode_is_charged_to_the_image_budget_and_named_when_it_runs_out() {
        let image = pdata_naming_long_filler();
        let map = FunctionMap::of_with_budgets(
            &image,
            None,
            discovery::Budget::with_limits(64, 1 << 20),
            crate::limits::MAX_SCOPE_RECORDS_PER_IMAGE,
        );
        let ceiling = map.diagnostics().by_code("PE0115");
        assert!(
            ceiling.iter().any(|e| e.message.contains("filler")),
            "the budget ran out in the filler decode and PE0115 names it: {}",
            map.diagnostics()
        );
        assert!(
            starts_of(&map).contains(&0x1310),
            "an entry the budget could not read to its end is taken to hold code: {:#x?}",
            starts_of(&map)
        );
    }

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

/// Task R7: `==`, the fingerprint and their agreement, on a map built by hand
/// so that every variant of every type the fingerprint encodes is in it.
#[cfg(test)]
mod facts_tests {
    use super::*;
    use crate::clr_metadata::{
        AssemblyVersion, ClrStream, ClrTable, HeapBytes, IlBody, IlBodyError, ManagedAssembly,
        ManagedAssemblyRef, ManagedCustomAttribute, ManagedField, ManagedGenericParam,
        ManagedMemberRef, ManagedMethod, ManagedModule, ManagedParam, ManagedType, ManagedTypeRef,
    };
    use proptest::prelude::*;

    /// The fingerprint of [`every_variant`], hex. Re-take it when
    /// `every_variant` itself changes (a fix-round-1 re-take: a second managed
    /// type, type ref and IL body, so every repeated `Option` is both `None` and
    /// `Some`; the one-per-image ones are `Some` and their flips take them to `None`);
    /// for a change to the encoding, only with a new `fingerprint::DOMAIN` — a
    /// different number for the same facts under the same domain string is a
    /// fingerprint that moved for maps a consumer has already stored. The
    /// constant is the last line of defence, not the first: the tag and
    /// per-field tests below hold the encoding whatever the constant says.
    const EVERY_VARIANT_FINGERPRINT: &str =
        "ff7e05a9465c2de56679ca0cffa171845a8f0fa14ad11d9aa596ed76422460d8";

    fn every_entry_kind() -> Vec<Evidence> {
        [
            EntryKind::EntryPoint,
            EntryKind::DllMain,
            EntryKind::TlsCallback,
            EntryKind::GuardCfFunction {
                flags: 1,
                xfg_hash: None,
            },
            EntryKind::GuardCfFunction {
                flags: 9,
                xfg_hash: Some(0x0123_4567_89AB_CDEF),
            },
            EntryKind::GuardEhContinuation,
            EntryKind::GuardAddressTakenIatEntry,
            EntryKind::GuardLongJumpTarget,
            EntryKind::SeHandler,
            EntryKind::Export { ordinal: 3 },
            EntryKind::ScopeFilter,
            EntryKind::ScopeHandler,
            EntryKind::CxxFunclet {
                kind: CxxFuncletKind::Catch,
            },
            EntryKind::CxxFunclet {
                kind: CxxFuncletKind::UnwindAction,
            },
            EntryKind::CxxFunclet {
                kind: CxxFuncletKind::SeparatedSegment,
            },
            EntryKind::ExceptionHandler,
        ]
        .into_iter()
        .map(Evidence::Seed)
        .collect()
    }

    fn managed_image() -> ManagedImage {
        let generic = ManagedGenericParam {
            token: Token(0x2A00_0001),
            number: 0,
            flags: 4,
            name: "T".to_string(),
        };
        let body = IlBody {
            header_size: 12,
            code_size: 40,
            max_stack: 8,
            local_var_sig: Some(Token(0x1100_0001)),
            more_sections: true,
            init_locals: false,
        };
        let errors = [
            IlBodyError::HeaderNotInFile,
            IlBodyError::NeitherTinyNorFat { first: 0x07 },
            IlBodyError::FatHeaderNotInFile,
            IlBodyError::FatHeaderNotTwelveBytes { size: 14 },
            IlBodyError::LocalSignatureNotStandAloneSig { token: 0x0600_0001 },
            IlBodyError::CodeNotInFile {
                header_size: 12,
                code_size: 99,
            },
            IlBodyError::PastVirtualSize {
                end: 0x3000,
                virtual_end: 0x2800,
            },
        ];
        let method = |rid: u32, il_body| ManagedMethod {
            token: Token(0x0600_0000 | rid),
            rva: Some(0x2050 + rid),
            impl_flags: 0,
            flags: 0x86,
            name: format!("M{rid}"),
            signature: vec![0x20, 0x00, 0x01],
            il_body,
            params: vec![ManagedParam {
                token: Token(0x0800_0000 | rid),
                flags: 0,
                sequence: 1,
                name: "x".to_string(),
            }],
            generic_params: vec![generic.clone()],
        };
        let mut methods = vec![method(1, Some(Ok(body))), method(2, None)];
        for (i, error) in errors.into_iter().enumerate() {
            methods.push(method(3 + i as u32, Some(Err(error))));
        }
        methods[1].rva = None;
        // A body whose `LocalVarSigTok` is nil, beside the one whose is not.
        methods.push(method(
            10,
            Some(Ok(IlBody {
                local_var_sig: None,
                more_sections: false,
                init_locals: true,
                ..body
            })),
        ));
        let version = AssemblyVersion {
            major: 1,
            minor: 2,
            build: 3,
            revision: 4,
        };
        ManagedImage {
            version: "v4.0.30319".to_string(),
            root_version: (1, 1),
            streams: vec![ClrStream {
                name: "#~".to_string(),
                offset: 0x6C,
                size: 0x200,
            }],
            uncompressed_tables: false,
            tables_version: (2, 0),
            heap_sizes: 1,
            valid: 0x0000_0009_0000_0047,
            sorted: 0x0000_1600_3301_FA00,
            tables: vec![ClrTable {
                rows: 1,
                row_size: 10,
                offset: 0x80,
            }],
            heap_bytes: HeapBytes {
                strings: 0x100,
                user_strings: 0x10,
                guid: 0x10,
                blob: 0x40,
            },
            module: ManagedModule {
                generation: 0,
                name: "Fixture.dll".to_string(),
                mvid: Some([7; 16]),
            },
            types: vec![
                ManagedType {
                    token: Token(0x0200_0002),
                    flags: 0x0010_0001,
                    namespace: "Ns".to_string(),
                    name: "Widget".to_string(),
                    full_name: "Ns.Widget".to_string(),
                    extends: Some(Token(0x0100_0001)),
                    enclosing: None,
                    generic_params: vec![generic.clone()],
                    fields: vec![ManagedField {
                        token: Token(0x0400_0001),
                        flags: 1,
                        name: "count".to_string(),
                        signature: vec![0x06, 0x08],
                    }],
                    methods,
                },
                // Nested in the type above: `enclosing` is `Some` here and
                // `None` there, `extends` the other way round.
                ManagedType {
                    token: Token(0x0200_0003),
                    flags: 0x0000_0002,
                    namespace: String::new(),
                    name: "Inner".to_string(),
                    full_name: "Ns.Widget+Inner".to_string(),
                    extends: None,
                    enclosing: Some(Token(0x0200_0002)),
                    generic_params: Vec::new(),
                    fields: Vec::new(),
                    methods: Vec::new(),
                },
            ],
            type_refs: vec![
                ManagedTypeRef {
                    token: Token(0x0100_0001),
                    resolution_scope: Some(Token(0x2300_0001)),
                    namespace: "System".to_string(),
                    name: "Object".to_string(),
                },
                ManagedTypeRef {
                    token: Token(0x0100_0002),
                    resolution_scope: None,
                    namespace: String::new(),
                    name: "Orphan".to_string(),
                },
            ],
            member_refs: vec![ManagedMemberRef {
                token: Token(0x0A00_0001),
                parent: Token(0x0100_0001),
                name: ".ctor".to_string(),
                signature: vec![0x20, 0x00, 0x01],
            }],
            custom_attributes: vec![ManagedCustomAttribute {
                token: Token(0x0C00_0001),
                parent: Token(0x2000_0001),
                constructor: Token(0x0A00_0001),
                value: vec![1, 0, 0, 0],
            }],
            assembly: Some(ManagedAssembly {
                hash_algorithm: 0x8004,
                version,
                flags: 0,
                public_key: vec![],
                name: "Fixture".to_string(),
                culture: String::new(),
            }),
            assembly_refs: vec![ManagedAssemblyRef {
                token: Token(0x2300_0001),
                version,
                flags: 0,
                public_key_or_token: vec![0xB7, 0x7A],
                name: "mscorlib".to_string(),
                culture: String::new(),
                hash_value: vec![],
            }],
            entry_point: Some(Token(0x0600_0001)),
            native_entry_point: Some(0x2000),
            diagnostics: Diagnostics::new(),
        }
    }

    /// A map holding every variant of `Name`, `HeaderName`, `NameSource`,
    /// `Evidence`, `EntryKind`, `CxxFuncletKind`, `ImportName`,
    /// `FunctionCode` and `DataKind`, and a managed image with every
    /// `IlBodyError` — built by hand, so the recorded fingerprint covers every
    /// tag `fingerprint.rs` writes.
    fn every_variant() -> FunctionMap {
        let mut evidence = vec![
            Evidence::Pdata {
                begin: 0x1000,
                end: 0x1040,
            },
            Evidence::Fragment {
                begin: 0x1100,
                end: 0x1110,
            },
            Evidence::DirectCall { site: 0x1234 },
            Evidence::DelayLoadStub { iat_rva: 0x3008 },
            Evidence::RelocatedPointer { site: 0x3100 },
            Evidence::CodeImmediate { site: 0x1238 },
            Evidence::JumpThunkTarget { site: 0x123c },
            Evidence::VtableSlot {
                vtable: 0x1_8000_3200,
                class: Some("ns::Widget".to_string()),
                slot: 2,
            },
            Evidence::VtableSlot {
                vtable: 0x1_8000_3300,
                class: None,
                slot: 0,
            },
            Evidence::ImportThunk { iat_rva: 0x3000 },
            Evidence::MethodDef {
                token: Token(0x0600_0001),
            },
        ];
        evidence.extend(every_entry_kind());
        let functions = vec![
            Function {
                start: 0x1000,
                extent: Some(0x1000..0x1040),
                fragments: std::iter::once(0x1100..0x1110).collect(),
                name: Name::Exported("Alpha".to_string()),
                source: NameSource::ExportTable,
                aliases: vec![
                    (Name::ExportedOrdinal(7), NameSource::ExportTable),
                    (
                        Name::HeaderDerived(HeaderName::DllEntryPoint),
                        NameSource::EntryPoint,
                    ),
                    (
                        Name::HeaderDerived(HeaderName::Start),
                        NameSource::EntryPoint,
                    ),
                    (Name::TlsCallback { index: 2 }, NameSource::TlsDirectory),
                ],
                evidence,
                code: FunctionCode::Native,
            },
            Function {
                start: 0x2000,
                extent: None,
                fragments: Vec::new(),
                name: Name::ImportThunk {
                    library: "KERNEL32.dll".to_string(),
                    name: ImportName::Named("GetTickCount".to_string()),
                },
                source: NameSource::ImportDirectory,
                aliases: vec![
                    (
                        Name::ImportThunk {
                            library: "WS2_32.dll".to_string(),
                            name: ImportName::Ordinal(115),
                        },
                        NameSource::ImportDirectory,
                    ),
                    (
                        Name::VtableSlot {
                            class: "ns::Widget".to_string(),
                            for_base: Some("ns::Base".to_string()),
                            slot: 1,
                        },
                        NameSource::Rtti,
                    ),
                    (
                        Name::VtableSlot {
                            class: "ns::Gadget".to_string(),
                            for_base: None,
                            slot: 0,
                        },
                        NameSource::Rtti,
                    ),
                    (Name::Synthetic, NameSource::Address),
                ],
                evidence: vec![Evidence::ImportThunk { iat_rva: 0x3000 }],
                code: FunctionCode::Native,
            },
            Function {
                start: 0x2051,
                extent: Some(0x2051..0x2091),
                fragments: Vec::new(),
                name: Name::ManagedMethod {
                    type_name: "Ns.Widget".to_string(),
                    method: "M1".to_string(),
                },
                source: NameSource::ClrMetadata,
                aliases: Vec::new(),
                evidence: vec![Evidence::MethodDef {
                    token: Token(0x0600_0001),
                }],
                code: FunctionCode::Il,
            },
        ];
        let kinds = [
            (DataKind::VTable, NameSource::Rtti),
            (DataKind::Rtti, NameSource::Rtti),
            (DataKind::TypeDescriptor, NameSource::Rtti),
            (DataKind::GuardTable, NameSource::LoadConfig),
            (DataKind::IatSlot, NameSource::ImportDirectory),
            (DataKind::TlsDirectory, NameSource::TlsDirectory),
            (DataKind::TlsCallbackArray, NameSource::TlsDirectory),
            (DataKind::LoadConfig, NameSource::LoadConfig),
            (DataKind::ExportDirectory, NameSource::DataDirectory),
            (DataKind::ExportedData, NameSource::ExportTable),
        ];
        let data = kinds
            .into_iter()
            .enumerate()
            .map(|(i, (kind, source))| {
                let start = 0x3000 + 0x10 * i as u32;
                DataSymbol {
                    start,
                    extent: (i % 2 == 0).then(|| start..start + 8),
                    name: format!("data_{i}"),
                    source,
                    kind,
                }
            })
            .collect();
        FunctionMap {
            base: 0x1_8000_0000,
            is_64_bit: true,
            functions,
            candidates: fingerprint::samples::candidate_reasons()
                .into_iter()
                .enumerate()
                .map(|(i, reason)| Candidate {
                    start: 0x2800 + i as u32 * 4,
                    reason,
                    evidence: vec![Evidence::DirectCall { site: 0x1010 }],
                })
                .collect(),
            data,
            ranges: Vec::new(),
            data_segments: Vec::new(),
            work: 17,
            diagnostics: Diagnostics::new(),
            managed: Some(Box::new(managed_image())),
            fingerprint: FunctionMapFingerprint::UNSET,
            x86_discovery: None,
        }
        .sealed()
    }

    /// `map` with its fingerprint forgotten and taken again, as after a
    /// mutation.
    fn resealed(map: FunctionMap) -> FunctionMap {
        map.sealed()
    }

    /// How many facts [`flip`] knows how to change.
    const FLIPS: usize = 30;

    /// Change fact number `which` of `map` by `delta` (never 0) — one start,
    /// extent, name, rank, evidence kind, ... — and say what it changed.
    fn flip(map: &mut FunctionMap, which: usize, delta: u32) -> &'static str {
        match which {
            0 => {
                map.base ^= u64::from(delta);
                "base"
            }
            1 => {
                map.is_64_bit = !map.is_64_bit;
                "width"
            }
            2 => {
                map.functions[0].start ^= delta;
                "a start"
            }
            3 => {
                let extent = map.functions[0].extent.as_mut().expect("an extent");
                extent.end ^= delta;
                "an extent's end"
            }
            4 => {
                map.functions[1].extent = Some(0x2000..0x2000u32.wrapping_add(delta));
                "an extent where there was none"
            }
            5 => {
                map.functions[0].fragments[0].start ^= delta;
                "a fragment"
            }
            6 => {
                map.functions[0].name = Name::Exported(format!("Alpha{delta}"));
                "a name"
            }
            7 => {
                map.functions[0].source = NameSource::Rtti;
                "a name's source"
            }
            8 => {
                let f = &mut map.functions[0];
                let primary = std::mem::replace(&mut f.name, Name::Synthetic);
                let (alias, _) = std::mem::replace(&mut f.aliases[0], (primary, f.source));
                f.name = alias;
                "the rank of two names (the primary and the first alias swapped)"
            }
            9 => {
                map.functions[0].aliases.swap(0, 1);
                "the rank of two aliases"
            }
            10 => {
                map.functions[0].evidence[0] = Evidence::Fragment {
                    begin: 0x1000,
                    end: 0x1040,
                };
                "an evidence kind (Pdata to Fragment, the same numbers)"
            }
            11 => {
                map.functions[0].evidence.swap(0, 1);
                "the order of the evidence"
            }
            12 => {
                map.functions[0].evidence.pop();
                "one piece of evidence fewer"
            }
            13 => {
                for e in &mut map.functions[0].evidence {
                    if let Evidence::Seed(EntryKind::Export { ordinal }) = e {
                        *ordinal ^= delta;
                    }
                }
                "an export's ordinal in its evidence"
            }
            14 => {
                for e in &mut map.functions[0].evidence {
                    if let Evidence::Seed(EntryKind::GuardCfFunction { xfg_hash, .. }) = e
                        && xfg_hash.is_none()
                    {
                        *xfg_hash = Some(u64::from(delta));
                    }
                }
                "an XFG hash where there was none"
            }
            15 => {
                map.functions[0].code = FunctionCode::Il;
                "what the bytes are"
            }
            16 => {
                map.candidates[0].start ^= delta;
                "a candidate's start"
            }
            17 => {
                map.candidates[0].evidence[0] = Evidence::RelocatedPointer { site: 0x1010 };
                "a candidate's evidence kind"
            }
            18 => {
                map.data[0].name.push('x');
                "a data symbol's name"
            }
            19 => {
                map.data[0].kind = DataKind::Rtti;
                "a data symbol's kind"
            }
            20 => {
                map.data[1].extent = Some(0x3010..0x3010u32.wrapping_add(delta));
                "a data symbol's extent where there was none"
            }
            21 => {
                map.managed = None;
                "the managed metadata, gone"
            }
            22 => {
                let managed = map.managed.as_deref_mut().expect("managed");
                managed.types[0].full_name.push('x');
                "a managed type's name"
            }
            23 => {
                let managed = map.managed.as_deref_mut().expect("managed");
                managed.types[0].methods[0].il_body = Some(Err(IlBodyError::HeaderNotInFile));
                "a managed method's IL body"
            }
            24 => {
                map.functions.remove(1);
                "a function, gone"
            }
            25 => {
                for e in &mut map.functions[0].evidence {
                    if let Evidence::VtableSlot { class, .. } = e {
                        *class = None;
                    }
                }
                "a vtable slot's class"
            }
            26 => {
                map.functions[1].name = Name::ImportThunk {
                    library: "KERNEL32.dll".to_string(),
                    name: ImportName::Ordinal((delta as u16) | 1),
                };
                "an import by name made one by ordinal"
            }
            27 => {
                map.functions[2].name = Name::ManagedMethod {
                    type_name: "Ns.Widget".to_string(),
                    method: format!("M{delta}x"),
                };
                "a managed method's name"
            }
            28 => {
                map.functions[2].evidence[0] = Evidence::MethodDef {
                    token: Token(0x0600_0001 ^ delta),
                };
                "a MethodDef token"
            }
            29 => {
                map.functions[1].aliases[1].0 = Name::VtableSlot {
                    class: "ns::Widget".to_string(),
                    for_base: None,
                    slot: 1,
                };
                "a vtable name's base qualifier"
            }
            _ => unreachable!("FLIPS is {FLIPS}"),
        }
    }

    #[test]
    fn the_fingerprint_of_every_variant_is_recorded() {
        let map = every_variant();
        assert_eq!(
            map.fingerprint().to_string(),
            EVERY_VARIANT_FINGERPRINT,
            "the fingerprint of the hand-built map holding every variant moved: the map every_variant builds, the encoding in function_map/fingerprint.rs, its DOMAIN, or SHA-256 changed. Consumers store fingerprints (VectRE salsa inputs): re-take this constant for a change to every_variant, and for a change to the encoding only together with a new DOMAIN"
        );
    }

    #[test]
    fn what_is_not_a_fact_moves_neither_eq_nor_the_fingerprint() {
        let map = every_variant();
        let mut other = map.clone();
        other.diagnostics.push(Refusal::note(
            "function map",
            "a note that is not a fact",
            diagnostics::FUNCTION_MAP_SUMMARY,
        ));
        other.work += 1000;
        other.x86_discovery = Some(X86DiscoveryTrace {
            rules: BTreeMap::from([(0x1000, "R7")]),
            ..X86DiscoveryTrace::default()
        });
        other.ranges.push((1, 2, 0));
        other.data_segments.push((1, 2, 0));
        other
            .managed
            .as_deref_mut()
            .expect("managed")
            .diagnostics
            .push(Refusal::note(
                "CLR",
                "nor is this",
                diagnostics::FUNCTION_MAP_SUMMARY,
            ));
        let other = resealed(other);
        assert_ne!(map.diagnostics, other.diagnostics, "the diagnostics differ");
        assert_ne!(
            map.managed.as_ref().map(|m| &m.diagnostics),
            other.managed.as_ref().map(|m| &m.diagnostics),
            "the managed diagnostics differ"
        );
        assert_ne!(map.work, other.work, "the step count differs");
        assert_eq!(map.fingerprint(), other.fingerprint());
        assert_eq!(map, other);
    }

    #[test]
    fn the_stored_fingerprint_is_what_the_facts_give_and_never_unset() {
        let map = every_variant();
        assert_eq!(map.fingerprint(), fingerprint::fingerprint(&map));
        assert_ne!(map.fingerprint(), FunctionMapFingerprint::UNSET);
        let unsealed = FunctionMap {
            fingerprint: FunctionMapFingerprint::UNSET,
            x86_discovery: None,
            ..map.clone()
        };
        assert_eq!(unsealed.sealed(), map);
    }

    #[test]
    fn every_flip_changes_the_facts() {
        // The enumeration itself: every arm of `flip` moves the facts as
        // `facts_eq` sees them, so the property below is over FLIPS
        // distinct changes, not over arms that do nothing.
        for which in 0..FLIPS {
            let mut flipped = every_variant();
            let what = flip(&mut flipped, which, 1);
            assert!(
                !every_variant().facts_eq(&flipped),
                "flip {which} ({what}) did not change the facts"
            );
        }
    }

    // --- Fix round 1, I1: every field and every variant, structurally.

    fn mi(map: &mut FunctionMap) -> &mut ManagedImage {
        map.managed
            .as_deref_mut()
            .expect("every_variant is managed")
    }

    /// `Some` becomes `None` and `None` becomes `Some(some)`.
    fn toggle<T>(option: &mut Option<T>, some: T) {
        *option = match option.take() {
            Some(_) => None,
            None => Some(some),
        };
    }

    /// Every name of every function, primaries and aliases.
    fn names_mut(map: &mut FunctionMap) -> Vec<&mut Name> {
        map.functions
            .iter_mut()
            .flat_map(|f| {
                let Function { name, aliases, .. } = f;
                std::iter::once(name).chain(aliases.iter_mut().map(|(n, _)| n))
            })
            .collect()
    }

    /// Every piece of evidence, of functions and of candidates.
    fn evidence_mut(map: &mut FunctionMap) -> Vec<&mut Evidence> {
        let FunctionMap {
            functions,
            candidates,
            ..
        } = map;
        functions
            .iter_mut()
            .flat_map(|f| f.evidence.iter_mut())
            .chain(candidates.iter_mut().flat_map(|c| c.evidence.iter_mut()))
            .collect()
    }

    /// The `EntryKind` of every `Evidence::Seed`.
    fn seeds_mut(map: &mut FunctionMap) -> Vec<&mut EntryKind> {
        evidence_mut(map)
            .into_iter()
            .filter_map(|e| match e {
                Evidence::Seed(kind) => Some(kind),
                _ => None,
            })
            .collect()
    }

    fn methods_mut(map: &mut FunctionMap) -> Vec<&mut ManagedMethod> {
        mi(map)
            .types
            .iter_mut()
            .flat_map(|t| t.methods.iter_mut())
            .collect()
    }

    fn il_errors_mut(map: &mut FunctionMap) -> Vec<&mut IlBodyError> {
        methods_mut(map)
            .into_iter()
            .filter_map(|m| match &mut m.il_body {
                Some(Err(error)) => Some(error),
                _ => None,
            })
            .collect()
    }

    fn il_bodies_mut(map: &mut FunctionMap) -> Vec<&mut IlBody> {
        methods_mut(map)
            .into_iter()
            .filter_map(|m| match &mut m.il_body {
                Some(Ok(body)) => Some(body),
                _ => None,
            })
            .collect()
    }

    type FieldFlip = (&'static str, fn(&mut FunctionMap));

    /// One change per field the encoder writes, named `Type.field` or
    /// `Enum::Variant.field` (a tuple field is `.0`) as
    /// [`encoded_fields`] reads them out of `fingerprint.rs`; a field the
    /// encoder writes through `option(..)` has a second change, `#some`,
    /// that alters the value inside `Some` without touching the tag (the
    /// review's probe: a `Some` whose payload is dropped). Each change is
    /// made to [`every_variant`] alone and must move the fingerprint.
    fn field_flips() -> Vec<FieldFlip> {
        vec![
            ("FunctionMap.base", |m| m.base ^= 1),
            ("FunctionMap.is_64_bit", |m| m.is_64_bit = !m.is_64_bit),
            ("FunctionMap.functions", |m| {
                m.functions.remove(1);
            }),
            ("FunctionMap.candidates", |m| {
                m.candidates.push(Candidate {
                    start: 0x2900,
                    reason: CandidateReason::Unproven,
                    evidence: Vec::new(),
                })
            }),
            ("FunctionMap.data", |m| {
                m.data.pop();
            }),
            ("FunctionMap.managed", |m| m.managed = None),
            ("FunctionMap.managed#some", |m| mi(m).heap_sizes ^= 0x80),
            // Function
            ("Function.start", |m| m.functions[0].start ^= 1),
            ("Function.extent", |m| {
                toggle(&mut m.functions[1].extent, 0x2000..0x2010)
            }),
            ("Function.extent#some", |m| {
                if let Some(extent) = &mut m.functions[0].extent {
                    extent.end += 1;
                }
            }),
            ("Function.fragments", |m| {
                m.functions[0].fragments.push(0x1200..0x1210)
            }),
            ("Function.name", |m| m.functions[0].name = Name::Synthetic),
            ("Function.source", |m| {
                m.functions[0].source = NameSource::Rtti
            }),
            ("Function.aliases", |m| {
                m.functions[0].aliases.pop();
            }),
            ("Function.evidence", |m| {
                m.functions[0].evidence.pop();
            }),
            ("Function.code", |m| m.functions[0].code = FunctionCode::Il),
            // Candidate
            ("CandidateReason::InsideBody.owner", |m| {
                if let CandidateReason::InsideBody { owner } = &mut m.candidates[1].reason {
                    *owner ^= 1;
                }
            }),
            ("CandidateReason::ProposerDemoted.proposer", |m| {
                if let CandidateReason::ProposerDemoted { proposer } = &mut m.candidates[2].reason {
                    *proposer ^= 1;
                }
            }),
            ("CandidateReason::ScopeFunclet.owner", |m| {
                if let CandidateReason::ScopeFunclet { owner } = &mut m.candidates[3].reason {
                    *owner ^= 1;
                }
            }),
            ("CandidateReason::JumpThunkTarget.target", |m| {
                if let CandidateReason::JumpThunkTarget { target } = &mut m.candidates[4].reason {
                    *target ^= 1;
                }
            }),
            ("CandidateReason::ImportThunk.iat_rva", |m| {
                if let CandidateReason::ImportThunk { iat_rva } = &mut m.candidates[5].reason {
                    *iat_rva ^= 1;
                }
            }),
            ("CandidateReason::Overlap.instruction", |m| {
                if let CandidateReason::Overlap { instruction } = &mut m.candidates[6].reason {
                    *instruction ^= 1;
                }
            }),
            ("CandidateReason::BodyInconsistent.at", |m| {
                if let CandidateReason::BodyInconsistent { at } = &mut m.candidates[7].reason {
                    *at ^= 1;
                }
            }),
            ("Candidate.reason", |m| {
                m.candidates[0].reason = CandidateReason::NotJudged
            }),
            ("Candidate.start", |m| m.candidates[0].start ^= 1),
            ("Candidate.evidence", |m| m.candidates[0].evidence.clear()),
            // DataSymbol
            ("DataSymbol.start", |m| m.data[0].start ^= 1),
            ("DataSymbol.extent", |m| toggle(&mut m.data[1].extent, 1..2)),
            ("DataSymbol.extent#some", |m| {
                if let Some(extent) = &mut m.data[0].extent {
                    extent.end += 1;
                }
            }),
            ("DataSymbol.name", |m| m.data[0].name.push('x')),
            ("DataSymbol.source", |m| {
                m.data[0].source = NameSource::Address
            }),
            ("DataSymbol.kind", |m| {
                m.data[0].kind = DataKind::ExportedData
            }),
            // Name
            ("Name::Exported.0", |m| {
                for n in names_mut(m) {
                    if let Name::Exported(s) = n {
                        s.push('x');
                    }
                }
            }),
            ("Name::ExportedOrdinal.0", |m| {
                for n in names_mut(m) {
                    if let Name::ExportedOrdinal(o) = n {
                        *o ^= 1;
                    }
                }
            }),
            ("Name::HeaderDerived.0", |m| {
                for n in names_mut(m) {
                    if let Name::HeaderDerived(h @ HeaderName::Start) = n {
                        *h = HeaderName::DllEntryPoint;
                    }
                }
            }),
            ("Name::TlsCallback.index", |m| {
                for n in names_mut(m) {
                    if let Name::TlsCallback { index } = n {
                        *index ^= 1;
                    }
                }
            }),
            ("Name::ImportThunk.library", |m| {
                for n in names_mut(m) {
                    if let Name::ImportThunk { library, .. } = n {
                        library.push('x');
                    }
                }
            }),
            ("Name::ImportThunk.name", |m| {
                for n in names_mut(m) {
                    if let Name::ImportThunk { name, .. } = n {
                        *name = ImportName::Ordinal(9999);
                    }
                }
            }),
            ("Name::VtableSlot.class", |m| {
                for n in names_mut(m) {
                    if let Name::VtableSlot { class, .. } = n {
                        class.push('x');
                    }
                }
            }),
            ("Name::VtableSlot.for_base", |m| {
                for n in names_mut(m) {
                    if let Name::VtableSlot { for_base, .. } = n {
                        toggle(for_base, "ns::Other".to_string());
                    }
                }
            }),
            ("Name::VtableSlot.for_base#some", |m| {
                for n in names_mut(m) {
                    if let Name::VtableSlot {
                        for_base: Some(base),
                        ..
                    } = n
                    {
                        base.push('x');
                    }
                }
            }),
            ("Name::VtableSlot.slot", |m| {
                for n in names_mut(m) {
                    if let Name::VtableSlot { slot, .. } = n {
                        *slot ^= 1;
                    }
                }
            }),
            ("Name::ManagedMethod.type_name", |m| {
                for n in names_mut(m) {
                    if let Name::ManagedMethod { type_name, .. } = n {
                        type_name.push('x');
                    }
                }
            }),
            ("Name::ManagedMethod.method", |m| {
                for n in names_mut(m) {
                    if let Name::ManagedMethod { method, .. } = n {
                        method.push('x');
                    }
                }
            }),
            // ImportName
            ("ImportName::Named.0", |m| {
                for n in names_mut(m) {
                    if let Name::ImportThunk {
                        name: ImportName::Named(s),
                        ..
                    } = n
                    {
                        s.push('x');
                    }
                }
            }),
            ("ImportName::Ordinal.0", |m| {
                for n in names_mut(m) {
                    if let Name::ImportThunk {
                        name: ImportName::Ordinal(o),
                        ..
                    } = n
                    {
                        *o ^= 1;
                    }
                }
            }),
            // Evidence
            ("Evidence::Pdata.begin", |m| {
                for e in evidence_mut(m) {
                    if let Evidence::Pdata { begin, .. } = e {
                        *begin ^= 1;
                    }
                }
            }),
            ("Evidence::Pdata.end", |m| {
                for e in evidence_mut(m) {
                    if let Evidence::Pdata { end, .. } = e {
                        *end ^= 1;
                    }
                }
            }),
            ("Evidence::Fragment.begin", |m| {
                for e in evidence_mut(m) {
                    if let Evidence::Fragment { begin, .. } = e {
                        *begin ^= 1;
                    }
                }
            }),
            ("Evidence::Fragment.end", |m| {
                for e in evidence_mut(m) {
                    if let Evidence::Fragment { end, .. } = e {
                        *end ^= 1;
                    }
                }
            }),
            ("Evidence::Seed.0", |m| {
                if let Some(kind) = seeds_mut(m).into_iter().next() {
                    *kind = EntryKind::SeHandler;
                }
            }),
            ("Evidence::DirectCall.site", |m| {
                for e in evidence_mut(m) {
                    if let Evidence::DirectCall { site } = e {
                        *site ^= 1;
                    }
                }
            }),
            ("Evidence::DelayLoadStub.iat_rva", |m| {
                for e in evidence_mut(m) {
                    if let Evidence::DelayLoadStub { iat_rva } = e {
                        *iat_rva ^= 1;
                    }
                }
            }),
            ("Evidence::RelocatedPointer.site", |m| {
                for e in evidence_mut(m) {
                    if let Evidence::RelocatedPointer { site } = e {
                        *site ^= 1;
                    }
                }
            }),
            ("Evidence::CodeImmediate.site", |m| {
                for e in evidence_mut(m) {
                    if let Evidence::CodeImmediate { site } = e {
                        *site ^= 1;
                    }
                }
            }),
            ("Evidence::JumpThunkTarget.site", |m| {
                for e in evidence_mut(m) {
                    if let Evidence::JumpThunkTarget { site } = e {
                        *site ^= 1;
                    }
                }
            }),
            ("Evidence::VtableSlot.vtable", |m| {
                for e in evidence_mut(m) {
                    if let Evidence::VtableSlot { vtable, .. } = e {
                        *vtable ^= 1;
                    }
                }
            }),
            ("Evidence::VtableSlot.class", |m| {
                for e in evidence_mut(m) {
                    if let Evidence::VtableSlot { class, .. } = e {
                        toggle(class, "ns::Other".to_string());
                    }
                }
            }),
            ("Evidence::VtableSlot.class#some", |m| {
                for e in evidence_mut(m) {
                    if let Evidence::VtableSlot {
                        class: Some(class), ..
                    } = e
                    {
                        class.push('x');
                    }
                }
            }),
            ("Evidence::VtableSlot.slot", |m| {
                for e in evidence_mut(m) {
                    if let Evidence::VtableSlot { slot, .. } = e {
                        *slot ^= 1;
                    }
                }
            }),
            ("Evidence::ImportThunk.iat_rva", |m| {
                for e in evidence_mut(m) {
                    if let Evidence::ImportThunk { iat_rva } = e {
                        *iat_rva ^= 1;
                    }
                }
            }),
            ("Evidence::MethodDef.token", |m| {
                for e in evidence_mut(m) {
                    if let Evidence::MethodDef { token } = e {
                        token.0 ^= 1;
                    }
                }
            }),
            // EntryKind
            ("EntryKind::GuardCfFunction.flags", |m| {
                for k in seeds_mut(m) {
                    if let EntryKind::GuardCfFunction { flags, .. } = k {
                        *flags ^= 1;
                    }
                }
            }),
            ("EntryKind::GuardCfFunction.xfg_hash", |m| {
                for k in seeds_mut(m) {
                    if let EntryKind::GuardCfFunction { xfg_hash, .. } = k {
                        toggle(xfg_hash, 7);
                    }
                }
            }),
            ("EntryKind::GuardCfFunction.xfg_hash#some", |m| {
                for k in seeds_mut(m) {
                    if let EntryKind::GuardCfFunction {
                        xfg_hash: Some(hash),
                        ..
                    } = k
                    {
                        *hash ^= 1;
                    }
                }
            }),
            ("EntryKind::Export.ordinal", |m| {
                for k in seeds_mut(m) {
                    if let EntryKind::Export { ordinal } = k {
                        *ordinal ^= 1;
                    }
                }
            }),
            ("EntryKind::CxxFunclet.kind", |m| {
                for k in seeds_mut(m) {
                    if let EntryKind::CxxFunclet {
                        kind: kind @ CxxFuncletKind::Catch,
                    } = k
                    {
                        *kind = CxxFuncletKind::SeparatedSegment;
                    }
                }
            }),
            // ManagedImage
            ("ManagedImage.version", |m| mi(m).version.push('x')),
            ("ManagedImage.root_version", |m| mi(m).root_version.1 ^= 1),
            ("ManagedImage.streams", |m| {
                mi(m).streams.clear();
            }),
            ("ManagedImage.uncompressed_tables", |m| {
                let image = mi(m);
                image.uncompressed_tables = !image.uncompressed_tables;
            }),
            ("ManagedImage.tables_version", |m| {
                mi(m).tables_version.1 ^= 1
            }),
            ("ManagedImage.heap_sizes", |m| mi(m).heap_sizes ^= 1),
            ("ManagedImage.valid", |m| mi(m).valid ^= 1),
            ("ManagedImage.sorted", |m| mi(m).sorted ^= 1),
            ("ManagedImage.tables", |m| {
                mi(m).tables.clear();
            }),
            ("ManagedImage.heap_bytes", |m| {
                mi(m).heap_bytes = HeapBytes::default();
            }),
            ("ManagedImage.module", |m| {
                let image = mi(m);
                image.module = ManagedModule {
                    generation: 0,
                    name: String::new(),
                    mvid: None,
                };
            }),
            ("ManagedImage.types", |m| {
                mi(m).types.pop();
            }),
            ("ManagedImage.type_refs", |m| {
                mi(m).type_refs.pop();
            }),
            ("ManagedImage.member_refs", |m| {
                mi(m).member_refs.clear();
            }),
            ("ManagedImage.custom_attributes", |m| {
                mi(m).custom_attributes.clear();
            }),
            ("ManagedImage.assembly", |m| mi(m).assembly = None),
            ("ManagedImage.assembly#some", |m| {
                if let Some(assembly) = &mut mi(m).assembly {
                    assembly.flags ^= 1;
                }
            }),
            ("ManagedImage.assembly_refs", |m| {
                mi(m).assembly_refs.clear();
            }),
            ("ManagedImage.entry_point", |m| mi(m).entry_point = None),
            ("ManagedImage.entry_point#some", |m| {
                mi(m).entry_point = Some(Token(0x0600_0002))
            }),
            ("ManagedImage.native_entry_point", |m| {
                mi(m).native_entry_point = None
            }),
            ("ManagedImage.native_entry_point#some", |m| {
                mi(m).native_entry_point = Some(0x2001)
            }),
            // ClrStream, ClrTable, HeapBytes, ManagedModule
            ("ClrStream.name", |m| mi(m).streams[0].name.push('x')),
            ("ClrStream.offset", |m| mi(m).streams[0].offset ^= 1),
            ("ClrStream.size", |m| mi(m).streams[0].size ^= 1),
            ("ClrTable.rows", |m| mi(m).tables[0].rows ^= 1),
            ("ClrTable.row_size", |m| mi(m).tables[0].row_size ^= 1),
            ("ClrTable.offset", |m| mi(m).tables[0].offset ^= 1),
            ("HeapBytes.strings", |m| mi(m).heap_bytes.strings ^= 1),
            ("HeapBytes.user_strings", |m| {
                mi(m).heap_bytes.user_strings ^= 1
            }),
            ("HeapBytes.guid", |m| mi(m).heap_bytes.guid ^= 1),
            ("HeapBytes.blob", |m| mi(m).heap_bytes.blob ^= 1),
            ("ManagedModule.generation", |m| mi(m).module.generation ^= 1),
            ("ManagedModule.name", |m| mi(m).module.name.push('x')),
            ("ManagedModule.mvid", |m| mi(m).module.mvid = None),
            ("ManagedModule.mvid#some", |m| {
                mi(m).module.mvid = Some([8; 16])
            }),
            // ManagedTypeRef, ManagedMemberRef, ManagedCustomAttribute
            ("ManagedTypeRef.token", |m| mi(m).type_refs[0].token.0 ^= 1),
            ("ManagedTypeRef.resolution_scope", |m| {
                toggle(&mut mi(m).type_refs[1].resolution_scope, Token(0x2300_0001))
            }),
            ("ManagedTypeRef.resolution_scope#some", |m| {
                mi(m).type_refs[0].resolution_scope = Some(Token(0x2300_0002))
            }),
            ("ManagedTypeRef.namespace", |m| {
                mi(m).type_refs[0].namespace.push('x')
            }),
            ("ManagedTypeRef.name", |m| mi(m).type_refs[0].name.push('x')),
            ("ManagedMemberRef.token", |m| {
                mi(m).member_refs[0].token.0 ^= 1
            }),
            ("ManagedMemberRef.parent", |m| {
                mi(m).member_refs[0].parent.0 ^= 1
            }),
            ("ManagedMemberRef.name", |m| {
                mi(m).member_refs[0].name.push('x')
            }),
            ("ManagedMemberRef.signature", |m| {
                mi(m).member_refs[0].signature.push(0)
            }),
            ("ManagedCustomAttribute.token", |m| {
                mi(m).custom_attributes[0].token.0 ^= 1
            }),
            ("ManagedCustomAttribute.parent", |m| {
                mi(m).custom_attributes[0].parent.0 ^= 1
            }),
            ("ManagedCustomAttribute.constructor", |m| {
                mi(m).custom_attributes[0].constructor.0 ^= 1
            }),
            ("ManagedCustomAttribute.value", |m| {
                mi(m).custom_attributes[0].value.push(0)
            }),
            // ManagedAssembly, ManagedAssemblyRef, AssemblyVersion
            ("ManagedAssembly.hash_algorithm", |m| {
                mi(m).assembly.as_mut().unwrap().hash_algorithm ^= 1
            }),
            ("ManagedAssembly.version", |m| {
                mi(m).assembly.as_mut().unwrap().version.major ^= 1
            }),
            ("ManagedAssembly.flags", |m| {
                mi(m).assembly.as_mut().unwrap().flags ^= 1
            }),
            ("ManagedAssembly.public_key", |m| {
                mi(m).assembly.as_mut().unwrap().public_key.push(0)
            }),
            ("ManagedAssembly.name", |m| {
                mi(m).assembly.as_mut().unwrap().name.push('x')
            }),
            ("ManagedAssembly.culture", |m| {
                mi(m).assembly.as_mut().unwrap().culture.push('x')
            }),
            ("ManagedAssemblyRef.token", |m| {
                mi(m).assembly_refs[0].token.0 ^= 1
            }),
            ("ManagedAssemblyRef.version", |m| {
                mi(m).assembly_refs[0].version.minor ^= 1
            }),
            ("ManagedAssemblyRef.flags", |m| {
                mi(m).assembly_refs[0].flags ^= 1
            }),
            ("ManagedAssemblyRef.public_key_or_token", |m| {
                mi(m).assembly_refs[0].public_key_or_token.push(0)
            }),
            ("ManagedAssemblyRef.name", |m| {
                mi(m).assembly_refs[0].name.push('x')
            }),
            ("ManagedAssemblyRef.culture", |m| {
                mi(m).assembly_refs[0].culture.push('x')
            }),
            ("ManagedAssemblyRef.hash_value", |m| {
                mi(m).assembly_refs[0].hash_value.push(0)
            }),
            ("AssemblyVersion.major", |m| {
                mi(m).assembly_refs[0].version.major ^= 1
            }),
            ("AssemblyVersion.minor", |m| {
                mi(m).assembly_refs[0].version.minor ^= 1
            }),
            ("AssemblyVersion.build", |m| {
                mi(m).assembly_refs[0].version.build ^= 1
            }),
            ("AssemblyVersion.revision", |m| {
                mi(m).assembly_refs[0].version.revision ^= 1
            }),
            // ManagedGenericParam, ManagedType, ManagedField
            ("ManagedGenericParam.token", |m| {
                mi(m).types[0].generic_params[0].token.0 ^= 1
            }),
            ("ManagedGenericParam.number", |m| {
                mi(m).types[0].generic_params[0].number ^= 1
            }),
            ("ManagedGenericParam.flags", |m| {
                mi(m).types[0].generic_params[0].flags ^= 1
            }),
            ("ManagedGenericParam.name", |m| {
                mi(m).types[0].generic_params[0].name.push('x')
            }),
            ("ManagedType.token", |m| mi(m).types[0].token.0 ^= 1),
            ("ManagedType.flags", |m| mi(m).types[0].flags ^= 1),
            ("ManagedType.namespace", |m| {
                mi(m).types[0].namespace.push('x')
            }),
            ("ManagedType.name", |m| mi(m).types[0].name.push('x')),
            ("ManagedType.full_name", |m| {
                mi(m).types[0].full_name.push('x')
            }),
            ("ManagedType.extends", |m| {
                toggle(&mut mi(m).types[1].extends, Token(0x0100_0001))
            }),
            ("ManagedType.extends#some", |m| {
                mi(m).types[0].extends = Some(Token(0x0100_0002))
            }),
            ("ManagedType.enclosing", |m| {
                toggle(&mut mi(m).types[0].enclosing, Token(0x0200_0003))
            }),
            ("ManagedType.enclosing#some", |m| {
                mi(m).types[1].enclosing = Some(Token(0x0200_0009))
            }),
            ("ManagedType.generic_params", |m| {
                mi(m).types[0].generic_params.clear()
            }),
            ("ManagedType.fields", |m| mi(m).types[0].fields.clear()),
            ("ManagedType.methods", |m| {
                mi(m).types[0].methods.pop();
            }),
            ("ManagedField.token", |m| {
                mi(m).types[0].fields[0].token.0 ^= 1
            }),
            ("ManagedField.flags", |m| {
                mi(m).types[0].fields[0].flags ^= 1
            }),
            ("ManagedField.name", |m| {
                mi(m).types[0].fields[0].name.push('x')
            }),
            ("ManagedField.signature", |m| {
                mi(m).types[0].fields[0].signature.push(0)
            }),
            // ManagedMethod, ManagedParam, IlBody, IlBodyError
            ("ManagedMethod.token", |m| methods_mut(m)[0].token.0 ^= 1),
            ("ManagedMethod.rva", |m| {
                toggle(&mut methods_mut(m)[1].rva, 0x3000)
            }),
            ("ManagedMethod.rva#some", |m| {
                methods_mut(m)[0].rva = Some(0x3001)
            }),
            ("ManagedMethod.impl_flags", |m| {
                methods_mut(m)[0].impl_flags ^= 1
            }),
            ("ManagedMethod.flags", |m| methods_mut(m)[0].flags ^= 1),
            ("ManagedMethod.name", |m| methods_mut(m)[0].name.push('x')),
            ("ManagedMethod.signature", |m| {
                methods_mut(m)[0].signature.push(0)
            }),
            ("ManagedMethod.il_body", |m| {
                toggle(
                    &mut methods_mut(m)[1].il_body,
                    Err(IlBodyError::HeaderNotInFile),
                )
            }),
            ("ManagedMethod.il_body#some", |m| {
                methods_mut(m)[0].il_body = Some(Err(IlBodyError::FatHeaderNotInFile))
            }),
            ("ManagedMethod.params", |m| methods_mut(m)[0].params.clear()),
            ("ManagedMethod.generic_params", |m| {
                methods_mut(m)[0].generic_params.clear()
            }),
            ("ManagedParam.token", |m| {
                methods_mut(m)[0].params[0].token.0 ^= 1
            }),
            ("ManagedParam.flags", |m| {
                methods_mut(m)[0].params[0].flags ^= 1
            }),
            ("ManagedParam.sequence", |m| {
                methods_mut(m)[0].params[0].sequence ^= 1
            }),
            ("ManagedParam.name", |m| {
                methods_mut(m)[0].params[0].name.push('x')
            }),
            ("IlBody.header_size", |m| {
                il_bodies_mut(m)[0].header_size ^= 1
            }),
            ("IlBody.code_size", |m| il_bodies_mut(m)[0].code_size ^= 1),
            ("IlBody.max_stack", |m| il_bodies_mut(m)[0].max_stack ^= 1),
            ("IlBody.local_var_sig", |m| {
                for body in il_bodies_mut(m) {
                    toggle(&mut body.local_var_sig, Token(0x1100_0002));
                }
            }),
            ("IlBody.local_var_sig#some", |m| {
                for body in il_bodies_mut(m) {
                    if let Some(token) = &mut body.local_var_sig {
                        token.0 ^= 1;
                    }
                }
            }),
            ("IlBody.more_sections", |m| {
                let body = &mut il_bodies_mut(m)[0];
                body.more_sections = !body.more_sections;
            }),
            ("IlBody.init_locals", |m| {
                let body = &mut il_bodies_mut(m)[0];
                body.init_locals = !body.init_locals;
            }),
            ("IlBodyError::NeitherTinyNorFat.first", |m| {
                for e in il_errors_mut(m) {
                    if let IlBodyError::NeitherTinyNorFat { first } = e {
                        *first ^= 1;
                    }
                }
            }),
            ("IlBodyError::FatHeaderNotTwelveBytes.size", |m| {
                for e in il_errors_mut(m) {
                    if let IlBodyError::FatHeaderNotTwelveBytes { size } = e {
                        *size ^= 1;
                    }
                }
            }),
            ("IlBodyError::LocalSignatureNotStandAloneSig.token", |m| {
                for e in il_errors_mut(m) {
                    if let IlBodyError::LocalSignatureNotStandAloneSig { token } = e {
                        *token ^= 1;
                    }
                }
            }),
            ("IlBodyError::CodeNotInFile.header_size", |m| {
                for e in il_errors_mut(m) {
                    if let IlBodyError::CodeNotInFile { header_size, .. } = e {
                        *header_size ^= 1;
                    }
                }
            }),
            ("IlBodyError::CodeNotInFile.code_size", |m| {
                for e in il_errors_mut(m) {
                    if let IlBodyError::CodeNotInFile { code_size, .. } = e {
                        *code_size ^= 1;
                    }
                }
            }),
            ("IlBodyError::PastVirtualSize.end", |m| {
                for e in il_errors_mut(m) {
                    if let IlBodyError::PastVirtualSize { end, .. } = e {
                        *end ^= 1;
                    }
                }
            }),
            ("IlBodyError::PastVirtualSize.virtual_end", |m| {
                for e in il_errors_mut(m) {
                    if let IlBodyError::PastVirtualSize { virtual_end, .. } = e {
                        *virtual_end ^= 1;
                    }
                }
            }),
        ]
    }

    /// The identifier at the start of `s`.
    fn ident(s: &str) -> &str {
        let end = s
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(s.len());
        &s[..end]
    }

    fn is_type_name(s: &str) -> bool {
        s.starts_with(|c: char| c.is_ascii_uppercase()) && s != "Self"
    }

    /// The fields the fingerprint deliberately does not hash — bound `_` in
    /// `fingerprint.rs` — and, by the same list, the fields `==` does not
    /// compare (bound `_` in `facts_eq` and `managed_facts_eq`): the lookup
    /// indexes (built from the facts), the build's step count, the
    /// diagnostics and discovery build trace (carried beside the facts), and
    /// the fingerprint itself. The trace is seed provenance and accounting for
    /// independent validation, not serialized function-map facts.
    /// Fix round 2 (re-review (a)): a field bound `_` anywhere else in the
    /// encoder is a field the fingerprint silently skips while `==` still
    /// compares it, and is refused by name.
    const NON_FACT_FIELDS: &[&str] = &[
        "FunctionMap.data_segments",
        "FunctionMap.diagnostics",
        "FunctionMap.fingerprint",
        "FunctionMap.ranges",
        "FunctionMap.work",
        "FunctionMap.x86_discovery",
        "ManagedImage.diagnostics",
    ];

    /// Every `let Type { .. } =` destructuring in `source`, as its position,
    /// `Type`, the fields it binds to a name (a renamed binding `field: x`
    /// counts as the field), and the fields it binds to `_`.
    fn destructurings(source: &str) -> Vec<(usize, String, Vec<String>, Vec<String>)> {
        let mut found = Vec::new();
        for (at, _) in source.match_indices("let ") {
            let rest = &source[at + 4..];
            let owner = ident(rest);
            let after = rest[owner.len()..].trim_start();
            if !is_type_name(owner) || !after.starts_with('{') {
                continue;
            }
            let body = &after[1..after.find('}').expect("a closed pattern")];
            let (mut bound, mut ignored) = (Vec::new(), Vec::new());
            for part in body.split(',').map(str::trim) {
                if part.is_empty() || part == ".." {
                    continue;
                }
                match part.split_once(':') {
                    Some((field, "_")) | Some((field, " _")) => {
                        ignored.push(field.trim().to_string())
                    }
                    Some((field, _)) => bound.push(field.trim().to_string()),
                    None => bound.push(part.to_string()),
                }
            }
            found.push((at, owner.to_string(), bound, ignored));
        }
        found
    }

    /// `Owner.field` for every field bound `_` by a destructuring in `source`.
    fn wildcards(source: &str) -> std::collections::BTreeSet<String> {
        destructurings(source)
            .into_iter()
            .flat_map(|(_, owner, _, ignored)| {
                ignored.into_iter().map(move |f| format!("{owner}.{f}"))
            })
            .collect()
    }

    /// The encoder's source: `fingerprint.rs` up to `managed_facts_eq`.
    fn encoder_source() -> &'static str {
        let source = include_str!("function_map/fingerprint.rs");
        &source[..source
            .find("pub(super) fn managed_facts_eq")
            .expect("fingerprint.rs has managed_facts_eq after the encoder")]
    }

    /// Every field `fingerprint.rs` writes, read out of its source: the
    /// fields of each exhaustive `let Type { .. } = ` destructuring (as
    /// `Type.field`; a field bound `_` is not written, and must be one of
    /// [`NON_FACT_FIELDS`]) and of each `Enum::Variant { .. } =>` or
    /// `Enum::Variant(..) =>` match arm (as `Enum::Variant.field`, a tuple
    /// field as `.0`); and, as `<owner>.field#some`, each field the encoder
    /// writes through `option(..)`, attributed to the nearest destructuring
    /// before it that names that field. An `Option` written any other way (a
    /// `Some(` or `None` in the encoder outside the `option` helper) is
    /// refused here, so every `Option` is asked for its `#some` flip. Since
    /// the encoder must take every struct apart exhaustively and match every
    /// enum exhaustively (a compile error otherwise), a field added to the
    /// vocabulary shows up here, and [`every_field_the_encoder_writes_has_a_flip`]
    /// asks for its flip by name.
    fn encoded_fields() -> std::collections::BTreeSet<String> {
        let source = encoder_source();
        // Fix round 2 (re-review (a), probe A): an `Option` matched by hand
        // is never asked for a `#some` flip, so none is allowed.
        let helper = source
            .find("fn option<T>")
            .expect("the encoder has its option helper");
        let helper_end = helper
            + source[helper..]
                .find("\n    }\n")
                .expect("the option helper ends");
        let mut stray = Vec::new();
        for token in ["Some(", "None"] {
            for (at, _) in source.match_indices(token) {
                let word_before = source[..at]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
                let word_after = token == "None"
                    && source[at + 4..]
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
                if word_before || word_after || (helper..helper_end).contains(&at) {
                    continue;
                }
                let line = source[..at].lines().count();
                stray.push(format!("`{token}` at fingerprint.rs line {line}"));
            }
        }
        assert!(
            stray.is_empty(),
            "the encoder matches an Option by hand ({stray:?}); write every Option through Encoder::option, so the field is asked for a #some flip that changes the value inside Some"
        );
        let mut anchors: Vec<(usize, String, Vec<String>)> = destructurings(source)
            .into_iter()
            .map(|(at, owner, bound, _)| (at, owner, bound))
            .collect();
        for (at, _) in source.match_indices("::") {
            let before = &source[..at];
            let start = before
                .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .map_or(0, |i| i + 1);
            let owner = &source[start..at];
            let variant = ident(&source[at + 2..]);
            if !is_type_name(owner) || !is_type_name(variant) {
                continue;
            }
            let after = source[at + 2 + variant.len()..].trim_start();
            let (tuple, close) = match after.chars().next() {
                Some('{') => (false, '}'),
                Some('(') => (true, ')'),
                _ => continue,
            };
            let Some(end) = after.find(close) else {
                continue;
            };
            if !after[end + 1..].trim_start().starts_with("=>") {
                continue;
            }
            let parts = after[1..end]
                .split(',')
                .map(str::trim)
                .filter(|f| !f.is_empty() && *f != "..");
            let parts: Vec<&str> = parts.collect();
            // A variant's payload is never skipped: every one is a fact.
            if let Some(skipped) = parts
                .iter()
                .find(|p| **p == "_" || p.split_once(':').is_some_and(|(_, b)| b.trim() == "_"))
            {
                panic!(
                    "fingerprint.rs binds `{skipped}` of {owner}::{variant} to `_`: a variant's payload is a fact, and the fingerprint must write it"
                );
            }
            let fields = if tuple {
                (0..parts.len()).map(|i| i.to_string()).collect()
            } else {
                parts
                    .iter()
                    .map(|p| p.split_once(':').map_or(*p, |(f, _)| f).trim().to_string())
                    .collect()
            };
            anchors.push((at, format!("{owner}::{variant}"), fields));
        }
        anchors.sort_by_key(|(at, _, _)| *at);
        let mut fields: std::collections::BTreeSet<String> = anchors
            .iter()
            .flat_map(|(_, owner, fields)| fields.iter().map(move |f| format!("{owner}.{f}")))
            .collect();
        for (at, _) in source.match_indices("option(") {
            let field = ident(source[at + 7..].trim_start().trim_start_matches('*'));
            let owner = anchors
                .iter()
                .rev()
                .filter(|(a, _, _)| *a < at)
                .find(|(_, _, f)| f.iter().any(|f| f == field))
                .unwrap_or_else(|| {
                    panic!("fingerprint.rs writes `{field}` through option(..) at byte {at}, and no destructuring before it names that field")
                });
            fields.insert(format!("{}.{field}#some", owner.1));
        }
        fields
    }

    #[test]
    fn every_field_the_encoder_writes_has_a_flip() {
        let wanted = encoded_fields();
        let flips: std::collections::BTreeSet<String> = field_flips()
            .iter()
            .map(|(name, _)| name.to_string())
            .collect();
        let missing: Vec<&String> = wanted.difference(&flips).collect();
        let stale: Vec<&String> = flips.difference(&wanted).collect();
        assert!(
            missing.is_empty() && stale.is_empty(),
            "field_flips() and the fields fingerprint.rs writes disagree. Fields written with no flip (add one that changes that field alone in every_variant): {missing:?}. Flips naming no field written (rename or remove): {stale:?}"
        );
        assert!(
            wanted.len() > 150,
            "the source reader found only {} fields; it has stopped reading fingerprint.rs",
            wanted.len()
        );
    }

    /// Fix round 2 (re-review (a), probe B): the fields the fingerprint skips
    /// are exactly [`NON_FACT_FIELDS`], and so are the fields `==` skips
    /// (`facts_eq`, `managed_facts_eq`), so the two cannot drift apart: a
    /// field bound `_` in the encoder alone is a field `==` compares and the
    /// stored identity does not.
    #[test]
    fn the_fingerprint_and_eq_leave_out_exactly_the_listed_non_facts() {
        let listed: std::collections::BTreeSet<String> =
            NON_FACT_FIELDS.iter().map(|f| f.to_string()).collect();
        assert_eq!(
            wildcards(encoder_source()),
            listed,
            "the fields fingerprint.rs binds to `_` (left) are not the listed non-facts (right): a field the encoder skips must be one == skips too, named in NON_FACT_FIELDS with the reason"
        );
        let map_source = include_str!("function_map.rs");
        let at = map_source
            .find("    fn facts_eq(&self")
            .expect("function_map.rs has facts_eq");
        let end = at + map_source[at..].find("\n    }\n").expect("facts_eq ends");
        let fingerprint_source = include_str!("function_map/fingerprint.rs");
        let managed = fingerprint_source
            .find("pub(super) fn managed_facts_eq")
            .expect("fingerprint.rs has managed_facts_eq");
        let managed_end = managed
            + fingerprint_source[managed..]
                .find("\n}\n")
                .expect("managed_facts_eq ends");
        let mut eq = wildcards(&map_source[at..end]);
        eq.extend(wildcards(&fingerprint_source[managed..managed_end]));
        assert_eq!(
            eq, listed,
            "the fields == leaves out (facts_eq and managed_facts_eq bind them to `_`; left) are not the listed non-facts (right)"
        );
    }

    #[test]
    fn changing_any_one_field_moves_the_fingerprint_and_breaks_eq() {
        let map = every_variant();
        let mut same = Vec::new();
        for (name, flip) in field_flips() {
            let mut flipped = map.clone();
            flip(&mut flipped);
            assert!(
                !map.facts_eq(&flipped),
                "the flip for {name} did not change the facts: fix the flip (every_variant must hold a value it can change)"
            );
            let flipped = resealed(flipped);
            if flipped.fingerprint() == map.fingerprint() {
                same.push(name);
            }
        }
        assert!(
            same.is_empty(),
            "changing each of these fields alone left the fingerprint where it was, so two maps that differ only there would share a stored identity: {same:?}"
        );
    }

    /// `every_variant` holds every variant of every enum the encoding tags:
    /// held to the exhaustive sample lists in `fingerprint::samples`.
    #[test]
    fn the_hand_built_map_holds_every_variant() {
        use std::collections::HashSet;
        use std::mem::discriminant;
        fn check<T>(what: &str, held: &[&T], all: &[T]) {
            let held: HashSet<_> = held.iter().map(|v| discriminant(*v)).collect();
            let missing = all
                .iter()
                .filter(|v| !held.contains(&discriminant(*v)))
                .count();
            assert_eq!(
                missing, 0,
                "every_variant lacks {missing} variant(s) of {what}"
            );
        }
        let mut map = every_variant();
        check(
            "CandidateReason",
            &map.candidates.iter().map(|c| &c.reason).collect::<Vec<_>>(),
            &fingerprint::samples::candidate_reasons(),
        );
        let names: Vec<Name> = names_mut(&mut map).into_iter().map(|n| n.clone()).collect();
        check(
            "Name",
            &names.iter().collect::<Vec<_>>(),
            &fingerprint::samples::names(),
        );
        let headers: Vec<&HeaderName> = names
            .iter()
            .filter_map(|n| match n {
                Name::HeaderDerived(h) => Some(h),
                _ => None,
            })
            .collect();
        check(
            "HeaderName",
            &headers,
            &fingerprint::samples::header_names(),
        );
        let imports: Vec<&ImportName> = names
            .iter()
            .filter_map(|n| match n {
                Name::ImportThunk { name, .. } => Some(name),
                _ => None,
            })
            .collect();
        check(
            "ImportName",
            &imports,
            &fingerprint::samples::import_names(),
        );
        let sources: Vec<NameSource> = map
            .functions
            .iter()
            .flat_map(|f| std::iter::once(f.source).chain(f.aliases.iter().map(|(_, s)| *s)))
            .chain(map.data.iter().map(|d| d.source))
            .collect();
        check(
            "NameSource",
            &sources.iter().collect::<Vec<_>>(),
            &fingerprint::samples::name_sources(),
        );
        let evidence: Vec<Evidence> = evidence_mut(&mut map)
            .into_iter()
            .map(|e| e.clone())
            .collect();
        check(
            "Evidence",
            &evidence.iter().collect::<Vec<_>>(),
            &fingerprint::samples::evidence(),
        );
        let kinds: Vec<EntryKind> = seeds_mut(&mut map).into_iter().map(|k| *k).collect();
        check(
            "EntryKind",
            &kinds.iter().collect::<Vec<_>>(),
            &fingerprint::samples::entry_kinds(),
        );
        let funclets: Vec<&CxxFuncletKind> = kinds
            .iter()
            .filter_map(|k| match k {
                EntryKind::CxxFunclet { kind } => Some(kind),
                _ => None,
            })
            .collect();
        check(
            "CxxFuncletKind",
            &funclets,
            &fingerprint::samples::cxx_funclet_kinds(),
        );
        let codes: Vec<&FunctionCode> = map.functions.iter().map(|f| &f.code).collect();
        check(
            "FunctionCode",
            &codes,
            &fingerprint::samples::function_codes(),
        );
        let data: Vec<&DataKind> = map.data.iter().map(|d| &d.kind).collect();
        check("DataKind", &data, &fingerprint::samples::data_kinds());
        let errors: Vec<IlBodyError> = il_errors_mut(&mut map).into_iter().map(|e| *e).collect();
        check(
            "IlBodyError",
            &errors.iter().collect::<Vec<_>>(),
            &fingerprint::samples::il_body_errors(),
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

        /// Sensitivity: one fact flipped (a start, an extent, a name, a rank,
        /// an evidence kind, ...) moves the fingerprint and breaks `==`.
        #[test]
        fn flipping_one_fact_moves_the_fingerprint_and_breaks_eq(
            which in 0..FLIPS,
            delta in 1u32..=u32::MAX,
        ) {
            let map = every_variant();
            let mut flipped = map.clone();
            let what = flip(&mut flipped, which, delta);
            let flipped = resealed(flipped);
            prop_assert_ne!(map.fingerprint(), flipped.fingerprint(), "{} did not move the fingerprint", what);
            prop_assert_ne!(&map, &flipped, "{} left the maps ==", what);
        }
    }

    /// What the fingerprint costs on the largest images at hand: the build
    /// (which includes it), the fingerprint alone, the encoded size, and `==`
    /// on two equal maps built apart (fingerprints, then every fact) and on a
    /// map against itself. Not a check: timings want a release build on an
    /// idle host, by hand —
    /// `RDEX_FINGERPRINT_COST_IMAGES="C:/Windows/System32/mshtml.dll;<chrome.dll>" cargo test --release -p rdex --lib fingerprint_cost -- --ignored --nocapture`.
    #[test]
    #[ignore = "a measurement, not a check: run it by hand in release on an idle host"]
    fn fingerprint_cost_on_large_images() {
        let images = std::env::var("RDEX_FINGERPRINT_COST_IMAGES")
            .unwrap_or_else(|_| "C:/Windows/System32/mshtml.dll".to_string());
        for path in images.split(';').filter(|p| !p.is_empty()) {
            let bytes = std::fs::read(path).expect("the image is readable");
            let image = PeImage::load(&bytes).expect("the image loads");
            let types = crate::rtti::recover_types(&image, None).ok();
            let started = std::time::Instant::now();
            let map = FunctionMap::of(&image, types.as_ref());
            let build = started.elapsed();
            let twin = FunctionMap::of(&image, types.as_ref());
            let rounds = 5;
            let started = std::time::Instant::now();
            for _ in 0..rounds {
                std::hint::black_box(fingerprint::fingerprint(std::hint::black_box(&map)));
            }
            let fingerprint = started.elapsed() / rounds;
            let started = std::time::Instant::now();
            let equal = std::hint::black_box(&map) == std::hint::black_box(&twin);
            let eq_apart = started.elapsed();
            let shared = std::sync::Arc::new(map.clone());
            let started = std::time::Instant::now();
            let same = shared == shared.clone();
            let eq_arc = started.elapsed();
            let mut other = twin.clone();
            other.functions[0].start ^= 1;
            let other = FunctionMap {
                fingerprint: FunctionMapFingerprint::UNSET,
                x86_discovery: None,
                ..other
            }
            .sealed();
            let started = std::time::Instant::now();
            let unequal = std::hint::black_box(&map) != std::hint::black_box(&other);
            let eq_differ = started.elapsed();
            println!(
                "{path}: {} bytes; {} functions, {} candidates, {} data symbols; build {build:?} (fingerprint included); fingerprint alone {fingerprint:?} = {:.2}% of the build; == on equal maps built apart {eq_apart:?} ({equal}), on one Arc {eq_arc:?} ({same}), on maps one start apart {eq_differ:?} ({unequal}); the map's own size grows by {} bytes",
                bytes.len(),
                map.functions.len(),
                map.candidates.len(),
                map.data.len(),
                100.0 * fingerprint.as_secs_f64() / build.as_secs_f64(),
                std::mem::size_of::<FunctionMapFingerprint>(),
            );
        }
    }
}

/// Data directory `index` of `image` as a range of data, `(rva, size)`.
///
/// A lenient load keeps three slots whose declared size runs past the image
/// — the import and delay-import directories (`PE0017`) and the export
/// directory (`PE0135`) — because the loader walks them by RVA and never
/// takes that size as their extent. Such a size is no range: taken as one,
/// it made everything from the directory to the end of the image data, and
/// the relocated-pointer rule rejected every code pointer there (R25 review,
/// item 4). For those slots the range is the one structure the RVA is known
/// to hold: the 40-byte `IMAGE_EXPORT_DIRECTORY`, the first 20-byte import
/// descriptor, the first 32-byte delay-load descriptor.
fn data_directory_extent(image: &PeImage, index: usize) -> Option<(u32, u32)> {
    let (rva, size) = image.data_directory(index)?;
    if u64::from(rva) + u64::from(size) <= image.size_of_image() {
        return Some((rva, size));
    }
    let header = match index {
        pe::IMAGE_DIRECTORY_ENTRY_EXPORT => crate::pe_exports::EXPORT_DIRECTORY_SIZE,
        pe::IMAGE_DIRECTORY_ENTRY_IMPORT => 20,
        pe::IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT => 32,
        _ => size,
    };
    Some((rva, header.min(size)))
}
