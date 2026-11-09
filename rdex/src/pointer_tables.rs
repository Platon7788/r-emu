//! Type recovery II — pointer tables with their shape (wave 6, Task 6b;
//! VectRE item 13).
//!
//! VectRE's discovery walks a run of pointers from an anchor and stops at the
//! first word that is not a pointer into the image — which, on a Rust
//! vtable, is the `size` word, so every method after the header is lost
//! (`vect-analysis/src/discovery.rs::pointer_table`). Item 13 asked for the
//! table as an object — its start, its slots and **what it is** — and said
//! "if this is not rdex, say so". It is rdex: the shapes are facts of the
//! bytes and of the code that uses them, and both are here.
//!
//! # Two sources, never mixed
//!
//! * **The data scan** reads every data section word by word and forms runs
//!   by the slot rule below. What it can say is a vtable (through
//!   [`crate::rtti::TypeInfo`], whose headers Task 6 recognises), a COM
//!   vtable (a run whose first slot reaches code that answers
//!   `QueryInterface`, below), a function-pointer slice, a VTT, or
//!   [`TableShape::Unknown`]. It **never** says [`TableShape::JumpTable`]:
//!   the controller's ruling on the design critique (items 34–39) is that a
//!   jump table is defined by the instruction that uses it, and a data scan
//!   cannot know its kind, its length or its bias.
//! * **The code decoder** ([`jump_tables_in`]) decodes a function with iced,
//!   finds each indirect jump, follows the dataflow back to the table's
//!   address, the entry encoding, the index register, its width and sign,
//!   the bias and the bound (and where the bound came from:
//!   [`BoundSource`]), and only then reads the table. A table is a
//!   [`TableShape::JumpTable`] only when every target is **an instruction
//!   boundary of the function's own decoded code** inside the function's
//!   extent ([`FunctionExtent`]): its primary `RUNTIME_FUNCTION` and every
//!   fragment chained to it with `UNW_FLAG_CHAININFO`, or — where `.pdata`
//!   vouches for nothing — the range the table was actually held to, with
//!   the evidence for each of its ends. A table stops at the next table
//!   another dispatch of the same function reads. Several dispatch sites
//!   reading one table share one [`PtrTable`] ([`JumpSite`]).
//!
//! # The slot rule (one place, documented, pinned)
//!
//! A data-scan table is a **maximal run of at least two pointer-sized words
//! each of which is a code address of this image**. A run ends at the first
//! word that is not (`TableEnd::NonPointer` names the word), at a word where
//! a recognised table begins (`TableEnd::NextTable` — a vtable's header, a
//! jump table, a VTT, a slot that reaches a `QueryInterface`), at a pointer
//! into another module (a dump, `TableEnd::Foreign`), at the section end, or
//! at [`crate::limits::MAX_POINTER_TABLE_SLOTS`]. A lone code pointer is a
//! field of a record, not a table: counted in the summary, not reported
//! (measured: `kernelbase.dll` has 53,857 of them in `.rdata`). The vtables
//! themselves are Task 6's runs, taken whole from [`crate::rtti::VTable`].
//!
//! A run that is not a vtable is classified by **what its slots point at**:
//!
//! * every slot a **function entry by evidence** — a
//!   `RUNTIME_FUNCTION.BeginAddress`, the target of a direct `call` in the
//!   decoded code, a Guard CF function-table entry, an export, the entry
//!   point, a TLS callback, a vtable slot, the start of a function the
//!   caller passed — is a [`TableShape::FnSlice`];
//! * anything else — a slot in the middle of a function, or code no evidence
//!   names an entry (an x64 leaf function has no `RUNTIME_FUNCTION`, and a
//!   leaf **can** hold a jump table: every `switch` of `switches.c` at `/O2`
//!   x64 is a leaf with one) — is [`TableShape::Unknown`] with the counts. A
//!   table of case labels no decoded dispatch claimed looks exactly like
//!   this, and saying `FnSlice` would be a wrong answer that looks right.
//!
//! # COM
//!
//! A COM vtable is not structurally attached to its IID (critique item 46);
//! the link is code. [`TableShape::ComVTable`] is reported for a data-scan
//! run whose first slot — followed through `this`-adjusting thunks (`sub
//! rcx, N; jmp`) — reaches a function that:
//!
//! 1. compares the requested IID (its second argument, `rdx`, or a copy)
//!    against IID constants outside the code, both 8-byte halves of each
//!    (`mov rax, [rdx]; sub rax, [rip+IID]; …; mov rax, [rdx+8]; sub rax,
//!    [rip+IID+8]`: the inlined `IsEqualGUID`); and
//! 2. answers `IUnknown` — COM's identity rule, that `QueryInterface` for
//!    `IID_IUnknown` succeeds on every interface of an object: one of the
//!    constants is IID_IUnknown, or the body has `InlineIsEqualUnknown`'s
//!    immediate, or a function it calls or jumps to (a base class's
//!    `QueryInterface`) meets (1) with IID_IUnknown among its constants.
//!
//! The body is read as reachable blocks, bounded by its `RUNTIME_FUNCTION`
//! end (when one begins there), the section end, 1,024 bytes and 400
//! instructions. Returns, `int3` padding and indirect jumps end a block;
//! an in-bound direct branch can reach another block after return/padding.
//! Blocks share the instruction budget: padding is never skipped blindly.
//! Rule (1) alone was not sound: a method that merely takes a REFIID compares one
//! too (`FindConnectionPoint`, `SetIID`, `GetClass`), and a run split at
//! one was five false claims on `ole32.dll` and `combase.dll`. Two more
//! rules place the vtable (fix round 2, reviews N-2 and N-3):
//!
//! 3. slots 1 and 2 are `AddRef` and `Release`, `ULONG (this)`: through
//!    their thunks, neither reads `rdx`, `r8` or `r9` before writing it
//!    (`xor r, r`, `sub r, r`, `or r, -1` and `and r, 0` write without
//!    reading — iced reports the first two so itself, the last two are the
//!    rule's own cases — ole32's `Release` is `or edx, -1; lock xadd` — and a
//!    `call` clobbers all three, so a read after one is not an argument),
//!    and slot 1 is no QI-shaped method — a run whose slot 1 takes
//!    arguments is no COM vtable (thirteen false claims on
//!    `twinapi.appcore.dll`, one on `combase.dll`, gone). A decoded local
//!    return must also define `rax` (its low 32 bits carry the `ULONG`) or
//!    call a helper that may supply the result. This rejects a missing
//!    result; it does not prove a callee's return type or refuse an unread
//!    tail forward;
//! 4. a run is split wherever a slot starts a COM vtable — MSVC lays one
//!    class's vtables back to back (1,198 of `combase.dll`'s 1,275
//!    vftables directly follow another's last slot); where a delegating
//!    IUnknown begins (three slots that forward to offsets 0, 8, 16 of
//!    another object's vtable — combase's seven one-slot-early claims each
//!    began on the previous vtable's `SerializableQueryInterface`, just
//!    before one); and where a later pair of slots reaches this vtable's
//!    own `AddRef` and `Release` through thunks: the next interface of the
//!    same object.
//!
//! **Where the slot list ends.** Without symbols a later vtable whose first
//! slots meet none of these runs on inside the list, so
//! [`SlotsBound::UpperBound`]: the vtable's methods are a prefix of
//! `slots` (measured 2026-09-22, fix round 3, by the host oracle's
//! printout: 43 of `combase.dll`'s 195 claims run past the next `??_7`, 26
//! of `ole32.dll`'s 102, 25 of `msctf.dll`'s 72, 105 of
//! `WindowsCodecs.dll`'s 381). Given the PDB ([`pointer_tables_with_symbols`])
//! every data-scan run also ends where a symbol begins another object
//! ([`SlotsBound::Symbols`]): the list ends at the next symbol the lookup
//! names, which is exact where the PDB names every vftable — a vftable it
//! names no symbol for (a template's) is not seen. On the ten DLLs no such
//! list runs past a `??_7` (which holds by construction, since every
//! `??_7` is a symbol), and the fix-round-2 re-review found none holding a
//! later slot the PDB names exactly `QueryInterface`.
//!
//! **Measured against the PDBs** (fix round 2, 2026-09-22;
//! `tests/pointer_tables_host_oracle.rs`, scanned with the PDB's symbols),
//! claims / PDB COM vftables claimed / PDB COM vftables (a `??_7` whose
//! slot 0 the PDB names exactly `QueryInterface`, or an `IUnkInner`
//! vftable whose three slots are the non-delegating IUnknown): `combase`
//! 195 / 178 / 889, `ole32` 102 / 102 / 294, `WindowsCodecs` 381 / 381 /
//! 382, `msctf` 72 / 72 / 216, `ExplorerFrame` 13 / 13 / 743,
//! `twinapi.appcore` 15 / 15 / 1,849, `user32` 1 / 1 / 1, and 0 on
//! `ntdll`, `kernelbase`, `ucrtbase`: **779 claims, every one at a
//! `QueryInterface`-first vftable** — a `??_7` symbol, a C-style object's
//! static vtable (slot 0 `Name_QueryInterface`), or a template's vftable
//! whose `??_7` the PDB does not carry (slots named exactly
//! `QueryInterface`, `AddRef`, `Release`) — and none running past the
//! next. Recall is 0.8–99.7% by codegen: WRL's `RuntimeClassImpl` and a
//! table-driven `QISearch` answer through a helper that compares nothing
//! inline, and are not recognised — a run of such a vtable is the
//! `FnSlice` or `Unknown` it looks like. x64 only; an x86
//! `QueryInterface` reads its IID from the stack, and no x86 rule has been
//! measured. The IIDs a `QueryInterface` compares are the **object's**, not
//! this vtable's: which of them this vtable serves is not in the code, and
//! is not claimed.
//!
//! # Ceilings
//!
//! [`crate::limits::MAX_POINTER_TABLES`] (1,000,000) and
//! [`crate::limits::MAX_POINTER_TABLE_SLOTS_PER_IMAGE`] (4,000,000 slots
//! across every table of the image), both charged **before** the table or
//! slot is allocated and refused whole above it;
//! [`crate::limits::MAX_POINTER_TABLE_SLOTS`] (65,536 per data-scan run,
//! `TableEnd::Ceiling`); [`crate::limits::MAX_JUMP_TABLE_ENTRIES`] (65,536 —
//! the bound and a byte index table's length);
//! [`crate::limits::MAX_FUNCTION_DECODE_BYTES`] (per function) and
//! [`crate::limits::MAX_DECODE_BYTES_PER_IMAGE`] (per image), or
//! [`crate::limits::MAX_DECODE_BYTES_PER_IMAGE_BYTE`] × `SizeOfImage` when that
//! is smaller (task R13: the work is held to the image's size, not only to
//! the absolute figure),
//! [`crate::limits::MAX_JUMP_TABLE_ENTRIES_READ_PER_IMAGE`] (every table
//! entry and index byte decoded, kept table or refused, per image), the chained
//! unwind depth through [`crate::pe_exception::chain_parent`]'s own bound.
//! Every dataflow question a dispatch site asks is answered from an index
//! built once per decoded function, so the work per site is bounded by
//! `SLICE_WINDOW` and a binary search, not by the function's length. A
//! table several sites of one function read is checked against that
//! function incrementally — a site whose bound reaches past what was
//! checked checks only the entries past it — so each entry is decoded at
//! most twice per `(table, kind, extent)`, once to check it and once to
//! hold it, and the summary (`PE0064`) states how many were, counted at
//! each decode. How many functions read one table is the file's choice,
//! so the image's total is charged against its own ceiling.
//! Each is named in the diagnostic that reaches it (`PE0060`..`PE0068`).
//!
//! # Overlapping `.pdata` entries
//!
//! The PE format has `RUNTIME_FUNCTION`s disjoint; the reader verifies only
//! that `BeginAddress` ascends. An entry that begins inside an earlier one is
//! named (`PE0068`, saying which case applies) and its bytes are decoded
//! once: a **nested** entry (it ends inside the earlier one too) in the unit
//! its "nested in, fragment of" path resolves to — the function that
//! contains it, whose code past the nested end stays its own, or, where
//! that path closes on itself, one member of the cycle — with the chains on
//! the path folded into that unit; on a **partial** overlap the earlier
//! entry is decoded only up to the later begin — the address from there on
//! is the later entry's by `RtlLookupFunctionEntry`'s rule, and by
//! [`crate::function_map::FunctionMap::function_containing`]'s. That clipped
//! range is the extent a jump table of the earlier function carries
//! ([`FunctionExtent::Pdata`]), while `function_map` keeps the table's extent
//! for that function: the two differ there, and a point lookup agrees. A
//! unit whose ranges overlap is decoded as their union, so a byte is decoded
//! once per distinct unit whose ranges cover it; several units cover it only
//! through a nested entry that is a **fragment** whose chain resolves to a
//! unit other than its container's (its primary lies outside that entry, or
//! is nested in another), whose chain's unit decodes those bytes again, once
//! per such distinct unit — folding it would move its primary's own extent —
//! and the image budget above is what holds those repeats, as it holds a
//! range a caller passes that is no entry (task R13, VectRE R13: 1,064 sorted
//! entries each to the end of a 0x30000-byte `.text` made a 245 KB file
//! decode 143 MB).

use std::borrow::Cow;
use std::fmt;

use anyhow::Result;
use remu64::memory::MemoryTrait;

use crate::cancel::{CancelProbe, Checkpoint};
use crate::diagnostics::Diagnostics;
use crate::parsed_image::ParsedImage;
use crate::pe_exception::PeRuntimeFunction;
use crate::pe_image::PeImage;
use crate::rtti::{ClassId, PeRttiError, SymbolLookup, TypeInfo, VTableId};

mod com;
mod extent;
mod jump;
mod scan;

pub use com::{KNOWN_INTERFACES, KnownInterface, known_interface};
pub use extent::ExtentRanges;

// ===========================================================================
// The shapes
// ===========================================================================

/// What a table is.
///
/// `#[non_exhaustive]`: a Delphi VMT or a Go itab is not a breaking change.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum TableShape {
    /// An MSVC vftable: the `RTTICompleteObjectLocator` word before
    /// [`PtrTable::va`] names it. `col_va` is a fact of the bytes; `class`
    /// and `vtable` are facts of the [`TypeInfo`] the caller passed (critique
    /// item 49) — `None` when the caller passed none (the headers were then
    /// recognised by a private recovery whose ids would index nothing the
    /// caller holds).
    MsvcVTable {
        /// The locator the word before the address point names.
        col_va: u64,
        /// The class, as an id into the caller's `TypeInfo`.
        class: Option<ClassId>,
        /// The vtable, as an id into the caller's `TypeInfo`.
        vtable: Option<VTableId>,
    },
    /// An Itanium vtable: `offset_to_top` and the `typeinfo*` before the
    /// address point.
    ItaniumVTable {
        /// The `typeinfo*` word.
        typeinfo_va: u64,
        /// The class, as an id into the caller's `TypeInfo`.
        class: Option<ClassId>,
        /// The vtable, as an id into the caller's `TypeInfo`.
        vtable: Option<VTableId>,
    },
    /// A Rust trait-object vtable, `[drop_in_place | null, size, align,
    /// methods…]`. [`PtrTable::va`] is the header's first word — what a fat
    /// pointer's second word holds — and [`PtrTable::slots`] are the words
    /// after the header.
    RustVTable {
        /// `size_of::<T>()`.
        size: u64,
        /// `align_of::<T>()`.
        align: u64,
        /// The method slots: every slot but the trait-upcasting ones. A
        /// `where Self: Sized` method has no slot (rustc 1.98.1, measured).
        /// Exact only up to the next recognised header: a vtable followed
        /// directly by a function-pointer array is one run to the bytes
        /// (the blind fixture's `vtable_then_fn_slice`).
        methods: u32,
        /// `core::ptr::drop_in_place::<T>`, `None` for a type without drop
        /// glue (the slot is null).
        drop_in_place: Option<u64>,
        /// Trait-upcasting slots (`Sub: A + B` lays a pointer to `<T as
        /// B>`'s own vtable after the supertraits' methods): pointers to
        /// another Rust vtable, counted apart from `methods`.
        trait_vptrs: u32,
    },
    /// A COM vtable: slot 0 reaches code that answers `QueryInterface` by
    /// comparing the requested IID against IID constants (see the module
    /// doc for the rule and its measured precision and recall).
    ComVTable {
        /// The function slot 0 reaches after the `this`-adjusting thunks —
        /// the object's `QueryInterface`.
        query_interface: u64,
        /// The adjustment the thunks make to `this` (`sub rcx, 0x20` → `0x20`):
        /// where this vtable's pointer sits in the object.
        subobject_offset: i64,
        /// Whether [`PtrTable::slots`] is this vtable's own length or may run
        /// on into a later one (fix round 2, review N-3).
        slots_bound: SlotsBound,
        /// The IIDs that `QueryInterface` compares, in code order — the
        /// **object's** interfaces. Which one this vtable serves is not in
        /// the code and is not claimed.
        iids: Vec<ComIid>,
    },
    /// A `switch` jump table, decoded from the code that dispatches through
    /// it. [`PtrTable::slots`] are the targets as absolute VAs, in table
    /// order (for [`JumpTableKind::ByteIndexed`], the jump table's entries,
    /// not the index bytes); the positions in `holes` hold `0` and are not
    /// targets.
    JumpTable {
        /// How the entries encode their targets.
        kind: JumpTableKind,
        /// Every dispatch site that reads this table, in address order.
        sites: Vec<JumpSite>,
        /// Positions whose entry is null — MSVC's mark for a case the code
        /// before the dispatch already excluded (measured on `msxml6.dll`).
        /// `slots` holds `0` there; it is not an address.
        holes: Vec<u32>,
    },
    /// A run of function pointers no header claims, every slot a function
    /// entry by evidence (the module doc): a `&[fn()]`, a C initialiser
    /// array, a callback table. `origin` names the one kind the image
    /// itself names — the TLS callback array, a pointer inside the
    /// load-config structure — and is `None` otherwise.
    FnSlice {
        /// The number of slots.
        len: usize,
        /// `"tls-callbacks"` or `"load-config"`, when the run lies in the
        /// object the image's directory names.
        origin: Option<Cow<'static, str>>,
    },
    /// An Itanium VTT (`_ZTT`): the address points a class's constructors
    /// install, as Task 6 read it — a run of *data* pointers.
    Vtt {
        /// The class, as an id into the caller's `TypeInfo`.
        class: Option<ClassId>,
    },
    /// A run of code pointers the scan cannot call a table of functions:
    /// some slot points into the middle of a function, or at code no
    /// evidence names a function entry.
    Unknown {
        /// The slots.
        code_slots: u32,
        /// How many of them are function entries by evidence.
        entry_slots: u32,
    },
}

/// How far a data-scan run's slot list is known to belong to one vtable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum SlotsBound {
    /// The scan was given the image's symbols
    /// ([`pointer_tables_with_symbols`]) and every run ends where a symbol
    /// begins another object: the list ends at the next symbol the lookup
    /// names. That is exact where the symbols name every vtable; a vtable
    /// they do not name (a template's, which a PDB may carry no `??_7`
    /// for) can still lie inside the list unseen.
    Symbols,
    /// No symbols: the list ends at the next recognised table, the next
    /// `QueryInterface`-shaped slot, the next interface of the same object
    /// (a later `AddRef`/`Release` pair reaching this vtable's own through
    /// thunks), or the first word that is not code — but a later vtable
    /// whose first slots match none of these (another class's, with a
    /// `QueryInterface` this rule does not recognise) runs on inside it.
    /// **An upper bound**: the vtable's methods are a prefix of the list.
    UpperBound,
}

/// One IID a `QueryInterface` compares.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct ComIid {
    /// Where the constant lies.
    pub va: u64,
    /// Its sixteen bytes, `GUID` byte order.
    pub iid: [u8; 16],
    /// The interface [`KNOWN_INTERFACES`] names for it, when it does.
    pub interface: Option<Cow<'static, str>>,
}

/// How a jump table's entries encode their targets.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum JumpTableKind {
    /// x64 MSVC: `u32` RVAs added to the image base (`lea rdx,
    /// [__ImageBase]; mov eax, [rdx+rcx*4+table]; add rax, rdx; jmp rax`).
    RvaFromImageBase,
    /// LLVM (clang, rustc) and GCC on Windows x64: `i32` displacements from
    /// the table's own address (`lea rax, [rip+table]; movsxd rcx,
    /// [rax+rcx*4]; add rcx, rax; jmp rcx`). The controller's ruling (5)
    /// added the kind.
    RelativeToTable,
    /// x86: absolute `u32` VAs (`jmp dword ptr [table+ecx*4]`).
    Absolute32,
    /// Absolute `u64` VAs (`jmp qword ptr [rax+rcx*8]`).
    Absolute64,
    /// A two-level table: the index selects a byte of the index table at
    /// `index_table_va`, and that byte selects the jump-table entry, whose
    /// own encoding is `entries`.
    ByteIndexed {
        /// The index table.
        index_table_va: u64,
        /// Its length in bytes (the bound plus one).
        index_len: u32,
        /// The jump table's own encoding.
        entries: JumpEntryKind,
    },
}

/// A jump table's entry encoding, under a byte index table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum JumpEntryKind {
    /// See [`JumpTableKind::RvaFromImageBase`].
    RvaFromImageBase,
    /// See [`JumpTableKind::RelativeToTable`].
    RelativeToTable,
    /// See [`JumpTableKind::Absolute32`].
    Absolute32,
    /// See [`JumpTableKind::Absolute64`].
    Absolute64,
}

/// One dispatch site that reads a jump table.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct JumpSite {
    /// What the site says about the index.
    pub index: IndexRule,
    /// The indirect jump the targets are reached through, when it is not at
    /// `index.dispatch_site`: a retpoline build jumps to a stub
    /// (`__guard_retpoline_switchtable_jump_rax`) whose one instruction is
    /// `jmp rax`, and this is that instruction.
    pub through_stub: Option<u64>,
    /// `true` when the register an RVA table is read through was not seen
    /// being set to the image base, and the table was read on the
    /// hypothesis of MSVC's x64 idiom (`mov e32, [b+i*4+rva]; add r, b` —
    /// the same `b` in both) — kept only because every target then is an
    /// instruction boundary of the function. `false`: every address in the
    /// chain was read from the code.
    pub base_inferred: bool,
    /// The extent every target of this site was held to.
    pub function: FunctionExtent,
}

/// The extent a jump table's targets were held to, with its provenance.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum FunctionExtent {
    /// `.pdata` vouches: the primary `RUNTIME_FUNCTION` first, then every
    /// fragment chained to it with `UNW_FLAG_CHAININFO`, as `(begin, end)`
    /// VAs.
    Pdata {
        /// The shared, immutable ranges in primary-first order. Construct
        /// from a vector with `.into()`; clones share the membership index.
        ranges: ExtentRanges,
    },
    /// `.pdata` vouches for nothing here (x86, which has none; an x64 leaf
    /// function, which has no `RUNTIME_FUNCTION`; a caller's range): the
    /// range the targets were actually held to, and the evidence for each
    /// end. The range never crosses the dispatch's code section, and ends at
    /// the table when the table follows the dispatch in that section (MSVC
    /// x86 lays the table right after the function).
    Derived {
        /// `(begin, end)` VAs.
        range: (u64, u64),
        /// What set `range.0`.
        begin: ExtentEvidence,
        /// What set `range.1`.
        end: ExtentEvidence,
    },
}

impl FunctionExtent {
    /// Whether `va` lies inside the extent, in logarithmic time in the
    /// number of disjoint `.pdata` intervals (constant for a derived range).
    pub fn contains(&self, va: u64) -> bool {
        match self {
            FunctionExtent::Pdata { ranges } => ranges.contains_va(va),
            FunctionExtent::Derived { range, .. } => va >= range.0 && va < range.1,
        }
    }
}

/// The evidence for one end of a [`FunctionExtent::Derived`] range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum ExtentEvidence {
    /// The range the caller passed.
    Caller,
    /// The end of a `RUNTIME_FUNCTION` (the code after it is not its).
    PdataEnd,
    /// The start of a `RUNTIME_FUNCTION`.
    PdataBegin,
    /// The target of a direct `call` in the decoded code: a function start
    /// the code itself states.
    CallTarget,
    /// An entry of the load config's Guard CF function table.
    GuardCf,
    /// An export.
    Export,
    /// The image's entry point.
    EntryPoint,
    /// A TLS callback.
    TlsCallback,
    /// A slot of a recognised vtable.
    VtableSlot,
    /// Inter-function padding in the decoded code: a `ret`, a direct `jmp`
    /// or a `jmp [rip+X]` tail call, then two or more `int3`, then a
    /// 16-byte-aligned instruction — the function ends at the first `int3`,
    /// the next begins after the run. Not after a dispatch through a
    /// register or an indexed slot (`jmp rax`): MSVC pads that too, and the
    /// case blocks after it are the same function's (fix round 2, review
    /// N-1).
    Padding,
    /// The dispatch's code section begins or ends here.
    Section,
    /// The table itself, lying after the dispatch in the same section.
    Table,
}

/// Where a jump table's bound came from — whether its length is exact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum BoundSource {
    /// `cmp reg, imm` then `ja`/`jae` guarding the default: exact.
    Compare,
    /// `cmp reg, imm` then `jbe`/`jb` branching to the table's block: exact.
    CompareToBlock,
    /// `cmp [slot], imm` on the stack slot the index is loaded from
    /// (unoptimised code): exact.
    StackSlot,
    /// `cmp`/`sub reg, imm; ja` on the register the index was spilled from
    /// before it is reloaded (rustc's debug code): exact.
    SpilledRegister,
    /// `and reg, imm`: an **upper bound** on the index value, not the
    /// table's length — a compiler trims a table to the cases it can reach
    /// (measured: GCC's 9-entry tables under `and eax, 0Fh` in
    /// `libstdc++-6.dll`). Such a table stops at the next table of the same
    /// function and at its first entry that is not a target.
    Mask,
}

impl BoundSource {
    /// Whether the bound is the table's exact last position.
    pub fn is_exact(self) -> bool {
        !matches!(self, BoundSource::Mask)
    }
}

/// What a dispatch site says about the index (critique item 35).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct IndexRule {
    /// The register the index arrives in, lower-case (`ecx`, `r8d`, `cl`):
    /// the compared register followed back through register copies and
    /// extensions to where the slice stops.
    pub index_register: String,
    /// Bytes of [`index_register`](Self::index_register).
    pub index_width: u8,
    /// Whether the index is signed: it was sign-extended on the way to the
    /// table (`movsx`, `movsxd`, `cdqe`), or the case value of entry 0 is
    /// negative.
    pub signed: bool,
    /// The case value of table entry 0: `sub ecx, K` → `K`, `add ecx, K` →
    /// `-K`, `lea eax, [rcx-K]` → `K`; `0` when nothing biases the index.
    pub bias: i64,
    /// The last valid index position: the `cmp` immediate before `ja`
    /// (entries `0..=bound`), one less before `jae`; a mask's value.
    pub bound: u32,
    /// Where [`bound`](Self::bound) came from.
    pub bound_source: BoundSource,
    /// The instruction the switch dispatches at: the indirect `jmp`, or the
    /// direct `jmp` to a retpoline stub.
    pub dispatch_site: u64,
    /// Bytes per jump-table entry.
    pub entry_width: u8,
    /// Bytes per index-table entry, for a two-level table.
    pub index_entry_width: Option<u8>,
}

/// Why a table ended — never silent.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum TableEnd {
    /// The next word begins another recognised table (a vtable's header, a
    /// jump table, a VTT, a `QueryInterface` slot; for a jump table under a
    /// mask, the next table of the same function).
    NextTable {
        /// Where.
        at: u64,
    },
    /// A symbol the caller's PDB names begins another object here
    /// ([`pointer_tables_with_symbols`]).
    Symbol {
        /// Where the symbol is.
        at: u64,
    },
    /// A word that is not a code address of this image.
    NonPointer {
        /// Where.
        at: u64,
        /// The word.
        value: u64,
    },
    /// A jump table under a mask: the entry at `at` names `value`, which is
    /// not an instruction boundary of the function — the table ends before
    /// it.
    NotATarget {
        /// Where.
        at: u64,
        /// The target the entry decodes to.
        value: u64,
    },
    /// A pointer into another module the memory holds (a dump).
    Foreign {
        /// Where.
        at: u64,
        /// The word.
        value: u64,
    },
    /// The section ended.
    SectionEnd,
    /// [`crate::limits::MAX_POINTER_TABLE_SLOTS`] (or, for a vtable, the
    /// type-recovery pass's own per-table cap) reached.
    Ceiling {
        /// The cap.
        slots: usize,
    },
    /// The type-recovery pass's whole-image slot budget ran out inside this
    /// vtable ([`crate::rtti::VTableEnd::ImageBudget`]).
    ImageBudget {
        /// The cap.
        slots: usize,
    },
    /// A jump table: its length is the dispatch sites' exact bound.
    Bound {
        /// Entries read.
        entries: u32,
    },
    /// A word the module's source does not hold — a page a dump did not
    /// capture, on the memory door or on the file door over an image read
    /// back out of it (task ARCH-AUDIT-3d): the table is a prefix and what
    /// follows is not known. Before, the word read as zero and the run ended
    /// [`NonPointer`](Self::NonPointer) with a value nobody read. The range
    /// is named in a `PE0090` `Degraded` entry.
    NotRead {
        /// Where: the word's first byte.
        at: u64,
    },
}

/// One table.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct PtrTable {
    /// Where the table starts: a vtable's address point (a Rust vtable's
    /// header), a jump table's first entry, a run's first word.
    pub va: u64,
    /// The first word of the object the table belongs to: an MSVC
    /// vftable's locator word, an Itanium vtable's first vcall/vbase offset
    /// (or `offset_to_top`), a Rust vtable's header; `va` for everything
    /// else.
    pub header_va: u64,
    /// The slots as absolute VAs, after decoding the kind.
    pub slots: Vec<u64>,
    /// What the table is.
    pub shape: TableShape,
    /// Why it ended.
    pub ended_by: TableEnd,
    /// The section it lies in (critique item 42: a C-style COM vtable can be
    /// in `.data`, an x86 jump table in `.text`).
    pub section: String,
    /// Whether that section is writable.
    pub writable: bool,
}

// ===========================================================================
// Errors
// ===========================================================================

/// How a pointer-table scan runs — the options of
/// [`pointer_tables_from_parsed_with`] and [`pointer_tables_from_memory_with`]
/// (task R8). Owned (`'static + Send + Sync + Clone`), built with
/// [`new`](Self::new) and the builder methods; the default asks no probe,
/// and the `_with` doors then return exactly what the doors without options
/// return.
#[non_exhaustive]
#[derive(Clone, Default)]
pub struct PointerTableOptions {
    cancel: Option<crate::cancel::HeldProbe>,
}

impl PointerTableOptions {
    /// No probe: the scan runs to the end.
    pub fn new() -> Self {
        Self::default()
    }

    /// Ask `probe` between pieces of the scan, and refuse with
    /// [`PointerTablesError::Cancelled`] once it answers `true` — see
    /// [`crate::cancel`] for the contract.
    pub fn with_cancel(mut self, probe: CancelProbe) -> Self {
        self.cancel = Some(crate::cancel::HeldProbe(probe));
        self
    }

    /// The probe, if one was given.
    pub fn cancel(&self) -> Option<&CancelProbe> {
        self.cancel.as_ref().map(crate::cancel::HeldProbe::get)
    }

    fn checkpoint(&self) -> Checkpoint<'_> {
        Checkpoint::new(self.cancel.as_ref().map(crate::cancel::HeldProbe::get))
    }
}

impl fmt::Debug for PointerTableOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PointerTableOptions")
            .field(
                "cancel",
                &crate::cancel::probe_label(
                    self.cancel.as_ref().map(crate::cancel::HeldProbe::get),
                ),
            )
            .finish()
    }
}

/// Why [`pointer_tables`] or [`jump_tables_in`] refused an image whole.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PointerTablesError {
    /// Not an x86 or x64 image.
    UnsupportedMachine {
        /// `IMAGE_FILE_HEADER.Machine`.
        machine: u16,
    },
    /// The headers of a mapped module could not be read.
    Headers {
        /// Why.
        reason: String,
    },
    /// More tables than [`crate::limits::MAX_POINTER_TABLES`].
    TooManyTables {
        /// The count the refusal was made at.
        count: usize,
        /// The cap.
        cap: usize,
    },
    /// More slots across every table than
    /// [`crate::limits::MAX_POINTER_TABLE_SLOTS_PER_IMAGE`] — refused before
    /// they were allocated.
    TooManySlots {
        /// The count the refusal was made at.
        count: usize,
        /// The cap.
        cap: usize,
    },
    /// The type-recovery pass the scan needs for its vtable headers refused
    /// the image.
    TypeRecovery(PeRttiError),
    /// The `TypeInfo` the caller passed was recovered from another image
    /// (another base or width): its ids and addresses would label this
    /// image's tables with another image's classes.
    TypesForAnotherImage {
        /// This image's base.
        image_base: u64,
        /// `TypeInfo::image_base`.
        types_base: u64,
    },
    /// [`jump_tables_in`] was handed a function that begins inside an entry
    /// of the image's exception directory but is not that entry.
    FunctionNotInImage {
        /// The function's `BeginAddress`.
        begin: u32,
        /// Its `EndAddress`.
        end: u32,
    },
    /// The caller's probe answered `true` ([`PointerTableOptions::with_cancel`],
    /// task R8) — in the scan or in the type-recovery pass it runs: no table
    /// is returned.
    Cancelled,
}

impl fmt::Display for PointerTablesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PointerTablesError::UnsupportedMachine { machine } => write!(
                f,
                "pointer tables: machine {machine:#x} is neither x86 (0x14c) nor x64 (0x8664)"
            ),
            PointerTablesError::Headers { reason } => {
                write!(f, "pointer tables: the module's headers: {reason}")
            }
            PointerTablesError::TooManyTables { count, cap } => write!(
                f,
                "pointer tables: {count} tables reach MAX_POINTER_TABLES ({cap}); the image is refused whole rather than reported in part"
            ),
            PointerTablesError::TooManySlots { count, cap } => write!(
                f,
                "pointer tables: {count} slots across the image's tables reach MAX_POINTER_TABLE_SLOTS_PER_IMAGE ({cap}); refused before they were allocated, and the image is refused whole rather than reported in part"
            ),
            PointerTablesError::TypeRecovery(error) => {
                write!(f, "pointer tables: the type-recovery pass: {error}")
            }
            PointerTablesError::TypesForAnotherImage {
                image_base,
                types_base,
            } => write!(
                f,
                "pointer tables: the TypeInfo passed was recovered from the image at {types_base:#x} (or at another width), not from this one at {image_base:#x}"
            ),
            PointerTablesError::FunctionNotInImage { begin, end } => write!(
                f,
                "jump tables: the range (begin {begin:#x}, end {end:#x}) begins inside an entry of the image's exception directory but is not that entry"
            ),
            PointerTablesError::Cancelled => f.write_str("the pointer-table scan was cancelled"),
        }
    }
}

impl std::error::Error for PointerTablesError {
    /// A cancel's cause is [`Cancelled`](crate::cancel::Cancelled), which is what
    /// [`is_cancelled`](crate::cancel::is_cancelled) looks for: `cancel` sits below
    /// this module and names no error of its.
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        matches!(self, PointerTablesError::Cancelled).then_some(&crate::cancel::Cancelled)
    }
}

impl From<PeRttiError> for PointerTablesError {
    /// A type-recovery refusal is the scan's `TypeRecovery` refusal — except
    /// a cancel, which is the scan's own `Cancelled`: one probe, one answer.
    fn from(error: PeRttiError) -> Self {
        match error {
            PeRttiError::Cancelled => PointerTablesError::Cancelled,
            error => PointerTablesError::TypeRecovery(error),
        }
    }
}

impl From<crate::cancel::Cancelled> for PointerTablesError {
    fn from(_: crate::cancel::Cancelled) -> Self {
        PointerTablesError::Cancelled
    }
}
// ===========================================================================
// Doors
// ===========================================================================

/// Every pointer table of `image`: the vtables `types` recovered (or, with
/// `types` `None`, a private type-recovery pass found — ids then `None`),
/// the jump tables of every function in `functions` decoded from its code,
/// and the data scan's runs by the slot rule. Sorted by VA.
///
/// `functions`: an empty slice means, on x64, every primary of the image's
/// own `.pdata` with its chained fragments **and** the code between the
/// entries, whose leaf functions have no `RUNTIME_FUNCTION` (each dispatch
/// there is held to the range between the nearest function starts the code,
/// `.pdata`, the Guard CF table, the exports and the TLS directory state),
/// and on x86 nothing — x86 has no `.pdata`, and the caller's function
/// ranges (from symbols, exports, a function map) are the only way its
/// decoder learns where a function is. A non-empty slice is decoded
/// instead: an entry `.pdata` holds as that function with its chain,
/// anything else as the caller's range. Ceilings: at most
/// [`crate::limits::MAX_POINTER_TABLES`] tables and
/// [`crate::limits::MAX_POINTER_TABLE_SLOTS_PER_IMAGE`] slots, each charged
/// before it is allocated and refused whole above it.
pub fn pointer_tables(
    image: &PeImage,
    types: Option<&TypeInfo>,
    functions: &[PeRuntimeFunction],
) -> Result<Vec<PtrTable>> {
    Ok(pointer_tables_with_diagnostics(image, types, functions)?.0)
}

/// [`pointer_tables`] with the typed error and the diagnostics: every
/// decoded table refused by the one-function invariant (`PE0060`), every
/// indirect jump not decoded (`PE0061`), every ceiling (`PE0062`,
/// `PE0063`), the scan summary (`PE0064`), an exception directory absent or
/// refused (`PE0065`), a chain refused (`PE0066`), a table running past its
/// section (`PE0067`), an entry of `.pdata` beginning inside another (`PE0068`).
pub fn pointer_tables_with_diagnostics(
    image: &PeImage,
    types: Option<&TypeInfo>,
    functions: &[PeRuntimeFunction],
) -> std::result::Result<(Vec<PtrTable>, Diagnostics), PointerTablesError> {
    pointer_tables_from_parsed(&ParsedImage::new(image), types, functions)
}

/// [`pointer_tables_with_diagnostics`] given the image's symbols (a PDB,
/// through [`crate::rtti::SymbolLookup`]): every data-scan run ends where
/// a symbol begins another object, so a [`TableShape::ComVTable`]'s slots
/// are its own ([`SlotsBound::Symbols`]) rather than an upper bound, and
/// the private type-recovery pass names what it finds.
pub fn pointer_tables_with_symbols(
    image: &PeImage,
    types: Option<&TypeInfo>,
    functions: &[PeRuntimeFunction],
    symbols: &dyn SymbolLookup,
) -> std::result::Result<(Vec<PtrTable>, Diagnostics), PointerTablesError> {
    pointer_tables_from_parsed_with_symbols(&ParsedImage::new(image), types, functions, symbols)
}

/// [`pointer_tables_with_diagnostics`] over a [`ParsedImage`]: the
/// exception, export and import directories are the context's — read once
/// for every reader that shares the context, or handed in by the caller —
/// rather than read again here (VectRE request R1). The same tables,
/// diagnostics and errors as [`pointer_tables_with_diagnostics`] on the
/// context's image: a refused exception directory is still `PE0065` with the
/// same sentence, and refused exports or imports still leave the pass
/// without them, as before. The Guard CF table, the TLS directory and the
/// load config are still read here, once per call.
pub fn pointer_tables_from_parsed(
    parsed: &ParsedImage<'_>,
    types: Option<&TypeInfo>,
    functions: &[PeRuntimeFunction],
) -> std::result::Result<(Vec<PtrTable>, Diagnostics), PointerTablesError> {
    scan::from_parsed(
        parsed,
        types,
        functions,
        None,
        &jump::DecodeBudget::new(),
        &jump::TableBudget::new(),
        &Checkpoint::never(),
    )
}

/// [`pointer_tables_from_parsed`] (or, given `symbols`,
/// [`pointer_tables_from_parsed_with_symbols`]) under `options` (task R8):
/// the same tables and diagnostics, or [`PointerTablesError::Cancelled`] once
/// the options' probe answers `true` — in the scan or in the private type
/// recovery it runs when `types` is `None` — never a list read in part.
/// [`pointer_tables_with_diagnostics`] over an image is this over
/// `ParsedImage::new(image)`.
pub fn pointer_tables_from_parsed_with(
    parsed: &ParsedImage<'_>,
    types: Option<&TypeInfo>,
    functions: &[PeRuntimeFunction],
    symbols: Option<&dyn SymbolLookup>,
    options: &PointerTableOptions,
) -> std::result::Result<(Vec<PtrTable>, Diagnostics), PointerTablesError> {
    let checkpoint = options.checkpoint();
    let found = scan::from_parsed(
        parsed,
        types,
        functions,
        symbols,
        &jump::DecodeBudget::new(),
        &jump::TableBudget::new(),
        &checkpoint,
    );
    checkpoint.settle(found)
}

/// [`pointer_tables_with_symbols`] over a [`ParsedImage`] — see
/// [`pointer_tables_from_parsed`].
pub fn pointer_tables_from_parsed_with_symbols(
    parsed: &ParsedImage<'_>,
    types: Option<&TypeInfo>,
    functions: &[PeRuntimeFunction],
    symbols: &dyn SymbolLookup,
) -> std::result::Result<(Vec<PtrTable>, Diagnostics), PointerTablesError> {
    scan::from_parsed(
        parsed,
        types,
        functions,
        Some(symbols),
        &jump::DecodeBudget::new(),
        &jump::TableBudget::new(),
        &Checkpoint::never(),
    )
}

/// [`pointer_tables_with_diagnostics`] with the per-image decode budget
/// ([`crate::limits::MAX_DECODE_BYTES_PER_IMAGE`]) replaced by
/// `decode_bytes` and the slot ceiling
/// ([`crate::limits::MAX_POINTER_TABLE_SLOTS_PER_IMAGE`]) by `slots`: the
/// tests' door to the two refusals (`PE0063`,
/// [`PointerTablesError::TooManySlots`]), which at the real numbers take
/// 256 MiB of decoding and 32 MiB of pointers to reach. `decode_bytes` is
/// still held to [`crate::limits::MAX_DECODE_BYTES_PER_IMAGE_BYTE`] ×
/// `SizeOfImage` when that is smaller, as on every door. Not part of the
/// supported surface.
#[doc(hidden)]
pub fn pointer_tables_with_budgets(
    image: &PeImage,
    functions: &[PeRuntimeFunction],
    decode_bytes: u64,
    slots: usize,
) -> std::result::Result<(Vec<PtrTable>, Diagnostics), PointerTablesError> {
    scan::from_parsed(
        &ParsedImage::new(image),
        None,
        functions,
        None,
        &jump::DecodeBudget::with_limit(decode_bytes),
        &jump::TableBudget::with_slot_cap(slots),
        &Checkpoint::never(),
    )
}

/// [`pointer_tables`] over a module mapped in guest memory at `base` (a
/// dump): the same scan through the same module view the type-recovery
/// pass reads, with a pointer into another module the memory holds ending a
/// run as [`TableEnd::Foreign`].
pub fn pointer_tables_from_memory(
    memory: &dyn MemoryTrait,
    base: u64,
    types: Option<&TypeInfo>,
    functions: &[PeRuntimeFunction],
) -> Result<Vec<PtrTable>> {
    Ok(pointer_tables_from_memory_with_diagnostics(memory, base, types, functions)?.0)
}

/// [`pointer_tables_from_memory`] with the typed error and the diagnostics.
pub fn pointer_tables_from_memory_with_diagnostics(
    memory: &dyn MemoryTrait,
    base: u64,
    types: Option<&TypeInfo>,
    functions: &[PeRuntimeFunction],
) -> std::result::Result<(Vec<PtrTable>, Diagnostics), PointerTablesError> {
    scan::from_memory(
        memory,
        base,
        types,
        functions,
        None,
        &jump::DecodeBudget::new(),
        &jump::TableBudget::new(),
        &Checkpoint::never(),
    )
}

/// [`pointer_tables_from_memory_with_diagnostics`] (or, given `symbols`,
/// [`pointer_tables_from_memory_with_symbols`]) under `options` (task R8):
/// the same tables and diagnostics, or [`PointerTablesError::Cancelled`] once
/// the options' probe answers `true` — while the module's pages are read, in
/// the scan, or in the private type recovery — never a list read in part.
pub fn pointer_tables_from_memory_with(
    memory: &dyn MemoryTrait,
    base: u64,
    types: Option<&TypeInfo>,
    functions: &[PeRuntimeFunction],
    symbols: Option<&dyn SymbolLookup>,
    options: &PointerTableOptions,
) -> std::result::Result<(Vec<PtrTable>, Diagnostics), PointerTablesError> {
    let checkpoint = options.checkpoint();
    let found = scan::from_memory(
        memory,
        base,
        types,
        functions,
        symbols,
        &jump::DecodeBudget::new(),
        &jump::TableBudget::new(),
        &checkpoint,
    );
    checkpoint.settle(found)
}

/// [`pointer_tables_from_memory_with_diagnostics`] given the module's
/// symbols — see [`pointer_tables_with_symbols`].
pub fn pointer_tables_from_memory_with_symbols(
    memory: &dyn MemoryTrait,
    base: u64,
    types: Option<&TypeInfo>,
    functions: &[PeRuntimeFunction],
    symbols: &dyn SymbolLookup,
) -> std::result::Result<(Vec<PtrTable>, Diagnostics), PointerTablesError> {
    scan::from_memory(
        memory,
        base,
        types,
        functions,
        Some(symbols),
        &jump::DecodeBudget::new(),
        &jump::TableBudget::new(),
        &Checkpoint::never(),
    )
}

/// The jump tables whose every target lies in `function` — what a
/// decompiler asks per function.
///
/// When `function` begins inside an entry of the image's exception
/// directory it must be that entry (else
/// [`PointerTablesError::FunctionNotInImage`]); a fragment is resolved to
/// its primary through `UNW_FLAG_CHAININFO`, and the primary and every
/// fragment chained to it are decoded as one function
/// ([`FunctionExtent::Pdata`] lists their ranges). Otherwise — x86, which
/// has no `.pdata`, or an x64 leaf function the caller found — `function`
/// is the caller's range and each site's extent is
/// [`FunctionExtent::Derived`] with the caller as its evidence.
pub fn jump_tables_in(image: &PeImage, function: &PeRuntimeFunction) -> Result<Vec<PtrTable>> {
    Ok(jump_tables_in_with_diagnostics(image, function)?.0)
}

/// [`jump_tables_in`] with the typed error and the diagnostics.
pub fn jump_tables_in_with_diagnostics(
    image: &PeImage,
    function: &PeRuntimeFunction,
) -> std::result::Result<(Vec<PtrTable>, Diagnostics), PointerTablesError> {
    scan::jump_tables_of_image_function(image, function)
}
