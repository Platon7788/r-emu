//! Type recovery I — RTTI and class hierarchies for the three ABIs a Windows
//! binary can carry (wave 6, Task 6; VectRE item 12).
//!
//! # What is recovered
//!
//! * **MSVC** RTTI, x86 (absolute pointers, `COL_SIG_REV0`) and x64 (RVAs,
//!   `COL_SIG_REV1`): every `TypeDescriptor` (`??_R0`), every
//!   `RTTICompleteObjectLocator` (`??_R4`) and the vftable (`??_7`) whose
//!   word before the address point names it, every
//!   `RTTIClassHierarchyDescriptor` (`??_R3`), `RTTIBaseClassArray` (`??_R2`)
//!   and `RTTIBaseClassDescriptor` (`??_R1`), the hierarchy rebuilt from the
//!   base-class array's **pre-order** walk with `numContainedBases` as the
//!   subtree size, the `PMD` triples kept whole (`mdisp` is added in both
//!   the virtual and the non-virtual case — the CRT's `PMDtoOffset`), the
//!   BCD attribute word kept whole, and the vftable names computed by the
//!   rule the compiler uses (`MicrosoftVTableContext::computeVTablePaths`:
//!   the shortest unique suffix of the base path, extended one base at a
//!   time until every vfptr's path is distinct) — held to the PDB's
//!   `??_7` names on the compiled fixture.
//! * **Itanium** RTTI (MinGW, clang-gnu): every `typeinfo` whose `vptr`
//!   names one of the `__cxxabiv1` vtables — resolved by *which* vtable, by
//!   export, by import name (the IAT slot plus the two-word prelude: what an
//!   auto-imported pseudo-relocation leaves in the file) or by the string →
//!   typeinfo → vtable chain of a statically linked runtime; every vtable
//!   whose `typeinfo*` header word names a class typeinfo, its `offset_to_top`,
//!   the vbase and vcall offsets before it, the **group** the `_ZTV` symbol
//!   names (ABI §2.5.2: the symbol is at the group's first word, not at the
//!   address point), construction vtables (`_ZTC`) told from a base's own
//!   by the VTT (`_ZTT`) that references them, and `__offset_flags` read as
//!   the signed 4-byte `long` every Windows target has, arithmetic shift.
//! * **Rust** trait-object vtables: `[drop_in_place | null, size, align,
//!   methods…]`, the null for a type without drop glue, the trait-upcasting
//!   `TraitVPtr` slot that points at another vtable, the `where Self: Sized`
//!   method that has no slot — every one measured on this host's rustc
//!   through real fat pointers (`tests/rtti_host_oracle.rs`). Names come
//!   from a PDB (`impl$<T, Trait>::vtable$`) when one is present.
//!
//! # What the model separates
//!
//! Seat 1 of the review protocol insisted on three things, and they are
//! the shape of every type below: **what the bytes say** (a per-ABI raw
//! header on every [`VTable`], the raw attribute word on every [`BaseRef`],
//! every `??_R*`/`_ZT*` object as a nameable [`RttiObject`]) is kept apart
//! from **what the model concludes** ([`VTableKind`], [`SlotKind`],
//! [`BaseOffset::ThroughVbtable::resolved_in_complete_object`]); jump
//! tables are never classified here (Task 6b decodes them from the code
//! that uses them — nothing in this module says "jump table"); and the
//! hierarchy is normalised to the ABI, not to the nearer table:
//! [`Class::bases`] is the **direct** bases in both ABIs,
//! [`ClassHierarchy::all_bases`] the transitive list with complete-object
//! offsets and depths, and [`ClassHierarchy::paths_to`] every path.
//!
//! # What is refused, degraded or noted — never silent
//!
//! Every candidate structure the scanners reject, every ceiling reached,
//! every base-class array that does not fit its own counts, every vtable
//! whose kind the VTT could not settle, every virtual-base offset the image
//! alone cannot resolve, is a [`Diagnostics`] entry with a `PE004x` code
//! (`PE0040`..`PE0049`, this task's range in
//! [`crate::diagnostics::REGISTRY`]). The scan summary (`PE0046`) says which
//! sections were read and what each ABI's scanner counted, so an image with
//! no RTTI produces a number rather than an empty list.
//!
//! # Ceilings
//!
//! [`crate::limits::MAX_RTTI_CLASSES`] (200,000),
//! [`crate::limits::MAX_RTTI_VTABLES`] (500,000),
//! [`crate::limits::MAX_RTTI_BASES_PER_CLASS`] (1,024),
//! [`crate::limits::MAX_RTTI_NAME_LENGTH`] (4,096),
//! [`crate::limits::MAX_RTTI_TREE_DEPTH`] (64),
//! [`crate::limits::MAX_VTABLE_SLOTS`] (65,536),
//! [`crate::limits::MAX_ITANIUM_PRELUDE_WORDS`] (4,096),
//! [`crate::limits::MAX_VTT_ENTRIES`] (65,536),
//! [`crate::limits::MAX_RTTI_CANDIDATES`] (1,000,000) and
//! [`crate::limits::MAX_RTTI_DIAGNOSTICS_PER_CODE`] (64) — each named in the
//! refusal or note that reaches it. The hierarchy search carries three of
//! its own, because a bound on the answer is not a bound on the work:
//! [`crate::limits::MAX_HIERARCHY_PATH_DEPTH`] (64),
//! [`crate::limits::MAX_HIERARCHY_PATHS`] (4,096) and
//! [`crate::limits::MAX_HIERARCHY_PATH_STEPS`] (1,000,000).
//!
//! # Doors
//!
//! [`recover_types`] over a [`PeImage`], [`recover_types_from_memory`] over a
//! module mapped in guest memory (a dump), each with a `_typed` twin whose
//! error is [`PeRttiError`] and a `_with` twin that takes
//! [`RecoverOptions`]. Symbols come through the [`SymbolLookup`] trait —
//! [`PeSymbolizer`](crate::pe_symbolizer::PeSymbolizer) implements it over
//! what it has already analysed, and a `HashMap<u64, String>` implements
//! it for a caller who read a PDB some other way (the x86 fixture PDB in
//! the tests, through the `pdb` crate).

pub(crate) mod code_scan;
pub mod itanium;
pub mod msvc;
pub(crate) mod rttiless;
pub mod rust;
pub(crate) mod scan;

use std::collections::HashMap;
use std::fmt;

use anyhow::Result;
use remu64::memory::MemoryTrait;

use crate::diagnostics::Diagnostics;
use crate::limits::{MAX_HIERARCHY_PATH_DEPTH, MAX_HIERARCHY_PATH_STEPS, MAX_HIERARCHY_PATHS};
use crate::pe_image::PeImage;

// ===========================================================================
// Identity
// ===========================================================================

/// Which ABI a class, vtable or type descriptor belongs to.
///
/// `#[non_exhaustive]`: a fourth (Go, Delphi) is not a breaking change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum Abi {
    /// MSVC RTTI (`??_R0`..`??_R4`, `??_7`).
    Msvc,
    /// Itanium C++ ABI RTTI (`_ZTI`, `_ZTS`, `_ZTV`, `_ZTC`, `_ZTT`).
    Itanium,
    /// Rust trait-object vtables (no RTTI; the shape and, with a PDB, the
    /// `impl$<T, Trait>::vtable$` name).
    Rust,
}

impl fmt::Display for Abi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Abi::Msvc => "MSVC",
            Abi::Itanium => "Itanium",
            Abi::Rust => "Rust",
        })
    }
}

/// Index of a [`Class`] in [`TypeInfo::classes`].
///
/// **Per [`TypeInfo`]**, which is per image: the same class in two modules of
/// one dump has two ids, because the CRT compares types by *name* and a
/// `std::exception` in `msvcp140.dll` is a different `TypeDescriptor` from
/// the one in every binary that throws one. A consumer merging modules keys
/// on `(TypeInfo::image_base, Class::raw_name)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ClassId(pub u32);

/// Index of a [`VTable`] in [`TypeInfo::vtables`]. Per [`TypeInfo`], like
/// [`ClassId`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct VTableId(pub u32);

/// Index of a [`TypeDescriptor`] in [`TypeInfo::type_descriptors`]. Per
/// [`TypeInfo`], like [`ClassId`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct TypeDescriptorId(pub u32);

// ===========================================================================
// Type descriptors — every `??_R0` / typeinfo, class-like or not
// ===========================================================================

/// What a type descriptor describes. Only [`Class`], [`Struct`] and
/// [`Union`] become a [`Class`]; the rest are types the image throws,
/// catches, `typeid`s or casts to (seat 1, items 7 and 20).
///
/// [`Class`]: TypeKind::Class
/// [`Struct`]: TypeKind::Struct
/// [`Union`]: TypeKind::Union
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum TypeKind {
    /// MSVC `.?AV…`; Itanium `__class_type_info` / `__si_class_type_info` /
    /// `__vmi_class_type_info`.
    Class,
    /// MSVC `.?AU…`.
    Struct,
    /// MSVC `.?AT…`.
    Union,
    /// MSVC `.?AW4…`; Itanium `__enum_type_info`.
    Enum,
    /// MSVC `.H`, `.D`, `._N`, …; Itanium `__fundamental_type_info`.
    Builtin,
    /// MSVC `.PEAV…`/`.PAV…`; Itanium `__pointer_type_info`.
    Pointer {
        /// The pointee's own descriptor when the image has one: Itanium
        /// `__pointee`, or the MSVC `.?A…` descriptor the pointer name
        /// strips to.
        pointee: Option<TypeDescriptorId>,
        /// Itanium `__pbase_type_info::__flags` (`const` 1, `volatile` 2,
        /// `restrict` 4, `incomplete` 8, `incomplete_class` 16, `transaction
        /// safe` 32, `noexcept` 64); 0 on MSVC.
        flags: u32,
    },
    /// Itanium `__pointer_to_member_type_info`; MSVC `.P8…`.
    PointerToMember,
    /// MSVC `.P6…`/`.$$A6…`; Itanium `__function_type_info`.
    Function,
    /// MSVC `.$$BY…`; Itanium `__array_type_info`.
    Array,
    /// Anything else the name grammar names (an MSVC `.$$…` special, an
    /// Itanium `__pbase_type_info` that is neither pointer kind).
    Other,
}

/// One type descriptor object — MSVC `TypeDescriptor` (`??_R0…@8`, in
/// `.data`) or Itanium `std::type_info` (`_ZTI…`) — class-like or not.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct TypeDescriptor {
    /// Its index in [`TypeInfo::type_descriptors`].
    pub id: TypeDescriptorId,
    /// Which ABI's object this is.
    pub abi: Abi,
    /// The object's address.
    pub va: u64,
    /// The mangled name: MSVC the `name[]` bytes (`.?AVFoo@ns@@`, `.H`);
    /// Itanium the `_ZTS` symbol (`_ZTSN2ns3FooE`), i.e. `_ZTS` plus the
    /// bytes `__type_name` points at, with a leading `*` (internal linkage)
    /// **kept** — see [`is_internal_linkage`](Self::is_internal_linkage).
    pub raw_name: String,
    /// The demangled name, in the canonical form
    /// [`crate::demangle::msvc`] / [`crate::demangle::itanium`] print:
    /// MSVC keeps the `class `/`struct `/`enum ` keyword
    /// (`class ns::Foo`, `int`); Itanium is the bare name (`ns::Foo`,
    /// `ns::Foo*`). `None` when the demangler refused the name (the
    /// refusal is a `PE0040` note).
    pub name: Option<String>,
    /// What it describes.
    pub kind: TypeKind,
    /// The linker's symbol for the object: `??_R0?AVFoo@ns@@@8` / `_ZTIN2ns3FooE`.
    pub symbol: String,
    /// The [`Class`] built from it, for the class-like kinds.
    pub class: Option<ClassId>,
    /// Itanium: the `__type_name` string began with `*` (a type of internal
    /// linkage, compared by address rather than by string — ABI §2.9.4).
    /// Always `false` on MSVC.
    pub is_internal_linkage: bool,
    /// Itanium: where the `_ZTS` string is. `None` on MSVC (the name is
    /// inline in the descriptor).
    pub type_name_va: Option<u64>,
    /// MSVC: the `pVFTable` word (`??_7type_info@@6B@`'s address point).
    /// Itanium: the `vptr` word (one of the `__cxxabiv1` address points).
    pub vftable: u64,
    /// MSVC: the `spare` word, which the CRT writes at run time (a cached
    /// undecorated name); non-zero in a dump of a process that called
    /// `type_info::name()`, never a reason to reject the descriptor. 0 on
    /// Itanium.
    pub spare: u64,
}

// ===========================================================================
// Classes and their bases
// ===========================================================================

/// Where a base subobject is, as the ABI states it. `#[non_exhaustive]`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum BaseOffset {
    /// A non-virtual base: MSVC `PMD.mdisp` (with `pdisp == -1`), an
    /// offset from the **complete** object; Itanium `__offset_flags >> 8`,
    /// an offset from the class that lists the base (the derived class
    /// of that `__base_info` entry).
    Fixed(i64),
    /// An MSVC virtual base, or a non-virtual base *inside* one: the vbptr
    /// is at `vbtable_offset_in_object` in the object, the base's offset
    /// from the vbptr is the `i32` at `index_in_vbtable` bytes into the
    /// vbtable, and `mdisp` is added on top — the CRT's `PMDtoOffset`:
    /// `off = pdisp + *(int*)(*(char**)(this + pdisp) + vdisp) + mdisp`.
    /// For a non-virtual base of a virtual base `mdisp` is its offset inside
    /// the virtual base subobject; dropping it is wrong by that much.
    ThroughVbtable {
        /// `PMD.pdisp`.
        vbtable_offset_in_object: i32,
        /// `PMD.vdisp`.
        index_in_vbtable: i32,
        /// `PMD.mdisp`.
        mdisp: i32,
        /// The offset in the **complete object of the class that lists the
        /// base**, when the image alone settles it: the class's vftables
        /// carry `COL.offset` for every vfptr-bearing subobject, and the
        /// vfptr paths computed for the names say which subobject each
        /// serves, so a virtual base with a vfptr has a known offset.
        /// `None` (with a `PE0047` note) when no vftable of the class lies
        /// in that virtual base, or the pairing is ambiguous.
        resolved_in_complete_object: Option<i64>,
    },
    /// An Itanium virtual base: `__offset_flags >> 8` is the **negative**
    /// offset, relative to the class's primary address point, of the vbase
    /// offset word in its vtable (ABI §2.9.5); the shift is arithmetic on
    /// the signed 4-byte `long` every Windows target has.
    ThroughVtable {
        /// The vtable-relative offset, negative.
        vtable_offset: i64,
        /// The vbase offset word read from the class's primary vtable in
        /// this image (`address_point + vtable_offset`): the base's offset
        /// in a complete object of the class. `None` when the class's
        /// primary vtable was not found.
        resolved_in_complete_object: Option<i64>,
    },
}

/// One base of a class.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct BaseRef {
    /// The base class.
    pub base: ClassId,
    /// Where the base subobject is.
    pub offset: BaseOffset,
    /// MSVC `pdisp != -1`; Itanium `__virtual_mask` (1).
    pub is_virtual: bool,
    /// Itanium `__public_mask` (2); MSVC `Some((attributes & 0x0c) == 0)` —
    /// `BCD_PRIVORPROTINCOMPOBJ` (0x04) and `BCD_PRIVORPROTBASE` (0x08)
    /// both make the base non-public to `__RTDynamicCast` (seat 1, item 1;
    /// the controller's adjudication (a)).
    pub is_public: Option<bool>,
    /// MSVC `BCD_AMBIGUOUS` (0x02): the base is reachable by more than one
    /// non-virtual path. `false` on Itanium (the class-level
    /// `__non_diamond_repeat_mask` says it — [`Class::has_repeated_base`]).
    pub is_ambiguous: bool,
    /// MSVC `BCD_NOTVISIBLE` (0x01) clear. `true` on Itanium.
    pub is_visible: bool,
    /// MSVC `BCD_PRIVORPROTINCOMPOBJ` (0x04).
    pub priv_or_prot_in_complete_object: bool,
    /// MSVC `BCD_VBOFCONTOBJ` (0x10): a virtual base of a contained object.
    pub virtual_base_of_contained_object: bool,
    /// The raw attribute word: MSVC `BCD.attributes` (with `BCD_HASPCHD`
    /// 0x40 and `BCD_NONPOLYMORPHIC` 0x20 as written); Itanium the low
    /// byte of `__offset_flags`.
    pub raw_attributes: u32,
    /// 1 for a direct base, 2 for a base's base, … — the nesting depth in
    /// the MSVC base-class array's pre-order tree, or in the composed
    /// Itanium closure. Always 1 in [`Class::bases`]; meaningful in
    /// [`ClassHierarchy::all_bases`].
    pub depth: u32,
    /// The descriptor that states this base: the MSVC `??_R1` object or the
    /// Itanium `__base_info` entry.
    pub descriptor_va: Option<u64>,
}

/// Whether a class's base list is what its descriptors say.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum HierarchyStatus {
    /// The base-class array (or `__base_info`) was walked to the end and
    /// every base is a known class.
    Complete,
    /// The array did not fit its own counts, a base was not a class, or a
    /// ceiling was reached: `bases` is what could be read and a `PE0041` /
    /// `PE0042` entry names what was not.
    Degraded,
    /// No hierarchy descriptor names the class at all (an MSVC descriptor
    /// with no CHD — thrown only, or the image lists it from a
    /// `_CatchableType`), so nothing is known beyond the name.
    Unknown,
}

/// One class: a class-like type descriptor and everything the image says
/// about it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct Class {
    /// Its index in [`TypeInfo::classes`].
    pub id: ClassId,
    /// Which ABI.
    pub abi: Abi,
    /// The demangled name in the canonical form ([`TypeDescriptor::name`]);
    /// the raw name when the demangler refused it.
    pub name: String,
    /// [`TypeDescriptor::raw_name`].
    pub raw_name: String,
    /// The descriptor this class is built from.
    pub type_descriptor: TypeDescriptorId,
    /// [`TypeDescriptor::va`], for a consumer that wants the address without
    /// the indirection.
    pub type_descriptor_va: u64,
    /// The **direct** bases, in declaration order — the depth-1 entries of
    /// the MSVC base-class array's pre-order tree; the Itanium
    /// `__base_info` entries (or the one `__si` base). The transitive list
    /// with complete-object offsets is [`ClassHierarchy::all_bases`].
    pub bases: Vec<BaseRef>,
    /// MSVC `CHD_MULTINH` (1); Itanium: more than one direct base.
    pub is_multiple_inheritance: bool,
    /// MSVC `CHD_VIRTINH` (2), which the compiler sets for a class with a
    /// virtual base anywhere in its closure (`Diamond : Left, Right`); Itanium:
    /// a **direct** base with `__virtual_mask`, as the typeinfo lists them —
    /// the closure's virtual bases are the `is_virtual` entries of
    /// [`ClassHierarchy::all_bases`].
    pub is_virtual_inheritance: bool,
    /// MSVC `CHD_AMBIGUOUS` (4). `false` on Itanium.
    pub is_ambiguous_hierarchy: bool,
    /// The base-class array repeats a base with `pdisp != -1` (MSVC);
    /// `__flags & __diamond_shaped_mask` (Itanium, 2).
    pub is_diamond: bool,
    /// The array repeats a base with `pdisp == -1` at distinct `mdisp`s —
    /// two subobjects of one base (MSVC); `__flags &
    /// __non_diamond_repeat_mask` (Itanium, 1).
    pub has_repeated_base: bool,
    /// The raw MSVC `CHD.attributes` word, or the Itanium
    /// `__vmi_class_type_info::__flags` word; `None` when the class has no
    /// hierarchy descriptor (see [`hierarchy_status`](Self::hierarchy_status)).
    pub raw_hierarchy_flags: Option<u32>,
    /// Whether the base list is what the descriptors say.
    pub hierarchy_status: HierarchyStatus,
    /// Every vtable this class owns — MSVC: every vftable whose COL names
    /// this descriptor; Itanium: every vtable whose header names this
    /// typeinfo, construction vtables **excluded** (they are listed under
    /// the class they are constructed in — [`VTableKind::Construction`]).
    /// Empty for a `__declspec(novtable)` interface, a thrown-only type, an
    /// image built `/GR-`.
    pub vtables: Vec<VTableId>,
    /// Every nameable RTTI object of this class with its address, length
    /// and linker name: MSVC the TD, CHD, BCA, one BCD per array entry
    /// (the class's own first), one COL per vftable; Itanium the typeinfo,
    /// the `_ZTS` string, the vtable group, the VTT and the construction
    /// vtables of this class.
    pub rtti_objects: Vec<RttiObject>,
}

/// What kind of RTTI object a byte range is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum RttiKind {
    /// `??_R0` / `_ZTI`.
    TypeDescriptor,
    /// `??_R3`.
    ClassHierarchyDescriptor,
    /// `??_R2`.
    BaseClassArray,
    /// `??_R1`, one per array entry.
    BaseClassDescriptor,
    /// `??_R4`, one per vftable.
    CompleteObjectLocator,
    /// `_ZTS`.
    TypeName,
    /// `_ZTV` — the whole group, from its first word.
    VTableGroup,
    /// `_ZTC` — a construction vtable group.
    ConstructionVTable,
    /// `_ZTT`.
    Vtt,
}

/// One nameable RTTI object (seat 1, item 6): where it is, how long, and
/// the linker's name for it — what `SymFromAddr` prints at that address
/// from a PDB.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct RttiObject {
    /// Its address.
    pub va: u64,
    /// Its length in bytes.
    pub len: u32,
    /// What it is.
    pub kind: RttiKind,
    /// The linker's name: `??_R1A@?0A@EA@Base@fx@@8`, `??_R4Multi@fx@@6BIWidget@fx@@@`,
    /// `_ZTCN2fx7DiamondE0_N2fx4LeftE`, …
    pub symbol: String,
    /// The class it belongs to.
    pub class: Option<ClassId>,
}

// ===========================================================================
// VTables
// ===========================================================================

/// What a vtable slot's value is (seat 1, item 40).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum SlotKind {
    /// A function's first byte: a `RUNTIME_FUNCTION.BeginAddress` (x64), or
    /// a symbol's address.
    FunctionEntry,
    /// Inside a `RUNTIME_FUNCTION` but not at its start.
    MidFunction,
    /// In an executable section, with no `RUNTIME_FUNCTION` and no symbol
    /// to say more (x86, where there is no `.pdata`; an x64 leaf function
    /// without unwind info).
    Code,
    /// Outside the image entirely (a dump: another module — a hooked slot,
    /// an import thunk the loader rewrote).
    Foreign,
    /// Inside the image but not in an executable section.
    NotCode,
    /// A null slot inside a Rust vtable.
    Vacant,
    /// A Rust trait-upcasting slot: a pointer to another Rust vtable
    /// (`<T as Super>::{vtable}`), recognised structurally.
    TraitVPtr,
    /// A thunk, by its symbol: MSVC `[thunk]:…`, Itanium `_ZTh`/`_ZTv`/`_ZTc`.
    Thunk,
}

/// One vtable slot.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct Slot {
    /// The slot's value.
    pub va: u64,
    /// What it is.
    pub kind: SlotKind,
    /// Its symbol, from the [`SymbolLookup`] only (a slot is never named by
    /// the demangler here — the method names come from a PDB or not at all).
    pub symbol: Option<String>,
}

/// Why a vtable's slot run ended.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum VTableEnd {
    /// The next word begins another recognised vtable: an MSVC COL pointer,
    /// an Itanium header, a Rust header.
    NextHeader {
        /// Where.
        at: u64,
    },
    /// A word whose address the image's code takes — a `lea` of it
    /// (RIP-relative or absolute), an address immediate — or a relocated
    /// data word or the export table names (task P2 of the class-recovery
    /// plan). A vtable's interior is reached through a vptr and never named;
    /// the next object is. A memory operand that only reads through the
    /// address does not count: code with Control Flow Guard reads a known
    /// vtable's slot directly (fix round 1, `Windows.UI.Xaml.dll`). Measured on `mfc140u.dll`
    /// against its PDB's `LF_VTSHAPE` (`cargo xtask class-eval`,
    /// 2026-09-29): the walk ran 266 slots past a vftable's end, x64 and x86
    /// together, and this rule cuts every one of them and no true slot (the
    /// one read by hand, after `CMFCAcceleratorKey`'s vftable, is the
    /// A word that is neither code nor a recognised slot.
    NotCode {
        /// Where.
        at: u64,
        /// The word.
        value: u64,
    },
    /// A pointer outside the image (a dump: another module).
    Foreign {
        /// Where.
        at: u64,
        /// The word.
        value: u64,
    },
    /// The section ended.
    SectionEnd,
    /// [`crate::limits::MAX_VTABLE_SLOTS`] reached.
    Ceiling {
        /// The cap.
        slots: usize,
    },
    /// The image's joint slot budget ([`crate::limits::MAX_RTTI_SLOTS_PER_IMAGE`])
    /// ran out while this run was being walked: the run is a prefix, and
    /// every run after it in the image is empty. `PE0042` names the
    /// constant once (review M7: the per-table and whole-image ceilings
    /// bound each count but not the product, so a crafted image could hold
    /// hundreds of thousands of short runs inside both).
    ImageBudget {
        /// The cap.
        slots: usize,
    },
    /// A word that is code the image's **Guard CF function table** does not
    /// list (wave 6 task 11b fix round 1, review I3): every virtual
    /// function is address-taken, so on an image with that table a word it
    /// does not list is not a method — `ucrtbase.dll`'s x86 build merges
    /// read-only data into `.text`, and the walk ran from the vtable's end
    /// into a table of string pointers (four slots, measured against its
    /// PDB).
    NotAddressTaken {
        /// Where.
        at: u64,
        /// The word.
        value: u64,
    },
    /// A word whose address the image's code takes — a `lea` of it
    /// (RIP-relative or absolute), an address immediate — or a relocated
    /// data word or the export table names (task P2 of the class-recovery
    /// plan). A vtable's interior is reached through a vptr and never named;
    /// the next object is. A memory operand that only reads through the
    /// address does not count: code with Control Flow Guard reads a known
    /// vtable's slot directly (fix round 1, `Windows.UI.Xaml.dll`). Measured on `mfc140u.dll`
    /// against its PDB's `LF_VTSHAPE` (`cargo xtask class-eval`,
    /// 2026-09-29): the walk ran 266 slots past a vftable's end, x64 and x86
    /// together, and this rule cuts every one of them and no true slot (the
    /// one read by hand, after `CMFCAcceleratorKey`'s vftable, is the
    /// `messageMap` its `GetMessageMap` names). Last among the variants so
    /// the ones before it keep their discriminants (an added variant is
    /// additive; a reordering is a break).
    Referenced {
        /// Where.
        at: u64,
    },
}

/// The MSVC `RTTICompleteObjectLocator` before a vftable, as the bytes say.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct MsvcHeader {
    /// The COL's address.
    pub col_va: u64,
    /// `signature`: 0 (`COL_SIG_REV0`, x86) or 1 (`COL_SIG_REV1`, x64).
    pub signature: u32,
    /// `offset`: the subobject offset this vftable serves, in the complete
    /// object of the class the COL names — correct for the *complete*
    /// object of exactly that class.
    pub offset: u32,
    /// `cdOffset`: when non-zero, the vtordisp lives at `this - cdOffset`
    /// and the CRT's `FindCompleteObject` subtracts it *after* `offset`
    /// (`complete = this - offset; if (cdOffset) complete -= *(int*)(this -
    /// cdOffset)`). MSVC lays a vtordisp before a virtual base whose
    /// derived class overrides one of its virtual functions and has a
    /// user-declared ctor/dtor.
    pub cd_offset: u32,
    /// The `TypeDescriptor` the COL names.
    pub type_descriptor_va: u64,
    /// The `RTTIClassHierarchyDescriptor` the COL names.
    pub class_hierarchy_descriptor_va: u64,
}

/// The Itanium prelude before an address point, as the bytes say.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct ItaniumHeader {
    /// The vcall offsets (a virtual base's secondary vtable: one per
    /// virtual function of the base, used by virtual thunks), lowest
    /// address first.
    pub vcall_offsets: Vec<i64>,
    /// The vbase offsets (a primary vtable of a class with virtual bases,
    /// one per virtual base in reverse inheritance-graph order), lowest
    /// address first.
    pub vbase_offsets: Vec<i64>,
    /// `offset_to_top`: the negative of the subobject's offset.
    pub offset_to_top: i64,
    /// The `typeinfo*` word.
    pub typeinfo_va: u64,
    /// The first word of the group this vtable is in — where `_ZTV`
    /// (or `_ZTC`) resolves.
    pub group_start: u64,
}

/// The Rust header `[drop_in_place | null, size, align]`, as the bytes say.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct RustHeader {
    /// `core::ptr::drop_in_place::<T>`, or `None` for a null slot — a type
    /// with no drop glue (`i32`, `&str`, every `Copy` type, a ZST without
    /// `Drop`), measured on this host's rustc.
    pub drop_in_place: Option<u64>,
    /// `size_of::<T>()`.
    pub size: u64,
    /// `align_of::<T>()`, a power of two.
    pub align: u64,
    /// `<T as Trait>` from the PDB name (`impl$<T, Trait>::vtable$` in an
    /// MSVC-style PDB, `<T as Trait>::{vtable}` in v0), through
    /// [`crate::demangle::rust_trait_path`]. `None` without a symbol.
    pub trait_path: Option<String>,
}

/// The per-ABI raw header a vtable carries.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum VTableHeader {
    /// MSVC.
    Msvc(MsvcHeader),
    /// Itanium.
    Itanium(ItaniumHeader),
    /// Rust.
    Rust(RustHeader),
}

/// What kind of vtable an address point is.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum VTableKind {
    /// A vtable a complete object of [`VTable::class`] installs.
    Complete,
    /// An Itanium construction vtable (`_ZTC<in_class><offset>_<subobject>`):
    /// laid out as `subobject`'s vtable, with `offset_to_top` and the vbase
    /// offsets of `subobject`-in-`in_class`, and the typeinfo of
    /// `subobject` — told from `subobject`'s own vtable only by the VTT of
    /// `in_class` that references it (the controller's adjudication (d)).
    Construction {
        /// The base under construction (what the header's typeinfo names).
        subobject: ClassId,
        /// The class being constructed (whose VTT lists this address point).
        in_class: ClassId,
        /// The VTT.
        vtt_va: u64,
    },
    /// A second vtable for the same `(class, subobject_offset)` that no VTT
    /// claims: the image has two candidates for one role and nothing in it
    /// says which is the class's own (`PE0045`). Never silently `Complete`.
    Ambiguous,
}

/// Where a vtable's name came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum SymbolSource {
    /// The [`SymbolLookup`] (a PDB) named the address point (MSVC) or the
    /// group start (Itanium) or the object (Rust).
    Pdb,
    /// Computed from the RTTI by the compiler's own naming rule (MSVC
    /// `??_7` paths; Itanium `_ZTV`/`_ZTC` from the typeinfo names).
    Computed,
    /// No name: a Rust vtable without a PDB, an MSVC vfptr whose path the
    /// RTTI does not settle (`PE0049`).
    None,
}

/// One vtable.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct VTable {
    /// Its index in [`TypeInfo::vtables`].
    pub id: VTableId,
    /// The address point: the first method slot — what a vptr holds.
    pub va: u64,
    /// Which ABI.
    pub abi: Abi,
    /// The class the header names: MSVC `COL.pTypeDescriptor`'s class,
    /// Itanium the `typeinfo*`'s class (the **complete** class on every
    /// vtable of a group; the base under construction on a construction
    /// vtable). `None` for a Rust vtable.
    pub class: Option<ClassId>,
    /// MSVC: the base the computed `??_7` path names (`{for `Base'}` in
    /// IDA's rendering), `None` for an unqualified name. Itanium: the class
    /// whose subobject the secondary vtable serves, when the typeinfo's
    /// base list places one at `subobject_offset`.
    pub for_base: Option<ClassId>,
    /// MSVC `COL.offset`; Itanium `-offset_to_top`; Rust 0.
    pub subobject_offset: i64,
    /// MSVC `COL.cdOffset` when non-zero — see [`MsvcHeader::cd_offset`].
    pub constructor_displacement: Option<i32>,
    /// What kind of vtable.
    pub kind: VTableKind,
    /// The slots, from the address point until [`ended_by`](Self::ended_by).
    pub slots: Vec<Slot>,
    /// Why the slot run ended.
    pub ended_by: VTableEnd,
    /// The raw header.
    pub header: VTableHeader,
    /// The linker's name for the object this address point is in:
    /// `??_7Foo@@6B@`, `_ZTV3Foo`, `_ZTC7Diamond0_4Left`,
    /// `impl$<T, Trait>::vtable$`.
    pub symbol: Option<String>,
    /// Where [`symbol`](Self::symbol) came from.
    pub symbol_source: SymbolSource,
    /// Where the symbol resolves: MSVC the address point itself; Itanium
    /// the group start; Rust the header's first word.
    pub symbol_va: u64,
    /// The demangled symbol (`vtable for Foo`, `construction vtable for
    /// Left-in-Diamond`, `const Foo::`vftable'{for `Base'}`, `<T as Trait>`).
    pub demangled: Option<String>,
    /// The section the address point lies in.
    pub section: String,
}

// ===========================================================================
// Vtables without RTTI (task P2)
// ===========================================================================

/// A vtable found without RTTI (task P2 of the class-recovery plan): an
/// address the export table (or the [`SymbolLookup`]) names `??_7…`, or one
/// a function stores into an object — `mov [this + k], vtable` — with a run
/// of code addresses behind it. The slot run ends as an RTTI vftable's does,
/// and also where the code or the export table names the next object
/// ([`VTableEnd::Referenced`]).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct RttilessVTable {
    /// The head: the first slot, what a vptr holds.
    pub va: u64,
    /// The classes the evidence binds it to, by display name
    /// (`ns::Foo<int>`, as the demangler prints them), sorted and distinct.
    /// Where the head has `??_7` names, the classes they name, and nothing
    /// else. Where it has none, the class of every exported or PDB-named
    /// constructor that installs it as its own: the constructor's last store
    /// at `this + 0`, or a store at `this + k` before that one (a base
    /// subobject's vptr; MSVC stores bases' vptrs, then its own, then
    /// constructs members, whose stores bind nothing). A destructor binds
    /// nothing (see `rtti/rttiless.rs`). Empty when nothing names one.
    /// **More than one is a vtable shared** between classes
    /// (identical-COMDAT folding): reported, never resolved to one.
    ///
    /// A constructor of a class with no vftable whose first member is
    /// polymorphic stores the member's vtable at `this + 0`, which reads like
    /// a primary vptr. Where the module exports `??_7` names, an exported
    /// constructor of a class whose vftable is not among them binds
    /// nothing (an exported polymorphic class exports its vftable); where
    /// it exports none, such a store binds, and the binding is wrong (task
    /// P2 fix round 1, the witness's `FLevelHandle`).
    pub classes: Vec<String>,
    /// The bases the `??_7…6B<base>@` names say the vtable serves (`{for
    /// `Base'}`), by display name, sorted and distinct; empty when every
    /// name is a primary table's. More than one: folded tables whose names
    /// disagree, reported rather than picked.
    pub for_bases: Vec<String>,
    /// Every `??_7` name of the head, sorted: the export table's and the
    /// [`SymbolLookup`]'s. More than one where identical-COMDAT folding
    /// shares the table.
    pub symbols: Vec<String>,
    /// The slots.
    pub slots: Vec<Slot>,
    /// Why the slot run ended.
    pub ended_by: VTableEnd,
    /// Every store of the head into memory the code scan found, in address
    /// order: the vptr writes.
    pub writes: Vec<VptrWrite>,
    /// The section the head lies in.
    pub section: String,
    /// How sure the record is: [`Tier::Proven`](crate::evidence::Tier::Proven)
    /// where a `??_7` name (exported, or the caller's symbols') states the
    /// head and its classes; [`Tier::Inferred`](crate::evidence::Tier::Inferred)
    /// where only stores into objects found it, and only named constructors
    /// bind its classes.
    pub tier: crate::evidence::Tier,
    /// Why: every `??_7` name ([`ProofStep::ExportName`](crate::evidence::ProofStep::ExportName),
    /// [`ProofStep::SymbolName`](crate::evidence::ProofStep::SymbolName)),
    /// sorted; every store ([`ProofStep::VptrStore`](crate::evidence::ProofStep::VptrStore)),
    /// in address order; and every constructor that binds a class
    /// ([`ProofStep::ConstructorStore`](crate::evidence::ProofStep::ConstructorStore)),
    /// by address (task P2, on `rdex::evidence` since its merge).
    pub proof: Vec<crate::evidence::ProofStep>,
}

impl RttilessVTable {
    /// Bound to more than one class: a table identical-COMDAT folding
    /// shares.
    pub fn is_shared(&self) -> bool {
        self.classes.len() > 1
    }

    /// The `this` offsets the vtable is stored at, ascending: `0` for a
    /// class's primary vptr, `k` for the vptr of the subobject at `k`
    /// (an embedded or base subobject).
    pub fn subobject_offsets(&self) -> Vec<i64> {
        let offsets: std::collections::BTreeSet<i64> =
            self.writes.iter().filter_map(|w| w.this_offset).collect();
        offsets.into_iter().collect()
    }
}

/// One store of a vtable's head into memory (task P2).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct VptrWrite {
    /// The storing instruction.
    pub at: u64,
    /// The function it is in, when the scan knows where that starts (a
    /// `.pdata` begin, or the instruction after a block end and its
    /// alignment filler).
    pub function: Option<u64>,
    /// `function` is the scan's guess — a block end followed by alignment
    /// filler or a 16-byte boundary, or a code section's first byte — and
    /// not a `.pdata` begin (always so on x86, which has no `.pdata`). A
    /// guessed start is where the scan assumed `this` arrived; it is not a
    /// fact about the image's functions (review M4).
    pub function_guessed: bool,
    /// `Some(k)`: the store is to `this + k`, `this` being the function's
    /// first argument (`rcx`/`ecx` on entry, or the first stack argument on
    /// x86), followed through copies, constant offsets and stack spills.
    /// `None`: through another pointer (an object `operator new` returned,
    /// a local).
    pub this_offset: Option<i64>,
}

// ===========================================================================
// VTTs
// ===========================================================================

/// An Itanium VTT (`_ZTT<class>`): the array of address points the class's
/// constructors install — its own primary and secondaries, and the
/// construction vtables of its bases that have virtual bases.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct Vtt {
    /// The VTT's address.
    pub va: u64,
    /// The class whose constructors use it (its first entry is the class's
    /// primary address point).
    pub class: ClassId,
    /// Every entry, as the vtable it points at.
    pub entries: Vec<VTableId>,
    /// The linker's name, `_ZTTN2fx7DiamondE`.
    pub symbol: String,
}

// ===========================================================================
// The hierarchy
// ===========================================================================

/// Which bound a path search reached — see
/// [`ClassHierarchy::try_paths_to`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum PathSearchCap {
    /// A chain of direct bases reached [`MAX_HIERARCHY_PATH_DEPTH`] hops.
    Depth {
        /// The cap.
        cap: usize,
    },
    /// The search found [`MAX_HIERARCHY_PATHS`] paths.
    Paths {
        /// The cap.
        cap: usize,
    },
    /// The search visited [`MAX_HIERARCHY_PATH_STEPS`] nodes without
    /// finishing — the work bound, which the other two do not give: a
    /// target that is unreachable leaves the path count at zero while the
    /// walk enumerates the whole path space (re-review R2).
    Steps {
        /// The cap.
        cap: usize,
    },
}

impl fmt::Display for PathSearchCap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PathSearchCap::Depth { cap } => write!(
                f,
                "a chain of direct bases reached MAX_HIERARCHY_PATH_DEPTH ({cap}) hops"
            ),
            PathSearchCap::Paths { cap } => {
                write!(f, "the search reached MAX_HIERARCHY_PATHS ({cap}) paths")
            }
            PathSearchCap::Steps { cap } => write!(
                f,
                "the search visited MAX_HIERARCHY_PATH_STEPS ({cap}) nodes without finishing"
            ),
        }
    }
}

/// A path search that stopped at a bound, with what it had found.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct PathSearchTruncated {
    /// Which bound.
    pub cap: PathSearchCap,
    /// The paths found before it — a prefix of the answer, not the answer.
    pub found: Vec<Vec<BaseRef>>,
}

impl fmt::Display for PathSearchTruncated {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the base-path search was truncated at {} paths: {}",
            self.found.len(),
            self.cap
        )
    }
}

impl std::error::Error for PathSearchTruncated {}

/// The class graph over [`ClassId`]: direct bases, the transitive closure
/// with complete-object offsets, and the reverse edges.
///
/// Adjacency is a `Vec` indexed by `ClassId` (never a map with non-string
/// keys, so the `serde` shape round-trips through JSON). Every accessor has
/// two lanes (the crate's convention): the plain one panics on an id that
/// is not this hierarchy's — for callers that name the id in source — and
/// the `try_` one answers `None` for an id handed in from elsewhere.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ClassHierarchy {
    /// `bases[id]`: the direct bases ([`Class::bases`]).
    bases: Vec<Vec<BaseRef>>,
    /// `all_bases[id]`: every transitive base with its complete-object
    /// offset and depth — MSVC the flat base-class array minus entry 0;
    /// Itanium composed along the `__base_info` chains, `Fixed` offsets
    /// summed along non-virtual hops, `ThroughVtable` kept for a virtual
    /// hop.
    all_bases: Vec<Vec<BaseRef>>,
    /// `derived[id]`: every class that lists `id` as a direct base.
    derived: Vec<Vec<ClassId>>,
    /// `is_diamond[id]` / `has_repeated_base[id]`, copied from the class
    /// so the graph answers alone.
    diamond: Vec<bool>,
    repeated: Vec<bool>,
}

impl ClassHierarchy {
    /// An empty hierarchy.
    pub fn new() -> Self {
        Self::default()
    }

    /// Build from the classes, in id order. Crate-private: the scanners
    /// call it once.
    pub(crate) fn build(classes: &[Class], all_bases: Vec<Vec<BaseRef>>) -> Self {
        let n = classes.len();
        let mut derived = vec![Vec::new(); n];
        for class in classes {
            for base in &class.bases {
                if let Some(list) = derived.get_mut(base.base.0 as usize)
                    && !list.contains(&class.id)
                {
                    list.push(class.id);
                }
            }
        }
        let mut all_bases = all_bases;
        all_bases.resize(n, Vec::new());
        ClassHierarchy {
            bases: classes.iter().map(|c| c.bases.clone()).collect(),
            all_bases,
            derived,
            diamond: classes.iter().map(|c| c.is_diamond).collect(),
            repeated: classes.iter().map(|c| c.has_repeated_base).collect(),
        }
    }

    /// How many classes the graph holds.
    pub fn len(&self) -> usize {
        self.bases.len()
    }

    /// Whether the graph holds no class.
    pub fn is_empty(&self) -> bool {
        self.bases.is_empty()
    }

    /// Whether `id` is one of this hierarchy's.
    pub fn contains(&self, id: ClassId) -> bool {
        (id.0 as usize) < self.bases.len()
    }

    /// The direct bases of `id`. Panics on a foreign id.
    pub fn bases_of(&self, id: ClassId) -> &[BaseRef] {
        self.try_bases_of(id).unwrap_or_else(|| {
            panic!(
                "ClassId({}) is not in this hierarchy of {}",
                id.0,
                self.len()
            )
        })
    }

    /// The direct bases of `id`, or `None` for a foreign id.
    pub fn try_bases_of(&self, id: ClassId) -> Option<&[BaseRef]> {
        self.bases.get(id.0 as usize).map(Vec::as_slice)
    }

    /// Every transitive base of `id` with its complete-object offset and
    /// depth (the MSVC base-class array after entry 0, in array order; the
    /// Itanium closure composed in pre-order). Panics on a foreign id.
    pub fn all_bases(&self, id: ClassId) -> &[BaseRef] {
        self.try_all_bases(id).unwrap_or_else(|| {
            panic!(
                "ClassId({}) is not in this hierarchy of {}",
                id.0,
                self.len()
            )
        })
    }

    /// [`all_bases`](Self::all_bases), or `None` for a foreign id.
    pub fn try_all_bases(&self, id: ClassId) -> Option<&[BaseRef]> {
        self.all_bases.get(id.0 as usize).map(Vec::as_slice)
    }

    /// Every class that lists `id` as a direct base. Panics on a foreign id.
    pub fn derived_of(&self, id: ClassId) -> &[ClassId] {
        self.try_derived_of(id).unwrap_or_else(|| {
            panic!(
                "ClassId({}) is not in this hierarchy of {}",
                id.0,
                self.len()
            )
        })
    }

    /// [`derived_of`](Self::derived_of), or `None` for a foreign id.
    pub fn try_derived_of(&self, id: ClassId) -> Option<&[ClassId]> {
        self.derived.get(id.0 as usize).map(Vec::as_slice)
    }

    /// Every class with no direct base, in id order.
    pub fn roots(&self) -> Vec<ClassId> {
        (0..self.bases.len() as u32)
            .map(ClassId)
            .filter(|id| self.bases[id.0 as usize].is_empty())
            .collect()
    }

    /// One path of direct-base hops from `from` down to `to` (the first in
    /// declaration order), or `None` when `to` is not a base of `from`.
    /// Foreign ids answer `None`.
    pub fn path_to(&self, from: ClassId, to: ClassId) -> Option<Vec<BaseRef>> {
        self.paths_to(from, to).into_iter().next()
    }

    /// **Every** path of direct-base hops from `from` down to `to`, in
    /// declaration order (seat 1, item 14): two for a repeated non-virtual
    /// base (two subobjects), two for a diamond (one subobject, two paths).
    /// Empty when `to` is not a base of `from` or either id is foreign.
    ///
    /// **Bounded in three dimensions**, because no one of them bounds the
    /// others: at most [`MAX_HIERARCHY_PATH_DEPTH`] hops per path (a cycle
    /// guard alone does not stop a 60,000-link chain from overflowing the
    /// stack — a well-formed file did exactly that, review H1), at most
    /// [`MAX_HIERARCHY_PATHS`] paths (a depth cap alone does not stop a
    /// diamond-rich graph returning 2^32 paths at depth 64), and at most
    /// [`MAX_HIERARCHY_PATH_STEPS`] visited nodes (the other two bound the
    /// *answer*, not the *search*: an unreachable `to` leaves the path
    /// count at zero while the walk enumerates the whole path space —
    /// re-review R2). A search that reaches any cap returns what it found
    /// **truncated**; use [`try_paths_to`](Self::try_paths_to) to be told
    /// which instead.
    ///
    /// A `TypeInfo` this crate produced **can** reach these caps — the scan
    /// *names* an over-deep chain (`PE0042`), it does not refuse it, and
    /// `rtti_hostile_test` asserts exactly that: the 60,000-link image
    /// scans, is named, and its search stops at `Depth { cap: 64 }`.
    pub fn paths_to(&self, from: ClassId, to: ClassId) -> Vec<Vec<BaseRef>> {
        match self.try_paths_to(from, to) {
            Ok(paths) => paths,
            Err(limit) => limit.found,
        }
    }

    /// [`paths_to`](Self::paths_to), but a search that hit a cap is an
    /// `Err` naming which cap and carrying what was found, rather than a
    /// short answer that looks complete.
    pub fn try_paths_to(
        &self,
        from: ClassId,
        to: ClassId,
    ) -> Result<Vec<Vec<BaseRef>>, PathSearchTruncated> {
        let mut out = Vec::new();
        if !self.contains(from) || !self.contains(to) {
            return Ok(out);
        }
        let mut stack: Vec<BaseRef> = Vec::new();
        let mut on_path = vec![false; self.len()];
        let mut hit = None;
        let mut steps = 0usize;
        self.walk_paths(
            from,
            to,
            0,
            &mut stack,
            &mut on_path,
            &mut out,
            &mut hit,
            &mut steps,
        );
        match hit {
            None => Ok(out),
            Some(cap) => Err(PathSearchTruncated { cap, found: out }),
        }
    }

    // `expect`: if this walk ever loses an argument — to a state struct, say —
    // the attribute is stale and the compiler is the one that notices.
    #[expect(clippy::too_many_arguments)]
    fn walk_paths(
        &self,
        at: ClassId,
        to: ClassId,
        depth: usize,
        stack: &mut Vec<BaseRef>,
        on_path: &mut [bool],
        out: &mut Vec<Vec<BaseRef>>,
        hit: &mut Option<PathSearchCap>,
        steps: &mut usize,
    ) {
        // The work bound, spent per visited node: the two answer bounds
        // leave the search itself unbounded when `to` is rare or
        // unreachable (re-review R2).
        *steps += 1;
        if *steps > MAX_HIERARCHY_PATH_STEPS {
            *hit = Some(PathSearchCap::Steps {
                cap: MAX_HIERARCHY_PATH_STEPS,
            });
            return;
        }
        if on_path[at.0 as usize] {
            return;
        }
        if at == to && !stack.is_empty() {
            if out.len() >= MAX_HIERARCHY_PATHS {
                *hit = Some(PathSearchCap::Paths {
                    cap: MAX_HIERARCHY_PATHS,
                });
                return;
            }
            out.push(stack.clone());
            return;
        }
        if depth >= MAX_HIERARCHY_PATH_DEPTH {
            *hit = Some(PathSearchCap::Depth {
                cap: MAX_HIERARCHY_PATH_DEPTH,
            });
            return;
        }
        on_path[at.0 as usize] = true;
        for base in &self.bases[at.0 as usize] {
            if !self.contains(base.base) {
                continue;
            }
            if matches!(
                hit,
                Some(PathSearchCap::Paths { .. } | PathSearchCap::Steps { .. })
            ) {
                break;
            }
            stack.push(base.clone());
            self.walk_paths(base.base, to, depth + 1, stack, on_path, out, hit, steps);
            stack.pop();
        }
        on_path[at.0 as usize] = false;
    }

    /// Every class whose chain of direct bases reaches
    /// [`MAX_HIERARCHY_PATH_DEPTH`] hops, and — for the first
    /// `name_at_most` of them — the class at the far end of that chain.
    ///
    /// **One memoised pass over the graph, not one walk per class.** The
    /// answer wanted here is a *depth*, a scalar that does not depend on
    /// which path reached a node, so a per-node cache turns what was a
    /// path enumeration (exponential on a diamond-rich graph, and one
    /// `vec![false; len]` allocation per class on top) into `O(V + E)`
    /// with two vectors (re-review R2). The walk is **iterative**, so the
    /// check that bounds the recursion cannot itself overflow.
    ///
    /// The cached depth is exact on an acyclic base graph — every
    /// hierarchy a compiler emits. On a cyclic one (a hostile file; no
    /// compiler writes a class that is its own base) a cached depth was
    /// measured from a different point on the cycle and can be off by
    /// hops in either direction. This is a *report*, and `paths_to` is
    /// bounded by its own three caps whatever this says.
    pub(crate) fn chains_at_or_past_the_cap(
        &self,
        name_at_most: usize,
    ) -> (usize, Vec<(ClassId, ClassId)>) {
        let n = self.len();
        const UNVISITED: u32 = u32::MAX;
        let cap = MAX_HIERARCHY_PATH_DEPTH as u32;
        // `depth[i]`: hops of the deepest chain below class `i`, saturating
        // at the cap. Never recomputed.
        let mut depth = vec![UNVISITED; n];
        let mut on_path = vec![false; n];
        // (class, next base index, deepest base seen so far): an explicit
        // stack, never the machine's.
        let mut stack: Vec<(usize, usize, u32)> = Vec::new();
        for start in 0..n {
            if depth[start] != UNVISITED {
                continue;
            }
            on_path[start] = true;
            stack.push((start, 0, 0));
            while let Some(&(at, index, best)) = stack.last() {
                let bases = &self.bases[at];
                let mut next = index;
                let mut best = best;
                let mut descend = None;
                while let Some(base) = bases.get(next) {
                    let base = base.base.0 as usize;
                    next += 1;
                    if base >= n || on_path[base] {
                        continue;
                    }
                    if depth[base] != UNVISITED {
                        best = best.max((depth[base] + 1).min(cap));
                        continue;
                    }
                    descend = Some(base);
                    break;
                }
                if let Some(frame) = stack.last_mut() {
                    frame.1 = next;
                    frame.2 = best;
                }
                if let Some(base) = descend {
                    on_path[base] = true;
                    stack.push((base, 0, 0));
                    continue;
                }
                depth[at] = best;
                on_path[at] = false;
                stack.pop();
                if let Some(parent) = stack.last_mut() {
                    parent.2 = parent.2.max((best + 1).min(cap));
                }
            }
        }
        let deep: Vec<ClassId> = (0..n)
            .filter(|&i| depth[i] >= cap)
            .map(|i| ClassId(i as u32))
            .collect();
        let named = deep
            .iter()
            .take(name_at_most)
            .map(|&id| (id, self.end_of_deepest_chain(id, &depth)))
            .collect();
        (deep.len(), named)
    }

    /// The class [`MAX_HIERARCHY_PATH_DEPTH`] hops below `id` along the
    /// deepest chain the memo measured — at most that many steps, so it is
    /// paid only for the classes actually named in a diagnostic.
    fn end_of_deepest_chain(&self, id: ClassId, depth: &[u32]) -> ClassId {
        let n = self.len();
        let mut at = id.0 as usize;
        let mut walked: Vec<usize> = vec![at];
        for _ in 0..MAX_HIERARCHY_PATH_DEPTH {
            let next = self.bases[at]
                .iter()
                .map(|b| b.base.0 as usize)
                .filter(|&b| b < n && !walked.contains(&b))
                .max_by_key(|&b| depth[b]);
            let Some(next) = next else { break };
            walked.push(next);
            at = next;
        }
        ClassId(at as u32)
    }

    /// Whether `id`'s hierarchy is a diamond: a base reached twice through a
    /// virtual base (MSVC: the base-class array repeats a base with
    /// `pdisp != -1`; Itanium: `__diamond_shaped_mask`). `false` for a
    /// foreign id.
    pub fn is_diamond(&self, id: ClassId) -> bool {
        self.diamond.get(id.0 as usize).copied().unwrap_or(false)
    }

    /// Whether `id` has a base twice as two subobjects (non-virtual
    /// repetition; MSVC: the array repeats a base with `pdisp == -1`;
    /// Itanium: `__non_diamond_repeat_mask`). `false` for a foreign id.
    pub fn has_repeated_base(&self, id: ClassId) -> bool {
        self.repeated.get(id.0 as usize).copied().unwrap_or(false)
    }
}

// ===========================================================================
// The result
// ===========================================================================

/// Everything type recovery found in one image.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct TypeInfo {
    /// The base every VA below is relative to — the image's mapped base (a
    /// dump's module base; a file's preferred base unless loaded elsewhere).
    /// The key a consumer merging modules pairs with [`Class::raw_name`].
    pub image_base: u64,
    /// PE32+ (`true`) or PE32.
    pub is_64_bit: bool,
    /// Every class, in ascending order of type descriptor address.
    pub classes: Vec<Class>,
    /// Every vtable, in ascending order of address point.
    pub vtables: Vec<VTable>,
    /// Every type descriptor / typeinfo, class-like or not, in ascending
    /// address order.
    pub type_descriptors: Vec<TypeDescriptor>,
    /// Every Itanium VTT.
    pub vtts: Vec<Vtt>,
    /// The class graph.
    pub hierarchy: ClassHierarchy,
    /// Which ABIs' structures were found, in [`Abi`] order.
    pub abi_seen: Vec<Abi>,
    /// The sections the scanners read, by name, in file order.
    pub sections_scanned: Vec<String>,
    /// Every vtable found without RTTI (task P2), in ascending order of
    /// head: none of them is also in [`vtables`](Self::vtables). Absent
    /// from a serialised `TypeInfo` written before it existed (FACTS 14),
    /// which then reads back with none (review M9).
    #[cfg_attr(feature = "serde", serde(default))]
    pub rttiless: Vec<RttilessVTable>,
    /// What was skipped, degraded or noted — never silent.
    pub diagnostics: Diagnostics,
}

impl TypeInfo {
    /// The class with `id`. Panics on a foreign id.
    pub fn class(&self, id: ClassId) -> &Class {
        self.try_class(id).unwrap_or_else(|| {
            panic!(
                "ClassId({}) is not in this TypeInfo of {} classes",
                id.0,
                self.classes.len()
            )
        })
    }

    /// The class with `id`, or `None` for a foreign id.
    pub fn try_class(&self, id: ClassId) -> Option<&Class> {
        self.classes.get(id.0 as usize)
    }

    /// The vtable with `id`. Panics on a foreign id.
    pub fn vtable(&self, id: VTableId) -> &VTable {
        self.try_vtable(id).unwrap_or_else(|| {
            panic!(
                "VTableId({}) is not in this TypeInfo of {} vtables",
                id.0,
                self.vtables.len()
            )
        })
    }

    /// The vtable with `id`, or `None` for a foreign id.
    pub fn try_vtable(&self, id: VTableId) -> Option<&VTable> {
        self.vtables.get(id.0 as usize)
    }

    /// The type descriptor with `id`, or `None` for a foreign id.
    pub fn try_type_descriptor(&self, id: TypeDescriptorId) -> Option<&TypeDescriptor> {
        self.type_descriptors.get(id.0 as usize)
    }

    /// The class whose raw (mangled) name is `raw_name`.
    pub fn class_by_raw_name(&self, raw_name: &str) -> Option<&Class> {
        self.classes.iter().find(|c| c.raw_name == raw_name)
    }

    /// The vtable whose address point is `va`.
    pub fn vtable_at(&self, va: u64) -> Option<&VTable> {
        let index = self.vtables.binary_search_by_key(&va, |v| v.va).ok()?;
        self.vtables.get(index)
    }

    /// Check that every id and index in the result is in range — what a
    /// consumer runs after `Deserialize` (seat 1, items 15 and 66). The
    /// error names the first out-of-range reference.
    pub fn validate(&self) -> std::result::Result<(), String> {
        let classes = self.classes.len();
        let vtables = self.vtables.len();
        let descriptors = self.type_descriptors.len();
        for (index, class) in self.classes.iter().enumerate() {
            if class.id.0 as usize != index {
                return Err(format!("classes[{index}] carries id {}", class.id.0));
            }
            if class.type_descriptor.0 as usize >= descriptors {
                return Err(format!(
                    "class {index} names type descriptor {} of {descriptors}",
                    class.type_descriptor.0
                ));
            }
            for base in &class.bases {
                if base.base.0 as usize >= classes {
                    return Err(format!(
                        "class {index} lists base {} of {classes}",
                        base.base.0
                    ));
                }
            }
            for vtable in &class.vtables {
                if vtable.0 as usize >= vtables {
                    return Err(format!(
                        "class {index} lists vtable {} of {vtables}",
                        vtable.0
                    ));
                }
            }
        }
        for (index, vtable) in self.vtables.iter().enumerate() {
            if vtable.id.0 as usize != index {
                return Err(format!("vtables[{index}] carries id {}", vtable.id.0));
            }
            for id in [vtable.class, vtable.for_base].into_iter().flatten() {
                if id.0 as usize >= classes {
                    return Err(format!("vtable {index} names class {} of {classes}", id.0));
                }
            }
            if let VTableKind::Construction {
                subobject,
                in_class,
                ..
            } = &vtable.kind
                && (subobject.0 as usize >= classes || in_class.0 as usize >= classes)
            {
                return Err(format!(
                    "vtable {index} is a construction vtable of classes out of range"
                ));
            }
        }
        for (index, descriptor) in self.type_descriptors.iter().enumerate() {
            if descriptor.id.0 as usize != index {
                return Err(format!(
                    "type_descriptors[{index}] carries id {}",
                    descriptor.id.0
                ));
            }
            if let Some(class) = descriptor.class
                && class.0 as usize >= classes
            {
                return Err(format!(
                    "type descriptor {index} names class {} of {classes}",
                    class.0
                ));
            }
        }
        for (index, vtt) in self.vtts.iter().enumerate() {
            if vtt.class.0 as usize >= classes {
                return Err(format!(
                    "vtt {index} names class {} of {classes}",
                    vtt.class.0
                ));
            }
            for entry in &vtt.entries {
                if entry.0 as usize >= vtables {
                    return Err(format!("vtt {index} lists vtable {} of {vtables}", entry.0));
                }
            }
        }
        if self.hierarchy.len() != classes {
            return Err(format!(
                "the hierarchy holds {} classes, the list {classes}",
                self.hierarchy.len()
            ));
        }
        for id in 0..classes as u32 {
            for base in self
                .hierarchy
                .all_bases(ClassId(id))
                .iter()
                .chain(self.hierarchy.bases_of(ClassId(id)))
            {
                if base.base.0 as usize >= classes {
                    return Err(format!(
                        "the hierarchy lists base {} of {classes} under class {id}",
                        base.base.0
                    ));
                }
            }
        }
        Ok(())
    }
}

// ===========================================================================
// Symbols in
// ===========================================================================

/// Where a name for an address comes from: a PDB the caller read.
///
/// [`PeSymbolizer`](crate::pe_symbolizer::PeSymbolizer) implements it over
/// what it has **already analysed** — call
/// [`Symbolizer::resolve_address`](crate::symbolizer::Symbolizer::resolve_address)
/// once for an address in the module first, which loads the PDB the RSDS
/// record names. A `HashMap<u64, String>` implements it for a caller that
/// read a PDB another way (an x86 PDB through the `pdb` crate; the
/// symbolizer reads 64-bit images only).
pub trait SymbolLookup {
    /// The symbol whose address is exactly `va`, in the mangled form the
    /// PDB carries (`??_7Foo@@6B@`, `_ZTV3Foo`, `impl$<T, Trait>::vtable$`).
    fn symbol_at(&self, va: u64) -> Option<String>;
}

impl SymbolLookup for HashMap<u64, String> {
    fn symbol_at(&self, va: u64) -> Option<String> {
        self.get(&va).cloned()
    }
}

impl SymbolLookup for crate::pe_symbolizer::PeSymbolizer {
    /// A name the symbolizer *read* at exactly `va` — a PDB's, an export's,
    /// an import's. A name the function map assembled (`sub_<VA>`, the entry
    /// point's, a TLS callback's, a vtable slot's `Class::vftable[n]`) is
    /// not a symbol and is not handed to type recovery, which would
    /// otherwise name a vtable after the name it gave (wave 6 task 11).
    fn symbol_at(&self, va: u64) -> Option<String> {
        use crate::function_map::NameSource;
        use crate::symbolizer::SymbolSource;
        let hit = self.resolve_symbol_with_offset(va)?;
        if hit.offset != 0 {
            return None;
        }
        match hit.symbol.source {
            SymbolSource::Pdb
            | SymbolSource::Image(NameSource::ExportTable | NameSource::ImportDirectory) => {
                hit.symbol.name.clone()
            }
            _ => None,
        }
    }
}

impl<T: SymbolLookup + ?Sized> SymbolLookup for &T {
    fn symbol_at(&self, va: u64) -> Option<String> {
        (**self).symbol_at(va)
    }
}

/// What the caller knows that the image does not, and (task R8) when to
/// stop: [`with_cancel`](Self::with_cancel).
///
/// `==` compares the two public fields and whether the two options hold
/// **the same** probe (`Arc::ptr_eq`): a probe is a closure, and two
/// closures cannot be compared by what they answer.
#[derive(Clone, Default)]
#[non_exhaustive]
pub struct RecoverOptions {
    /// The `__cxxabiv1` vtable **address points** (the vtable's first
    /// function slot: symbol + two words) a dump's other module exports,
    /// keyed by the x64 import spelling (`_ZTVN10__cxxabiv117__class_type_infoE`,
    /// …): what a MinGW image's typeinfo `vptr`s point at once
    /// `_pei386_runtime_relocator` has run. In a **file** the scanner
    /// resolves them through the IAT and needs none of this; in a dump the
    /// IAT slot holds the real address, so the scanner reads it and needs
    /// none of this either — this is for a dump whose IAT the reader
    /// cannot see (seat 1, item 21).
    pub known_cxxabi_vtables: Vec<(String, u64)>,
    /// Also scan executable sections for MSVC/Itanium headers — an image
    /// linked `/MERGE:.rdata=.text`. Off by default: a hash before an XFG
    /// function, an immediate, is never a slot unless asked.
    pub scan_code_sections: bool,
    /// Leave out the code scan (task P2): no slot run is cut where code
    /// names a word, and no vtable is found without RTTI. The RTTI-only
    /// answer at its old cost, for a caller that wants it and for the bench
    /// that measures what the scan costs.
    pub skip_code_scan: bool,
    /// Leave out the vtables without RTTI (`TypeInfo::rttiless` stays empty)
    /// but keep the code scan's cuts: for the crate's own callers that read
    /// only `vtables` (the function map's type-recovering door, the pointer
    /// tables' own recovery; task P2 fix round 1, review I5c).
    skip_rttiless: bool,
    /// Asked between pieces of the scan (task R8); private, set by
    /// [`with_cancel`](Self::with_cancel).
    cancel: Option<crate::cancel::HeldProbe>,
}

impl RecoverOptions {
    /// The defaults: no foreign vtables, data sections only, no probe.
    pub fn new() -> Self {
        Self::default()
    }

    /// Ask `probe` between pieces of the scan, and refuse with
    /// [`PeRttiError::Cancelled`] once it answers `true` — see
    /// [`crate::cancel`] for the contract (task R8).
    pub fn with_cancel(mut self, probe: crate::cancel::CancelProbe) -> Self {
        self.cancel = Some(crate::cancel::HeldProbe(probe));
        self
    }

    /// The probe, if one was given.
    pub fn cancel(&self) -> Option<&crate::cancel::CancelProbe> {
        self.cancel.as_ref().map(crate::cancel::HeldProbe::get)
    }

    /// These options without the vtables found without RTTI (see the
    /// private field `skip_rttiless`).
    pub(crate) fn without_rttiless(mut self) -> Self {
        self.skip_rttiless = true;
        self
    }

    /// These options without the code scan.
    pub(crate) fn without_code_scan(mut self) -> Self {
        self.skip_code_scan = true;
        self
    }

    pub(crate) fn checkpoint(&self) -> crate::cancel::Checkpoint<'_> {
        crate::cancel::Checkpoint::new(self.cancel.as_ref().map(crate::cancel::HeldProbe::get))
    }
}

impl fmt::Debug for RecoverOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoverOptions")
            .field("known_cxxabi_vtables", &self.known_cxxabi_vtables)
            .field("scan_code_sections", &self.scan_code_sections)
            .field("skip_code_scan", &self.skip_code_scan)
            .field("skip_rttiless", &self.skip_rttiless)
            .field(
                "cancel",
                &crate::cancel::probe_label(
                    self.cancel.as_ref().map(crate::cancel::HeldProbe::get),
                ),
            )
            .finish()
    }
}

impl PartialEq for RecoverOptions {
    fn eq(&self, other: &Self) -> bool {
        self.known_cxxabi_vtables == other.known_cxxabi_vtables
            && self.scan_code_sections == other.scan_code_sections
            && self.skip_code_scan == other.skip_code_scan
            && self.skip_rttiless == other.skip_rttiless
            && match (&self.cancel, &other.cancel) {
                (None, None) => true,
                (Some(a), Some(b)) => std::sync::Arc::ptr_eq(a.get(), b.get()),
                _ => false,
            }
    }
}

impl Eq for RecoverOptions {}

// ===========================================================================
// Errors
// ===========================================================================

/// Why type recovery produced no result. `#[non_exhaustive]`.
///
/// Everything short of this — a candidate refused, a ceiling reached on one
/// class, a base list that did not fit — is a [`Diagnostics`] entry on the
/// `Ok` result, not an error; the error is for an image the scanners could
/// not read at all.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PeRttiError {
    /// The module's headers could not be read or are not a PE's.
    Headers {
        /// The header walk's own sentence.
        reason: String,
    },
    /// The machine is neither AMD64 nor I386.
    UnsupportedMachine {
        /// `IMAGE_FILE_HEADER.Machine`.
        machine: u16,
    },
    /// A section's bytes could not be read from the memory (a dump that
    /// did not capture the page the section header is on).
    SectionUnreadable {
        /// The section's name.
        section: String,
        /// Its RVA.
        rva: u32,
        /// The read's own sentence.
        reason: String,
    },
    /// [`crate::limits::MAX_RTTI_CLASSES`] exceeded — the image names more
    /// class-like descriptors than the reader will model.
    TooManyClasses {
        /// How many it found.
        count: usize,
        /// The cap.
        cap: usize,
    },
    /// [`crate::limits::MAX_RTTI_VTABLES`] exceeded.
    TooManyVTables {
        /// How many it found.
        count: usize,
        /// The cap.
        cap: usize,
    },
    /// The caller's probe answered `true` ([`RecoverOptions::with_cancel`],
    /// task R8): nothing recovered is returned.
    Cancelled,
}

impl fmt::Display for PeRttiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PeRttiError::Headers { reason } => {
                write!(
                    f,
                    "the module's headers could not be read for type recovery: {reason}"
                )
            }
            PeRttiError::UnsupportedMachine { machine } => write!(
                f,
                "type recovery reads AMD64 (0x8664) and I386 (0x14c) images; this one is machine {machine:#x}"
            ),
            PeRttiError::SectionUnreadable {
                section,
                rva,
                reason,
            } => write!(
                f,
                "section `{section}` at RVA {rva:#x} could not be read for type recovery: {reason}"
            ),
            PeRttiError::TooManyClasses { count, cap } => write!(
                f,
                "the image names {count} class-like type descriptors, above MAX_RTTI_CLASSES ({cap}); refused rather than modelled in part"
            ),
            PeRttiError::TooManyVTables { count, cap } => write!(
                f,
                "the image carries {count} vtables, above MAX_RTTI_VTABLES ({cap}); refused rather than modelled in part"
            ),
            PeRttiError::Cancelled => write!(f, "type recovery: {}", crate::cancel::Cancelled),
        }
    }
}

impl std::error::Error for PeRttiError {}

impl From<crate::cancel::Cancelled> for PeRttiError {
    fn from(_: crate::cancel::Cancelled) -> Self {
        PeRttiError::Cancelled
    }
}

// ===========================================================================
// The doors
// ===========================================================================

/// Recover every ABI's types from `image`.
///
/// `symbols` names vtables and slots from a PDB (see [`SymbolLookup`]); pass
/// `None` for RTTI-only names. Every refusal short of an unreadable image
/// is a [`Diagnostics`] entry on the result.
pub fn recover_types(image: &PeImage, symbols: Option<&dyn SymbolLookup>) -> Result<TypeInfo> {
    recover_types_typed(image, symbols).map_err(anyhow::Error::from)
}

/// [`recover_types`] with its refusal typed.
pub fn recover_types_typed(
    image: &PeImage,
    symbols: Option<&dyn SymbolLookup>,
) -> std::result::Result<TypeInfo, PeRttiError> {
    recover_types_with(image, symbols, &RecoverOptions::default())
}

/// [`recover_types`] with [`RecoverOptions`] — including its probe
/// ([`RecoverOptions::with_cancel`], task R8): [`PeRttiError::Cancelled`]
/// once it answers `true`, never a recovery made in part.
pub fn recover_types_with(
    image: &PeImage,
    symbols: Option<&dyn SymbolLookup>,
    options: &RecoverOptions,
) -> std::result::Result<TypeInfo, PeRttiError> {
    let checkpoint = options.checkpoint();
    let recovered = recover_types_under(image, symbols, options, &checkpoint);
    checkpoint.settle(recovered)
}

/// [`recover_types_with`] on a caller's checkpoint (the function map's,
/// the pointer tables'); the caller settles.
pub(crate) fn recover_types_under(
    image: &PeImage,
    symbols: Option<&dyn SymbolLookup>,
    options: &RecoverOptions,
    checkpoint: &crate::cancel::Checkpoint<'_>,
) -> std::result::Result<TypeInfo, PeRttiError> {
    let module = scan::Module::from_image_under(image, options, checkpoint)?;
    scan::recover(&module, symbols, options, None, checkpoint)
}

/// Recover every ABI's types from the module **mapped in guest memory** at
/// `base` — a dump's module. The section table is read from the mapped
/// headers; a page the memory does not hold is zero in the scan and named
/// in a `PE0046` entry.
///
/// **Cost.** Since wave 6 task 11 fix round 1 the import list is read by
/// [`crate::pe_imports::read_pe_imports`] — the crate's one import reader,
/// with its ceilings — over the module's pages read as an image
/// ([`crate::pe_image::PeImage::from_mapped_memory`]): one extra copy of
/// `SizeOfImage` bytes and one load per call, bounded by
/// [`crate::limits::MAX_IMAGE_SIZE`] (twice that at the peak, the copy and
/// the loaded image). A module those pages cannot be loaded as (headers
/// the loader refuses) loses its imports, and the refusal is named in a
/// `PE0046` `Degraded` entry — an Itanium typeinfo is then not resolved
/// through an import.
pub fn recover_types_from_memory(
    memory: &dyn MemoryTrait,
    base: u64,
    symbols: Option<&dyn SymbolLookup>,
) -> Result<TypeInfo> {
    recover_types_from_memory_typed(memory, base, symbols).map_err(anyhow::Error::from)
}

/// [`recover_types_from_memory`] with its refusal typed.
pub fn recover_types_from_memory_typed(
    memory: &dyn MemoryTrait,
    base: u64,
    symbols: Option<&dyn SymbolLookup>,
) -> std::result::Result<TypeInfo, PeRttiError> {
    recover_types_from_memory_with(memory, base, symbols, &RecoverOptions::default())
}

/// [`recover_types_from_memory`] with [`RecoverOptions`] — including its
/// probe ([`RecoverOptions::with_cancel`], task R8):
/// [`PeRttiError::Cancelled`] once it answers `true`, never a recovery made
/// in part.
pub fn recover_types_from_memory_with(
    memory: &dyn MemoryTrait,
    base: u64,
    symbols: Option<&dyn SymbolLookup>,
    options: &RecoverOptions,
) -> std::result::Result<TypeInfo, PeRttiError> {
    let checkpoint = options.checkpoint();
    let recovered =
        scan::Module::from_memory(memory, base, options, &checkpoint).and_then(|module| {
            let recovered = scan::recover(&module, symbols, options, Some(memory), &checkpoint);
            if checkpoint.was_cancelled() {
                module.bury(&checkpoint);
            } else {
                // The copies this read made are freed on the reaper, not
                // between two asks of the probe (task K2 stage GREEN part 2).
                module.release(&checkpoint);
            }
            recovered
        });
    checkpoint.settle(recovered)
}
