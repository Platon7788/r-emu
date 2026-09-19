//! Blind RTTI fixtures for type recovery — wave 6, Tasks 6 and 6b, review
//! protocol seat 2.
//!
//! # What this is, and what it is not
//!
//! Hand-laid RTTI blobs for the three ABIs a Windows binary can carry —
//! MSVC (x86 and x64), Itanium (x86 and x64, statically linked and
//! imported `__cxxabiv1` vtables) and Rust trait-object vtables (x64) —
//! built into loadable in-memory PE images with `pe_fixture`'s builder,
//! each with an [`ExpectedImage`] stating what a reader that follows the
//! ABI documents must recover from it. Every byte below is stated from the
//! ABI document named beside it, **before any scanner existed**, by an
//! agent that has never read one: that is the review protocol's tautology
//! killer. The implementer passes these without editing them; a fixture
//! the implementer believes wrong is argued in the report and adjudicated
//! by the controller against the ABI text.
//!
//! Nothing here calls a scanner. The self-check
//! (`tests/blind_fixtures_selfcheck.rs`) loads every image, pins the
//! decoys' bytes, and pins the internal consistency of every `Expected`
//! against the image bytes it was laid beside — so the fixtures can fail
//! (flip one byte and watch), and so an `Expected` cannot drift from the
//! blob it describes.
//!
//! # Layout shared by every image
//!
//! * `.text` at [`TEXT_RVA`]: one 16-byte stub per virtual-method slot
//!   (`mov eax, tag; ret`), each its own `RUNTIME_FUNCTION` on x64 — Task
//!   6b's slot rule wants a code slot *inside some `RUNTIME_FUNCTION`* on
//!   x64, so the fixture gives it one per stub, as a linker would.
//! * `.rdata` at [`RDATA_RVA`]: vtables, locators, hierarchy descriptors,
//!   base-class arrays and descriptors, vbtables, typeinfos, strings, the
//!   `UNWIND_INFO`, and (Itanium imported form) the import directory.
//! * `.data` at [`DATA_RVA`]: **MSVC `TypeDescriptor`s live here and not in
//!   `.rdata`** — `type_info` objects are writable (the CRT caches the
//!   undecorated name in `spare`/`_UndecoratedName`), and MSVC puts
//!   `??_R0` in `.data`. A scanner that looks for `.?AV` only in
//!   read-only sections finds no class in these images.
//! * `.pdata` at [`PDATA_RVA`] on x64 only.
//! * Every image loads at its preferred base and carries no relocations,
//!   so every absolute pointer in it is a VA at that base. A dump's module
//!   has its relocations applied already; a disk file rdex loads at the
//!   preferred base needs none. Nothing below depends on `.reloc`.
//!
//! # Where I was unsure what the ABI says
//!
//! Each place is marked `ADJUDICATE:` in the `Expected` it affects, with
//! both readings, and collected in the report
//! (`task-6-blind-fixtures-report.md`). None of them changes a byte in an
//! image — they change what a reader is entitled to say about it.

#![allow(dead_code)]

use crate::pe_fixture::{
    DATA_RVA, DIRECTORY_IMPORT, Fixture, Library, PDATA_RVA, PREFERRED_BASE_32, PREFERRED_BASE_64,
    RDATA_RVA, Section, TEXT_RVA, Wanted, build_exception_blob, build_import_blob,
};

// ---------------------------------------------------------------------------
// Pointer width, and a byte allocator that knows where it is
// ---------------------------------------------------------------------------

/// The pointer width of an image: 4 (PE32) or 8 (PE32+).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Width(pub usize);

impl Width {
    pub const X86: Width = Width(4);
    pub const X64: Width = Width(8);

    pub fn is_64(self) -> bool {
        self.0 == 8
    }

    pub fn base(self) -> u64 {
        if self.is_64() {
            PREFERRED_BASE_64
        } else {
            PREFERRED_BASE_32
        }
    }

    fn fixture(self) -> Fixture {
        if self.is_64() {
            Fixture::x64()
        } else {
            Fixture::x86()
        }
    }

    pub fn label(self) -> &'static str {
        if self.is_64() { "x64" } else { "x86" }
    }
}

/// A section's bytes under construction: an RVA cursor, aligned reservations,
/// and typed writes at an RVA. Every structure below is *reserved* first and
/// *filled* second, because almost all of them point at each other.
pub struct Blob {
    pub rva: u32,
    pub bytes: Vec<u8>,
}

impl Blob {
    pub fn new(rva: u32) -> Self {
        Blob {
            rva,
            bytes: Vec::new(),
        }
    }

    /// RVA of the next byte.
    pub fn here(&self) -> u32 {
        self.rva + self.bytes.len() as u32
    }

    /// Pad to `align` and return the RVA that follows.
    pub fn align(&mut self, align: usize) -> u32 {
        while !self.bytes.len().is_multiple_of(align) {
            self.bytes.push(0);
        }
        self.here()
    }

    /// Reserve `len` zero bytes at `align`; returns their RVA.
    pub fn reserve(&mut self, len: usize, align: usize) -> u32 {
        let at = self.align(align);
        self.bytes.resize(self.bytes.len() + len, 0);
        at
    }

    pub fn push_bytes(&mut self, bytes: &[u8]) -> u32 {
        let at = self.here();
        self.bytes.extend_from_slice(bytes);
        at
    }

    pub fn push_u32(&mut self, value: u32) -> u32 {
        self.push_bytes(&value.to_le_bytes())
    }

    pub fn push_u64(&mut self, value: u64) -> u32 {
        self.push_bytes(&value.to_le_bytes())
    }

    pub fn push_ptr(&mut self, width: Width, value: u64) -> u32 {
        if width.is_64() {
            self.push_u64(value)
        } else {
            self.push_u32(u32::try_from(value).expect("a 32-bit image's pointer fits in 32 bits"))
        }
    }

    fn offset(&self, rva: u32) -> usize {
        assert!(
            rva >= self.rva && rva < self.here(),
            "RVA {rva:#x} is outside this blob ({:#x}..{:#x})",
            self.rva,
            self.here()
        );
        (rva - self.rva) as usize
    }

    pub fn write_u32_at(&mut self, rva: u32, value: u32) {
        let at = self.offset(rva);
        self.bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    pub fn write_i32_at(&mut self, rva: u32, value: i32) {
        self.write_u32_at(rva, value as u32);
    }

    pub fn write_u64_at(&mut self, rva: u32, value: u64) {
        let at = self.offset(rva);
        self.bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }

    pub fn write_ptr_at(&mut self, width: Width, rva: u32, value: u64) {
        if width.is_64() {
            self.write_u64_at(rva, value);
        } else {
            self.write_u32_at(
                rva,
                u32::try_from(value).expect("a 32-bit image's pointer fits in 32 bits"),
            );
        }
    }

    pub fn read_u32_at(&self, rva: u32) -> u32 {
        let at = self.offset(rva);
        u32::from_le_bytes(self.bytes[at..at + 4].try_into().unwrap())
    }
}

// ---------------------------------------------------------------------------
// Code stubs and the exception directory
// ---------------------------------------------------------------------------

/// The `.text` section: one stub per method slot, each `mov eax, imm32; ret`
/// padded to 16 bytes, and each a `RUNTIME_FUNCTION` on x64.
pub struct Text {
    pub blob: Blob,
    /// `(begin, end)` RVAs of every stub, in emission order.
    pub functions: Vec<(u32, u32)>,
}

impl Text {
    pub fn new() -> Self {
        Text {
            blob: Blob::new(TEXT_RVA),
            functions: Vec::new(),
        }
    }

    /// Emit one stub and return its RVA. `tag` is returned in `eax` so a
    /// test that ever executes a slot can tell which one it reached.
    pub fn stub(&mut self, tag: u32) -> u32 {
        let at = self.blob.align(16);
        self.blob.push_bytes(&[0xB8]);
        self.blob.push_u32(tag);
        self.blob.push_bytes(&[0xC3]);
        self.functions.push((at, at + 6));
        at
    }

    /// The stub's VA.
    pub fn stub_va(&mut self, width: Width, tag: u32) -> u64 {
        width.base() + u64::from(self.stub(tag))
    }
}

impl Default for Text {
    fn default() -> Self {
        Self::new()
    }
}

/// A version-1 `UNWIND_INFO` with no codes, no handler: `Version 1 | Flags
/// 0`, `SizeOfProlog 0`, `CountOfCodes 0`, `FrameRegister/Offset 0`. Four
/// bytes; every stub shares one (MSVC folds identical infos too).
pub const EMPTY_UNWIND_INFO: [u8; 4] = [0x01, 0x00, 0x00, 0x00];

// ---------------------------------------------------------------------------
// The Expected vocabulary, shared by the three ABIs
// ---------------------------------------------------------------------------

/// Which ABI an image speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExpectedAbi {
    Msvc,
    Itanium,
    Rust,
}

/// Where a base subobject is, as the ABI states it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExpectedOffset {
    /// MSVC `PMD.mdisp` with `pdisp == -1`, or an Itanium non-virtual base's
    /// `__offset_flags >> 8`: an offset in the object.
    Fixed(i64),
    /// MSVC `PMD` with `pdisp != -1`: the vbptr is at `pdisp` in the object
    /// and the base's offset from the vbptr is the `i32` at `vdisp` bytes
    /// into the vbtable. `resolved` is that offset in the complete object,
    /// computed from the vbtable **in this image** at `vbtable_va` — the
    /// fixture states it so a test can check a reader that resolves through
    /// a vbtable it was handed; a reader reading the image alone reports
    /// `pdisp`/`vdisp` and cannot know `resolved`.
    ///
    /// `mdisp` is added in both cases (the CRT's `PMDtoOffset`: `off =
    /// pdisp >= 0 ? pdisp + vbtable[vdisp] : 0; off += mdisp`): for a
    /// non-virtual base *of* a virtual base it is the base's offset inside
    /// the virtual base subobject, and dropping it is wrong by that much.
    ThroughVbtable {
        mdisp: i32,
        pdisp: i32,
        vdisp: i32,
        vbtable_va: u64,
        resolved: i64,
    },
    /// Itanium virtual base: `__offset_flags >> 8` is **negative** and is the
    /// offset *in the class's own primary vtable* (relative to its address
    /// point) of the vbase offset word — not an object offset. `resolved` is
    /// the vbase offset word read from the vtable in this image.
    ///
    /// ADJUDICATE: the interface has `Fixed(i64)` ("mdisp / Itanium offset")
    /// and `ThroughVbtable` (MSVC-shaped). Neither names "an offset into the
    /// vtable". Reading A: `Fixed(vtable_offset)` with `is_virtual: true`
    /// and the consumer knowing the ABI. Reading B: a third variant. The
    /// fixture states the number and its meaning; the variant is the
    /// controller's.
    ItaniumVbaseOffsetInVtable { vtable_offset: i64, resolved: i64 },
}

/// One base of a class, as the ABI lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpectedBase {
    /// The base's raw (mangled) name, as [`ExpectedClass::raw_name`].
    pub base_raw_name: String,
    pub offset: ExpectedOffset,
    pub is_virtual: bool,
    /// Itanium: `__public_mask` (2). MSVC: `Some((attributes & 0x0c) == 0)`
    /// — `BCD_PRIVORPROTINCOMPOBJ` (0x04) and `BCD_PRIVORPROTBASE` (0x08)
    /// both make the base non-public to `__RTDynamicCast`. ADJUDICATE: the
    /// interface says `None` for MSVC; the bits are in the bytes and the
    /// fixture states them (seat 1, item 1).
    pub is_public: Option<bool>,
    /// The raw attribute word: MSVC `BCD.attributes`; Itanium the low byte
    /// of `__offset_flags`.
    pub raw_attributes: u32,
    /// MSVC `BCD_AMBIGUOUS` (0x02): the base is reachable by more than one
    /// non-virtual path. Itanium: `false` (the class-level
    /// `__non_diamond_repeat_mask` says it).
    pub is_ambiguous: bool,
    /// MSVC: `BCD_NOTVISIBLE` (0x01) clear. Itanium: `true`.
    pub is_visible: bool,
    /// 1 for a direct base, 2 for a base's base, … — the nesting depth in
    /// the MSVC base-class array's pre-order tree. Itanium typeinfos list
    /// direct bases only, so every Itanium entry is depth 1.
    pub depth: u32,
}

/// The linker's names for a class's RTTI objects — what `SymFromAddr` says
/// at each address, which Task 6's naming rule holds `VTable::symbol` and
/// the RTTI objects to.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExpectedSymbols {
    /// `??_R0?AVBase@fx@@@8` / `_ZTIN2fx4BaseE`
    pub type_descriptor: String,
    /// `??_R3Base@fx@@8` (MSVC only)
    pub class_hierarchy_descriptor: String,
    /// `??_R2Base@fx@@8` (MSVC only)
    pub base_class_array: String,
    /// `??_R1A@?0A@EA@Base@fx@@8`, one per base-class-array entry including
    /// the class's own (MSVC only)
    pub base_class_descriptors: Vec<String>,
    /// `_ZTSN2fx4BaseE` (Itanium only)
    pub type_name_string: String,
}

/// What kind of RTTI object a byte range is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RttiKind {
    /// `??_R0` / `_ZTI`
    TypeDescriptor,
    /// `??_R3`
    ClassHierarchyDescriptor,
    /// `??_R2`
    BaseClassArray,
    /// `??_R1`, one per array entry
    BaseClassDescriptor,
    /// `??_R4`, one per vftable
    CompleteObjectLocator,
    /// `_ZTS`
    TypeName,
    /// `_ZTV` — the group, from its first word
    VTableGroup,
    /// `_ZTC`
    ConstructionVTable,
    /// `_ZTT`
    Vtt,
}

/// One nameable RTTI object: where it is, how long, and the linker's name
/// for it (seat 1, item 6: every `??_R1`–`??_R4` and `_ZT*` object).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpectedRttiObject {
    pub va: u64,
    pub len: usize,
    pub kind: RttiKind,
    pub symbol: String,
}

/// What a TypeDescriptor / typeinfo describes (seat 1, items 7 and 20).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TdKind {
    /// `.?AV` / an Itanium class typeinfo — becomes a `Class`.
    Class,
    /// `.?AU` — becomes a `Class`.
    Struct,
    /// MSVC `.H` (int): a type descriptor for a thrown/caught builtin —
    /// not a class, must not appear in `classes` or `roots()`.
    Builtin,
    /// Itanium `__fundamental_type_info` (`_ZTIi`) — not a class.
    Fundamental,
    /// Itanium `__pointer_type_info` (`_ZTIPN2fx4BaseE`): `{ vptr, name,
    /// __flags u32, __pointee ptr }` — not a class; `pointee` names one.
    Pointer { pointee: String },
}

/// One type descriptor / typeinfo object, class-like or not.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpectedTypeDescriptor {
    pub raw_name: String,
    pub demangled: String,
    pub va: u64,
    pub kind: TdKind,
}

/// A C-style COM object: a vtable of code slots with `QueryInterface`,
/// `AddRef`, `Release` first, an object whose first word points at it, and
/// an IID that may or may not sit beside that pointer (seat 1, item 46).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpectedCom {
    pub name: &'static str,
    /// The vtable's first slot.
    pub vtable_va: u64,
    pub slots: Vec<u64>,
    /// The object's `lpVtbl` word, in `.data`.
    pub object_pointer_va: u64,
    /// The IID the object is for, when a reader may claim one: only when
    /// its 16 bytes lie within 64 bytes of `object_pointer_va`, in the same
    /// section. `None` when the IID lives in another section: it must not
    /// be guessed, and `interface` must then be `None` too.
    pub iid: Option<[u8; 16]>,
    pub iid_va: Option<u64>,
    /// `iid_va - object_pointer_va` when `iid` is `Some`.
    pub iid_distance: Option<i64>,
    /// From the well-known table when `iid` is `Some` and known.
    pub interface: Option<&'static str>,
    /// Where the IID actually is when `iid` is `None` (for the self-check
    /// and so a reader that *does* find it can be shown to have guessed).
    pub iid_elsewhere_va: Option<u64>,
}

/// One class, as a reader must report it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpectedClass {
    /// `.?AVBase@fx@@` (MSVC: the TypeDescriptor's `name`) or `_ZTSN2fx4BaseE`
    /// (Itanium: `_ZTS` + the bytes `__type_name` points at).
    pub raw_name: String,
    /// `class fx::Base` — the `UnDecorateSymbolName` form with the
    /// `` `RTTI Type Descriptor' `` suffix stripped, as Task 0's
    /// `HIERARCHY_TYPE_DESCRIPTORS` pins it (MSVC), or `fx::Base` as its
    /// `ITANIUM_TYPEINFO_NAMES` pins it (Itanium). ADJUDICATE: the interface
    /// comment shows `std::basic_string<…>` without the `class` keyword;
    /// the repo's own tables keep it for MSVC. The fixture follows the
    /// tables.
    pub demangled: String,
    /// The `TypeDescriptor` (MSVC) / `_ZTI` typeinfo object (Itanium) VA.
    pub type_descriptor_va: u64,
    /// MSVC: every entry of the base-class array after the class's own, in
    /// array order (a pre-order walk of the hierarchy, with `depth`).
    /// Itanium: the direct bases in `__base_info` order.
    pub bases: Vec<ExpectedBase>,
    /// MSVC `CHD.attributes & 1`; Itanium: more than one base.
    pub is_multiple_inheritance: bool,
    /// MSVC `CHD.attributes & 2`; Itanium: any `__virtual_mask` base.
    pub is_virtual_inheritance: bool,
    /// MSVC: the base-class array repeats a base with `pdisp != -1`;
    /// Itanium: `__flags & __diamond_shaped_mask` (2).
    pub is_diamond: bool,
    /// Itanium `__flags & __non_diamond_repeat_mask` (1). MSVC: the array
    /// repeats a base with `pdisp == -1` at distinct `mdisp`s (two
    /// subobjects of one base; `is_diamond` is one subobject via two paths).
    pub is_non_diamond_repeat: bool,
    /// MSVC `CHD.attributes & 4` (`CHD_AMBIGUOUS`). Itanium: `false`.
    pub is_ambiguous_hierarchy: bool,
    /// Every RTTI object of this class with its VA, length and name:
    /// MSVC — the TD, the CHD, the BCA, one BCD per array entry (the
    /// class's own first), one COL per vftable; Itanium — the typeinfo, the
    /// `_ZTS` string, the vtable group.
    pub rtti_objects: Vec<ExpectedRttiObject>,
    /// The address points of every vtable this class owns — every COL whose
    /// `pTypeDescriptor` is this class's (MSVC); every vtable whose header's
    /// `typeinfo*` is this class's typeinfo, construction vtables excluded
    /// (Itanium; see [`ExpectedVTable::kind`]).
    pub vtable_vas: Vec<u64>,
    pub symbols: ExpectedSymbols,
}

/// What kind of vtable an address point is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExpectedVTableKind {
    /// The vtable at the class's own offset 0 (Itanium primary; MSVC the
    /// COL with `offset == 0`) or a class's only vtable.
    Primary,
    /// A vtable serving a base subobject at a non-zero offset.
    Secondary,
    /// An Itanium construction vtable (`_ZTC…`): the same shape as a
    /// vtable, the header's `typeinfo*` names the base class *under
    /// construction*, reached through the VTT. ADJUDICATE: reading A — it
    /// is a vtable of that base class and is reported as one (the typeinfo
    /// says so; IDA names it `construction vtable for Left-in-Diamond`).
    /// Reading B — it is not in the base class's `vtables` (a consumer
    /// naming `Left`'s methods through it would be right, but a consumer
    /// counting `Left`'s subobject vtables would now count Diamond's). The
    /// fixture lists them separately and excludes them from
    /// [`ExpectedClass::vtable_vas`].
    Construction { of_class: String, in_class: String },
    /// A Rust trait-object vtable: see [`ExpectedRustTable`].
    Rust,
}

/// One vtable, as a reader must report it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpectedVTable {
    /// The address point: the first method slot. On MSVC the COL pointer is
    /// the word before it; on Itanium `offset_to_top` and `typeinfo*` are the
    /// two words before it (and vcall/vbase offsets before those).
    pub va: u64,
    pub kind: ExpectedVTableKind,
    /// [`ExpectedClass::raw_name`] of the class the COL / typeinfo names.
    pub class_raw_name: String,
    /// MSVC `COL.offset`; Itanium `-offset_to_top`.
    pub subobject_offset: i64,
    /// MSVC `COL.cdOffset` when non-zero.
    pub constructor_displacement: Option<i32>,
    /// The method slots, in order, until the shape ends: the next COL /
    /// header, a non-code word, or the section end (Task 6b's slot rule).
    pub slots: Vec<u64>,
    /// How many words precede the address point and belong to this vtable:
    /// MSVC 1 (the COL pointer); Itanium 2 (`offset_to_top`, `typeinfo`)
    /// plus the vbase offsets (a primary vtable of a class with virtual
    /// bases) or vcall offsets (a virtual base's secondary vtable) before
    /// them — none of which is a code pointer.
    pub header_words: usize,
    /// `??_7Base@fx@@6B@`, `??_7Multi@fx@@6BIWidget@fx@@@`, `_ZTVN2fx4BaseE`,
    /// `_ZTC…` — the linker's name for the object this address point is in.
    /// **Itanium: the `_ZTV` symbol is at the start of the vtable object
    /// (`offset_to_top`), two words before the address point** — Itanium
    /// C++ ABI 2.5.2: "the vtable symbol refers to the start of the array";
    /// vptrs point at the address point. Task 6's brief says the symbol
    /// points at the address point; that is a misreading and
    /// [`ExpectedVTable::symbol_va`] states where the symbol actually is.
    pub symbol: String,
    /// Where `symbol` resolves: MSVC — the address point itself (`??_7` names
    /// the first slot); Itanium — `va - 2 * width - (vbase/vcall words)`,
    /// the start of the vtable object.
    pub symbol_va: u64,
    /// MSVC: the COL's VA and its `??_R4` name; Itanium: the typeinfo the
    /// header names (same as the class's `type_descriptor_va`).
    pub locator_va: u64,
    pub locator_symbol: String,
}

/// A byte range that looks like a structure and is not one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decoy {
    pub what: &'static str,
    pub va: u64,
    pub len: usize,
    /// `true`: a reader reporting a class or vtable at `va` (or the vtable
    /// that points at it) is wrong. `false`: ADJUDICATE — see `note`.
    pub must_not_report: bool,
    /// The address of the vtable-shaped run that points at this decoy, if
    /// one was laid — that run must not be reported as a vtable of any class.
    pub vtable_va: Option<u64>,
    pub note: &'static str,
}

/// A structure the reader must refuse or degrade **by name**, never crash on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpectedDegradation {
    pub class_raw_name: String,
    pub reason: &'static str,
}

/// A place where the ABI reading is the controller's to settle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Adjudication {
    pub subject: String,
    pub reading_a: &'static str,
    pub reading_b: &'static str,
}

/// A Rust trait-object vtable shape and what the shape rule says about it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpectedRustTable {
    pub name: &'static str,
    /// Where the `[drop_in_place, size, align, …]` run begins.
    pub va: u64,
    pub drop_in_place: u64,
    pub size: u64,
    pub align: u64,
    /// The method slots after the header, in order.
    pub methods: Vec<u64>,
    pub verdict: RustVerdict,
    pub note: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RustVerdict {
    /// A `RustVTable { size, align, methods: methods.len() }` at `va`.
    Accept,
    /// Not a Rust vtable: the header fails the shape rule for the reason
    /// named. What the run *is* then (a run of code slots ending at the
    /// `size` word, or nothing) is stated in `note`.
    Reject(&'static str),
    /// See [`Adjudication`].
    Adjudicate(Adjudication),
}

/// Everything a reader must recover from one image.
#[derive(Clone, Debug)]
pub struct ExpectedImage {
    pub name: String,
    pub abi: ExpectedAbi,
    pub width: Width,
    /// The PE file, for `PeImage::load`.
    pub file: Vec<u8>,
    /// The base every VA below is relative to (the preferred base).
    pub base: u64,
    pub classes: Vec<ExpectedClass>,
    /// Every type descriptor / typeinfo in the image, class-like or not —
    /// the class-like ones are also in `classes`; the others must not be.
    pub type_descriptors: Vec<ExpectedTypeDescriptor>,
    pub vtables: Vec<ExpectedVTable>,
    /// C-style COM objects (MSVC images).
    pub com: Vec<ExpectedCom>,
    /// Itanium: the VTT (`_ZTT`) as `(va, entries)` — entries are address
    /// points, some of them construction vtables'.
    pub vtt: Option<(u64, Vec<u64>)>,
    pub rust_tables: Vec<ExpectedRustTable>,
    /// Runs of three code pointers that are `FnSlice { len: 3 }` and nothing
    /// else, as `(va, slots)`.
    pub fn_slices: Vec<(u64, Vec<u64>)>,
    pub decoys: Vec<Decoy>,
    pub degraded: Vec<ExpectedDegradation>,
    pub adjudicate: Vec<Adjudication>,
    /// The `RUNTIME_FUNCTION` ranges as `(begin_rva, end_rva)` (x64 only).
    pub functions: Vec<(u32, u32)>,
    /// MSVC: the `type_info` vftable's address point — what every
    /// `TypeDescriptor.pVFTable` in the image equals (the x86 self-check).
    pub type_info_vftable_va: Option<u64>,
    /// Itanium: the `__cxxabiv1` vtable address points a typeinfo's `vptr`
    /// may equal, keyed by the vtable's x64 import name
    /// (`_ZTVN10__cxxabiv117__class_type_infoE`, …). Statically linked:
    /// address points inside this image. Imported: `IAT slot VA + 2 * width`
    /// (see [`ITANIUM_IMPORT_NOTE`]).
    pub cxxabi_vtables: Vec<(&'static str, u64)>,
    /// Itanium imported form: the IAT slot VAs by import name.
    pub cxxabi_imports: Vec<(&'static str, u64)>,
    pub notes: Vec<&'static str>,
}

impl ExpectedImage {
    pub fn class(&self, raw_name: &str) -> &ExpectedClass {
        self.classes
            .iter()
            .find(|class| class.raw_name == raw_name)
            .unwrap_or_else(|| panic!("{}: no expected class {raw_name}", self.name))
    }

    pub fn type_descriptor(&self, raw_name: &str) -> &ExpectedTypeDescriptor {
        self.type_descriptors
            .iter()
            .find(|td| td.raw_name == raw_name)
            .unwrap_or_else(|| panic!("{}: no expected type descriptor {raw_name}", self.name))
    }

    /// The abi vtable address point for an x64 import name (Itanium).
    pub fn cxxabi_vtable(&self, name: &str) -> u64 {
        self.cxxabi_vtables
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, va)| *va)
            .unwrap_or_else(|| panic!("{}: no abi vtable {name}", self.name))
    }

    pub fn vtable(&self, va: u64) -> &ExpectedVTable {
        self.vtables
            .iter()
            .find(|vtable| vtable.va == va)
            .unwrap_or_else(|| panic!("{}: no expected vtable at {va:#x}", self.name))
    }

    /// The mapped image bytes, RVA-indexed, straight from the file's
    /// section table — for the self-check, which must not depend on
    /// `PeImage` agreeing with the builder.
    pub fn rva(&self, va: u64) -> u32 {
        u32::try_from(va - self.base).expect("a VA inside the image")
    }
}

// ---------------------------------------------------------------------------
// MSVC number and symbol encoding — for the linker's names
// ---------------------------------------------------------------------------

/// MSVC's encoding of a (signed) number inside a mangled name — the numbers
/// in `??_R1<mdisp>@<pdisp>@<vdisp>@<attributes>@…`:
///
/// * `0` is `A@`;
/// * `1..=10` is the single digit `0..=9` (value − 1);
/// * anything larger is its hex digits with `A`..`P` for `0`..`F`, then `@`;
/// * a negative value is `?` followed by the encoding of its magnitude.
///
/// Held against three names taken from shipped binaries in the self-check:
/// `??_R1A@?0A@EA@…` is `(0, -1, 0, 0x40)`, `??_R1A@33EA@…` is `(0, 4, 4,
/// 0x40)`, `??_R1BA@?0A@EA@…` is `(16, -1, 0, 0x40)`.
pub fn msvc_number(value: i64) -> String {
    if value < 0 {
        return format!("?{}", msvc_number(-value));
    }
    if value == 0 {
        return "A@".to_string();
    }
    if value <= 10 {
        return ((b'0' + (value - 1) as u8) as char).to_string();
    }
    let hex = format!("{value:X}");
    let mut out = String::new();
    for digit in hex.bytes() {
        let nibble = match digit {
            b'0'..=b'9' => digit - b'0',
            b'A'..=b'F' => digit - b'A' + 10,
            _ => unreachable!(),
        };
        out.push((b'A' + nibble) as char);
    }
    out.push('@');
    out
}

/// `.?AVBase@fx@@` → `Base@fx@@`: the qualified name without the type-kind
/// prefix, which is what the `??_7`/`??_R1`–`??_R4` shapes carry.
pub fn msvc_qualified(raw: &str) -> &str {
    let body = raw
        .strip_prefix(".?A")
        .expect("an MSVC type descriptor name starts with .?A");
    if let Some(rest) = body.strip_prefix("W4") {
        rest
    } else {
        &body[1..]
    }
}

/// The MSVC RTTI symbol shapes for a type-descriptor name.
pub mod msvc_symbols {
    use super::{msvc_number, msvc_qualified};

    /// `??_R0?AVBase@fx@@@8`
    pub fn type_descriptor(raw: &str) -> String {
        format!("??_R0{}@8", &raw[1..])
    }
    /// `??_R3Base@fx@@8`
    pub fn class_hierarchy_descriptor(raw: &str) -> String {
        format!("??_R3{}8", msvc_qualified(raw))
    }
    /// `??_R2Base@fx@@8`
    pub fn base_class_array(raw: &str) -> String {
        format!("??_R2{}8", msvc_qualified(raw))
    }
    /// `??_R1A@?0A@EA@Base@fx@@8` — `mdisp`, `pdisp`, `vdisp`, `attributes`.
    pub fn base_class_descriptor(
        raw: &str,
        mdisp: i32,
        pdisp: i32,
        vdisp: i32,
        attrs: u32,
    ) -> String {
        format!(
            "??_R1{}{}{}{}{}8",
            msvc_number(i64::from(mdisp)),
            msvc_number(i64::from(pdisp)),
            msvc_number(i64::from(vdisp)),
            msvc_number(i64::from(attrs)),
            msvc_qualified(raw)
        )
    }
    /// `??_7Base@fx@@6B@`, or `??_7Multi@fx@@6BIWidget@fx@@@` for the vftable
    /// a class with more than one carries for `for_base`.
    pub fn vftable(raw: &str, for_base: Option<&str>) -> String {
        match for_base {
            None => format!("??_7{}6B@", msvc_qualified(raw)),
            Some(base) => format!("??_7{}6B{}@", msvc_qualified(raw), msvc_qualified(base)),
        }
    }
    /// `??_R4Base@fx@@6B@` / `??_R4Multi@fx@@6BIWidget@fx@@@`
    pub fn complete_object_locator(raw: &str, for_base: Option<&str>) -> String {
        match for_base {
            None => format!("??_R4{}6B@", msvc_qualified(raw)),
            Some(base) => format!("??_R4{}6B{}@", msvc_qualified(raw), msvc_qualified(base)),
        }
    }
    /// `??_8Left@fx@@7B@` / `??_8Diamond@fx@@7BLeft@fx@@@`
    pub fn vbtable(raw: &str, for_base: Option<&str>) -> String {
        match for_base {
            None => format!("??_8{}7B@", msvc_qualified(raw)),
            Some(base) => format!("??_8{}7B{}@", msvc_qualified(raw), msvc_qualified(base)),
        }
    }
}

// ---------------------------------------------------------------------------
// MSVC RTTI — the layouts, stated
// ---------------------------------------------------------------------------
//
// `RTTICompleteObjectLocator` (the object the word before a vftable's
// address point points at; `??_R4`):
//
//   x64 (24 bytes)                         x86 (20 bytes)
//   +0  signature      u32  = 1 (COL_SIG_REV1)   +0  signature   u32 = 0 (COL_SIG_REV0)
//   +4  offset         u32  subobject offset     +4  offset      u32
//   +8  cdOffset       u32  vtordisp displacement +8 cdOffset    u32
//   +12 pTypeDescriptor  u32 RVA                 +12 pTypeDescriptor  u32 VA (absolute)
//   +16 pClassDescriptor u32 RVA                 +16 pClassDescriptor u32 VA (absolute)
//   +20 pSelf          u32 RVA of this COL       (no pSelf)
//
// The x64 self-check is `pSelf == the COL's own RVA`; x86 has none, and the
// check becomes "the TypeDescriptor's `pVFTable` is `type_info`'s vftable,
// which every TypeDescriptor in the image shares".
//
// `TypeDescriptor` (`??_R0`, in `.data`):
//   +0  pVFTable   ptr   `??_7type_info@@6B@`'s address point
//   +W  spare      ptr   0 (the CRT caches the undecorated name here)
//   +2W name       char[] NUL-terminated, `.?AV…@@` / `.?AU…@@` / `.?AW4…@@`
//
// `RTTIClassHierarchyDescriptor` (`??_R3`, 16 bytes):
//   +0  signature      u32 = 0
//   +4  attributes     u32 bit 0 CHD_MULTINH, bit 1 CHD_VIRTINH, bit 2 CHD_AMBIGUOUS
//   +8  numBaseClasses u32 entries in the array, the class's own included
//   +12 pBaseClassArray u32 RVA (x64) / VA (x86)
//
// `RTTIBaseClassArray` (`??_R2`): numBaseClasses × u32 — RVAs (x64) or VAs
// (x86) of `RTTIBaseClassDescriptor`s. **No terminator is laid, on purpose:**
// the structure that follows begins immediately, so a reader that walks
// until a zero word instead of `numBaseClasses` reads the next structure as
// a base.
//
// `RTTIBaseClassDescriptor` (`??_R1`, 28 bytes):
//   +0  pTypeDescriptor    u32 RVA (x64) / VA (x86)
//   +4  numContainedBases  u32 size of this entry's subtree, itself excluded
//   +8  where.mdisp        i32 member displacement (0 for a virtual base)
//   +12 where.pdisp        i32 vbptr displacement, -1 when not virtual
//   +16 where.vdisp        i32 displacement inside the vbtable
//   +20 attributes         u32 0x40 BCD_HASPCHD (+ 0x01 NOTVISIBLE, 0x02 AMBIGUOUS,
//                              0x04 PRIVORPROTINCOMPOBJ, 0x08 PRIVORPROTBASE,
//                              0x10 VBOFCONTOBJ, 0x20 NONPOLYMORPHIC — rttidata.h)
//   +24 pClassDescriptor   u32 RVA (x64) / VA (x86) of the *base's* CHD
//
// The array is a pre-order walk of the hierarchy: entry 0 is the class
// itself with `numContainedBases` = everything after it; each direct base
// follows with its own subtree of `numContainedBases` entries. That is the
// only way the tree is rebuilt — a flat read loses which base is whose.
//
// A vbtable (`??_8`): i32 words; word 0 is the offset from the vbptr back
// to the class start (0 when the vbptr is at 0), word at `vdisp` bytes is
// the virtual base's offset from the vbptr.
//
// A vftable (`??_7`): [COL pointer (ptr)] then the method slots; the symbol
// and every vptr name the first slot. Task 6b's slot rule ends the run at
// the next COL pointer, at a non-code word, or at the section end.

/// One entry of a class's base-class array after its own entry.
#[derive(Clone, Debug)]
struct BcaEntry {
    class: usize,
    contained: u32,
    mdisp: i32,
    pdisp: i32,
    vdisp: i32,
    attrs: u32,
    depth: u32,
}

/// One vftable of a class.
#[derive(Clone, Debug)]
struct MsvcVt {
    offset: u32,
    cd_offset: u32,
    slots: u32,
    for_base: Option<usize>,
}

/// One vbtable of a class.
#[derive(Clone, Debug)]
struct MsvcVb {
    at_object_offset: u32,
    words: Vec<i32>,
    for_base: Option<usize>,
}

#[derive(Clone, Debug)]
struct MsvcClass {
    raw: &'static str,
    demangled: &'static str,
    chd_attrs: u32,
    bca: Vec<BcaEntry>,
    vtables: Vec<MsvcVt>,
    vbtables: Vec<MsvcVb>,
    is_diamond: bool,
    /// The array repeats a base non-virtually (two subobjects).
    repeated: bool,
}

/// The `type_info` vftable slot count: one (`??_Gtype_info@@UEAAPEAXI@Z`).
const TYPE_INFO_SLOTS: u32 = 1;

/// The hierarchy every MSVC image carries (namespace `fx`), with the
/// offsets in terms of the pointer width `w`:
///
/// * `type_info`            — the CRT's; its vftable is what every
///   TypeDescriptor's `pVFTable` names. 1 slot.
/// * `Base`                 — root. `[vptr][int value_]`, sizeof 2w. 3 slots.
/// * `Single : Base`        — single inheritance. 3 slots.
/// * `IWidget`              — a struct (`.?AU`), 1 slot.
/// * `Multi : Base, IWidget`— MI. Base at 0, IWidget at 2w. Two vftables,
///   `6BBase@fx@@@` at 0 and `6BIWidget@fx@@@` at 2w, both COLs naming one
///   TypeDescriptor (the "TD shared by two COLs" case).
/// * `Left : virtual Base`  — `[vbptr][int left_][Base at 2w]`. No own
///   vfptr (its only virtual functions are Base's), so its one vftable
///   serves the Base subobject: COL offset 2w. vbtable `[0, 2w]`; the BCA's
///   Base entry is `(mdisp 0, pdisp 0, vdisp 4)`.
/// * `Right : virtual Base` — the same shape.
/// * `Diamond : Left, Right`— `[Left 0..2w][Right 2w..4w][Base 4w..6w]`. BCA
///   `[Diamond(4), Left(1), Base(0; p 0, v 4), Right(1; m 2w), Base(0; p 2w,
///   v 4)]`: Base repeated with `pdisp != -1` — the diamond. CHD attributes
///   MI|VI = 3. One vftable at COL offset 4w. Two vbtables.
/// * `VBase`                — root, 2 slots.
/// * `Displaced : virtual VBase` — `[vbptr][int seen_][vtordisp at 3w-4]
///   [VBase at 3w]`: the derived class calls the overridden virtual from
///   its constructor, so MSVC lays a vtordisp field just before the
///   virtual base and the COL says `cdOffset = 4`. One vftable, COL
///   `offset 3w, cdOffset 4`.
/// * `Hidden : private Base` — the BCD for Base carries
///   `BCD_PRIVORPROTBASE` (0x08): attributes 0x48, symbol
///   `??_R1A@?0A@EI@Base@fx@@8`, `is_public: Some(false)`.
/// * `A2 : Base`, `B2 : Base`, `Rep : A2, B2` — a repeated **non-virtual**
///   base: Base twice in the array with `pdisp == -1` at `mdisp` 0 and 2w,
///   both entries `BCD_AMBIGUOUS` (0x42, `??_R1…GC@Base@fx@@8`), the CHD
///   `CHD_MULTINH | CHD_AMBIGUOUS` (5). Two vftables. Not a diamond.
/// * `X` (root, 1 slot, `[vptr][int]`), `VB : X, Base` (Base at 2w),
///   `D : virtual VB` — a non-virtual base **of** a virtual base: D's
///   array is `[D(3), VB(0,0,4), X(0,0,4), Base(mdisp 2w, pdisp 0, vdisp
///   4)]` — `pdisp != -1` **and** `mdisp != 0` together; the offset of Base
///   in D is `vbtable[vdisp] + mdisp = 2w + 2w = 4w`. D has no own vfptr;
///   its two vftables serve X-in-VB-in-D (COL offset 2w) and Base-in-VB-
///   in-D (COL offset 4w).
/// * `NoVt` — a struct with a TypeDescriptor and a CHD but **no vftable
///   and no COL** (a thrown type, a `novtable` interface): a type descriptor
///   object, not a class with vtables.
fn msvc_hierarchy(w: u32) -> Vec<MsvcClass> {
    const HASPCHD: u32 = 0x40;
    let entry = |class, contained, mdisp: i32, pdisp: i32, vdisp: i32, depth| BcaEntry {
        class,
        contained,
        mdisp,
        pdisp,
        vdisp,
        attrs: HASPCHD,
        depth,
    };
    let vt = |offset, cd_offset, slots, for_base| MsvcVt {
        offset,
        cd_offset,
        slots,
        for_base,
    };
    let w32 = w as i32;
    vec![
        // 0
        MsvcClass {
            raw: ".?AVtype_info@@",
            demangled: "class type_info",
            chd_attrs: 0,
            bca: vec![],
            vtables: vec![vt(0, 0, TYPE_INFO_SLOTS, None)],
            vbtables: vec![],
            is_diamond: false,
            repeated: false,
        },
        // 1
        MsvcClass {
            raw: ".?AVBase@fx@@",
            demangled: "class fx::Base",
            chd_attrs: 0,
            bca: vec![],
            vtables: vec![vt(0, 0, 3, None)],
            vbtables: vec![],
            is_diamond: false,
            repeated: false,
        },
        // 2
        MsvcClass {
            raw: ".?AVSingle@fx@@",
            demangled: "class fx::Single",
            chd_attrs: 0,
            bca: vec![entry(1, 0, 0, -1, 0, 1)],
            vtables: vec![vt(0, 0, 3, None)],
            vbtables: vec![],
            is_diamond: false,
            repeated: false,
        },
        // 3
        MsvcClass {
            raw: ".?AUIWidget@fx@@",
            demangled: "struct fx::IWidget",
            chd_attrs: 0,
            bca: vec![],
            vtables: vec![vt(0, 0, 1, None)],
            vbtables: vec![],
            is_diamond: false,
            repeated: false,
        },
        // 4
        MsvcClass {
            raw: ".?AVMulti@fx@@",
            demangled: "class fx::Multi",
            chd_attrs: 1,
            bca: vec![entry(1, 0, 0, -1, 0, 1), entry(3, 0, 2 * w32, -1, 0, 1)],
            vtables: vec![vt(0, 0, 3, Some(1)), vt(2 * w, 0, 1, Some(3))],
            vbtables: vec![],
            is_diamond: false,
            repeated: false,
        },
        // 5
        MsvcClass {
            raw: ".?AVLeft@fx@@",
            demangled: "class fx::Left",
            chd_attrs: 2,
            bca: vec![entry(1, 0, 0, 0, 4, 1)],
            vtables: vec![vt(2 * w, 0, 3, None)],
            vbtables: vec![MsvcVb {
                at_object_offset: 0,
                words: vec![0, 2 * w32],
                for_base: None,
            }],
            is_diamond: false,
            repeated: false,
        },
        // 6
        MsvcClass {
            raw: ".?AVRight@fx@@",
            demangled: "class fx::Right",
            chd_attrs: 2,
            bca: vec![entry(1, 0, 0, 0, 4, 1)],
            vtables: vec![vt(2 * w, 0, 3, None)],
            vbtables: vec![MsvcVb {
                at_object_offset: 0,
                words: vec![0, 2 * w32],
                for_base: None,
            }],
            is_diamond: false,
            repeated: false,
        },
        // 7
        MsvcClass {
            raw: ".?AVDiamond@fx@@",
            demangled: "class fx::Diamond",
            chd_attrs: 3,
            bca: vec![
                entry(5, 1, 0, -1, 0, 1),
                entry(1, 0, 0, 0, 4, 2),
                entry(6, 1, 2 * w32, -1, 0, 1),
                entry(1, 0, 0, 2 * w32, 4, 2),
            ],
            vtables: vec![vt(4 * w, 0, 3, None)],
            vbtables: vec![
                MsvcVb {
                    at_object_offset: 0,
                    words: vec![0, 4 * w32],
                    for_base: Some(5),
                },
                MsvcVb {
                    at_object_offset: 2 * w,
                    words: vec![0, 2 * w32],
                    for_base: Some(6),
                },
            ],
            is_diamond: true,
            repeated: false,
        },
        // 8
        MsvcClass {
            raw: ".?AVVBase@fx@@",
            demangled: "class fx::VBase",
            chd_attrs: 0,
            bca: vec![],
            vtables: vec![vt(0, 0, 2, None)],
            vbtables: vec![],
            is_diamond: false,
            repeated: false,
        },
        // 9
        MsvcClass {
            raw: ".?AVDisplaced@fx@@",
            demangled: "class fx::Displaced",
            chd_attrs: 2,
            bca: vec![entry(8, 0, 0, 0, 4, 1)],
            vtables: vec![vt(3 * w, 4, 2, None)],
            vbtables: vec![MsvcVb {
                at_object_offset: 0,
                words: vec![0, 3 * w32],
                for_base: None,
            }],
            is_diamond: false,
            repeated: false,
        },
        // 10
        MsvcClass {
            raw: ".?AVHidden@fx@@",
            demangled: "class fx::Hidden",
            chd_attrs: 0,
            bca: vec![BcaEntry {
                attrs: HASPCHD | 0x08,
                ..entry(1, 0, 0, -1, 0, 1)
            }],
            vtables: vec![vt(0, 0, 3, None)],
            vbtables: vec![],
            is_diamond: false,
            repeated: false,
        },
        // 11
        MsvcClass {
            raw: ".?AVA2@fx@@",
            demangled: "class fx::A2",
            chd_attrs: 0,
            bca: vec![entry(1, 0, 0, -1, 0, 1)],
            vtables: vec![vt(0, 0, 3, None)],
            vbtables: vec![],
            is_diamond: false,
            repeated: false,
        },
        // 12
        MsvcClass {
            raw: ".?AVB2@fx@@",
            demangled: "class fx::B2",
            chd_attrs: 0,
            bca: vec![entry(1, 0, 0, -1, 0, 1)],
            vtables: vec![vt(0, 0, 3, None)],
            vbtables: vec![],
            is_diamond: false,
            repeated: false,
        },
        // 13
        MsvcClass {
            raw: ".?AVRep@fx@@",
            demangled: "class fx::Rep",
            chd_attrs: 1 | 4,
            bca: vec![
                entry(11, 1, 0, -1, 0, 1),
                BcaEntry {
                    attrs: HASPCHD | 0x02,
                    ..entry(1, 0, 0, -1, 0, 2)
                },
                entry(12, 1, 2 * w32, -1, 0, 1),
                BcaEntry {
                    attrs: HASPCHD | 0x02,
                    ..entry(1, 0, 2 * w32, -1, 0, 2)
                },
            ],
            vtables: vec![vt(0, 0, 3, Some(11)), vt(2 * w, 0, 3, Some(12))],
            vbtables: vec![],
            is_diamond: false,
            repeated: true,
        },
        // 14
        MsvcClass {
            raw: ".?AVX@fx@@",
            demangled: "class fx::X",
            chd_attrs: 0,
            bca: vec![],
            vtables: vec![vt(0, 0, 1, None)],
            vbtables: vec![],
            is_diamond: false,
            repeated: false,
        },
        // 15
        MsvcClass {
            raw: ".?AVVB@fx@@",
            demangled: "class fx::VB",
            chd_attrs: 1,
            bca: vec![entry(14, 0, 0, -1, 0, 1), entry(1, 0, 2 * w32, -1, 0, 1)],
            vtables: vec![vt(0, 0, 1, Some(14)), vt(2 * w, 0, 3, Some(1))],
            vbtables: vec![],
            is_diamond: false,
            repeated: false,
        },
        // 16
        MsvcClass {
            raw: ".?AVD@fx@@",
            demangled: "class fx::D",
            chd_attrs: 2,
            bca: vec![
                entry(15, 2, 0, 0, 4, 1),
                entry(14, 0, 0, 0, 4, 2),
                entry(1, 0, 2 * w32, 0, 4, 2),
            ],
            vtables: vec![vt(2 * w, 0, 1, Some(14)), vt(4 * w, 0, 3, Some(1))],
            vbtables: vec![MsvcVb {
                at_object_offset: 0,
                words: vec![0, 2 * w32],
                for_base: None,
            }],
            is_diamond: false,
            repeated: false,
        },
        // 17
        MsvcClass {
            raw: ".?AUNoVt@fx@@",
            demangled: "struct fx::NoVt",
            chd_attrs: 0,
            bca: vec![],
            vtables: vec![],
            vbtables: vec![],
            is_diamond: false,
            repeated: false,
        },
    ]
}

/// The well-known `IID_IUnknown`, `{00000000-0000-0000-C000-000000000046}`,
/// as its 16 bytes in memory (`Data1`..`Data3` little-endian, `Data4` as is).
pub const IID_IUNKNOWN: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46];
/// A private IID for the object whose IID is *not* beside it:
/// `{8b8ac3f6-0e6a-4a4b-9a0c-6d3e0f1a2b3c}` (hierarchy.cpp's `IID_IWidget`).
pub const IID_ELSEWHERE: [u8; 16] = [
    0xf6, 0xc3, 0x8a, 0x8b, 0x6a, 0x0e, 0x4b, 0x4a, 0x9a, 0x0c, 0x6d, 0x3e, 0x0f, 0x1a, 0x2b, 0x3c,
];

/// The inconsistent-tree image's classes: `Good` (fine), `Over : A, B` whose
/// own entry claims 7 contained bases in a 3-entry array, and `Inner : A, B`
/// whose `A` entry claims a 5-entry subtree in a 3-entry array. `A`, `B`
/// roots.
fn msvc_inconsistent(_w: u32) -> Vec<MsvcClass> {
    const HASPCHD: u32 = 0x40;
    let entry = |class, contained, mdisp: i32, depth| BcaEntry {
        class,
        contained,
        mdisp,
        pdisp: -1,
        vdisp: 0,
        attrs: HASPCHD,
        depth,
    };
    let root = |raw, demangled| MsvcClass {
        raw,
        demangled,
        chd_attrs: 0,
        bca: vec![],
        vtables: vec![MsvcVt {
            offset: 0,
            cd_offset: 0,
            slots: 2,
            for_base: None,
        }],
        vbtables: vec![],
        is_diamond: false,
        repeated: false,
    };
    vec![
        root(".?AVtype_info@@", "class type_info"),
        root(".?AVGood@fx@@", "class fx::Good"),
        root(".?AVA@fx@@", "class fx::A"),
        root(".?AVB@fx@@", "class fx::B"),
        MsvcClass {
            raw: ".?AVOver@fx@@",
            demangled: "class fx::Over",
            chd_attrs: 1,
            bca: vec![entry(2, 0, 0, 1), entry(3, 0, 16, 1)],
            vtables: vec![MsvcVt {
                offset: 0,
                cd_offset: 0,
                slots: 2,
                for_base: None,
            }],
            vbtables: vec![],
            is_diamond: false,
            repeated: false,
        },
        MsvcClass {
            raw: ".?AVInner@fx@@",
            demangled: "class fx::Inner",
            chd_attrs: 1,
            bca: vec![entry(2, 5, 0, 1), entry(3, 0, 16, 1)],
            vtables: vec![MsvcVt {
                offset: 0,
                cd_offset: 0,
                slots: 2,
                for_base: None,
            }],
            vbtables: vec![],
            is_diamond: false,
            repeated: false,
        },
    ]
}

/// The self entry's `numContainedBases` for `Over` in the inconsistent
/// image: 7, in a 3-entry array.
const OVER_SELF_CONTAINED: u32 = 7;

struct MsvcLaid {
    td: u32,
    chd: u32,
    bca: u32,
    bcds: Vec<u32>,
    cols: Vec<u32>,
    vftables: Vec<u32>,
    vbtables: Vec<u32>,
    slots: Vec<Vec<u64>>,
}

/// Build one MSVC image: the hierarchy, the decoys, the exception directory.
fn build_msvc(width: Width, classes: &[MsvcClass], inconsistent: bool) -> ExpectedImage {
    let w = width.0 as u32;
    let base = width.base();
    let col_size = if width.is_64() { 24 } else { 20 };
    let mut text = Text::new();
    let mut rdata = Blob::new(RDATA_RVA);
    let mut data = Blob::new(DATA_RVA);

    // --- reserve ---------------------------------------------------------
    let mut laid: Vec<MsvcLaid> = Vec::new();
    for class in classes {
        let name_len = class.raw.len() + 1;
        let td = data.reserve(2 * width.0 + name_len, 16);
        let mut vftables = Vec::new();
        let mut cols = Vec::new();
        let mut slots = Vec::new();
        for (index, vt) in class.vtables.iter().enumerate() {
            // The vftable object: COL pointer, then the slots. Its symbol
            // names the first slot.
            let object = rdata.reserve(width.0 * (1 + vt.slots as usize), width.0);
            vftables.push(object + w);
            let mut these = Vec::new();
            for slot in 0..vt.slots {
                these.push(text.stub_va(width, 0x1000 + (index as u32) * 0x100 + slot));
            }
            slots.push(these);
            cols.push(rdata.reserve(col_size, 4));
        }
        let chd = rdata.reserve(16, 4);
        let entries = 1 + class.bca.len();
        let bca = rdata.reserve(4 * entries, 4);
        let bcds = (0..entries).map(|_| rdata.reserve(28, 4)).collect();
        let vbtables = class
            .vbtables
            .iter()
            .map(|vb| rdata.reserve(4 * vb.words.len(), 4))
            .collect();
        laid.push(MsvcLaid {
            td,
            chd,
            bca,
            bcds,
            cols,
            vftables,
            vbtables,
            slots,
        });
    }
    let type_info_vftable = base + u64::from(laid[0].vftables[0]);

    // --- decoys ----------------------------------------------------------
    let mut decoys = Vec::new();
    // Decoy 1 (x64 only): a COL whose pSelf is off by four. Everything else
    // in it is valid — it names Base's TypeDescriptor and Base's CHD — so a
    // reader that skips the pSelf check reports a second Base vtable.
    let decoy_col = if width.is_64() {
        let object = rdata.reserve(width.0 * 3, width.0);
        let col = rdata.reserve(col_size, 4);
        rdata.write_u32_at(col, 1);
        rdata.write_u32_at(col + 4, 0);
        rdata.write_u32_at(col + 8, 0);
        rdata.write_u32_at(col + 12, laid[1].td);
        rdata.write_u32_at(col + 16, laid[1].chd);
        rdata.write_u32_at(col + 20, col + 4);
        rdata.write_ptr_at(width, object, base + u64::from(col));
        for slot in 0..2 {
            let stub = text.stub_va(width, 0xDEC0 + slot);
            rdata.write_ptr_at(width, object + w * (1 + slot), stub);
        }
        decoys.push(Decoy {
            what: "x64 COL whose pSelf is its own RVA + 4 (COL_SIG_REV1 requires pSelf == own RVA)",
            va: base + u64::from(col),
            len: col_size,
            must_not_report: true,
            vtable_va: Some(base + u64::from(object) + u64::from(w)),
            note: "signature 1, offset 0, cdOffset 0, pTypeDescriptor = Base's, pClassDescriptor = Base's CHD, pSelf = own RVA + 4; a vtable-shaped run of two code slots points at it",
        });
        Some(col)
    } else {
        None
    };
    // Decoy 2 (both widths): a TypeDescriptor whose pVFTable is not
    // type_info's vftable — it is Base's vftable address point — named by a
    // COL that is otherwise valid (on x64 its pSelf is right). On x86 this
    // is *the* self-check and the decoy must not be reported; on x64 the
    // brief names only pSelf, so it is adjudicated.
    let decoy_td = data.reserve(2 * width.0 + ".?AVDecoy@fx@@".len() + 1, 16);
    data.write_ptr_at(width, decoy_td, base + u64::from(laid[1].vftables[0]));
    let name_at = (decoy_td - DATA_RVA) as usize + 2 * width.0;
    data.bytes[name_at..name_at + ".?AVDecoy@fx@@".len()].copy_from_slice(b".?AVDecoy@fx@@");
    let decoy_td_col = rdata.reserve(col_size, 4);
    let decoy_td_object = rdata.reserve(width.0 * 3, width.0);
    {
        rdata.write_u32_at(decoy_td_col, u32::from(width.is_64()));
        rdata.write_u32_at(decoy_td_col + 4, 0);
        rdata.write_u32_at(decoy_td_col + 8, 0);
        if width.is_64() {
            rdata.write_u32_at(decoy_td_col + 12, decoy_td);
            rdata.write_u32_at(decoy_td_col + 16, laid[1].chd);
            rdata.write_u32_at(decoy_td_col + 20, decoy_td_col);
        } else {
            rdata.write_u32_at(decoy_td_col + 12, (base + u64::from(decoy_td)) as u32);
            rdata.write_u32_at(decoy_td_col + 16, (base + u64::from(laid[1].chd)) as u32);
        }
        rdata.write_ptr_at(width, decoy_td_object, base + u64::from(decoy_td_col));
        for slot in 0..2 {
            let stub = text.stub_va(width, 0xDEC8 + slot);
            rdata.write_ptr_at(width, decoy_td_object + w * (1 + slot), stub);
        }
    }
    decoys.push(Decoy {
        what: "TypeDescriptor `.?AVDecoy@fx@@` whose pVFTable is Base's vftable, not type_info's",
        va: base + u64::from(decoy_td),
        len: 2 * width.0 + ".?AVDecoy@fx@@".len() + 1,
        must_not_report: !width.is_64(),
        vtable_va: Some(base + u64::from(decoy_td_object) + u64::from(w)),
        note: "x86: the TypeDescriptor self-check is pVFTable == type_info's vftable, so this is not a class and the COL naming it is not a locator. x64: ADJUDICATE — the brief's x64 check is pSelf (which this COL passes); by the ABI a TypeDescriptor is a `type_info` object and its pVFTable is the same on both widths.",
    });

    // --- a builtin TypeDescriptor and two C-style COM objects (main image) --
    // `.H` is what `throw 4` / `catch (int)` emits: a `type_info` object
    // whose name is not a class name. It must be a type descriptor and not
    // a class.
    let builtin_td = data.reserve(2 * width.0 + 3, 16);
    data.write_ptr_at(width, builtin_td, type_info_vftable);
    let name_at = (builtin_td - DATA_RVA) as usize + 2 * width.0;
    data.bytes[name_at..name_at + 2].copy_from_slice(b".H");
    let mut com = Vec::new();
    if !inconsistent {
        // COM A: `[QueryInterface, AddRef, Release, Method]` in .rdata behind
        // a zero word (so nothing reads it as a COL pointer); the object's
        // lpVtbl in .data with IID_IUnknown 2w bytes after it.
        let vtbl_a = rdata.reserve(width.0 * 5, width.0) + w;
        let slots_a: Vec<u64> = (0..4).map(|i| text.stub_va(width, 0xC0A0 + i)).collect();
        for (i, slot) in slots_a.iter().enumerate() {
            rdata.write_ptr_at(width, vtbl_a + w * i as u32, *slot);
        }
        let obj_a = data.reserve(width.0 * 2 + 16, 16);
        data.write_ptr_at(width, obj_a, base + u64::from(vtbl_a));
        let iid_a = obj_a + 2 * w;
        let at = (iid_a - DATA_RVA) as usize;
        data.bytes[at..at + 16].copy_from_slice(&IID_IUNKNOWN);
        com.push(ExpectedCom {
            name: "com_a_iid_beside_the_object",
            vtable_va: base + u64::from(vtbl_a),
            slots: slots_a,
            object_pointer_va: base + u64::from(obj_a),
            iid: Some(IID_IUNKNOWN),
            iid_va: Some(base + u64::from(iid_a)),
            iid_distance: Some(2 * i64::from(w)),
            interface: Some("IUnknown"),
            iid_elsewhere_va: None,
        });
        // COM B: the same vtable shape; its IID is in .rdata, far from the
        // .data pointer — `iid: None`, `interface: None`.
        let vtbl_b = rdata.reserve(width.0 * 5, width.0) + w;
        let slots_b: Vec<u64> = (0..4).map(|i| text.stub_va(width, 0xC0B0 + i)).collect();
        for (i, slot) in slots_b.iter().enumerate() {
            rdata.write_ptr_at(width, vtbl_b + w * i as u32, *slot);
        }
        let iid_b = rdata.reserve(16, 16);
        let at = (iid_b - RDATA_RVA) as usize;
        rdata.bytes[at..at + 16].copy_from_slice(&IID_ELSEWHERE);
        let obj_b = data.reserve(width.0 * 2 + 64, 16);
        data.write_ptr_at(width, obj_b, base + u64::from(vtbl_b));
        com.push(ExpectedCom {
            name: "com_b_iid_in_another_section",
            vtable_va: base + u64::from(vtbl_b),
            slots: slots_b,
            object_pointer_va: base + u64::from(obj_b),
            iid: None,
            iid_va: None,
            iid_distance: None,
            interface: None,
            iid_elsewhere_va: Some(base + u64::from(iid_b)),
        });
    }

    // --- fill ------------------------------------------------------------
    for (index, class) in classes.iter().enumerate() {
        let l = &laid[index];
        // TypeDescriptor
        data.write_ptr_at(width, l.td, type_info_vftable);
        data.write_ptr_at(width, l.td + w, 0);
        let name_at = (l.td - DATA_RVA) as usize + 2 * width.0;
        data.bytes[name_at..name_at + class.raw.len()].copy_from_slice(class.raw.as_bytes());
        // CHD
        let entries = 1 + class.bca.len() as u32;
        rdata.write_u32_at(l.chd, 0);
        rdata.write_u32_at(l.chd + 4, class.chd_attrs);
        rdata.write_u32_at(l.chd + 8, entries);
        let addr = |rva: u32| -> u32 {
            if width.is_64() {
                rva
            } else {
                (base + u64::from(rva)) as u32
            }
        };
        rdata.write_u32_at(l.chd + 12, addr(l.bca));
        // BCA + BCDs
        let self_contained = if inconsistent && class.raw == ".?AVOver@fx@@" {
            OVER_SELF_CONTAINED
        } else {
            class.bca.len() as u32
        };
        let self_entry = BcaEntry {
            class: index,
            contained: self_contained,
            mdisp: 0,
            pdisp: -1,
            vdisp: 0,
            attrs: 0x40,
            depth: 0,
        };
        for (position, e) in std::iter::once(&self_entry)
            .chain(class.bca.iter())
            .enumerate()
        {
            let bcd = l.bcds[position];
            rdata.write_u32_at(l.bca + 4 * position as u32, addr(bcd));
            rdata.write_u32_at(bcd, addr(laid[e.class].td));
            rdata.write_u32_at(bcd + 4, e.contained);
            rdata.write_i32_at(bcd + 8, e.mdisp);
            rdata.write_i32_at(bcd + 12, e.pdisp);
            rdata.write_i32_at(bcd + 16, e.vdisp);
            rdata.write_u32_at(bcd + 20, e.attrs);
            rdata.write_u32_at(bcd + 24, addr(laid[e.class].chd));
        }
        // COLs + vftables
        for (vi, vt) in class.vtables.iter().enumerate() {
            let col = l.cols[vi];
            rdata.write_u32_at(col, u32::from(width.is_64()));
            rdata.write_u32_at(col + 4, vt.offset);
            rdata.write_u32_at(col + 8, vt.cd_offset);
            rdata.write_u32_at(col + 12, addr(l.td));
            rdata.write_u32_at(col + 16, addr(l.chd));
            if width.is_64() {
                rdata.write_u32_at(col + 20, col);
            }
            let object = l.vftables[vi] - w;
            rdata.write_ptr_at(width, object, base + u64::from(col));
            for (si, slot) in l.slots[vi].iter().enumerate() {
                rdata.write_ptr_at(width, l.vftables[vi] + w * si as u32, *slot);
            }
        }
        // vbtables
        for (bi, vb) in class.vbtables.iter().enumerate() {
            for (wi, word) in vb.words.iter().enumerate() {
                rdata.write_i32_at(l.vbtables[bi] + 4 * wi as u32, *word);
            }
        }
    }

    // --- the exception directory (x64) -----------------------------------
    let unwind = rdata.align(4);
    rdata.push_bytes(&EMPTY_UNWIND_INFO);
    let functions = if width.is_64() {
        text.functions.clone()
    } else {
        Vec::new()
    };

    // --- the file ----------------------------------------------------------
    let mut fixture = width
        .fixture()
        .section(Section::text(text.blob.bytes.clone()))
        .section(Section::rdata(rdata.bytes.clone()))
        .section(Section::data(data.bytes.clone()));
    if width.is_64() {
        let entries: Vec<(u32, u32, u32)> = functions
            .iter()
            .map(|&(begin, end)| (begin, end, unwind))
            .collect();
        fixture = fixture.exception_directory(PDATA_RVA, &build_exception_blob(&entries));
    }
    let file = fixture.build();

    // --- Expected ----------------------------------------------------------
    let mut expected_classes = Vec::new();
    let mut expected_vtables = Vec::new();
    for (index, class) in classes.iter().enumerate() {
        let l = &laid[index];
        let bases = class
            .bca
            .iter()
            .map(|e| {
                let offset = if e.pdisp == -1 {
                    ExpectedOffset::Fixed(i64::from(e.mdisp))
                } else {
                    // The vbtable at object offset pdisp belongs to this
                    // class's own layout.
                    let (bi, vb) = class
                        .vbtables
                        .iter()
                        .enumerate()
                        .find(|(_, vb)| vb.at_object_offset as i32 == e.pdisp)
                        .expect("a virtual base's pdisp names a vbtable the fixture laid");
                    let word = vb.words[(e.vdisp / 4) as usize];
                    ExpectedOffset::ThroughVbtable {
                        mdisp: e.mdisp,
                        pdisp: e.pdisp,
                        vdisp: e.vdisp,
                        vbtable_va: base + u64::from(l.vbtables[bi]),
                        resolved: i64::from(e.pdisp) + i64::from(word) + i64::from(e.mdisp),
                    }
                };
                ExpectedBase {
                    base_raw_name: classes[e.class].raw.to_string(),
                    offset,
                    is_virtual: e.pdisp != -1,
                    is_public: Some(e.attrs & 0x0c == 0),
                    raw_attributes: e.attrs,
                    is_ambiguous: e.attrs & 0x02 != 0,
                    is_visible: e.attrs & 0x01 == 0,
                    depth: e.depth,
                }
            })
            .collect();
        let mut bcd_symbols = vec![msvc_symbols::base_class_descriptor(
            class.raw, 0, -1, 0, 0x40,
        )];
        for e in &class.bca {
            bcd_symbols.push(msvc_symbols::base_class_descriptor(
                classes[e.class].raw,
                e.mdisp,
                e.pdisp,
                e.vdisp,
                e.attrs,
            ));
        }
        let mut rtti_objects = vec![
            ExpectedRttiObject {
                va: base + u64::from(l.td),
                len: 2 * width.0 + class.raw.len() + 1,
                kind: RttiKind::TypeDescriptor,
                symbol: msvc_symbols::type_descriptor(class.raw),
            },
            ExpectedRttiObject {
                va: base + u64::from(l.chd),
                len: 16,
                kind: RttiKind::ClassHierarchyDescriptor,
                symbol: msvc_symbols::class_hierarchy_descriptor(class.raw),
            },
            ExpectedRttiObject {
                va: base + u64::from(l.bca),
                len: 4 * (1 + class.bca.len()),
                kind: RttiKind::BaseClassArray,
                symbol: msvc_symbols::base_class_array(class.raw),
            },
        ];
        for (position, symbol) in bcd_symbols.iter().enumerate() {
            rtti_objects.push(ExpectedRttiObject {
                va: base + u64::from(l.bcds[position]),
                len: 28,
                kind: RttiKind::BaseClassDescriptor,
                symbol: symbol.clone(),
            });
        }
        let mut vtable_vas = Vec::new();
        for (vi, vt) in class.vtables.iter().enumerate() {
            let va = base + u64::from(l.vftables[vi]);
            vtable_vas.push(va);
            let for_base = vt.for_base.map(|b| classes[b].raw);
            rtti_objects.push(ExpectedRttiObject {
                va: base + u64::from(l.cols[vi]),
                len: col_size,
                kind: RttiKind::CompleteObjectLocator,
                symbol: msvc_symbols::complete_object_locator(class.raw, for_base),
            });
            expected_vtables.push(ExpectedVTable {
                va,
                kind: if vt.offset == 0 || class.vtables.len() == 1 {
                    ExpectedVTableKind::Primary
                } else {
                    ExpectedVTableKind::Secondary
                },
                class_raw_name: class.raw.to_string(),
                subobject_offset: i64::from(vt.offset),
                constructor_displacement: (vt.cd_offset != 0).then_some(vt.cd_offset as i32),
                slots: l.slots[vi].clone(),
                header_words: 1,
                symbol: msvc_symbols::vftable(class.raw, for_base),
                symbol_va: va,
                locator_va: base + u64::from(l.cols[vi]),
                locator_symbol: msvc_symbols::complete_object_locator(class.raw, for_base),
            });
        }
        expected_classes.push(ExpectedClass {
            raw_name: class.raw.to_string(),
            demangled: class.demangled.to_string(),
            type_descriptor_va: base + u64::from(l.td),
            bases,
            is_multiple_inheritance: class.chd_attrs & 1 != 0,
            is_virtual_inheritance: class.chd_attrs & 2 != 0,
            is_diamond: class.is_diamond,
            is_non_diamond_repeat: class.repeated,
            is_ambiguous_hierarchy: class.chd_attrs & 4 != 0,
            rtti_objects,
            vtable_vas,
            symbols: ExpectedSymbols {
                type_descriptor: msvc_symbols::type_descriptor(class.raw),
                class_hierarchy_descriptor: msvc_symbols::class_hierarchy_descriptor(class.raw),
                base_class_array: msvc_symbols::base_class_array(class.raw),
                base_class_descriptors: bcd_symbols,
                type_name_string: String::new(),
            },
        });
    }

    let mut type_descriptors: Vec<ExpectedTypeDescriptor> = expected_classes
        .iter()
        .map(|class| ExpectedTypeDescriptor {
            raw_name: class.raw_name.clone(),
            demangled: class.demangled.clone(),
            va: class.type_descriptor_va,
            kind: if class.raw_name.starts_with(".?AU") {
                TdKind::Struct
            } else {
                TdKind::Class
            },
        })
        .collect();
    type_descriptors.push(ExpectedTypeDescriptor {
        raw_name: ".H".to_string(),
        demangled: "int".to_string(),
        va: base + u64::from(builtin_td),
        kind: TdKind::Builtin,
    });

    let mut degraded = Vec::new();
    let mut adjudicate = Vec::new();
    if inconsistent {
        degraded.push(ExpectedDegradation {
            class_raw_name: ".?AVOver@fx@@".to_string(),
            reason: "the class's own base-class-array entry claims numContainedBases 7 in an array of numBaseClasses 3: the pre-order tree does not fit the array",
        });
        degraded.push(ExpectedDegradation {
            class_raw_name: ".?AVInner@fx@@".to_string(),
            reason: "the A entry claims a 5-entry subtree where only one entry follows it: a subtree that overruns the array",
        });
        adjudicate.push(Adjudication {
            subject: "degrade vs refuse for an inconsistent base-class array".to_string(),
            reading_a: "the class is reported with an empty or partial `bases` and a Diagnostics entry naming it and the count that did not fit; Good, A, B are recovered normally",
            reading_b: "the class is dropped from `classes` altogether and named in Diagnostics; its vtable is still a `VTable` (the COL is valid) with `class: None` or with the class id of a degraded class",
        });
    } else {
        adjudicate.push(Adjudication {
            subject: "MSVC `BaseRef::is_public` is `None` per the interface, but `BCD.attributes` carries `BCD_PRIVORPROTBASE` (0x08) / `BCD_PRIVORPROTINCOMPOBJ` (0x04); Hidden's Base entry has 0x48".to_string(),
            reading_a: "None, as the interface says",
            reading_b: "Some(attributes & 0x0c == 0) — what the fixture's Expected states, with the raw word beside it",
        });
        adjudicate.push(Adjudication {
            subject: "a C-style COM object's IID: within 64 bytes of the object's lpVtbl word, same section (com_a); in another section (com_b)".to_string(),
            reading_a: "com_a: ComVTable { iid: Some(IID_IUnknown), interface: Some(\"IUnknown\") }; com_b: iid None, interface None — never guessed from the slot shape alone",
            reading_b: "the distance rule is measured on combase.dll and may come out other than 64; the fixture's distance is 2w and the report says so",
        });
        if width.is_64() {
            adjudicate.push(Adjudication {
                subject: "x64 COL passing pSelf but naming a TypeDescriptor whose pVFTable is not type_info's".to_string(),
                reading_a: "reported (the brief's x64 self-check is pSelf alone)",
                reading_b: "not reported (a TypeDescriptor is a type_info object on every width; the CRT's `__RTtypeid` compares pVFTable)",
            });
        }
        adjudicate.push(Adjudication {
            subject: "`Class::bases` for MSVC: the transitive base-class array (with `depth`) or the direct bases only".to_string(),
            reading_a: "every array entry after the class's own, in array order, `depth` from the pre-order tree — what this fixture's `ExpectedClass::bases` lists",
            reading_b: "direct bases only (depth 1), the rest reachable through the hierarchy",
        });
    }

    let mut notes = vec![
        "TypeDescriptors are in .data, everything else in .rdata; no relocations; every stub is a RUNTIME_FUNCTION on x64",
        "no base-class array carries a zero terminator: the next structure begins immediately after numBaseClasses entries",
        "a class with exactly one vftable has an unqualified `??_7X@fx@@6B@` even when that vftable serves a base subobject at a non-zero offset (Left, Right, Diamond, Displaced); only a class with two or more qualifies them (Multi)",
        "mdisp is 0 for every virtual base: the offset is pdisp + vbtable[vdisp / 4], never mdisp",
    ];
    if width.is_64() {
        notes.push("x64 pointers in RTTI are RVAs (COL, CHD.pBaseClassArray, BCA entries, BCD.pTypeDescriptor/pClassDescriptor); the COL pointer before a vftable and the vftable slots are absolute VAs");
    } else {
        notes.push("x86 RTTI pointers are absolute VAs everywhere, COL.signature is 0, and there is no pSelf");
    }

    let _ = decoy_col;
    ExpectedImage {
        name: format!(
            "msvc-{}{}",
            width.label(),
            if inconsistent { "-inconsistent" } else { "" }
        ),
        abi: ExpectedAbi::Msvc,
        width,
        file,
        base,
        classes: expected_classes,
        type_descriptors,
        vtables: expected_vtables,
        com,
        vtt: None,
        rust_tables: vec![],
        fn_slices: vec![],
        decoys,
        degraded,
        adjudicate,
        functions,
        type_info_vftable_va: Some(type_info_vftable),
        cxxabi_vtables: vec![],
        cxxabi_imports: vec![],
        notes,
    }
}

/// The MSVC hierarchy image at `width`.
pub fn msvc_image(width: Width) -> ExpectedImage {
    build_msvc(width, &msvc_hierarchy(width.0 as u32), false)
}

/// The MSVC image with two inconsistent base-class arrays.
pub fn msvc_inconsistent_image(width: Width) -> ExpectedImage {
    build_msvc(width, &msvc_inconsistent(width.0 as u32), true)
}

// ---------------------------------------------------------------------------
// Itanium RTTI — the layouts, stated (Itanium C++ ABI §2.5, §2.9.5)
// ---------------------------------------------------------------------------
//
// Every pointer is `w` bytes. `long` on every Windows target is **4 bytes**
// (LLP64 on x64, ILP32 on x86): `__offset_flags` is 4 bytes, and on x64 the
// `__base_class_type_info` entry is `[__base_type ptr 8][__offset_flags 4]
// [pad 4]` — stride 16 by pointer alignment. A reader that reads
// `__offset_flags` as 8 bytes reads the zero padding as the high half and
// **loses the sign of a virtual base's offset** (−24 becomes
// 0x00000000_FFFFE803 → +16777192). The x64 virtual-base fixtures are how
// that shows.
//
// `std::type_info`            +0 vptr, +w `__type_name` (ptr to the `_ZTS`
//                             bytes: the mangled name *without* `_ZTS`).
// `__class_type_info`         the same two words; vptr = the
//                             `_ZTVN10__cxxabiv117__class_type_infoE` address
//                             point (its start + 2w).
// `__si_class_type_info`      + `__base_type` ptr at +2w. Used only for a
//                             single public non-virtual base at offset 0.
// `__vmi_class_type_info`     + `__flags` u32 at +2w (1 non_diamond_repeat,
//                             2 diamond), `__base_count` u32 at +2w+4, then
//                             `__base_info[]` at +3w... on x64: +24; each
//                             `{__base_type ptr, __offset_flags long}` with
//                             `__offset_flags = offset << 8 | flags`,
//                             flags: 1 `__virtual_mask`, 2 `__public_mask`;
//                             a virtual base's offset is the (negative)
//                             offset in the class's primary vtable of its
//                             vbase offset word.
//
// A vtable group (`_ZTV`): for each vtable in it, in order —
//   [vbase offsets…][vcall offsets…][offset_to_top (ptrdiff)][typeinfo ptr]
//   [virtual function pointers…]
// The address point is the first function pointer; vptrs and the VTT point
// there; `offset_to_top` is the negative of the subobject's offset in the
// complete object; the typeinfo pointer names the *complete* class on every
// vtable of the group (a secondary vtable's typeinfo is the derived
// class's). The `_ZTV` symbol is at the group's first word.
//
// Construction vtables (`_ZTC<derived><offset>_<base>`) have the same shape
// with the typeinfo naming the *base* under construction; the VTT (`_ZTT`)
// is an array of pointers to address points.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Linkage {
    /// The seven `libstdc++` vtables (`type_info`, `__class_type_info`,
    /// `__si_class_type_info`, `__vmi_class_type_info`, `__fundamental_type_info`,
    /// `__pbase_type_info`, `__pointer_type_info`) are in this image,
    /// with their own typeinfos and `_ZTS` strings: the chain a reader
    /// follows is `"N10__cxxabiv117__class_type_infoE"` string → typeinfo
    /// whose `__type_name` is that string → vtable whose header's typeinfo
    /// is that object → its address point is what class typeinfos' vptrs
    /// equal.
    Static,
    /// The seven vtables are imports from `libstdc++-6.dll`, and a class
    /// typeinfo's vptr is **the IAT slot's VA + 2w** — see
    /// [`ITANIUM_IMPORT_NOTE`].
    Imported,
}

/// How a MinGW image references an imported vtable, and what a reader sees.
///
/// `_ZTIN2fx4BaseE`'s initializer is `&_ZTVN10__cxxabiv117__class_type_infoE
/// + 16`, a link-time constant only if the vtable is in the image. When it is
/// in `libstdc++-6.dll`, GNU ld's and lld's `--enable-auto-import` resolve
/// the reference to the **address of the IAT slot** (`__imp__ZTV…`) plus the
/// addend, and because the addend is non-zero they add a *runtime
/// pseudo-relocation* (`.rdata$.refptr` / `__RUNTIME_PSEUDO_RELOC_LIST__`)
/// that `_pei386_runtime_relocator` applies at startup: the field becomes
/// `(*slot) - slot` more, i.e. the real vtable + 16. So:
///
/// * on **disk** (what `PeImage::load` gives): vptr == IAT slot VA + 2w;
/// * in a **dump** (`recover_types_from_memory`): vptr == the vtable's real
///   address inside `libstdc++-6.dll` + 2w, and the IAT slot holds the
///   vtable's real address — so vptr == *slot + 2w.
///
/// The fixture lays the disk form. A reader resolving "by import name" must
/// accept vptr == slot + 2w on a file, and vptr == *slot + 2w on a dump.
///
/// x86 note: the i386 MinGW import name carries the C-symbol underscore,
/// `__ZTVN10__cxxabiv117__class_type_infoE` — one more underscore than the
/// x64 name. The x86 image imports it under that name.
pub const ITANIUM_IMPORT_NOTE: &str = "vptr == IAT slot VA + 2w on disk (auto-import with a runtime pseudo-relocation for the +16 addend); vptr == *slot + 2w in a dump; x86 import names carry a leading underscore";

#[derive(Clone, Debug)]
enum ItKind {
    Class,
    Si(usize),
    Vmi { flags: u32, bases: Vec<ItBase> },
}

#[derive(Clone, Debug)]
struct ItBase {
    class: usize,
    /// The `__offset_flags >> 8` value: an object offset, or (virtual) the
    /// negative vtable offset of the vbase offset word.
    offset: i64,
    public: bool,
    virtual_: bool,
}

#[derive(Clone, Debug)]
struct ItVt {
    /// Words before `offset_to_top`: vbase offsets (in a primary vtable of a
    /// class with virtual bases) and vcall offsets (in a virtual base's
    /// secondary vtable), as they appear from lowest address upward.
    prefix: Vec<i64>,
    offset_to_top: i64,
    slots: u32,
}

#[derive(Clone, Debug)]
struct ItClass {
    name: &'static str,
    demangled: &'static str,
    kind: ItKind,
    /// The vtable group; empty for the imported `__cxxabiv1` classes.
    group: Vec<ItVt>,
}

/// A construction vtable group: `_ZTC<derived>_<offset>_<base>`, typeinfo
/// naming `base`.
#[derive(Clone, Debug)]
struct ItCtor {
    derived: usize,
    base: usize,
    at_offset: i64,
    group: Vec<ItVt>,
}

/// The Itanium hierarchy (namespace `fx`) with the offsets in terms of `w`.
///
/// * indices 0..4: `std::type_info`, `__class_type_info` (si of type_info),
///   `__si_class_type_info` (si of class), `__vmi_class_type_info` (si of
///   class) — the kinds of those four typeinfos are class, si, si, si and
///   their vptrs are, respectively, class, si, si, si.
/// * `Base` — `[vptr][int]`, 2w. class. 3 slots (D1, D0, id).
/// * `Single : Base` — si. 3 slots.
/// * `IWidget` — class, 3 slots (D1, D0, size).
/// * `Multi : Single, IWidget` — vmi, flags 0, bases Single@0 public,
///   IWidget@2w public. Primary 4 slots; secondary at −2w, 3 slots.
/// * `Left : virtual Base` — vmi, flags 0, base Base virtual|public, offset
///   −3w (the vbase offset word is the first of three words before the
///   address point). Layout `[vptr][int][Base at 2w]`. Primary: `[vbase
///   2w][0][ti]` + 3 slots; Base-in-Left: `[vcall −2w][vcall −2w][−2w][ti]` +
///   3 slots (virtual thunks).
/// * `Right : virtual Base` — the same.
/// * `Diamond : Left, Right` — vmi, flags 2 (diamond), bases Left@0, Right@2w.
///   Layout `[Left 0..2w][Right 2w..4w][Base 4w..6w]`. Primary `[vbase 4w]
///   [0][ti]`+3; Right-in-Diamond `[vbase 2w][−2w][ti]`+3; Base-in-Diamond
///   `[vcall −4w][vcall −4w][−4w][ti]`+3. Plus construction vtables for
///   Left-in-Diamond and Right-in-Diamond and the VTT.
/// * `Hidden : private Base` — vmi (not si: the base is not public), flags
///   0, one base, `__offset_flags = 0`. 3 slots.
/// * `A : Base`, `B : Base` (si), `Rep : A, B` — vmi, flags 1
///   (non_diamond_repeat: Base twice, non-virtually), bases A@0, B@2w.
fn itanium_hierarchy(w: i64) -> Vec<ItClass> {
    let vt = |prefix: Vec<i64>, offset_to_top, slots| ItVt {
        prefix,
        offset_to_top,
        slots,
    };
    let base_of = |class, offset, public, virtual_| ItBase {
        class,
        offset,
        public,
        virtual_,
    };
    vec![
        // 0..4: libstdc++'s
        ItClass {
            name: "St9type_info",
            demangled: "std::type_info",
            kind: ItKind::Class,
            group: vec![vt(vec![], 0, 6)],
        },
        ItClass {
            name: "N10__cxxabiv117__class_type_infoE",
            demangled: "__cxxabiv1::__class_type_info",
            kind: ItKind::Si(0),
            group: vec![vt(vec![], 0, 9)],
        },
        ItClass {
            name: "N10__cxxabiv120__si_class_type_infoE",
            demangled: "__cxxabiv1::__si_class_type_info",
            kind: ItKind::Si(1),
            group: vec![vt(vec![], 0, 9)],
        },
        ItClass {
            name: "N10__cxxabiv121__vmi_class_type_infoE",
            demangled: "__cxxabiv1::__vmi_class_type_info",
            kind: ItKind::Si(1),
            group: vec![vt(vec![], 0, 9)],
        },
        // 4
        ItClass {
            name: "N2fx4BaseE",
            demangled: "fx::Base",
            kind: ItKind::Class,
            group: vec![vt(vec![], 0, 3)],
        },
        // 5
        ItClass {
            name: "N2fx6SingleE",
            demangled: "fx::Single",
            kind: ItKind::Si(4),
            group: vec![vt(vec![], 0, 3)],
        },
        // 6
        ItClass {
            name: "N2fx7IWidgetE",
            demangled: "fx::IWidget",
            kind: ItKind::Class,
            group: vec![vt(vec![], 0, 3)],
        },
        // 7
        ItClass {
            name: "N2fx5MultiE",
            demangled: "fx::Multi",
            kind: ItKind::Vmi {
                flags: 0,
                bases: vec![base_of(5, 0, true, false), base_of(6, 2 * w, true, false)],
            },
            group: vec![vt(vec![], 0, 4), vt(vec![], -2 * w, 3)],
        },
        // 8
        ItClass {
            name: "N2fx4LeftE",
            demangled: "fx::Left",
            kind: ItKind::Vmi {
                flags: 0,
                bases: vec![base_of(4, -3 * w, true, true)],
            },
            group: vec![vt(vec![2 * w], 0, 3), vt(vec![-2 * w, -2 * w], -2 * w, 3)],
        },
        // 9
        ItClass {
            name: "N2fx5RightE",
            demangled: "fx::Right",
            kind: ItKind::Vmi {
                flags: 0,
                bases: vec![base_of(4, -3 * w, true, true)],
            },
            group: vec![vt(vec![2 * w], 0, 3), vt(vec![-2 * w, -2 * w], -2 * w, 3)],
        },
        // 10
        ItClass {
            name: "N2fx7DiamondE",
            demangled: "fx::Diamond",
            kind: ItKind::Vmi {
                flags: 2,
                bases: vec![base_of(8, 0, true, false), base_of(9, 2 * w, true, false)],
            },
            group: vec![
                vt(vec![4 * w], 0, 3),
                vt(vec![2 * w], -2 * w, 3),
                vt(vec![-4 * w, -4 * w], -4 * w, 3),
            ],
        },
        // 11
        ItClass {
            name: "N2fx6HiddenE",
            demangled: "fx::Hidden",
            kind: ItKind::Vmi {
                flags: 0,
                bases: vec![base_of(4, 0, false, false)],
            },
            group: vec![vt(vec![], 0, 3)],
        },
        // 12
        ItClass {
            name: "N2fx1AE",
            demangled: "fx::A",
            kind: ItKind::Si(4),
            group: vec![vt(vec![], 0, 3)],
        },
        // 13
        ItClass {
            name: "N2fx1BE",
            demangled: "fx::B",
            kind: ItKind::Si(4),
            group: vec![vt(vec![], 0, 3)],
        },
        // 14
        ItClass {
            name: "N2fx3RepE",
            demangled: "fx::Rep",
            kind: ItKind::Vmi {
                flags: 1,
                bases: vec![base_of(12, 0, true, false), base_of(13, 2 * w, true, false)],
            },
            group: vec![vt(vec![], 0, 3), vt(vec![], -2 * w, 3)],
        },
        // 15..18: the non-class typeinfo kinds' vtables (§2.9.5):
        // `__fundamental_type_info` and `__pbase_type_info` derive from
        // `std::type_info`; `__pointer_type_info` from `__pbase_type_info`.
        ItClass {
            name: "N10__cxxabiv123__fundamental_type_infoE",
            demangled: "__cxxabiv1::__fundamental_type_info",
            kind: ItKind::Si(0),
            group: vec![vt(vec![], 0, 6)],
        },
        ItClass {
            name: "N10__cxxabiv117__pbase_type_infoE",
            demangled: "__cxxabiv1::__pbase_type_info",
            kind: ItKind::Si(0),
            group: vec![vt(vec![], 0, 7)],
        },
        ItClass {
            name: "N10__cxxabiv119__pointer_type_infoE",
            demangled: "__cxxabiv1::__pointer_type_info",
            kind: ItKind::Si(16),
            group: vec![vt(vec![], 0, 7)],
        },
    ]
}

/// The hierarchy indices of the `libstdc++` classes whose vtables a
/// typeinfo's `vptr` names.
const ABI_CLASSES: [usize; 7] = [0, 1, 2, 3, 15, 16, 17];

fn is_abi_class(index: usize) -> bool {
    ABI_CLASSES.contains(&index)
}

/// The x64 import name (the canonical key of [`ExpectedImage::cxxabi_vtables`])
/// of an abi class's vtable.
fn abi_import_key(index: usize) -> &'static str {
    match index {
        0 => "_ZTVSt9type_info",
        1 => "_ZTVN10__cxxabiv117__class_type_infoE",
        2 => "_ZTVN10__cxxabiv120__si_class_type_infoE",
        3 => "_ZTVN10__cxxabiv121__vmi_class_type_infoE",
        15 => "_ZTVN10__cxxabiv123__fundamental_type_infoE",
        16 => "_ZTVN10__cxxabiv117__pbase_type_infoE",
        17 => "_ZTVN10__cxxabiv119__pointer_type_infoE",
        _ => unreachable!("not an abi class"),
    }
}

/// The import name as this width's MinGW spells it: i386 carries the C
/// underscore.
fn abi_import_name(width: Width, index: usize) -> String {
    let key = abi_import_key(index);
    if width.is_64() {
        key.to_string()
    } else {
        format!("_{key}")
    }
}

fn itanium_construction(w: i64) -> Vec<ItCtor> {
    let vt = |prefix: Vec<i64>, offset_to_top, slots| ItVt {
        prefix,
        offset_to_top,
        slots,
    };
    vec![
        // Left-in-Diamond at 0: Base is at 4w in Diamond.
        ItCtor {
            derived: 10,
            base: 8,
            at_offset: 0,
            group: vec![vt(vec![4 * w], 0, 3), vt(vec![-4 * w, -4 * w], -4 * w, 3)],
        },
        // Right-in-Diamond at 2w: Base is 2w past Right.
        ItCtor {
            derived: 10,
            base: 9,
            at_offset: 2 * w,
            group: vec![vt(vec![2 * w], 0, 3), vt(vec![-2 * w, -2 * w], -2 * w, 3)],
        },
    ]
}

/// `_ZTS…` symbol → the `_ZTI…` / `_ZTV…` names.
pub mod itanium_symbols {
    pub fn typeinfo(name: &str) -> String {
        format!("_ZTI{name}")
    }
    pub fn type_name(name: &str) -> String {
        format!("_ZTS{name}")
    }
    pub fn vtable(name: &str) -> String {
        format!("_ZTV{name}")
    }
    /// `_ZTC<derived><offset>_<base>` (ABI 5.1.4 `TC`): with namespaces the
    /// two names are their full `N…E` encodings, `_ZTCN2fx7DiamondE0_N2fx4LeftE`
    /// and `_ZTCN2fx7DiamondE16_N2fx5RightE`.
    pub fn construction_vtable(derived: &str, offset: i64, base: &str) -> String {
        format!("_ZTC{derived}{offset}_{base}")
    }
    pub fn vtt(name: &str) -> String {
        format!("_ZTT{name}")
    }
}

struct ItLaid {
    string: u32,
    typeinfo: u32,
    /// Address points of the group's vtables, in order.
    address_points: Vec<u32>,
    /// The group's first word (`_ZTV`).
    group_start: u32,
    slots: Vec<Vec<u64>>,
}

/// Build one Itanium image.
pub fn itanium_image(width: Width, linkage: Linkage) -> ExpectedImage {
    let w = width.0 as u32;
    let wi = width.0 as i64;
    let base = width.base();
    let classes = itanium_hierarchy(wi);
    let ctors = itanium_construction(wi);
    let mut text = Text::new();
    let mut rdata = Blob::new(RDATA_RVA);

    // --- the import directory (imported form) ------------------------------
    // `Wanted::Name` wants a `&'static str`; the width's spellings are leaked
    // once per image, which a test process does not notice.
    let import_names: Vec<&'static str> = ABI_CLASSES
        .iter()
        .map(|&index| &*Box::leak(abi_import_name(width, index).into_boxed_str()))
        .collect();
    let pure_virtual = if width.is_64() {
        "__cxa_pure_virtual"
    } else {
        "___cxa_pure_virtual"
    };
    let mut cxxabi_imports = Vec::new();
    let import_blob = if linkage == Linkage::Imported {
        let wants: Vec<Wanted> = import_names
            .iter()
            .map(|n| Wanted::Name(n))
            .chain(std::iter::once(Wanted::Name(pure_virtual)))
            .collect();
        let blob = build_import_blob(RDATA_RVA, w, &[Library::new("libstdc++-6.dll", &wants)]);
        rdata.push_bytes(&blob.bytes);
        for name in import_names.iter().chain(std::iter::once(&pure_virtual)) {
            cxxabi_imports.push((*name, base + u64::from(blob.slot_of(name))));
        }
        Some(blob)
    } else {
        None
    };

    // --- reserve: strings, typeinfos, vtable groups ------------------------
    let typeinfo_size = |class: &ItClass| -> usize {
        match &class.kind {
            ItKind::Class => 2 * width.0,
            ItKind::Si(_) => 3 * width.0,
            ItKind::Vmi { bases, .. } => 2 * width.0 + 8 + bases.len() * 2 * width.0,
        }
    };
    let mut laid: Vec<ItLaid> = Vec::new();
    for (index, class) in classes.iter().enumerate() {
        let imported_abi = linkage == Linkage::Imported && is_abi_class(index);
        let string = rdata.push_bytes(class.name.as_bytes());
        rdata.push_bytes(&[0]);
        let typeinfo = rdata.reserve(typeinfo_size(class), width.0);
        let mut address_points = Vec::new();
        let mut slots = Vec::new();
        let group_start = rdata.align(width.0);
        if !imported_abi {
            for (vi, vt) in class.group.iter().enumerate() {
                for _ in &vt.prefix {
                    rdata.reserve(width.0, width.0);
                }
                rdata.reserve(2 * width.0, width.0);
                let ap = rdata.reserve(width.0 * vt.slots as usize, width.0);
                address_points.push(ap);
                let mut these = Vec::new();
                for slot in 0..vt.slots {
                    these.push(text.stub_va(
                        width,
                        0x2000 + (index as u32) * 0x100 + (vi as u32) * 0x10 + slot,
                    ));
                }
                slots.push(these);
            }
        }
        laid.push(ItLaid {
            string,
            typeinfo,
            address_points,
            group_start,
            slots,
        });
    }
    // Construction vtables and the VTT.
    let mut ctor_laid: Vec<(u32, Vec<u32>, Vec<Vec<u64>>)> = Vec::new();
    for (ci, ctor) in ctors.iter().enumerate() {
        let start = rdata.align(width.0);
        let mut aps = Vec::new();
        let mut slots = Vec::new();
        for (vi, vt) in ctor.group.iter().enumerate() {
            for _ in &vt.prefix {
                rdata.reserve(width.0, width.0);
            }
            rdata.reserve(2 * width.0, width.0);
            let ap = rdata.reserve(width.0 * vt.slots as usize, width.0);
            aps.push(ap);
            let mut these = Vec::new();
            for slot in 0..vt.slots {
                these.push(text.stub_va(
                    width,
                    0x3000 + (ci as u32) * 0x100 + (vi as u32) * 0x10 + slot,
                ));
            }
            slots.push(these);
        }
        ctor_laid.push((start, aps, slots));
    }
    // VTT for Diamond: Diamond primary, ctor Left primary, ctor Base-in-Left,
    // ctor Right primary, ctor Base-in-Right, Diamond's Base-in-Diamond,
    // Diamond's Right-in-Diamond — seven pointers to address points.
    let vtt_entries: Vec<u32> = vec![
        laid[10].address_points[0],
        ctor_laid[0].1[0],
        ctor_laid[0].1[1],
        ctor_laid[1].1[0],
        ctor_laid[1].1[1],
        laid[10].address_points[2],
        laid[10].address_points[1],
    ];
    let vtt = rdata.reserve(width.0 * vtt_entries.len(), width.0);
    for (i, ap) in vtt_entries.iter().enumerate() {
        rdata.write_ptr_at(width, vtt + w * i as u32, base + u64::from(*ap));
    }

    // --- the abi vtable address points --------------------------------------
    let abi_ap = |index: usize| -> u64 {
        match linkage {
            Linkage::Static => base + u64::from(laid[index].address_points[0]),
            Linkage::Imported => {
                let name = abi_import_name(width, index);
                cxxabi_imports
                    .iter()
                    .find(|(n, _)| *n == name)
                    .map(|(_, slot)| slot + 2 * u64::from(w))
                    .unwrap()
            }
        }
    };
    let (ap_class, ap_si, ap_vmi) = (abi_ap(1), abi_ap(2), abi_ap(3));
    let (ap_fundamental, ap_pointer) = (abi_ap(15), abi_ap(17));
    let cxxabi_vtables: Vec<(&'static str, u64)> = ABI_CLASSES
        .iter()
        .map(|&index| (abi_import_key(index), abi_ap(index)))
        .collect();

    // --- fill --------------------------------------------------------------
    for (index, class) in classes.iter().enumerate() {
        let l = &laid[index];
        let vptr = match (index, &class.kind) {
            (0, _) => ap_class,
            (_, ItKind::Class) => ap_class,
            (_, ItKind::Si(_)) => ap_si,
            (_, ItKind::Vmi { .. }) => ap_vmi,
        };
        rdata.write_ptr_at(width, l.typeinfo, vptr);
        rdata.write_ptr_at(width, l.typeinfo + w, base + u64::from(l.string));
        match &class.kind {
            ItKind::Class => {}
            ItKind::Si(b) => {
                rdata.write_ptr_at(
                    width,
                    l.typeinfo + 2 * w,
                    base + u64::from(laid[*b].typeinfo),
                );
            }
            ItKind::Vmi { flags, bases } => {
                rdata.write_u32_at(l.typeinfo + 2 * w, *flags);
                rdata.write_u32_at(l.typeinfo + 2 * w + 4, bases.len() as u32);
                for (bi, b) in bases.iter().enumerate() {
                    let entry = l.typeinfo + 2 * w + 8 + 2 * w * bi as u32;
                    rdata.write_ptr_at(width, entry, base + u64::from(laid[b.class].typeinfo));
                    let flags = u32::from(b.virtual_) | (u32::from(b.public) << 1);
                    let offset_flags = ((b.offset << 8) as i32) | flags as i32;
                    rdata.write_i32_at(entry + w, offset_flags);
                    // the pad (x64) stays zero
                }
            }
        }
        let imported_abi = linkage == Linkage::Imported && is_abi_class(index);
        if imported_abi {
            continue;
        }
        let mut cursor = l.group_start;
        for (vi, vt) in class.group.iter().enumerate() {
            for word in &vt.prefix {
                rdata.write_ptr_at(width, cursor, *word as u64 & ptr_mask(width));
                cursor += w;
            }
            rdata.write_ptr_at(width, cursor, vt.offset_to_top as u64 & ptr_mask(width));
            // Every vtable in a group names the complete class.
            rdata.write_ptr_at(width, cursor + w, base + u64::from(l.typeinfo));
            cursor += 2 * w;
            assert_eq!(cursor, l.address_points[vi]);
            for (si, slot) in l.slots[vi].iter().enumerate() {
                rdata.write_ptr_at(width, cursor + w * si as u32, *slot);
            }
            cursor += w * vt.slots;
        }
    }
    for (ci, ctor) in ctors.iter().enumerate() {
        let (start, aps, slots) = &ctor_laid[ci];
        let mut cursor = *start;
        for (vi, vt) in ctor.group.iter().enumerate() {
            for word in &vt.prefix {
                rdata.write_ptr_at(width, cursor, *word as u64 & ptr_mask(width));
                cursor += w;
            }
            rdata.write_ptr_at(width, cursor, vt.offset_to_top as u64 & ptr_mask(width));
            rdata.write_ptr_at(
                width,
                cursor + w,
                base + u64::from(laid[ctor.base].typeinfo),
            );
            cursor += 2 * w;
            assert_eq!(cursor, aps[vi]);
            for (si, slot) in slots[vi].iter().enumerate() {
                rdata.write_ptr_at(width, cursor + w * si as u32, *slot);
            }
            cursor += w * vt.slots;
        }
    }

    // --- decoys ------------------------------------------------------------
    let mut decoys = Vec::new();
    // Decoy 1: a two-word object whose vptr is Base's own vtable address
    // point (a real vtable, not a __cxxabiv1 one) and whose second word
    // points at a plausible `_ZTS` string.
    let decoy1_string = rdata.push_bytes(b"N2fx6Decoy1E\0");
    let decoy1 = rdata.reserve(2 * width.0, width.0);
    rdata.write_ptr_at(width, decoy1, base + u64::from(laid[4].address_points[0]));
    rdata.write_ptr_at(width, decoy1 + w, base + u64::from(decoy1_string));
    decoys.push(Decoy {
        what: "typeinfo-shaped object whose vptr is fx::Base's vtable address point, not a __cxxabiv1 vtable",
        va: base + u64::from(decoy1),
        len: 2 * width.0,
        must_not_report: true,
        vtable_va: None,
        note: "[vptr = _ZTVN2fx4BaseE + 2w][name -> \"N2fx6Decoy1E\"]: a reader matching by field shape (pointer into .rdata, pointer to a string) reports a class fx::Decoy1; the kind is decided by which abi vtable the vptr names and this names none",
    });
    // Decoy 2: vptr = (imported) the `__cxa_pure_virtual` IAT slot + 2w — an
    // import from the same DLL that is not one of the vtables; (static) the
    // VTT + 2w — an array of pointers that is not a vtable.
    let decoy2_string = rdata.push_bytes(b"N2fx6Decoy2E\0");
    let decoy2 = rdata.reserve(2 * width.0, width.0);
    let decoy2_vptr = match linkage {
        Linkage::Imported => cxxabi_imports
            .iter()
            .find(|(n, _)| *n == pure_virtual)
            .map(|(_, slot)| slot + 2 * u64::from(w))
            .unwrap(),
        Linkage::Static => base + u64::from(vtt) + 2 * u64::from(w),
    };
    rdata.write_ptr_at(width, decoy2, decoy2_vptr);
    rdata.write_ptr_at(width, decoy2 + w, base + u64::from(decoy2_string));
    decoys.push(Decoy {
        what: "typeinfo-shaped object whose vptr is (imported) the __cxa_pure_virtual IAT slot + 2w / (static) the VTT + 2w",
        va: base + u64::from(decoy2),
        len: 2 * width.0,
        must_not_report: true,
        vtable_va: None,
        note: "the vptr lands 2w into something from libstdc++-6.dll's import table (or into the VTT) that is not one of the seven __cxxabiv1 typeinfo vtables",
    });

    // --- non-class typeinfos: `typeid(int)` and `typeid(fx::Base*)` --------
    // `__fundamental_type_info` is `{ vptr, __type_name }` with the vptr
    // naming `_ZTVN10__cxxabiv123__fundamental_type_infoE + 2w`; the name of
    // `int` is `i`. `__pointer_type_info` is `__pbase_type_info { vptr,
    // __type_name, unsigned int __flags, const type_info* __pointee }` —
    // `__flags` is 4 bytes and, on x64, padded to the pointer at +3w.
    let string_i = rdata.push_bytes(b"i\0");
    let ti_int = rdata.reserve(2 * width.0, width.0);
    rdata.write_ptr_at(width, ti_int, ap_fundamental);
    rdata.write_ptr_at(width, ti_int + w, base + u64::from(string_i));
    let string_pbase = rdata.push_bytes(b"PN2fx4BaseE\0");
    let ti_pbase = rdata.reserve(4 * width.0, width.0);
    rdata.write_ptr_at(width, ti_pbase, ap_pointer);
    rdata.write_ptr_at(width, ti_pbase + w, base + u64::from(string_pbase));
    rdata.write_u32_at(ti_pbase + 2 * w, 0);
    rdata.write_ptr_at(width, ti_pbase + 3 * w, base + u64::from(laid[4].typeinfo));
    let non_class_type_descriptors = vec![
        ExpectedTypeDescriptor {
            raw_name: "_ZTSi".to_string(),
            demangled: "int".to_string(),
            va: base + u64::from(ti_int),
            kind: TdKind::Fundamental,
        },
        ExpectedTypeDescriptor {
            raw_name: "_ZTSPN2fx4BaseE".to_string(),
            demangled: "fx::Base*".to_string(),
            va: base + u64::from(ti_pbase),
            kind: TdKind::Pointer {
                pointee: "_ZTSN2fx4BaseE".to_string(),
            },
        },
    ];

    // --- exception directory, file ----------------------------------------
    let unwind = rdata.align(4);
    rdata.push_bytes(&EMPTY_UNWIND_INFO);
    let functions = if width.is_64() {
        text.functions.clone()
    } else {
        Vec::new()
    };
    let mut fixture = width
        .fixture()
        .section(Section::text(text.blob.bytes.clone()))
        .section(Section::rdata(rdata.bytes.clone()));
    if let Some(blob) = &import_blob {
        fixture = fixture.directory(DIRECTORY_IMPORT, blob.directory_rva, blob.directory_size);
    }
    if width.is_64() {
        let entries: Vec<(u32, u32, u32)> = functions
            .iter()
            .map(|&(begin, end)| (begin, end, unwind))
            .collect();
        fixture = fixture.exception_directory(PDATA_RVA, &build_exception_blob(&entries));
    }
    let file = fixture.build();

    // --- Expected ----------------------------------------------------------
    let mut expected_classes = Vec::new();
    let mut expected_vtables = Vec::new();
    for (index, class) in classes.iter().enumerate() {
        let l = &laid[index];
        let imported_abi = linkage == Linkage::Imported && is_abi_class(index);
        let (bases, mi, vi_, diamond, ndr): (Vec<ExpectedBase>, bool, bool, bool, bool) =
            match &class.kind {
                ItKind::Class => (vec![], false, false, false, false),
                ItKind::Si(b) => (
                    vec![ExpectedBase {
                        base_raw_name: itanium_symbols::type_name(classes[*b].name),
                        offset: ExpectedOffset::Fixed(0),
                        is_virtual: false,
                        is_public: Some(true),
                        raw_attributes: 2,
                        is_ambiguous: false,
                        is_visible: true,
                        depth: 1,
                    }],
                    false,
                    false,
                    false,
                    false,
                ),
                ItKind::Vmi { flags, bases } => (
                    bases
                        .iter()
                        .map(|b| ExpectedBase {
                            base_raw_name: itanium_symbols::type_name(classes[b.class].name),
                            offset: if b.virtual_ {
                                // The vbase offset word at `b.offset` from the
                                // primary address point: the first prefix word.
                                let resolved = class.group[0].prefix[0];
                                ExpectedOffset::ItaniumVbaseOffsetInVtable {
                                    vtable_offset: b.offset,
                                    resolved,
                                }
                            } else {
                                ExpectedOffset::Fixed(b.offset)
                            },
                            is_virtual: b.virtual_,
                            is_public: Some(b.public),
                            raw_attributes: u32::from(b.virtual_) | (u32::from(b.public) << 1),
                            is_ambiguous: false,
                            is_visible: true,
                            depth: 1,
                        })
                        .collect(),
                    bases.len() > 1,
                    bases.iter().any(|b| b.virtual_),
                    flags & 2 != 0,
                    flags & 1 != 0,
                ),
            };
        let mut vtable_vas = Vec::new();
        if !imported_abi {
            for (vi, vt) in class.group.iter().enumerate() {
                let va = base + u64::from(l.address_points[vi]);
                vtable_vas.push(va);
                expected_vtables.push(ExpectedVTable {
                    va,
                    kind: if vi == 0 {
                        ExpectedVTableKind::Primary
                    } else {
                        ExpectedVTableKind::Secondary
                    },
                    class_raw_name: itanium_symbols::type_name(class.name),
                    subobject_offset: -vt.offset_to_top,
                    constructor_displacement: None,
                    slots: l.slots[vi].clone(),
                    header_words: 2 + vt.prefix.len(),
                    symbol: itanium_symbols::vtable(class.name),
                    symbol_va: base + u64::from(l.group_start),
                    locator_va: base + u64::from(l.typeinfo),
                    locator_symbol: itanium_symbols::typeinfo(class.name),
                });
            }
        }
        let mut rtti_objects = vec![
            ExpectedRttiObject {
                va: base + u64::from(l.typeinfo),
                len: typeinfo_size(class),
                kind: RttiKind::TypeDescriptor,
                symbol: itanium_symbols::typeinfo(class.name),
            },
            ExpectedRttiObject {
                va: base + u64::from(l.string),
                len: class.name.len() + 1,
                kind: RttiKind::TypeName,
                symbol: itanium_symbols::type_name(class.name),
            },
        ];
        if !imported_abi {
            let group_len: usize = class
                .group
                .iter()
                .map(|vt| width.0 * (vt.prefix.len() + 2 + vt.slots as usize))
                .sum();
            rtti_objects.push(ExpectedRttiObject {
                va: base + u64::from(l.group_start),
                len: group_len,
                kind: RttiKind::VTableGroup,
                symbol: itanium_symbols::vtable(class.name),
            });
        }
        if index == 10 {
            for (ci, ctor) in ctors.iter().enumerate() {
                let group_len: usize = ctor
                    .group
                    .iter()
                    .map(|vt| width.0 * (vt.prefix.len() + 2 + vt.slots as usize))
                    .sum();
                rtti_objects.push(ExpectedRttiObject {
                    va: base + u64::from(ctor_laid[ci].0),
                    len: group_len,
                    kind: RttiKind::ConstructionVTable,
                    symbol: itanium_symbols::construction_vtable(
                        classes[ctor.derived].name,
                        ctor.at_offset,
                        classes[ctor.base].name,
                    ),
                });
            }
            rtti_objects.push(ExpectedRttiObject {
                va: base + u64::from(vtt),
                len: width.0 * vtt_entries.len(),
                kind: RttiKind::Vtt,
                symbol: itanium_symbols::vtt(class.name),
            });
        }
        expected_classes.push(ExpectedClass {
            raw_name: itanium_symbols::type_name(class.name),
            demangled: class.demangled.to_string(),
            type_descriptor_va: base + u64::from(l.typeinfo),
            bases,
            is_multiple_inheritance: mi,
            is_virtual_inheritance: vi_,
            is_diamond: diamond,
            is_non_diamond_repeat: ndr,
            is_ambiguous_hierarchy: false,
            rtti_objects,
            vtable_vas,
            symbols: ExpectedSymbols {
                type_descriptor: itanium_symbols::typeinfo(class.name),
                type_name_string: itanium_symbols::type_name(class.name),
                ..Default::default()
            },
        });
    }
    for (ci, ctor) in ctors.iter().enumerate() {
        let (start, aps, slots) = &ctor_laid[ci];
        for (vi, vt) in ctor.group.iter().enumerate() {
            expected_vtables.push(ExpectedVTable {
                va: base + u64::from(aps[vi]),
                kind: ExpectedVTableKind::Construction {
                    of_class: itanium_symbols::type_name(classes[ctor.base].name),
                    in_class: itanium_symbols::type_name(classes[ctor.derived].name),
                },
                class_raw_name: itanium_symbols::type_name(classes[ctor.base].name),
                subobject_offset: -vt.offset_to_top,
                constructor_displacement: None,
                slots: slots[vi].clone(),
                header_words: 2 + vt.prefix.len(),
                symbol: itanium_symbols::construction_vtable(
                    classes[ctor.derived].name,
                    ctor.at_offset,
                    classes[ctor.base].name,
                ),
                symbol_va: base + u64::from(*start),
                locator_va: base + u64::from(laid[ctor.base].typeinfo),
                locator_symbol: itanium_symbols::typeinfo(classes[ctor.base].name),
            });
        }
    }

    let adjudicate = vec![
        Adjudication {
            subject: "construction vtables (`_ZTC…`, reached through the VTT) whose header typeinfo names the base under construction".to_string(),
            reading_a: "reported as vtables of that base class (the header says so); `Left` then has four vtables in the Diamond image, two of them at offsets that are Diamond's",
            reading_b: "not attributed to the base class's `vtables`; a `VTable` may still exist for them with the typeinfo's class, distinguished by being pointed at from the VTT rather than from any object",
        },
        Adjudication {
            subject: "an Itanium virtual base's `BaseOffset`: `__offset_flags >> 8` is a negative offset into the class's vtable, not an object offset".to_string(),
            reading_a: "`Fixed(vtable_offset)` with `is_virtual: true`, the consumer resolving it through the vtable",
            reading_b: "a variant naming the vtable offset (`ThroughVbtable` is MSVC-shaped and does not fit)",
        },
        Adjudication {
            subject: "`VTable::symbol_va` for `_ZTV`: the symbol is at the group's first word, two-or-more words before the address point".to_string(),
            reading_a: "the brief's parenthetical ('_ZTV points at the address point; the two words before it are the header') — a misreading of ABI 2.5.2",
            reading_b: "ABI 2.5.2: `_ZTV` names the start of the array; `VTable::va` is still the address point",
        },
        Adjudication {
            subject: "the VTT (`_ZTT`) and the `__base_info` arrays are runs of data pointers".to_string(),
            reading_a: "no PtrTable (not code slots)",
            reading_b: "`Unknown { code_slots: 0, data_slots: n }`",
        },
        Adjudication {
            subject: "typeinfos that are not classes: `_ZTIi` (`__fundamental_type_info`) and `_ZTIPN2fx4BaseE` (`__pointer_type_info`, `{ vptr, name, __flags u32, __pointee }`)".to_string(),
            reading_a: "not in `classes`; reported as type descriptors with a kind (`Fundamental`, `Pointer { pointee }`) — what `ExpectedImage::type_descriptors` states; a reader keyed on the three class vtables must still count them rather than skip them silently",
            reading_b: "the interface has no `TypeDescriptor` list, so they are visible only as a Diagnostics count",
        },
        Adjudication {
            subject: "the imported form lays the seven __cxxabiv1 typeinfos locally (`_ZTISt9type_info`, …) with vptrs through the IAT".to_string(),
            reading_a: "a real MinGW image importing libstdc++-6.dll has no local copies of those typeinfos; the fixture's are valid class typeinfos and are expected as classes",
            reading_b: "a reader may treat a typeinfo named `N10__cxxabiv1…` as the runtime's own and not a user class — either is acceptable as long as it is not a refusal",
        },
    ];

    let _ = (ap_class, ap_si, ap_vmi);
    let mut notes = vec![
        "long is 4 bytes on every Windows target: __offset_flags is 4 bytes, and the x64 __base_info entry is [ptr 8][long 4][pad 4]",
        "every vtable of a group names the complete class in its typeinfo word; offset_to_top is the negative of the subobject offset",
        "vbase offsets precede offset_to_top in a primary vtable of a class with virtual bases; vcall offsets precede it in a virtual base's secondary vtable; neither is a code pointer",
        "_ZTS strings are the mangled name without the _ZTS prefix; raw_name in Expected carries the prefix",
        "no relocations; every pointer is a VA at the preferred base",
    ];
    match linkage {
        Linkage::Static => notes.push("statically linked: the seven libstdc++ vtables (type_info, class, si, vmi, fundamental, pbase, pointer) and their typeinfos are in the image and are found through their own _ZTS strings"),
        Linkage::Imported => notes.push(ITANIUM_IMPORT_NOTE),
    }

    ExpectedImage {
        name: format!(
            "itanium-{}-{}",
            width.label(),
            match linkage {
                Linkage::Static => "static",
                Linkage::Imported => "imported",
            }
        ),
        abi: ExpectedAbi::Itanium,
        width,
        file,
        base,
        type_descriptors: expected_classes
            .iter()
            .map(|class| ExpectedTypeDescriptor {
                raw_name: class.raw_name.clone(),
                demangled: class.demangled.clone(),
                va: class.type_descriptor_va,
                kind: TdKind::Class,
            })
            .chain(non_class_type_descriptors)
            .collect(),
        classes: expected_classes,
        vtables: expected_vtables,
        com: vec![],
        vtt: Some((
            base + u64::from(vtt),
            vtt_entries.iter().map(|ap| base + u64::from(*ap)).collect(),
        )),
        rust_tables: vec![],
        fn_slices: vec![],
        decoys,
        degraded: vec![],
        adjudicate,
        functions,
        type_info_vftable_va: None,
        cxxabi_vtables,
        cxxabi_imports,
        notes,
    }
}

fn ptr_mask(width: Width) -> u64 {
    if width.is_64() { u64::MAX } else { 0xFFFF_FFFF }
}

// ---------------------------------------------------------------------------
// Rust trait-object vtables — the shape, stated
// ---------------------------------------------------------------------------
//
// A `dyn Trait` fat pointer is `(data, vtable)`. The vtable (rustc
// `VtblEntry` order) is `[drop_in_place, size, align, methods…]`: three
// `usize` words, `size = size_of::<T>()`, `align = align_of::<T>()` (a power
// of two), then one code pointer per method in trait order, supertraits'
// methods first.
//
// **Measured on this host (rustc 1.98.1, `x86_64-pc-windows-msvc`), through
// real `&dyn` fat pointers** — `blind_fixtures_selfcheck.rs::
// host_rustc_lays_the_shapes_the_fixture_states` re-measures every run:
//
// * `&5i32 as &dyn Debug` → `[0, 4, 4, fmt]`: **`drop_in_place` is null**
//   for a type with no drop glue (rustc's `vtable_allocation`: a null
//   scalar unless `ty.needs_drop`). `[code, size, align]` misses every
//   `Copy` type, every `&str`, every ZST. Seat 1 item 24 is right; the
//   coordinator's "a no-op stub, still a code pointer" is not what this
//   toolchain emits.
// * `trait Vac { fn x; fn y where Self: Sized; fn z }` → `[drop, 24, 8, x,
//   z]`: a `where Self: Sized` method gets **no slot at all** — not a null
//   `Vacant` slot. (Seat 1 item 25 describes older rustc; the host
//   disagrees, and the host is the reference.)
// * `trait Sub: A + B` → `[drop, 24, 8, a, b, vptr(<T as B>::{vtable}), s]`:
//   supertraits' methods first in declaration order, then one **pointer to
//   B's own vtable** (the trait-upcasting `TraitVPtr`, one per supertrait
//   after the first), then Sub's own. A data pointer inside the table.
// * `trait Animal: Named` → `[drop, 24, 8, name, speak]`; `dyn A + Send` is
//   the very same vtable object as `dyn A`; `#[repr(align(64))]` → `[0, 64,
//   64, a]`.
// * rustc lays the type's *name string* right after each vtable, so in a
//   real image a vtable is followed by non-pointer bytes.
//
// Task 6b's shape rule: a run may *begin* with `[code, size, align]` with
// `align` a power of two ≤ 4096 and `size` < 1 GiB, after which the code
// rule resumes; the run ends at the first slot that is neither.

/// One Rust fixture as laid: the words written at `va`.
struct RustSpec {
    name: &'static str,
    /// Words, `Code(tag)` for a stub, `Word(v)` for a constant, `PtrTo(name)`
    /// for a pointer to another fixture's `va`.
    words: Vec<RustWord>,
    verdict: fn(&RustCtx) -> RustVerdict,
    note: &'static str,
    /// How many words after the three-word header are methods (for
    /// `ExpectedRustTable::methods`); `None` when the shape is rejected.
    method_count: Option<usize>,
}

#[derive(Clone, Copy)]
enum RustWord {
    Code(u32),
    Word(u64),
    PtrTo(&'static str),
}

struct RustCtx;

/// Build the Rust image (x64). Each fixture's run is separated from the
/// next by a zero word and an odd non-pointer word, so no two runs touch
/// unless the fixture says so.
pub fn rust_image() -> ExpectedImage {
    let width = Width::X64;
    let base = width.base();
    let mut text = Text::new();
    let mut rdata = Blob::new(RDATA_RVA);
    use RustWord::*;
    let accept = |_: &RustCtx| RustVerdict::Accept;

    let specs: Vec<RustSpec> = vec![
        RustSpec {
            name: "circle_dyn_shape",
            words: vec![Code(0x100), Word(16), Word(8), Code(0x101), Code(0x102)],
            verdict: accept,
            note: "`dyn Shape` for a 16-byte 8-aligned Circle: drop, size 16, align 8, area, perimeter — RustVTable { size: 16, align: 8, methods: 2 }",
            method_count: Some(2),
        },
        RustSpec {
            name: "dog_dyn_animal_supertrait_named",
            words: vec![Code(0x110), Word(8), Word(4), Code(0x111), Code(0x112)],
            verdict: accept,
            note: "`trait Animal: Named`; `dyn Animal` for Dog: drop, 8, 4, Named::name (the supertrait's method first), Animal::speak — methods: 2, slot 0 is the supertrait's",
            method_count: Some(2),
        },
        RustSpec {
            name: "square_dyn_shape_plus_send",
            words: vec![Code(0x120), Word(8), Word(8), Code(0x121), Code(0x122)],
            verdict: accept,
            note: "`dyn Shape + Send`: an auto trait adds no slot — the same shape as `dyn Shape`, methods: 2",
            method_count: Some(2),
        },
        RustSpec {
            name: "unit_zero_sized",
            words: vec![Code(0x130), Word(0), Word(1), Code(0x131)],
            verdict: accept,
            note: "a zero-sized type *with* drop glue (a unit struct that impls Drop): size 0, align 1, one method — RustVTable { size: 0, align: 1, methods: 1 }; `()` itself has a null drop slot, see no_drop_i32_dyn_debug",
            method_count: Some(1),
        },
        RustSpec {
            name: "bad_align_3",
            words: vec![Code(0x140), Word(16), Word(3), Code(0x141), Code(0x142)],
            verdict: |_| RustVerdict::Reject("align 3 is not a power of two"),
            note: "not a Rust header; what remains is a run of one code slot ended by NonPointer { at: va + 8, value: 16 } (and a separate run of two code slots after the header words)",
            method_count: None,
        },
        RustSpec {
            name: "bad_size_1gib",
            words: vec![Code(0x150), Word(0x4000_0000), Word(8), Code(0x151)],
            verdict: |_| RustVerdict::Reject("size 0x40000000 is not < 1 GiB"),
            note: "the rule says size < 1 GiB; exactly 1 GiB is rejected",
            method_count: None,
        },
        RustSpec {
            name: "edge_size_1gib_minus_1",
            words: vec![Code(0x160), Word(0x3FFF_FFFF), Word(8), Code(0x161)],
            verdict: accept,
            note: "size 0x3FFFFFFF is < 1 GiB and is accepted — the boundary the rule states, pinned from both sides",
            method_count: Some(1),
        },
        RustSpec {
            name: "edge_align_4096",
            words: vec![Code(0x170), Word(64), Word(4096), Code(0x171)],
            verdict: accept,
            note: "align 4096 is the largest the rule accepts",
            method_count: Some(1),
        },
        RustSpec {
            name: "bad_align_8192",
            words: vec![Code(0x180), Word(64), Word(8192), Code(0x181)],
            verdict: |_| RustVerdict::Reject("align 8192 exceeds 4096"),
            note: "a power of two above the rule's ceiling",
            method_count: None,
        },
        RustSpec {
            name: "fn_slice_then_vtable",
            words: vec![
                Code(0x190),
                Code(0x191),
                Code(0x192),
                Code(0x193),
                Word(24),
                Word(8),
                Code(0x194),
            ],
            verdict: accept,
            note: "a `&[fn(); 3]` immediately followed by a Rust vtable [drop, 24, 8, m]: the slice is FnSlice { len: 3 } at va and the vtable is RustVTable { 24, 8, methods: 1 } at va + 24 — NOT one run of four code slots ended at the size word. The header must start a table wherever it appears, not only where a run begins. `ExpectedRustTable::va` is the vtable's (va + 24); the slice is in `ExpectedImage::fn_slices`.",
            method_count: Some(1),
        },
        RustSpec {
            name: "vtable_then_fn_slice",
            words: vec![
                Code(0x1A0),
                Word(32),
                Word(8),
                Code(0x1A1),
                Code(0x1A2),
                Code(0x1A3),
                Code(0x1A4),
            ],
            verdict: |_| {
                RustVerdict::Adjudicate(Adjudication {
                    subject:
                        "a Rust vtable [drop, 32, 8, m] immediately followed by a `&[fn(); 3]`"
                            .to_string(),
                    reading_a: "by the slot rule the code rule resumes after the header and the run is RustVTable { methods: 4 } — the bytes alone do not separate a fourth method from an adjacent slice",
                    reading_b: "with symbols (`{vtable}` size from the PDB) methods: 1 + FnSlice { 3 }; without, reading A, and this is a documented limit rather than a defect",
                })
            },
            note: "the byte-level ambiguity in the other direction; the fixture states the truth (1 method, then a 3-slice) and expects reading A without symbols",
            method_count: Some(4),
        },
        RustSpec {
            name: "two_adjacent_vtables",
            words: vec![
                Code(0x1B0),
                Word(16),
                Word(8),
                Code(0x1B1),
                Code(0x1B2),
                Word(16),
                Word(8),
                Code(0x1B3),
            ],
            verdict: |_| {
                RustVerdict::Adjudicate(Adjudication {
                    subject: "two Rust vtables back to back, as rustc lays consecutive `{vtable}` objects in .rdata".to_string(),
                    reading_a: "the rule as written: one run [drop, 16, 8, m1, drop2] ended at the second size word — RustVTable { methods: 2 } and then a run of one code slot",
                    reading_b: "a `[code, size, align]` header appearing at slot k of a run starts a new table there — two RustVTable { 16, 8, methods: 1 } — which is what the image contains and what `fn_slice_then_vtable` already requires",
                })
            },
            note: "the fixture's truth is two tables of one method each; this is the same rule question as fn_slice_then_vtable seen from the other side",
            method_count: Some(1),
        },
        RustSpec {
            name: "vtable_of_b_for_t",
            words: vec![Code(0x1C0), Word(16), Word(8), Code(0x1C1)],
            verdict: accept,
            note: "`<T as B>::{vtable}`, the target of the upcast pointer in `upcast_sub_a_b`",
            method_count: Some(1),
        },
        RustSpec {
            name: "upcast_sub_a_b",
            words: vec![
                Code(0x1D0),
                Word(16),
                Word(8),
                Code(0x1D1),
                Code(0x1D2),
                PtrTo("vtable_of_b_for_t"),
                Code(0x1D3),
            ],
            verdict: |_| {
                RustVerdict::Adjudicate(Adjudication {
                    subject: "`trait Sub: A + B`; `dyn Sub` with trait upcasting: [drop, size, align, A::a, B::b, ptr to <T as B>::{vtable}, Sub::s]".to_string(),
                    reading_a: "the rule as written: RustVTable { methods: 2 } ended by NonPointer { at: the vptr slot, value: the other vtable's address }",
                    reading_b: "a data pointer to another recognised Rust vtable is a `TraitVPtr` slot and the table continues: methods: 3 (a, b, s) with one upcast slot",
                })
            },
            note: "measured on the host (rustc 1.98.1): `dyn Sub for T` is exactly [drop, 24, 8, a, b, <T as B>::{vtable}, s]; the interface's RustVTable has no place for the upcast slot",
            method_count: Some(2),
        },
        RustSpec {
            name: "where_self_sized_has_no_slot",
            words: vec![Code(0x1E0), Word(24), Word(8), Code(0x1E1), Code(0x1E2)],
            verdict: accept,
            note: "`trait Vac { fn x(&self); fn y(&self) where Self: Sized; fn z(&self); }` measured on the host: [drop, 24, 8, x, z] — the `where Self: Sized` method has no slot (not a null one); RustVTable { methods: 2 }",
            method_count: Some(2),
        },
        RustSpec {
            name: "no_drop_i32_dyn_debug",
            words: vec![Word(0), Word(4), Word(4), Code(0x1F0)],
            verdict: |_| {
                RustVerdict::Adjudicate(Adjudication {
                    subject: "`&5i32 as &dyn Debug`, measured on the host: [0, 4, 4, fmt] — drop_in_place is null for a type with no drop glue".to_string(),
                    reading_a: "the rule as written ([code, size, align]) never starts a table here: the run is one code slot (fmt) after three non-code words — every Copy type's, every &str's, every ZST's vtable is missed",
                    reading_b: "the header is [null | code, size, align] and this is RustVTable { size: 4, align: 4, methods: 1 } with drop_in_place: None",
                })
            },
            note: "the fixture states the measured truth (a vtable) and records drop_in_place = 0; the ZST fixture keeps a code drop slot so both header forms are laid",
            method_count: Some(1),
        },
    ];

    // Reserve, then fill (PtrTo needs the other's va).
    let mut vas: Vec<(&'static str, u32)> = Vec::new();
    let mut words_va: Vec<Vec<u64>> = Vec::new();
    for spec in &specs {
        // separator: a zero word and an odd word so the previous run ends.
        rdata.push_u64(0);
        rdata.push_u64(0x0BAD_F00D_0000_0001);
        let va = rdata.reserve(8 * spec.words.len(), 8);
        vas.push((spec.name, va));
        words_va.push(vec![]);
    }
    for (i, spec) in specs.iter().enumerate() {
        let at = vas[i].1;
        let mut resolved = Vec::new();
        for (k, word) in spec.words.iter().enumerate() {
            let value = match word {
                Code(tag) => text.stub_va(width, *tag),
                Word(v) => *v,
                PtrTo(name) => {
                    let rva = vas.iter().find(|(n, _)| n == name).unwrap().1;
                    base + u64::from(rva)
                }
            };
            rdata.write_u64_at(at + 8 * k as u32, value);
            resolved.push(value);
        }
        words_va[i] = resolved;
    }

    let unwind = rdata.align(4);
    rdata.push_bytes(&EMPTY_UNWIND_INFO);
    let functions = text.functions.clone();
    let entries: Vec<(u32, u32, u32)> = functions
        .iter()
        .map(|&(begin, end)| (begin, end, unwind))
        .collect();
    let file = width
        .fixture()
        .section(Section::text(text.blob.bytes.clone()))
        .section(Section::rdata(rdata.bytes.clone()))
        .exception_directory(PDATA_RVA, &build_exception_blob(&entries))
        .build();

    let mut rust_tables = Vec::new();
    let mut fn_slices = Vec::new();
    let mut adjudicate = Vec::new();
    for (i, spec) in specs.iter().enumerate() {
        let words = &words_va[i];
        let mut va = base + u64::from(vas[i].1);
        let mut header_at = 0;
        if spec.name == "fn_slice_then_vtable" {
            fn_slices.push((va, words[..3].to_vec()));
            header_at = 3;
            va += 24;
        }
        let verdict = (spec.verdict)(&RustCtx);
        if let RustVerdict::Adjudicate(a) = &verdict {
            adjudicate.push(a.clone());
        }
        let methods = match spec.method_count {
            Some(n) => words[header_at + 3..header_at + 3 + n].to_vec(),
            None => vec![],
        };
        rust_tables.push(ExpectedRustTable {
            name: spec.name,
            va,
            drop_in_place: words[header_at],
            size: words[header_at + 1],
            align: words[header_at + 2],
            methods,
            verdict,
            note: spec.note,
        });
        if spec.name == "two_adjacent_vtables" {
            // The second table, as the fixture's truth.
            rust_tables.push(ExpectedRustTable {
                name: "two_adjacent_vtables (second)",
                va: base + u64::from(vas[i].1) + 32,
                drop_in_place: words[4],
                size: words[5],
                align: words[6],
                methods: vec![words[7]],
                verdict: RustVerdict::Adjudicate(Adjudication {
                    subject: "the second of two adjacent Rust vtables".to_string(),
                    reading_a: "absorbed into the first run (its drop slot is the first table's second method)",
                    reading_b: "its own RustVTable { 16, 8, methods: 1 }",
                }),
                note: "see two_adjacent_vtables",
            });
        }
    }

    ExpectedImage {
        name: "rust-x64".to_string(),
        abi: ExpectedAbi::Rust,
        width,
        file,
        base,
        classes: vec![],
        type_descriptors: vec![],
        vtables: vec![],
        com: vec![],
        vtt: None,
        rust_tables,
        fn_slices,
        decoys: vec![],
        degraded: vec![],
        adjudicate,
        functions,
        type_info_vftable_va: None,
        cxxabi_vtables: vec![],
        cxxabi_imports: vec![],
        notes: vec![
            "every run is preceded by a zero word and 0x0BADF00D00000001 so runs do not touch unless the fixture says so",
            "every code slot is a 16-byte stub with its own RUNTIME_FUNCTION",
            "x64 only: PeSymbolizer is 64-bit only and the shape rule is width-agnostic",
        ],
    }
}

// ---------------------------------------------------------------------------
// Every image
// ---------------------------------------------------------------------------

/// All nine images: MSVC x64/x86, MSVC inconsistent x64/x86, Itanium
/// x64/x86 × static/imported, Rust x64.
pub fn all_images() -> Vec<ExpectedImage> {
    vec![
        msvc_image(Width::X64),
        msvc_image(Width::X86),
        msvc_inconsistent_image(Width::X64),
        msvc_inconsistent_image(Width::X86),
        itanium_image(Width::X64, Linkage::Static),
        itanium_image(Width::X64, Linkage::Imported),
        itanium_image(Width::X86, Linkage::Static),
        itanium_image(Width::X86, Linkage::Imported),
        rust_image(),
    ]
}

/// Read the image's bytes at an RVA straight from the file's section table
/// — independent of `PeImage`, so the self-check compares the builder's
/// `Expected` against the file and not against a loader.
pub fn file_bytes_at(file: &[u8], rva: u32, len: usize) -> Vec<u8> {
    let pe = u32::from_le_bytes(file[0x3c..0x40].try_into().unwrap()) as usize;
    let sections = u16::from_le_bytes(file[pe + 6..pe + 8].try_into().unwrap()) as usize;
    let optional_size = u16::from_le_bytes(file[pe + 20..pe + 22].try_into().unwrap()) as usize;
    let table = pe + 24 + optional_size;
    for index in 0..sections {
        let header = table + index * 40;
        let virtual_size = u32::from_le_bytes(file[header + 8..header + 12].try_into().unwrap());
        let section_rva = u32::from_le_bytes(file[header + 12..header + 16].try_into().unwrap());
        let raw_size = u32::from_le_bytes(file[header + 16..header + 20].try_into().unwrap());
        let raw = u32::from_le_bytes(file[header + 20..header + 24].try_into().unwrap());
        let span = virtual_size.max(raw_size);
        if rva >= section_rva && rva + len as u32 <= section_rva + span {
            let at = (raw + (rva - section_rva)) as usize;
            let mut out = vec![0u8; len];
            let available = file.len().saturating_sub(at).min(len);
            out[..available].copy_from_slice(&file[at..at + available]);
            return out;
        }
    }
    panic!("RVA {rva:#x}+{len:#x} is in no section of the fixture");
}

pub fn file_u32(file: &[u8], rva: u32) -> u32 {
    u32::from_le_bytes(file_bytes_at(file, rva, 4).try_into().unwrap())
}

pub fn file_u64(file: &[u8], rva: u32) -> u64 {
    u64::from_le_bytes(file_bytes_at(file, rva, 8).try_into().unwrap())
}

pub fn file_ptr(file: &[u8], width: Width, rva: u32) -> u64 {
    if width.is_64() {
        file_u64(file, rva)
    } else {
        u64::from(file_u32(file, rva))
    }
}
