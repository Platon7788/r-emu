//! The evidence vocabulary of C++ class recovery: how sure a fact is
//! ([`Tier`]) and why it holds ([`ProofStep`]). Plan
//! `docs/superpowers/plans/2026-09-29-class-recovery.md`, "Goal and
//! invariant": **no silent wrong fact** — every fact carries its tier and
//! its evidence, and each tier is measured on its own.
//!
//! Defined once, here, for every phase: P4's virtual-call query
//! ([`crate::virtual_calls`]) is the first to use it; P2 (vptr writes), P3
//! (the hierarchy solver) and P1 (the evidence graph) add their steps as
//! new [`ProofStep`] variants rather than new vocabularies.
//!
//! # Where the module lives
//!
//! At the crate root (`rdex::evidence`), not under `rtti`: the evidence it
//! names reaches beyond RTTI — exception-handling data, the CFG and XFG
//! tables, exported names, a dump's live objects — and later phases add
//! evidence for objects, globals and prototypes. Every phase imports it as
//! `crate::evidence`.
//!
//! # Stability
//!
//! [`ProofStep::rule_id`] is a `&'static str` that is **never renamed**: a
//! consumer may store it, count by it and show it (VectRE's "why?" view).
//! A step whose meaning changes gets a new variant with a new id; the old
//! id is then never reused. This module's own unit test
//! (`every_rule_id_is_pinned_and_distinct`, below) pins every id.
//! The [`Display`](fmt::Display) sentence is for people and may be
//! reworded.

use std::fmt;

/// Index of a [`Class`](crate::rtti::Class) in [`TypeInfo::classes`](crate::rtti::TypeInfo::classes).
///
/// **Per [`TypeInfo`](crate::rtti::TypeInfo)**, which is per image: the same class in two modules of
/// one dump has two ids, because the CRT compares types by *name* and a
/// `std::exception` in `msvcp140.dll` is a different `TypeDescriptor` from
/// the one in every binary that throws one. A consumer merging modules keys
/// on `(TypeInfo::image_base, Class::raw_name)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ClassId(pub u32);

/// Index of a [`VTable`](crate::rtti::VTable) in [`TypeInfo::vtables`](crate::rtti::TypeInfo::vtables). Per
/// [`TypeInfo`](crate::rtti::TypeInfo), like
/// [`ClassId`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct VTableId(pub u32);

/// How sure a fact is. Each tier is measured on its own against ground
/// truth (`cargo xtask class-eval`); a consumer that wants only what the
/// binary states keeps [`Proven`](Self::Proven).
///
/// The order of the variants is the order of confidence, most first; it is
/// not an `Ord`, because [`Observed`](Self::Observed) is true of one run of
/// one process and not comparable to the static tiers.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum Tier {
    /// The binary states it: an RTTI structure, an exception-handling
    /// table, an exported mangled name, read as the ABI defines it.
    Proven,
    /// Derived from stated facts by a rule that can be wrong on a
    /// well-formed binary only in a case the rule names (a vtable whose end
    /// the image does not state, a subobject whose place the image does not
    /// settle).
    Inferred,
    /// A candidate with no evidence that it applies beyond its shape: every
    /// vtable with the slot, for a receiver of unknown type.
    Candidate,
    /// Seen in one process run: true of that run, not proven for every run.
    #[non_exhaustive]
    Observed {
        /// Where it was seen.
        evidence: ObservedEvidence,
    },
}

impl Tier {
    /// A stable one-word name: `proven`, `inferred`, `candidate`,
    /// `observed`.
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Tier::Proven => "proven",
            Tier::Inferred => "inferred",
            Tier::Candidate => "candidate",
            Tier::Observed { .. } => "observed",
        }
    }

    /// An observed tier with its evidence (the variant is
    /// `#[non_exhaustive]`, so this is how code outside rdex builds one).
    #[must_use]
    pub fn observed(evidence: ObservedEvidence) -> Tier {
        Tier::Observed { evidence }
    }
}

impl fmt::Display for Tier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Tier::Observed { evidence } => write!(f, "observed ({evidence})"),
            other => f.write_str(other.name()),
        }
    }
}

/// Where an [`Tier::Observed`] fact was seen (VectRE sign-off, addition 5).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum ObservedEvidence {
    /// A dump's live objects: which dump, and how many live objects showed
    /// it.
    #[non_exhaustive]
    Dump {
        /// The dump's name as the caller knows it (a file name).
        name: String,
        /// The dump's content digest, lower-case hex, as the caller computed
        /// it (SHA-256 of the file is the convention).
        digest: String,
        /// How many live objects carried it.
        live_objects: u64,
    },
    /// An emulation run.
    #[non_exhaustive]
    Emulation {
        /// The run's identity as the caller assigned it.
        run_id: String,
    },
}

impl ObservedEvidence {
    /// A dump's live objects.
    #[must_use]
    pub fn dump(name: impl Into<String>, digest: impl Into<String>, live_objects: u64) -> Self {
        ObservedEvidence::Dump {
            name: name.into(),
            digest: digest.into(),
            live_objects,
        }
    }

    /// An emulation run.
    #[must_use]
    pub fn emulation(run_id: impl Into<String>) -> Self {
        ObservedEvidence::Emulation {
            run_id: run_id.into(),
        }
    }
}

impl fmt::Display for ObservedEvidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ObservedEvidence::Dump {
                name,
                digest,
                live_objects,
            } => write!(
                f,
                "{live_objects} live object(s) in dump `{name}` (digest {digest})"
            ),
            ObservedEvidence::Emulation { run_id } => write!(f, "emulation run `{run_id}`"),
        }
    }
}

/// One step of the reason a fact holds. A fact's proof is a list of these,
/// in the order they were applied; each step names the structure it read,
/// so a consumer can show it without re-deriving anything.
///
/// Addresses are virtual addresses in the module the fact is about; class
/// and vtable ids are that module's ([`crate::rtti::TypeInfo`]'s).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum ProofStep {
    /// The receiver's class itself: the static type names it.
    #[non_exhaustive]
    ReceiverClass {
        /// The class.
        class: ClassId,
    },
    /// RTTI's hierarchy states that `derived` has `base` as a base
    /// subobject at `offset` in a complete `derived` object (MSVC: the
    /// base-class array's `PMD`; Itanium: the composed `__base_info`
    /// offsets).
    #[non_exhaustive]
    RttiHierarchy {
        /// The derived class.
        derived: ClassId,
        /// The base class.
        base: ClassId,
        /// The base subobject's offset in a complete object of `derived`;
        /// `None` when the image does not settle it (an MSVC virtual base
        /// with no vftable to pair it with).
        offset: Option<i64>,
    },
    /// The vtable serves the subobject at `subobject_offset` of its class
    /// (MSVC `COL.offset`; Itanium `-offset_to_top`).
    #[non_exhaustive]
    VtableSubobject {
        /// The vtable.
        vtable: VTableId,
        /// The subobject offset its header states.
        subobject_offset: i64,
    },
    /// The vtable's slot `index` holds `value`.
    #[non_exhaustive]
    VtableSlot {
        /// The vtable.
        vtable: VTableId,
        /// The slot index.
        index: u32,
        /// The word in the slot.
        value: u64,
    },
    /// The slot's code is a thunk: it adjusts `this` by `delta` (and, for a
    /// vtordisp thunk, by the displacement stored at `this -
    /// vtordisp_offset`) and jumps to `to`.
    #[non_exhaustive]
    ThunkFollowed {
        /// The thunk's address (the slot's value).
        from: u64,
        /// The constant `this` adjustment.
        delta: i64,
        /// For a vtordisp thunk, the offset below `this` of the 32-bit
        /// displacement it also subtracts; `None` for an adjustor thunk.
        vtordisp_offset: Option<i32>,
        /// Where it jumps.
        to: u64,
    },
    /// The slot's code is a plain jump (an incremental-link stub): the
    /// function a call reaches is where it jumps.
    #[non_exhaustive]
    JumpStubFollowed {
        /// The stub's address (the slot's value).
        from: u64,
        /// Where it jumps.
        to: u64,
    },
    /// The slot's code is a jump through an import address table slot.
    #[non_exhaustive]
    ImportStub {
        /// The stub's address (the slot's value).
        stub: u64,
        /// The import address table slot it jumps through.
        iat: u64,
    },
    /// The class's place in the object is not settled by the image (an
    /// MSVC virtual base with no vftable to pair it with): every vtable of
    /// the class with the slot is taken, an over-approximation.
    #[non_exhaustive]
    SubobjectUnresolved {
        /// The class whose subobject could not be placed.
        class: ClassId,
    },
    /// The image holds two vtables for one role of the class and nothing in
    /// it says which is the class's own (RTTI's `VTableKind::Ambiguous`):
    /// both are taken.
    #[non_exhaustive]
    AmbiguousVtable {
        /// The vtable.
        vtable: VTableId,
    },
    /// No static type: the vtable has the slot, and that is all.
    #[non_exhaustive]
    SlotShapeOnly {
        /// The vtable.
        vtable: VTableId,
    },
    /// The call site's XFG hash matches the target's (reserved: no reader
    /// produces it yet — plan P1).
    #[non_exhaustive]
    XfgMatch {
        /// The hash.
        hash: u64,
    },
    /// The target is in the image's Guard CF function table (reserved:
    /// plan P1).
    CfgValid,
    /// The target was seen in a dump's live objects (reserved: plan P4's
    /// runtime evidence).
    #[non_exhaustive]
    ObservedInDump {
        /// How many live objects showed it.
        count: u64,
    },
    /// An exported or public mangled name states the fact (reserved: plan
    /// P1).
    #[non_exhaustive]
    ExportName {
        /// The mangled name.
        name: String,
    },
    /// The caller's symbols (a PDB, through
    /// [`SymbolLookup`](crate::rtti::SymbolLookup)) name the address with a
    /// mangled name that states the fact: a `??_7` vftable name (task P2).
    #[non_exhaustive]
    SymbolName {
        /// The mangled name.
        name: String,
    },
    /// The code stores the address into an object (task P2): the store at
    /// `at`, in the function starting at `function` when the scan knows it,
    /// to `this + this_offset` when `this_offset` is `Some` and through
    /// another pointer otherwise. The address is then a vptr's value, and
    /// with a run of code addresses behind it, a vtable's head.
    #[non_exhaustive]
    VptrStore {
        /// The storing instruction.
        at: u64,
        /// Its function's start, when known.
        function: Option<u64>,
        /// The offset from the function's `this`, when the store is
        /// through it.
        this_offset: Option<i64>,
    },
    /// A named constructor installs the vtable as its class's own (task
    /// P2): its last store at `this + 0`, or a subobject's store before it.
    /// The name is the constructor's mangled name, which names the class.
    #[non_exhaustive]
    ConstructorStore {
        /// The constructor's start.
        function: u64,
        /// Its mangled name (exported, or the caller's symbols').
        name: String,
    },
    /// The linker's POGO debug record names the group `name` at `rva`,
    /// `size` bytes long (task K3b, the data map): the bounds of what the
    /// linker laid out there, as it wrote them.
    #[non_exhaustive]
    PogoGroup {
        /// The group's name (`.CRT$XLA`, `.idata$5`, …).
        name: String,
        /// Where it starts, as an RVA.
        rva: u32,
        /// Its size in bytes.
        size: u32,
    },
    /// A base relocation applies at `at` (task K3b): the word there is an
    /// address the loader adjusts, so it is a pointer.
    #[non_exhaustive]
    Relocation {
        /// The relocated word's address.
        at: u64,
    },
    /// The PE headers state the range (task K3b): data directory
    /// `directory`, or the field `field` of the structure it names (the
    /// load config's `SecurityCookie`, the TLS directory's
    /// `AddressOfIndex`, an import descriptor's `FirstThunk`).
    #[non_exhaustive]
    HeaderStated {
        /// The data directory's index (`IMAGE_DIRECTORY_ENTRY_*`).
        directory: u8,
        /// The field read, or empty when the directory entry itself states
        /// the range.
        field: String,
    },
    /// An RTTI object read as its ABI defines it, at `va` (task K3b): a
    /// complete object locator, a type descriptor, a class hierarchy
    /// descriptor, a base class array or descriptor.
    #[non_exhaustive]
    RttiObject {
        /// The object's address.
        va: u64,
    },
    /// The data scan of the pointer-table reader found a run of pointers at
    /// `va` (task K3b): its shape is the reader's, from the words alone.
    #[non_exhaustive]
    PointerTableScan {
        /// The run's first word.
        va: u64,
    },
    /// Code dispatches through the table at `table` (task K3b): the jump
    /// table reader decoded it from the dispatch at `site`.
    #[non_exhaustive]
    JumpTableDispatch {
        /// The table's first entry.
        table: u64,
        /// The dispatching instruction.
        site: u64,
    },
    /// The instruction at `site` names `address` through a fixed operand
    /// (task K3f): a RIP-relative or relocated absolute memory operand, or an
    /// immediate. The item starts where the code points.
    #[non_exhaustive]
    CodeReference {
        /// The first instruction that names it.
        site: u64,
        /// The address it names.
        address: u64,
    },
    /// The relocated word at `from` holds `to` (task K3f): a pointer the
    /// loader adjusts points at the item's first byte.
    #[non_exhaustive]
    PointerReference {
        /// The relocated word's address.
        from: u64,
        /// The address it holds.
        to: u64,
    },
    /// The string ends at the terminator at `at` (task K3f): a zero code
    /// unit of `unit` bytes, every unit before it a valid character.
    #[non_exhaustive]
    StringTerminator {
        /// The terminator's address.
        at: u64,
        /// The code unit's size: 1 (narrow) or 2 (UTF-16).
        unit: u8,
    },
    /// The code accesses the item's first byte `accesses` times, most often
    /// at `bytes` bytes, first at `site` (task K3f).
    #[non_exhaustive]
    AccessWidth {
        /// The first instruction that accesses it.
        site: u64,
        /// The summary width.
        bytes: u8,
        /// How many accesses were counted (saturating).
        accesses: u32,
    },
    /// The CRT consumes the table (task K3c, design D2's T1): the call at
    /// `site` reaches the import `import` (`_initterm` or `_initterm_e`)
    /// with the constant arguments `first` and `last`, as RVAs.
    #[non_exhaustive]
    CrtConsumer {
        /// The import's name.
        import: String,
        /// The calling instruction.
        site: u64,
        /// The first argument: the table's start bracket.
        first: u32,
        /// The second argument: its end bracket, where the walk stops.
        last: u32,
    },
    /// The table's bracket bytes hold (task K3c): a null word at `start`
    /// and at `end`, both in one section, `end - start` a whole number of
    /// words.
    #[non_exhaustive]
    CrtBracket {
        /// The start bracket's RVA.
        start: u32,
        /// The end bracket's RVA.
        end: u32,
    },
    /// remu64 ran the local function at `function` in the certificate
    /// sandbox and it behaves as `role` (`_initterm`, `_initterm_e`,
    /// `__dyn_tls_init`, `atexit`) on the sentinels it was handed, in
    /// `steps` instructions (task K3d, design D2's T2). For a table: the call
    /// at `site` passes the constant arguments `table`, or (for
    /// `__dyn_tls_init`, a TLS callback, `site` is `None`) the callback walks
    /// the slots between the brackets `table` and nothing past them.
    #[non_exhaustive]
    CrtEmulationCertificate {
        /// The certified function's VA.
        function: u64,
        /// What it behaves as.
        role: String,
        /// The calling instruction, for a call that passes the table.
        site: Option<u64>,
        /// The table's brackets, as RVAs, when the certificate is a table's.
        table: Option<(u32, u32)>,
        /// The instructions the certificate's runs executed.
        steps: u64,
    },
    /// The last vptr store into the global at `global` (task K3e, design
    /// D3's S1): the dynamic initializer at `initializer` stores the vtable
    /// head `head` into it at `at` (directly, or in the constructor it calls
    /// with `this` in the global, whose step names it), and no later store of
    /// the initializer or that constructor writes a vptr there.
    #[non_exhaustive]
    InitFinalStore {
        /// The initializer's VA.
        initializer: u64,
        /// The storing instruction.
        at: u64,
        /// The global's VA.
        global: u64,
        /// The vtable head stored.
        head: u64,
    },
    /// The initializer's call at `site` hands the constructor at
    /// `constructor` `this` = `this`, and that constructor's own stores
    /// through its `this` (its summary, by the P2 scan's data flow) are the
    /// global's vptr stores; it hands `this` to nothing after its last one
    /// (task K3e: one hop, never more).
    #[non_exhaustive]
    InitConstructorSummary {
        /// The calling instruction.
        site: u64,
        /// The constructor's VA.
        constructor: u64,
        /// The `this` the call passes.
        this: u64,
    },
    /// The `atexit` destructor at `function`, which the initializer at
    /// `initializer` registers, stores the vtable head `head` into the
    /// global at `at` (directly or through the destructor it calls with
    /// `this` in the global): a vtable of the global's class or of a base
    /// of it (task K3e, design D3's S4).
    #[non_exhaustive]
    InitAtexitDestructor {
        /// The initializer's VA.
        initializer: u64,
        /// The registered destructor's VA.
        function: u64,
        /// The address it stores the head at.
        at: u64,
        /// The vtable head stored.
        head: u64,
    },
    /// The initializer at `initializer` hands `function` to the CRT's
    /// `atexit` at `site`: through the import `via`, or the local wrapper
    /// an emulation certificate identified (`via` names it), task K3e.
    #[non_exhaustive]
    InitAtexitCall {
        /// The initializer's VA.
        initializer: u64,
        /// The calling instruction (or tail jump).
        site: u64,
        /// The function registered.
        function: u64,
        /// The import's name, or `atexit wrapper at <VA>`.
        via: String,
    },
    /// A dump's object census (task K2) reports an object at the global's
    /// start, in the module's data, whose class is the one the static
    /// sources name (task K3g, design D3's S2): the run-time proof, apart
    /// from the image's.
    #[non_exhaustive]
    InitCensusGlobal {
        /// The global's VA (an element's, for a class array).
        global: u64,
        /// The census object's width: its world (4 or 8).
        width: u8,
        /// The vftable the census names the object's class by.
        vftable: u64,
    },
    /// A module-local onexit table read from a dump and decoded (task
    /// K3g): the table at `table`, located as the first argument of the
    /// `_register_onexit_function` call at `site`, decoded with the
    /// `__security_cookie` of the module at `key_module` (the CRT DLL the
    /// import resolves into); `slot` and `function` name one decoded entry,
    /// and are `None` on the table's own step.
    #[non_exhaustive]
    AtexitDecodedEntry {
        /// The call that hands the table to the CRT.
        site: u64,
        /// The table's VA.
        table: u64,
        /// The base of the module whose cookie decoded it.
        key_module: u64,
        /// The entry's index in the table's array.
        slot: Option<u32>,
        /// The function the entry decodes to.
        function: Option<u64>,
    },
}

impl ProofStep {
    /// The step's rule, a stable identifier: **never renamed**, never
    /// reused for another meaning (see the module doc).
    #[must_use]
    pub fn rule_id(&self) -> &'static str {
        match self {
            ProofStep::ReceiverClass { .. } => "receiver.class",
            ProofStep::RttiHierarchy { .. } => "rtti.hierarchy",
            ProofStep::VtableSubobject { .. } => "vtable.subobject",
            ProofStep::VtableSlot { .. } => "vtable.slot",
            ProofStep::ThunkFollowed { .. } => "thunk.followed",
            ProofStep::JumpStubFollowed { .. } => "stub.followed",
            ProofStep::ImportStub { .. } => "import.stub",
            ProofStep::SubobjectUnresolved { .. } => "layout.unresolved",
            ProofStep::AmbiguousVtable { .. } => "vtable.ambiguous",
            ProofStep::SlotShapeOnly { .. } => "slot.shape_only",
            ProofStep::XfgMatch { .. } => "xfg.match",
            ProofStep::CfgValid => "cfg.valid",
            ProofStep::ObservedInDump { .. } => "observed.dump",
            ProofStep::ExportName { .. } => "export.name",
            ProofStep::SymbolName { .. } => "symbol.name",
            ProofStep::VptrStore { .. } => "vptr.store",
            ProofStep::ConstructorStore { .. } => "ctor.store",
            ProofStep::PogoGroup { .. } => "data.pogo-group",
            ProofStep::Relocation { .. } => "data.relocation",
            ProofStep::HeaderStated { .. } => "data.header-stated",
            ProofStep::RttiObject { .. } => "data.rtti-object",
            ProofStep::PointerTableScan { .. } => "data.pointer-table-scan",
            ProofStep::JumpTableDispatch { .. } => "data.jump-table-dispatch",
            ProofStep::CodeReference { .. } => "data.code-reference",
            ProofStep::PointerReference { .. } => "data.pointer-reference",
            ProofStep::StringTerminator { .. } => "data.string-terminator",
            ProofStep::AccessWidth { .. } => "data.access-width",
            ProofStep::CrtConsumer { .. } => "crt.consumer-import",
            ProofStep::CrtBracket { .. } => "crt.bracket",
            ProofStep::CrtEmulationCertificate { .. } => "crt.emulation-certificate",
            ProofStep::InitFinalStore { .. } => "init.final-store",
            ProofStep::InitConstructorSummary { .. } => "init.constructor-summary",
            ProofStep::InitAtexitDestructor { .. } => "init.atexit-destructor",
            ProofStep::InitAtexitCall { .. } => "init.atexit-call",
            ProofStep::InitCensusGlobal { .. } => "init.census-global",
            ProofStep::AtexitDecodedEntry { .. } => "atexit.decoded-entry",
        }
    }
}

impl fmt::Display for ProofStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProofStep::ReceiverClass { class } => {
                write!(f, "the static type is class {}", class.0)
            }
            ProofStep::RttiHierarchy {
                derived,
                base,
                offset,
            } => match offset {
                Some(offset) => write!(
                    f,
                    "RTTI states that class {} has class {} as a base subobject at offset {offset:#x}",
                    derived.0, base.0
                ),
                None => write!(
                    f,
                    "RTTI states that class {} has class {} as a base subobject, at an offset the image does not settle",
                    derived.0, base.0
                ),
            },
            ProofStep::VtableSubobject {
                vtable,
                subobject_offset,
            } => write!(
                f,
                "vtable {} serves the subobject at offset {subobject_offset:#x}",
                vtable.0
            ),
            ProofStep::VtableSlot {
                vtable,
                index,
                value,
            } => write!(f, "slot {index} of vtable {} holds {value:#x}", vtable.0),
            ProofStep::ThunkFollowed {
                from,
                delta,
                vtordisp_offset,
                to,
            } => match vtordisp_offset {
                None => write!(
                    f,
                    "the code at {from:#x} adjusts `this` by {delta} and jumps to {to:#x}"
                ),
                Some(at) => write!(
                    f,
                    "the code at {from:#x} subtracts the vtordisp at `this - {at}`, adjusts `this` by {delta} and jumps to {to:#x}"
                ),
            },
            ProofStep::JumpStubFollowed { from, to } => write!(
                f,
                "the code at {from:#x} is a jump to {to:#x}, the function a call reaches"
            ),
            ProofStep::ImportStub { stub, iat } => write!(
                f,
                "the code at {stub:#x} jumps through the import address table slot at {iat:#x}"
            ),
            ProofStep::SubobjectUnresolved { class } => write!(
                f,
                "the image does not settle where the receiver's subobject is in class {}: every vtable of the class with the slot is taken",
                class.0
            ),
            ProofStep::AmbiguousVtable { vtable } => write!(
                f,
                "vtable {} is one of two the image holds for one role of its class, and nothing says which is the class's own",
                vtable.0
            ),
            ProofStep::SlotShapeOnly { vtable } => write!(
                f,
                "no static type: vtable {} has the slot, and that is the only evidence",
                vtable.0
            ),
            ProofStep::XfgMatch { hash } => {
                write!(f, "the call site's XFG hash {hash:#x} matches the target's")
            }
            ProofStep::CfgValid => {
                f.write_str("the target is in the image's Guard CF function table")
            }
            ProofStep::ObservedInDump { count } => {
                write!(f, "{count} live object(s) in the dump showed it")
            }
            ProofStep::ExportName { name } => write!(f, "the exported name `{name}` states it"),
            ProofStep::SymbolName { name } => {
                write!(f, "the caller's symbols name it `{name}`")
            }
            ProofStep::VptrStore {
                at,
                function,
                this_offset,
            } => {
                write!(f, "the store at {at:#x}")?;
                if let Some(function) = function {
                    write!(f, " (in the function at {function:#x})")?;
                }
                match this_offset {
                    Some(k) => write!(f, " writes it to `this + {k:#x}`"),
                    None => f.write_str(" writes it into an object through another pointer"),
                }
            }
            ProofStep::ConstructorStore { function, name } => write!(
                f,
                "the constructor `{name}` at {function:#x} installs it as its class's own vptr"
            ),
            ProofStep::PogoGroup { name, rva, size } => write!(
                f,
                "the linker's POGO record names the group `{name}` at RVA {rva:#x}, {size:#x} bytes"
            ),
            ProofStep::Relocation { at } => {
                write!(f, "a base relocation applies to the word at {at:#x}")
            }
            ProofStep::HeaderStated { directory, field } => {
                if field.is_empty() {
                    write!(f, "data directory {directory} states the range")
                } else {
                    write!(
                        f,
                        "the field `{field}` of the structure data directory {directory} names states it"
                    )
                }
            }
            ProofStep::RttiObject { va } => {
                write!(f, "the RTTI object at {va:#x}, read as its ABI defines it")
            }
            ProofStep::PointerTableScan { va } => {
                write!(
                    f,
                    "the pointer-table scan found a run of pointers at {va:#x}"
                )
            }
            ProofStep::JumpTableDispatch { table, site } => write!(
                f,
                "the code at {site:#x} dispatches through the jump table at {table:#x}"
            ),
            ProofStep::CodeReference { site, address } => write!(
                f,
                "the instruction at {site:#x} names {address:#x} through a fixed operand"
            ),
            ProofStep::PointerReference { from, to } => {
                write!(f, "the relocated word at {from:#x} points at {to:#x}")
            }
            ProofStep::StringTerminator { at, unit } => write!(
                f,
                "a zero code unit of {unit} byte(s) at {at:#x} ends a run of valid characters"
            ),
            ProofStep::AccessWidth {
                site,
                bytes,
                accesses,
            } => write!(
                f,
                "the code accesses it {accesses} time(s), most often at {bytes} byte(s), first at {site:#x}"
            ),
            ProofStep::CrtConsumer {
                import,
                site,
                first,
                last,
            } => write!(
                f,
                "the call at {site:#x} reaches the import `{import}` with the constant arguments RVA {first:#x} and RVA {last:#x}"
            ),
            ProofStep::CrtBracket { start, end } => write!(
                f,
                "the words at RVA {start:#x} and RVA {end:#x} are null brackets in one section, a whole number of words apart"
            ),
            ProofStep::CrtEmulationCertificate {
                function,
                role,
                site,
                table,
                steps,
            } => {
                write!(
                    f,
                    "the function at {function:#x}, run in the emulation sandbox on sentinels, behaves as `{role}` ({steps} instructions)"
                )?;
                match (site, table) {
                    (Some(site), Some((a, z))) => write!(
                        f,
                        ", and the call at {site:#x} passes it the constant arguments RVA {a:#x} and RVA {z:#x}"
                    ),
                    (None, Some((a, z))) => write!(
                        f,
                        ", calling each slot between the brackets at RVA {a:#x} and RVA {z:#x} in order and nothing past them"
                    ),
                    _ => Ok(()),
                }
            }
            ProofStep::InitFinalStore {
                initializer,
                at,
                global,
                head,
            } => write!(
                f,
                "the last vptr store of the initializer at {initializer:#x} into the global at {global:#x} writes the vtable {head:#x}, at {at:#x}"
            ),
            ProofStep::InitConstructorSummary {
                site,
                constructor,
                this,
            } => write!(
                f,
                "the call at {site:#x} passes this = {this:#x} to the constructor at {constructor:#x}, whose own stores through this are the vptr stores, and which passes this on to nothing after its last one"
            ),
            ProofStep::InitAtexitDestructor {
                initializer,
                function,
                at,
                head,
            } => write!(
                f,
                "the atexit destructor at {function:#x}, which the initializer at {initializer:#x} registers, stores the vtable {head:#x} at {at:#x}"
            ),
            ProofStep::InitAtexitCall {
                initializer,
                site,
                function,
                via,
            } => write!(
                f,
                "the initializer at {initializer:#x} hands {function:#x} to the CRT's atexit at {site:#x}, through {via}"
            ),
            ProofStep::InitCensusGlobal {
                global,
                width,
                vftable,
            } => write!(
                f,
                "the dump's object census reports a {}-bit object at {global:#x} whose class is named by the vftable {vftable:#x}",
                u32::from(*width) * 8
            ),
            ProofStep::AtexitDecodedEntry {
                site,
                table,
                key_module,
                slot,
                function,
            } => match (slot, function) {
                (Some(slot), Some(function)) => write!(
                    f,
                    "entry {slot} of the onexit table at {table:#x} (handed to the CRT at {site:#x}) decodes with the cookie of the module at {key_module:#x} to the function entry {function:#x}"
                ),
                _ => write!(
                    f,
                    "the onexit table at {table:#x}, handed to the CRT at {site:#x}, decodes with the cookie of the module at {key_module:#x}, every entry a function entry"
                ),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every rule id, pinned: consumers store and count by them, so an id is
    /// never renamed, and no two steps share one.
    #[test]
    fn every_rule_id_is_pinned_and_distinct() {
        let (c, v) = (ClassId(1), VTableId(2));
        let pinned = [
            (ProofStep::ReceiverClass { class: c }, "receiver.class"),
            (
                ProofStep::RttiHierarchy {
                    derived: c,
                    base: ClassId(0),
                    offset: Some(8),
                },
                "rtti.hierarchy",
            ),
            (
                ProofStep::VtableSubobject {
                    vtable: v,
                    subobject_offset: 0,
                },
                "vtable.subobject",
            ),
            (
                ProofStep::VtableSlot {
                    vtable: v,
                    index: 1,
                    value: 0x1000,
                },
                "vtable.slot",
            ),
            (
                ProofStep::ThunkFollowed {
                    from: 0x10,
                    delta: -8,
                    vtordisp_offset: Some(4),
                    to: 0x20,
                },
                "thunk.followed",
            ),
            (
                ProofStep::ImportStub {
                    stub: 0x10,
                    iat: 0x30,
                },
                "import.stub",
            ),
            (
                ProofStep::JumpStubFollowed {
                    from: 0x10,
                    to: 0x40,
                },
                "stub.followed",
            ),
            (
                ProofStep::SubobjectUnresolved { class: c },
                "layout.unresolved",
            ),
            (ProofStep::AmbiguousVtable { vtable: v }, "vtable.ambiguous"),
            (ProofStep::SlotShapeOnly { vtable: v }, "slot.shape_only"),
            (ProofStep::XfgMatch { hash: 7 }, "xfg.match"),
            (ProofStep::CfgValid, "cfg.valid"),
            (ProofStep::ObservedInDump { count: 3 }, "observed.dump"),
            (
                ProofStep::ExportName {
                    name: "??_7A@@6B@".into(),
                },
                "export.name",
            ),
            (
                ProofStep::SymbolName {
                    name: "??_7A@@6B@".into(),
                },
                "symbol.name",
            ),
            (
                ProofStep::VptrStore {
                    at: 0x1000,
                    function: Some(0x1000),
                    this_offset: Some(8),
                },
                "vptr.store",
            ),
            (
                ProofStep::VptrStore {
                    at: 0x1000,
                    function: None,
                    this_offset: None,
                },
                "vptr.store",
            ),
            (
                ProofStep::ConstructorStore {
                    function: 0x1000,
                    name: "??0A@@QAE@XZ".into(),
                },
                "ctor.store",
            ),
            (
                ProofStep::PogoGroup {
                    name: ".CRT$XLA".into(),
                    rva: 0x3000,
                    size: 8,
                },
                "data.pogo-group",
            ),
            (ProofStep::Relocation { at: 0x1000 }, "data.relocation"),
            (
                ProofStep::HeaderStated {
                    directory: 9,
                    field: "AddressOfIndex".into(),
                },
                "data.header-stated",
            ),
            (ProofStep::RttiObject { va: 0x1000 }, "data.rtti-object"),
            (
                ProofStep::PointerTableScan { va: 0x1000 },
                "data.pointer-table-scan",
            ),
            (
                ProofStep::JumpTableDispatch {
                    table: 0x2000,
                    site: 0x1000,
                },
                "data.jump-table-dispatch",
            ),
            (
                ProofStep::CodeReference {
                    site: 0x1000,
                    address: 0x2000,
                },
                "data.code-reference",
            ),
            (
                ProofStep::PointerReference {
                    from: 0x3000,
                    to: 0x2000,
                },
                "data.pointer-reference",
            ),
            (
                ProofStep::StringTerminator {
                    at: 0x2010,
                    unit: 2,
                },
                "data.string-terminator",
            ),
            (
                ProofStep::AccessWidth {
                    site: 0x1000,
                    bytes: 4,
                    accesses: 3,
                },
                "data.access-width",
            ),
            (
                ProofStep::CrtConsumer {
                    import: "_initterm".into(),
                    site: 0x1000,
                    first: 0x3000,
                    last: 0x3010,
                },
                "crt.consumer-import",
            ),
            (
                ProofStep::CrtBracket {
                    start: 0x3000,
                    end: 0x3010,
                },
                "crt.bracket",
            ),
            (
                ProofStep::CrtEmulationCertificate {
                    function: 0x1000,
                    role: "_initterm".into(),
                    site: Some(0x1100),
                    table: Some((0x3000, 0x3010)),
                    steps: 40,
                },
                "crt.emulation-certificate",
            ),
            (
                ProofStep::InitFinalStore {
                    initializer: 0x1000,
                    at: 0x1010,
                    global: 0x5000,
                    head: 0x3000,
                },
                "init.final-store",
            ),
            (
                ProofStep::InitConstructorSummary {
                    site: 0x1004,
                    constructor: 0x1200,
                    this: 0x5000,
                },
                "init.constructor-summary",
            ),
            (
                ProofStep::InitAtexitDestructor {
                    initializer: 0x1000,
                    function: 0x2600,
                    at: 0x5000,
                    head: 0x3000,
                },
                "init.atexit-destructor",
            ),
            (
                ProofStep::InitAtexitCall {
                    initializer: 0x1000,
                    site: 0x1020,
                    function: 0x2600,
                    via: "_crt_atexit".into(),
                },
                "init.atexit-call",
            ),
            (
                ProofStep::InitCensusGlobal {
                    global: 0x5000,
                    width: 8,
                    vftable: 0x3000,
                },
                "init.census-global",
            ),
            (
                ProofStep::AtexitDecodedEntry {
                    site: 0x1100,
                    table: 0x5400,
                    key_module: 0x7ff0_0000_0000,
                    slot: Some(0),
                    function: Some(0x1530),
                },
                "atexit.decoded-entry",
            ),
        ];
        let mut seen = std::collections::BTreeSet::new();
        for (step, id) in &pinned {
            assert_eq!(step.rule_id(), *id, "{step:?}");
            // `vptr.store` is pinned in both of its shapes; every other id
            // once.
            assert!(
                seen.insert(*id) || *id == "vptr.store",
                "`{id}` is used twice"
            );
            let sentence = step.to_string();
            assert!(
                !sentence.is_empty() && !sentence.contains("  "),
                "{sentence:?}"
            );
        }
        assert_eq!(pinned.len(), 37, "a new step is pinned here with its id");
        assert_eq!(seen.len(), 36, "36 distinct ids");
    }

    #[test]
    fn tiers_name_themselves_and_observed_carries_its_evidence() {
        assert_eq!(Tier::Proven.to_string(), "proven");
        assert_eq!(Tier::Inferred.name(), "inferred");
        assert_eq!(Tier::Candidate.name(), "candidate");
        let dump = Tier::observed(ObservedEvidence::dump("a.dmp", "ab12", 5));
        assert_eq!(dump.name(), "observed");
        assert_eq!(
            dump.to_string(),
            "observed (5 live object(s) in dump `a.dmp` (digest ab12))"
        );
        assert_eq!(
            Tier::observed(ObservedEvidence::emulation("run-1")).to_string(),
            "observed (emulation run `run-1`)"
        );
    }
}
