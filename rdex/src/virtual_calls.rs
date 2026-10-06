//! The virtual-call query (task P4 of the C++ class-recovery plan,
//! `docs/superpowers/plans/2026-09-29-class-recovery.md`; the facade VectRE
//! signed off is `docs/superpowers/plans/2026-09-29-class-recovery-p4-facade.md`).
//!
//! # The boundary
//!
//! VectRE's dataflow finds a call site's receiver static type and the slot
//! it calls (`call [reg+off]`, `reg` loaded from `[obj+k]`); rdex answers
//! **which functions that slot can hold**, each with a [`Tier`] and a proof
//! ([`ProofStep`]s), and whether the list is **complete**
//! ([`Completeness`]). rdex has no call-site dataflow of its own yet: the
//! query is the whole of P4's code, and the fallback static types the plan
//! mentions are not built (`cargo xtask class-eval` reports that mode as
//! "not available").
//!
//! # The index
//!
//! [`VirtualCallIndex`] is built once per image, or once per process from
//! every module's [`TypeInfo`], and answers any number of queries. Build is
//! linear in its input — classes, the transitive base lists RTTI already
//! states, vtables and slots — and a query costs what its answer costs: the
//! classes that derive from the receiver and their vtables, never a walk of
//! the whole hierarchy (the Reframing section of the task report argues the
//! shape).
//!
//! The one structure that makes this so: **RTTI already states the
//! transitive closure.** An MSVC base-class array lists every base of a
//! class, at every depth, with its offset in a complete object; the
//! Itanium closure is composed the same way ([`ClassHierarchy::all_bases`]).
//! Inverting it once — for every class `D` and every base `S` it lists,
//! record `(D, offset of S in D)` under `S` — gives, for any receiver `S`,
//! every class that can be the dynamic type and where `S`'s subobject sits
//! in it, in one list, with no search. The candidates are then the vtable
//! of each such `D` that serves that subobject (`COL.offset` equal to the
//! subobject's offset plus the vfptr's), at the slot asked.
//!
//! [`ClassHierarchy::all_bases`]: crate::rtti::ClassHierarchy::all_bases
//!
//! # What an answer keeps apart
//!
//! * `_purecall`, an import, an adjustor thunk, a vtordisp thunk, a slot
//!   whose code was not decoded, and an ordinary function are each their own
//!   [`VirtualSlotKind`]: a pure slot is a candidate with no target, never a
//!   missing candidate.
//! * A call through a secondary vfptr is [`SlotRef::AtVfptr`], never a
//!   guessed primary index.
//! * [`Completeness::Open`] — derived classes may exist that the index
//!   cannot see — is never collapsed with [`Completeness::Closed`], and names
//!   every reason it is open.
//! * A receiver of unknown type ([`Receiver::Unknown`]) is answered, bounded
//!   by its `limit`, always open, every candidate at most
//!   [`Tier::Candidate`].
//!
//! # Keys
//!
//! A class is named by content, never by address: [`ClassKey`]. The
//! persistable part, [`PersistableClassKey`], has
//! [`key_bytes`](PersistableClassKey::key_bytes), versioned by
//! [`CLASS_KEY_VERSION`]; [`ClassKey::Id`] is an index into one
//! [`TypeInfo`] and has no bytes, by type.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::Arc;

use iced_x86::{Decoder, DecoderOptions, Mnemonic, OpKind, Register};
use remu64::memory::MemoryTrait;

use crate::cancel::{Cancelled, PER_ITEM, ReadOptions};
use crate::demangle::msvc_signature::{
    KEY_VERSION, MsvcName, MsvcSymbol, MsvcType, NameComponent, PointerType, TemplateArgument,
};
use crate::evidence::{ProofStep, Tier};
use crate::limits::{MAX_ECHO, MAX_KEY_TEXT, MAX_STUB_HOPS};
use crate::pe_image::PeImage;
use crate::rtti::{BaseOffset, ClassId, HierarchyStatus, SlotKind, TypeInfo, VTableId, VTableKind};

// ===========================================================================
// Class keys
// ===========================================================================

/// The version of [`PersistableClassKey::key_bytes`]'s encoding. It moves
/// when the bytes of any key would change. A stored key is comparable only
/// with keys of the same version. `tests/virtual_calls_test.rs` pins the
/// bytes of fixed names at this version and the shape of the structure the
/// key reads (`CLASS_KEY_SHAPE`), as DEMANGLE-SIG's `KEY_SHAPE` does.
pub const CLASS_KEY_VERSION: u32 = 1;

// The class key embeds DEMANGLE-SIG's `name` production: a new version of
// that encoding is a new version of this one, decided here.
const _: () = assert!(
    KEY_VERSION == 1,
    "DEMANGLE-SIG's KEY_VERSION moved: the class key embeds its `name` encoding. Decide whether the class key's bytes move, bump CLASS_KEY_VERSION if they do, and move this assertion"
);

/// A class, named by content: what a consumer hands in as a receiver's
/// static type, and what it may store.
///
/// The same class reached as [`RttiName`](Self::RttiName) or as
/// [`MangledClass`](Self::MangledClass) is the same key: both go through
/// the canonical structure of the name
/// ([`crate::demangle::msvc_structured`]), and
/// [`PersistableClassKey::key_bytes`] is equal for them.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum ClassKey {
    /// The RTTI type descriptor's decorated name: MSVC `.?AVFoo@ns@@`
    /// ([`crate::rtti::Class::raw_name`]), Itanium `_ZTSN2ns3FooE`.
    RttiName(String),
    /// A mangled MSVC member symbol whose class is the class
    /// (`?Tick@AActor@@UAEXM@Z`: `AActor`), as an export table or a PDB
    /// public spells it: the class is the symbol's
    /// [`MsvcFunction::this_class`](crate::demangle::msvc_signature::MsvcFunction::this_class).
    MangledClass(String),
    /// A class of one [`TypeInfo`], by index: meaningful only to an index
    /// built from exactly that one `TypeInfo`, and never persistable — it has
    /// no key bytes ([`PersistableClassKey`] has no such variant).
    Id(ClassId),
}

impl ClassKey {
    /// The persistable key, or `None` for [`ClassKey::Id`].
    #[must_use]
    pub fn persistable(&self) -> Option<PersistableClassKey> {
        match self {
            ClassKey::RttiName(name) => Some(PersistableClassKey::RttiName(name.clone())),
            ClassKey::MangledClass(symbol) => {
                Some(PersistableClassKey::MangledClass(symbol.clone()))
            }
            ClassKey::Id(_) => None,
        }
    }
}

impl From<PersistableClassKey> for ClassKey {
    fn from(key: PersistableClassKey) -> Self {
        match key {
            PersistableClassKey::RttiName(name) => ClassKey::RttiName(name),
            PersistableClassKey::MangledClass(symbol) => ClassKey::MangledClass(symbol),
        }
    }
}

/// A [`ClassKey`] that can be stored: the content-named variants only, so
/// an index-local [`ClassKey::Id`] cannot produce key bytes — the type does
/// not let it (VectRE sign-off, addition 1).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum PersistableClassKey {
    /// See [`ClassKey::RttiName`].
    RttiName(String),
    /// See [`ClassKey::MangledClass`].
    MangledClass(String),
}

/// Why a [`PersistableClassKey`] has no key bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClassKeyRefusal {
    /// Not an MSVC class name: the key is defined over MSVC's structure
    /// (an Itanium `_ZTS` name is looked up by its text, and not persisted
    /// as bytes, until the Itanium structure exists).
    NotMsvc {
        /// The text.
        text: String,
    },
    /// The demangler gave no structure for it, with its sentence.
    NoStructure {
        /// The text.
        text: String,
        /// Why.
        reason: String,
    },
    /// A member symbol with no class (a free function, a variable).
    NoClass {
        /// The symbol.
        symbol: String,
    },
}

impl fmt::Display for ClassKeyRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClassKeyRefusal::NotMsvc { text } => write!(
                f,
                "`{text}` is not an MSVC class name (`.?AV…`, `.?AU…`, `.?AT…`) or member symbol: the class key is defined over MSVC's name structure"
            ),
            ClassKeyRefusal::NoStructure { text, reason } => {
                write!(f, "`{text}` has no name structure: {reason}")
            }
            ClassKeyRefusal::NoClass { symbol } => {
                write!(f, "the symbol `{symbol}` names no class")
            }
        }
    }
}

impl std::error::Error for ClassKeyRefusal {}

impl PersistableClassKey {
    /// The class as canonical bytes, for keying and storing: equal bytes are
    /// the same class, whatever the spelling it was reached by, and the bytes
    /// change only with [`CLASS_KEY_VERSION`].
    ///
    /// # What is in the key
    ///
    /// The class's qualified name in its canonical structure: every
    /// component, outermost first, with a template's arguments, and the key
    /// of every anonymous namespace in it (two classes of one name in two
    /// translation units' anonymous namespaces are two classes).
    ///
    /// # Left out
    ///
    /// The class keyword (`class`, `struct`, `union`: one class is declared
    /// with either, and an exported member does not say which), the
    /// spelling of the mangling (back-references resolve to the same
    /// structure), and `MsvcStructured::unconsumed`: input after the end of
    /// the name is a diagnostic of the parse (task R28), not part of the
    /// class's identity.
    ///
    /// # The encoding, byte for byte (version 1)
    ///
    /// Integers are little-endian.
    ///
    /// ```text
    /// key   = "RCLS" version:u32 name anon
    /// name  = DEMANGLE-SIG's `name` production, KEY_VERSION 1 (the grammar is
    ///         on MsvcFunction::key_bytes): count:u32 component*, outermost
    ///         first, an anonymous namespace as 'n' without its key
    /// anon  = count:u32 str*   the anonymous namespaces' keys, in the order a
    ///         pre-order walk of the name meets them (template arguments,
    ///         pointees, a local scope's function included)
    /// str   = length:u32 UTF-8 bytes
    /// ```
    ///
    /// # Errors
    ///
    /// [`ClassKeyRefusal`] when the text is not an MSVC class name or member
    /// symbol, or has no structure.
    pub fn key_bytes(&self) -> Result<Vec<u8>, ClassKeyRefusal> {
        let name = self.class_name()?;
        Ok(class_key_bytes(&name))
    }

    /// The class's name in its canonical structure.
    ///
    /// # Errors
    ///
    /// As [`key_bytes`](Self::key_bytes).
    pub fn class_name(&self) -> Result<MsvcName, ClassKeyRefusal> {
        match self {
            PersistableClassKey::RttiName(text) => class_name_of_rtti(text),
            PersistableClassKey::MangledClass(symbol) => class_name_of_member(symbol),
        }
    }
}

/// `name`'s class key bytes (see [`PersistableClassKey::key_bytes`]).
fn class_key_bytes(name: &MsvcName) -> Vec<u8> {
    let mut key = Vec::with_capacity(64);
    key.extend_from_slice(b"RCLS");
    key.extend_from_slice(&CLASS_KEY_VERSION.to_le_bytes());
    key.extend_from_slice(&name_production(name));
    let mut anon = Vec::new();
    anon_in_name(name, &mut anon);
    key.extend_from_slice(&u32::try_from(anon.len()).unwrap_or(u32::MAX).to_le_bytes());
    for k in anon {
        key.extend_from_slice(&u32::try_from(k.len()).unwrap_or(u32::MAX).to_le_bytes());
        key.extend_from_slice(k.as_bytes());
    }
    key
}

/// DEMANGLE-SIG's `name` production for `name`, through its public
/// encoder: the key of `name`'s constructor, `public: __thiscall
/// name::name(void)`, is `"RSIG" version cc member 'C' name quals ref
/// variadic return params` (the grammar on `MsvcFunction::key_bytes`), whose
/// fixed head is 11 bytes and fixed tail 8 (`quals` `-` `0x00` `-` and a
/// zero `u32` count), so the bytes between them are exactly the `name`
/// production. One encoder serves both keys, and the demangler's file is
/// not touched (its mutation record is held to that file's digest).
fn name_production(name: &MsvcName) -> Vec<u8> {
    use crate::demangle::msvc_signature::{
        Access, CallingConvention, FunctionClass, FunctionType, Member, MemberKind, MsvcFunction,
        Qualifiers,
    };
    const HEAD: usize = 4 + 4 + 1 + 1 + 1;
    const TAIL: usize = 1 + 1 + 1 + 1 + 4;
    let mut components = name.components.clone();
    components.push(NameComponent::Constructor {
        template_arguments: None,
    });
    let constructor = MsvcFunction {
        name: MsvcName { components },
        class: FunctionClass {
            member: Some(Member {
                access: Access::Public,
                kind: MemberKind::Instance,
            }),
            extern_c: false,
            far: false,
            thunk: None,
        },
        signature: FunctionType {
            calling_convention: CallingConvention::Thiscall,
            return_type: None,
            parameters: Vec::new(),
            variadic: false,
            noexcept: false,
            this_qualifiers: Qualifiers::default(),
            ref_qualifier: None,
        },
    };
    let key = constructor.key_bytes();
    debug_assert_eq!(&key[..4], b"RSIG");
    debug_assert_eq!(key[HEAD - 1], b'C');
    key[HEAD..key.len() - TAIL].to_vec()
}

/// The anonymous namespaces' keys in `name`, pre-order.
fn anon_in_name<'a>(name: &'a MsvcName, out: &mut Vec<&'a str>) {
    for component in &name.components {
        match component {
            NameComponent::AnonymousNamespace { key } => out.push(key),
            NameComponent::LocalScope { scope, .. } => anon_in_symbol(scope, out),
            NameComponent::Identifier {
                template_arguments, ..
            }
            | NameComponent::Operator {
                template_arguments, ..
            }
            | NameComponent::LiteralOperator {
                template_arguments, ..
            }
            | NameComponent::Constructor { template_arguments }
            | NameComponent::Destructor { template_arguments }
            | NameComponent::Conversion { template_arguments } => {
                for arg in template_arguments.iter().flatten() {
                    anon_in_argument(arg, out);
                }
            }
        }
    }
}

fn anon_in_argument<'a>(arg: &'a TemplateArgument, out: &mut Vec<&'a str>) {
    match arg {
        TemplateArgument::Type(t) => anon_in_type(t, out),
        TemplateArgument::Alias(name) => anon_in_name(name, out),
        TemplateArgument::Symbol { symbol, .. } => {
            if let Some(symbol) = symbol {
                anon_in_symbol(symbol, out);
            }
        }
        TemplateArgument::Integer { .. } => {}
    }
}

fn anon_in_symbol<'a>(symbol: &'a MsvcSymbol, out: &mut Vec<&'a str>) {
    match symbol {
        MsvcSymbol::Function(f) => {
            anon_in_name(&f.name, out);
            anon_in_function_type(&f.signature, out);
        }
        MsvcSymbol::Variable(v) => {
            anon_in_name(&v.name, out);
            anon_in_type(&v.ty, out);
        }
    }
}

fn anon_in_function_type<'a>(
    f: &'a crate::demangle::msvc_signature::FunctionType,
    out: &mut Vec<&'a str>,
) {
    if let Some(ret) = &f.return_type {
        anon_in_type(ret, out);
    }
    for p in &f.parameters {
        anon_in_type(p, out);
    }
}

fn anon_in_type<'a>(t: &'a MsvcType, out: &mut Vec<&'a str>) {
    match t {
        MsvcType::Class { name, .. } | MsvcType::Enum { name, .. } => anon_in_name(name, out),
        MsvcType::Pointer(p) => {
            let PointerType {
                member_of, pointee, ..
            } = &**p;
            if let Some(class) = member_of {
                anon_in_name(class, out);
            }
            anon_in_type(pointee, out);
        }
        MsvcType::Array(a) => anon_in_type(&a.element, out),
        MsvcType::Function(f) => anon_in_function_type(f, out),
        MsvcType::Builtin { .. } => {}
    }
}

/// The qualified class name inside an MSVC RTTI name: `.?AVRect@cw@@` ->
/// `Rect@cw@@` (the kind letter aside).
fn qualified_of_rtti(text: &str) -> Option<&str> {
    let rest = text.strip_prefix(".?A")?;
    let rest = rest
        .strip_prefix('V')
        .or_else(|| rest.strip_prefix('U'))
        .or_else(|| rest.strip_prefix('T'))?;
    (!rest.is_empty()).then_some(rest)
}

/// The structure of an RTTI class name. The name after `.?AV` is a
/// qualified name in the grammar of a symbol's scope, with its
/// back-references counted from its first component; the symbol
/// `??0<name>QAE@XZ` (the class's constructor) puts it in exactly that
/// position — an operator code enters no back-reference — so the
/// demangler's structure of that symbol's class is the RTTI name's.
fn class_name_of_rtti(text: &str) -> Result<MsvcName, ClassKeyRefusal> {
    let Some(qualified) = qualified_of_rtti(text) else {
        return Err(ClassKeyRefusal::NotMsvc {
            text: text.to_string(),
        });
    };
    let symbol = format!("??0{qualified}QAE@XZ");
    class_name_of_member(&symbol).map_err(|refusal| match refusal {
        ClassKeyRefusal::NoStructure { reason, .. } => ClassKeyRefusal::NoStructure {
            text: text.to_string(),
            reason,
        },
        _ => ClassKeyRefusal::NotMsvc {
            text: text.to_string(),
        },
    })
}

/// The class of a mangled member symbol, the symbol read whole.
fn class_name_of_member(symbol: &str) -> Result<MsvcName, ClassKeyRefusal> {
    class_name_of_member_read(symbol, Whole::Required)
}

/// Whether [`class_name_of_member_read`] checks that the demangler read the
/// whole symbol.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Whole {
    /// A key: the bytes must be the whole name's.
    Required,
    /// An export name, only asked whether it makes a class subclassable: a
    /// prefix's class is still a class the module exports something of, and
    /// a false match only opens an answer. Skips the second demangle, which
    /// on 13,780 exports (UE2 `Engine.dll`) is most of the cost.
    NotChecked,
}

/// The class of a mangled member symbol.
fn class_name_of_member_read(symbol: &str, whole: Whole) -> Result<MsvcName, ClassKeyRefusal> {
    if !symbol.starts_with('?') {
        return Err(ClassKeyRefusal::NotMsvc {
            text: symbol.to_string(),
        });
    }
    let structured =
        crate::demangle::msvc_structured(symbol).map_err(|e| ClassKeyRefusal::NoStructure {
            text: symbol.to_string(),
            reason: e.to_string(),
        })?;
    let class = match structured.structure {
        Ok(MsvcSymbol::Function(f)) => f.this_class().ok_or(ClassKeyRefusal::NoClass {
            symbol: symbol.to_string(),
        })?,
        Ok(_) => {
            return Err(ClassKeyRefusal::NoClass {
                symbol: symbol.to_string(),
            });
        }
        Err(refusal) => {
            return Err(ClassKeyRefusal::NoStructure {
                text: symbol.to_string(),
                reason: refusal.to_string(),
            });
        }
    };
    // The whole symbol, not a prefix of it (fix round 1). The demangler
    // stops at the end of the first complete name and says nothing about
    // bytes after it. A complete MSVC symbol needs its last byte (a
    // function's throw specification `Z`, a variable's storage letter), so
    // the symbol without its last byte answers another text or none. A
    // symbol with trailing bytes answers the same text without its last
    // byte, because the parse never reached it. Asked only once there is a
    // class to key, so a refused name costs one demangle.
    if whole == Whole::Required {
        let shorter = symbol
            .char_indices()
            .next_back()
            .map_or("", |(at, _)| &symbol[..at]);
        if crate::demangle::msvc(shorter).is_ok_and(|text| text == structured.name) {
            return Err(ClassKeyRefusal::NoStructure {
                text: symbol.to_string(),
                reason: "bytes follow the complete name: the demangler read a prefix of it"
                    .to_string(),
            });
        }
    }
    Ok(class)
}

/// How the index finds a class: by key bytes where the name has an MSVC
/// structure, by its text otherwise (Itanium, or a name the demangler
/// refused). The same function names the classes at build and the receiver
/// at query, so the two meet.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum LookupKey {
    Bytes(Vec<u8>),
    Text(String),
}

fn lookup_key_of_rtti(raw_name: &str) -> LookupKey {
    match class_name_of_rtti(raw_name) {
        Ok(name) => LookupKey::Bytes(class_key_bytes(&name)),
        Err(_) => LookupKey::Text(raw_name.to_string()),
    }
}

// ===========================================================================
// The query and the answer
// ===========================================================================

/// The receiver's static type at a call site.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum Receiver {
    /// The static type is exactly known.
    Class(ClassKey),
    /// One of these classes (a union from dataflow).
    OneOf(Vec<ClassKey>),
    /// No static type: every vtable with the slot is a candidate
    /// ([`Tier::Candidate`]), at most `limit` of them; the answer is always
    /// open and says how many there were.
    Unknown {
        /// The most candidates to return.
        limit: usize,
    },
}

/// Which slot a call reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum SlotRef {
    /// A slot of the receiver class's primary vtable (the vfptr at offset
    /// 0 of the receiver's subobject). The same as `AtVfptr` with
    /// `vfptr_offset: 0`.
    Primary {
        /// The slot index (the call's displacement over the pointer size).
        index: u32,
    },
    /// A slot of the vtable reached through the vfptr at `vfptr_offset` in
    /// the receiver's subobject: a secondary base's, under multiple
    /// inheritance. Never guessed into a primary index.
    AtVfptr {
        /// The vfptr's offset in the receiver's subobject.
        vfptr_offset: u32,
        /// The slot index.
        index: u32,
    },
}

impl SlotRef {
    /// The vfptr's offset in the receiver's subobject (0 for `Primary`).
    #[must_use]
    pub fn vfptr_offset(self) -> u32 {
        match self {
            SlotRef::Primary { .. } => 0,
            SlotRef::AtVfptr { vfptr_offset, .. } => vfptr_offset,
        }
    }

    /// The slot index.
    #[must_use]
    pub fn index(self) -> u32 {
        match self {
            SlotRef::Primary { index } | SlotRef::AtVfptr { index, .. } => index,
        }
    }
}

/// One call site's question.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct VirtualCallQuery {
    /// The receiver's static type.
    pub receiver: Receiver,
    /// The slot the call reads.
    pub slot: SlotRef,
    /// The call site's XFG hash, where the image has one. No reader of XFG
    /// hashes exists yet (plan P1): a hash given is reported as
    /// [`XfgNarrowing::Unavailable`], never silently ignored.
    pub xfg_hash: Option<u64>,
}

impl VirtualCallQuery {
    /// A query with no XFG hash.
    #[must_use]
    pub fn new(receiver: Receiver, slot: SlotRef) -> Self {
        VirtualCallQuery {
            receiver,
            slot,
            xfg_hash: None,
        }
    }

    /// The call site's XFG hash.
    #[must_use]
    pub fn with_xfg_hash(mut self, hash: u64) -> Self {
        self.xfg_hash = Some(hash);
        self
    }
}

/// What a slot holds, as the call sees it.
///
/// Named `VirtualSlotKind`, not `SlotKind`, because [`crate::rtti::SlotKind`]
/// already names what a vtable *word* is (code, mid-function, foreign); this
/// names what a *call* through it reaches.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum VirtualSlotKind {
    /// An ordinary function: the code at the slot is not one of the shapes
    /// below.
    Function,
    /// The slot's code was not decoded — the index was built without the
    /// module's code ([`VirtualCallIndexBuilder::module`]) — so a thunk and
    /// an import stub are not told from a function. The target is the slot's
    /// value.
    Undecoded,
    /// `_purecall`: an abstract slot. No target.
    PureCall,
    /// An adjustor thunk: `this` is adjusted by `this_delta`, then the
    /// target runs.
    #[non_exhaustive]
    AdjustorThunk {
        /// The adjustment added to `this` (negative for `sub rcx, 8`).
        this_delta: i64,
    },
    /// A vtordisp thunk: `this` is lowered by the 32-bit displacement stored
    /// at `this - vtordisp_offset`, adjusted by `this_delta`, then the target
    /// runs.
    #[non_exhaustive]
    VtordispThunk {
        /// Where the displacement is, below `this`.
        vtordisp_offset: i32,
        /// The constant adjustment after it.
        this_delta: i64,
    },
    /// A jump through an import address table slot: the function is in
    /// another module. No target in this one.
    #[non_exhaustive]
    Import {
        /// The import address table slot.
        iat: u64,
        /// The imported name, when the module's import table names it.
        name: Option<String>,
    },
    /// The slot's value is outside the module (a dump: another module's
    /// code, a hooked slot). The target is the value.
    Foreign,
}

/// One candidate target.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct VirtualTarget {
    /// The function's start, after following a thunk; `None` for
    /// `_purecall` and for an import (the function is in another module:
    /// [`VirtualSlotKind::Import`] names it).
    pub target: Option<u64>,
    /// The slot's raw value.
    pub slot_value: u64,
    /// Which module, as the index of the [`TypeInfo`] in the build (0 for
    /// [`VirtualCallIndex::build`]).
    pub module: usize,
    /// The class whose vtable it is, in that module's [`TypeInfo`].
    pub class: ClassId,
    /// The vtable.
    pub vtable: VTableId,
    /// The slot index read.
    pub index: u32,
    /// What the slot holds.
    pub kind: VirtualSlotKind,
    /// The vtable holds a `_purecall` slot: its class is abstract, and a
    /// call reaches this candidate only while an object is being
    /// constructed or destroyed (the vptr then points at the base's own
    /// vtable). Known only when the index has the module's code, or a PDB
    /// named `_purecall`; `false` otherwise.
    pub abstract_vtable: bool,
    /// How sure.
    pub tier: Tier,
    /// Why it is a candidate.
    pub proof: Vec<ProofStep>,
}

/// Whether an answer's candidate list is every target there can be.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum Completeness {
    /// Every class that derives from the receiver is known to the index,
    /// and each such class's vtable for the receiver's subobject was found
    /// with the slot in it. Reachable only for an index the caller declared
    /// to be the whole program
    /// ([`VirtualCallIndexBuilder::whole_program`]), where no module of
    /// the process is missing and no class in the answer is exported for
    /// subclassing.
    ///
    /// **Relative to what RTTI states.** A module that mixes `/GR` and
    /// `/GR-` code can hide its `/GR-` classes' vtables, and nothing in RTTI
    /// says so. The index sees one shape of this: a module whose RTTI is only
    /// the C++ runtime's (`type_info`, and classes in `std::`, `stdext::` or
    /// `Concurrency::`, which the runtime is compiled `/GR` to state, so even a
    /// `/GR- /MT` program with ConcRT carries 61 of them, measured). It
    /// answers that [`OpenReason::NoRtti`]. Two shapes it does not see:
    /// - a `/GR-` program linked against a static library built `/GR` that is
    ///   not the runtime (a third-party library, an engine's own `/GR` core
    ///   module linked statically);
    /// - a `/GR` module with a few `/GR-` translation units.
    ///
    /// In both, the module states RTTI for some classes, and its `/GR-`
    /// subclasses are invisible. The RTTI-less vtables of plan P2 are what
    /// closes this; until then it is the way `Closed` can be wrong on a
    /// well-formed image.
    Closed,
    /// The candidate list is a lower bound: derived classes may exist that
    /// the index cannot see. Every reason that applies is named.
    #[non_exhaustive]
    Open {
        /// Why, each reason once.
        reasons: Vec<OpenReason>,
    },
}

impl Completeness {
    /// Whether the answer is closed.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        matches!(self, Completeness::Closed)
    }

    /// Why the answer is open: empty for `Closed`.
    #[must_use]
    pub fn reasons(&self) -> &[OpenReason] {
        match self {
            Completeness::Closed => &[],
            Completeness::Open { reasons } => reasons,
        }
    }
}

/// Why an answer is open.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum OpenReason {
    /// The index was not declared to be the whole program
    /// ([`VirtualCallIndexBuilder::whole_program`]): its modules are what
    /// the caller handed in, and a module outside them may subclass the
    /// receiver. Every answer of such an index carries it.
    OpenWorld,
    /// The process loaded modules the index was not built from
    /// ([`VirtualCallIndexBuilder::missing_module`]): a class there may
    /// derive from the receiver.
    #[non_exhaustive]
    MissingModules {
        /// Their names, as the builder was told them (shared, not copied
        /// per answer).
        names: Arc<[String]>,
    },
    /// Classes in the answer (the receiver or a class derived from it) are
    /// exported for subclassing (a `??_7` vftable or a member function in
    /// a module's export table): a module that imports them may derive
    /// from them, even when the index is the whole program.
    #[non_exhaustive]
    ExportedClass {
        /// The module, by build index.
        module: usize,
        /// The exported classes.
        classes: Vec<ClassId>,
    },
    /// A class in the answer has a vtable for the receiver's subobject
    /// whose slot run is shorter than the slot asked, and the run's end is
    /// not the next recognised vtable header: the scan cut it (a ceiling,
    /// the image's slot budget, a word that is not code, a word outside
    /// the module, a word the CFG table does not list). Its target is not
    /// in the list.
    #[non_exhaustive]
    SlotRunCut {
        /// The module, by build index.
        module: usize,
        /// The classes.
        classes: Vec<ClassId>,
    },
    /// The slot is past the end of the static type's own vtable at the
    /// vfptr asked: either the static type is not what the dataflow says,
    /// or the scan cut that vtable short. Every candidate is at most
    /// [`Tier::Inferred`].
    #[non_exhaustive]
    SlotBeyondStaticType {
        /// How many slots the static type's own vtable has.
        run_len: usize,
    },
    /// [`Receiver::OneOf`] with no class: nothing to answer for.
    EmptyReceiverSet,
    /// No static type: the candidates are every vtable with the slot.
    #[non_exhaustive]
    UnknownReceiver {
        /// How many vtables have the slot.
        total: usize,
        /// Whether `limit` cut the list.
        truncated: bool,
    },
    /// No class in the index has the receiver's key.
    #[non_exhaustive]
    ReceiverNotFound {
        /// The key, as given.
        key: String,
    },
    /// The receiver's key could not be read (see [`ClassKeyRefusal`]).
    #[non_exhaustive]
    ReceiverUnreadable {
        /// The refusal's sentence.
        reason: String,
    },
    /// A [`ClassKey::Id`] given to an index of more than one module: an id
    /// means something only within one [`TypeInfo`].
    ClassIdAcrossModules,
    /// A module states no RTTI vtable for a class of its own: none at all,
    /// or only the C++ runtime's (`type_info`, and classes in `std::`,
    /// `stdext::` or `Concurrency::`), which carry RTTI even in an image
    /// built `/GR-`. Its polymorphic classes, if any, are
    /// invisible to the index, and one of them may derive from the
    /// receiver.
    #[non_exhaustive]
    NoRtti {
        /// The modules, by build index.
        modules: Vec<usize>,
    },
    /// A module has classes whose base list RTTI does not state completely
    /// ([`HierarchyStatus::Degraded`], or a class with vtables and no
    /// hierarchy descriptor): one of them may derive from the receiver.
    #[non_exhaustive]
    IncompleteHierarchy {
        /// The module, by build index.
        module: usize,
        /// How many such classes.
        classes: usize,
    },
    /// A class derives from the receiver and has vtables, but none serves
    /// the receiver's subobject at the vfptr asked: its targets are not in
    /// the list.
    #[non_exhaustive]
    UnplacedSubobject {
        /// The module, by build index.
        module: usize,
        /// The classes.
        classes: Vec<ClassId>,
    },
}

impl fmt::Display for OpenReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OpenReason::OpenWorld => f.write_str(
                "the index was not declared to be the whole program: a module outside it may subclass the receiver",
            ),
            OpenReason::MissingModules { names } => write!(
                f,
                "the index was not built from every module of the process: {} missing ({})",
                names.len(),
                names.join(", ")
            ),
            OpenReason::ExportedClass { module, classes } => write!(
                f,
                "in module {module}, {} class(es) in the answer are exported, and a module importing them may subclass them",
                classes.len()
            ),
            OpenReason::SlotRunCut { module, classes } => write!(
                f,
                "in module {module}, {} class(es) have a vtable for the receiver's subobject that the scan cut before the slot",
                classes.len()
            ),
            OpenReason::SlotBeyondStaticType { run_len } => write!(
                f,
                "the slot is past the static type's own vtable, which has {run_len} slot(s)"
            ),
            OpenReason::EmptyReceiverSet => {
                f.write_str("the receiver is a union of no class")
            }
            OpenReason::UnknownReceiver { total, truncated } => write!(
                f,
                "no static type: {total} vtable(s) have the slot{}",
                if *truncated {
                    ", and the list was cut at the query's limit"
                } else {
                    ""
                }
            ),
            OpenReason::ReceiverNotFound { key } => {
                write!(f, "no class in the index has the receiver's key `{key}`")
            }
            OpenReason::ReceiverUnreadable { reason } => {
                write!(f, "the receiver's key could not be read: {reason}")
            }
            OpenReason::ClassIdAcrossModules => f.write_str(
                "a class id was given to an index of more than one module; an id means something only within one TypeInfo",
            ),
            OpenReason::NoRtti { modules } => write!(
                f,
                "module(s) {modules:?} state no RTTI vtable: their polymorphic classes are invisible"
            ),
            OpenReason::IncompleteHierarchy { module, classes } => write!(
                f,
                "module {module} has {classes} class(es) whose bases RTTI does not state completely"
            ),
            OpenReason::UnplacedSubobject { module, classes } => write!(
                f,
                "in module {module}, {} class(es) derive from the receiver but no vtable of theirs serves its subobject at the vfptr asked",
                classes.len()
            ),
        }
    }
}

/// Whether the query's XFG hash narrowed the answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum XfgNarrowing {
    /// The query carried no hash.
    NotAsked,
    /// The query carried a hash, and the index has no XFG facts to narrow
    /// with (no reader of them exists yet, plan P1): nothing was removed.
    Unavailable,
}

/// The answer to one query.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct VirtualCallAnswer {
    /// Every candidate, one per (module, vtable) — a vtable shared by two
    /// classes would be listed once per class; sorted by module, class,
    /// vtable.
    pub candidates: Vec<VirtualTarget>,
    /// Whether the list is complete.
    pub completeness: Completeness,
    /// Whether the XFG hash narrowed it.
    pub xfg: XfgNarrowing,
}

impl VirtualCallAnswer {
    /// The distinct targets of every candidate that has one, ascending:
    /// what a call through the slot can reach at any time, including while
    /// an object is being constructed or destroyed, when its vptr points
    /// at an abstract base's own vtable. The sound set for a call graph.
    #[must_use]
    pub fn targets(&self) -> Vec<u64> {
        Self::distinct(self.candidates.iter())
    }

    /// The distinct targets a call on a **fully constructed** object can
    /// reach, ascending: [`targets`](Self::targets) without the candidates
    /// of abstract classes' own vtables ([`VirtualTarget::abstract_vtable`]).
    ///
    /// **Not sound for a call inside a constructor or a destructor** (of the
    /// abstract class or one of its bases): there the vptr does point at
    /// that vtable. Ask for this set only where the call site is known to
    /// run outside those.
    #[must_use]
    pub fn targets_after_construction(&self) -> Vec<u64> {
        Self::distinct(self.candidates.iter().filter(|c| !c.abstract_vtable))
    }

    fn distinct<'a>(candidates: impl Iterator<Item = &'a VirtualTarget>) -> Vec<u64> {
        let mut out: Vec<u64> = candidates.filter_map(|c| c.target).collect();
        out.sort_unstable();
        out.dedup();
        out
    }
}

// ===========================================================================
// The index
// ===========================================================================

/// One decoded slot.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SlotEntry {
    value: u64,
    kind: VirtualSlotKind,
    target: Option<u64>,
    /// The steps that say how the target was reached from the value (a
    /// jump stub followed, a thunk followed, an import stub), in order.
    how: Vec<ProofStep>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VtRole {
    /// The class's own (`VTableKind::Complete`).
    Own,
    /// One of two for one role (`VTableKind::Ambiguous`).
    Ambiguous,
}

#[derive(Debug, Clone)]
struct VtEntry {
    id: VTableId,
    class: ClassId,
    subobject_offset: i64,
    role: VtRole,
    /// The run ended at the next recognised header: the image states the
    /// end.
    end_stated: bool,
    /// A slot holds `_purecall`.
    is_abstract: bool,
    slots: Vec<SlotEntry>,
}

#[derive(Debug, Clone)]
struct ModuleIndex {
    /// `vtables_of[class]`: the positions in `vtables` of the class's own
    /// vtables (construction vtables excluded).
    vtables_of: Vec<Vec<u32>>,
    vtables: Vec<VtEntry>,
    /// `hierarchy_complete[class]`.
    hierarchy_complete: Vec<bool>,
    /// The inverted closure: `derived_start[base]..derived_start[base + 1]`
    /// indexes `derived`, the `(derived class, offset of base in it)` of
    /// every class whose transitive base list names `base`.
    derived_start: Vec<u32>,
    derived: Vec<(ClassId, Option<i64>)>,
    /// Positions in `vtables`, longest run first (ties by id): a prefix is
    /// every vtable with at least a given number of slots.
    by_length: Vec<u32>,
    /// No vtable at all is bound to a class by RTTI.
    no_rtti: bool,
    /// Classes whose bases RTTI does not state completely.
    incomplete: usize,
    /// `exported[class]`: the module exports the class's vftable or a
    /// member of it (known only when its [`SlotCode`] named its exports).
    exported: Vec<bool>,
}

/// The virtual-call index over one image or one process's modules. Built
/// once ([`build`](Self::build), [`build_many`](Self::build_many), or
/// [`builder`](Self::builder) for code and missing modules); answers any
/// number of queries. `Send + Sync` (pinned by
/// `tests/virtual_calls_send_test.rs`): share it through an `Arc`.
///
/// Build is linear in the input ([`TypeInfo`]'s classes, their transitive
/// base lists, vtables and slots; one decode per distinct slot value when
/// code is given); a query costs the classes deriving from its receiver
/// and their vtables.
#[derive(Debug, Clone)]
pub struct VirtualCallIndex {
    modules: Vec<ModuleIndex>,
    missing: Arc<[String]>,
    /// The caller declared the modules to be the whole program.
    whole_program: bool,
    /// Each distinct class key, as a position in `roots`.
    by_key: HashMap<LookupKey, usize>,
    /// Each class's RTTI name as the image spells it, as a position in
    /// `roots`: the same text is the same structure and so the same key, so a
    /// receiver spelled as some module spells it is found without demangling.
    by_text: HashMap<String, usize>,
    /// The classes of each key, `(module, class)`.
    roots: Vec<Vec<(u32, ClassId)>>,
}

/// The code of a module, for telling a slot's thunks and import stubs from
/// its functions: the module's memory, the names of its import address
/// table slots, and its exported names (which classes a module importing
/// them may subclass: [`OpenReason::ExportedClass`]).
pub struct SlotCode<'a> {
    memory: CodeMemory<'a>,
    imports: HashMap<u64, String>,
    exports: Vec<String>,
}

/// The memory a [`SlotCode`] reads: an image's own view, or the caller's.
enum CodeMemory<'a> {
    Image(crate::pe_image::ImageMemory<'a>),
    Borrowed(&'a dyn MemoryTrait),
}

impl CodeMemory<'_> {
    fn read(&self, va: u64, buf: &mut [u8]) -> bool {
        match self {
            CodeMemory::Image(m) => m.read(va, buf).is_ok(),
            CodeMemory::Borrowed(m) => m.read(va, buf).is_ok(),
        }
    }
}

impl fmt::Debug for SlotCode<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlotCode")
            .field("imports", &self.imports.len())
            .field("exports", &self.exports.len())
            .finish_non_exhaustive()
    }
}

impl<'a> SlotCode<'a> {
    /// A file image's code, its import table's names and its export table's
    /// names. An image whose import table cannot be read gives no import
    /// names (its stubs are still told, as [`VirtualSlotKind::Import`] with
    /// no name); one whose export table cannot be read gives no exports.
    #[must_use]
    pub fn of_image(image: &'a PeImage) -> SlotCode<'a> {
        let base = image.base();
        let imports = crate::pe_imports::read_pe_imports(image)
            .map(|imports| {
                imports
                    .into_iter()
                    .map(|i| (base + u64::from(i.iat_rva), i.trampoline_name()))
                    .collect()
            })
            .unwrap_or_default();
        let exports = crate::pe_exports::read_pe_exports(image)
            .map(|exports| {
                exports
                    .iter()
                    .flat_map(|e| e.names().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        SlotCode {
            memory: CodeMemory::Image(image.as_memory()),
            imports,
            exports,
        }
    }

    /// Any memory the module is mapped in (a dump), with the names of its
    /// import address table slots as the caller read them (`(slot VA,
    /// name)`). Its exports are named with
    /// [`with_exports`](Self::with_exports).
    pub fn of_memory(
        memory: &'a dyn MemoryTrait,
        imports: impl IntoIterator<Item = (u64, String)>,
    ) -> SlotCode<'a> {
        SlotCode {
            memory: CodeMemory::Borrowed(memory),
            imports: imports.into_iter().collect(),
            exports: Vec::new(),
        }
    }

    /// The module's exported names, as the caller read them: each `??_7`
    /// vftable and each member function names a class a module importing it
    /// may subclass ([`OpenReason::ExportedClass`]).
    #[must_use]
    pub fn with_exports(mut self, names: impl IntoIterator<Item = String>) -> Self {
        self.exports.extend(names);
        self
    }
}

/// The class an exported name makes subclassable from outside: a `??_7`
/// vftable's class, or a member function's class. `None` for anything
/// else (a free function, a variable, a name with no MSVC structure).
fn exported_class_key(name: &str) -> Option<LookupKey> {
    if let Some(rest) = name.strip_prefix("??_7") {
        // `??_7Foo@ns@@6B@`, `??_7Stream@cw@@6BWritable@1@@`: the qualified
        // name ends at its `@` terminator, before the `6B` storage code.
        let end = rest
            .find("@@6B")
            .map(|e| e + 2)
            .or_else(|| rest.find("@6B").map(|e| e + 1))?;
        return Some(lookup_key_of_rtti(&format!(".?AV{}", &rest[..end])));
    }
    if !name.starts_with('?') {
        return None;
    }
    class_name_of_member_read(name, Whole::NotChecked)
        .ok()
        .map(|class| LookupKey::Bytes(class_key_bytes(&class)))
}

/// How a [`VirtualCallIndex`] is built: the modules, each with or without
/// its code, and the modules of the process that are not in it.
#[derive(Debug, Default)]
pub struct VirtualCallIndexBuilder<'a> {
    modules: Vec<(&'a TypeInfo, Option<SlotCode<'a>>)>,
    missing: Vec<String>,
    whole_program: bool,
}

impl<'a> VirtualCallIndexBuilder<'a> {
    /// Add a module without its code: its slots are
    /// [`VirtualSlotKind::Undecoded`] (a PDB symbol `_purecall` aside).
    #[must_use]
    pub fn module(mut self, types: &'a TypeInfo) -> Self {
        self.modules.push((types, None));
        self
    }

    /// Add a module with its code: each slot's thunk, import stub or
    /// function is told apart.
    #[must_use]
    pub fn module_with_code(mut self, types: &'a TypeInfo, code: SlotCode<'a>) -> Self {
        self.modules.push((types, Some(code)));
        self
    }

    /// Name a module of the process the index is not built from: every
    /// answer is then [`Completeness::Open`] with
    /// [`OpenReason::MissingModules`] (VectRE sign-off, addition 4:
    /// `Closed` only when every loaded module is included).
    #[must_use]
    pub fn missing_module(mut self, name: impl Into<String>) -> Self {
        self.missing.push(name.into());
        self
    }

    /// Declare the modules handed in to be the whole program: every module
    /// the process loads is among them or named
    /// [`missing`](Self::missing_module), and no module outside them derives
    /// from their classes. Only then can an answer be
    /// [`Completeness::Closed`]. Without it every answer is open with
    /// [`OpenReason::OpenWorld`] (fix round 1: an index of one image must
    /// not answer as if the image were the program).
    ///
    /// Even here, a class whose vftable or member a module exports is
    /// subclassable by whoever imports it
    /// ([`OpenReason::ExportedClass`]). The exports are known for a module
    /// added with its [`SlotCode`] ([`SlotCode::of_image`], or
    /// [`SlotCode::with_exports`]); a module added without code is taken to
    /// export nothing, which is the caller's to know.
    #[must_use]
    pub fn whole_program(mut self) -> Self {
        self.whole_program = true;
        self
    }

    /// Build.
    #[must_use]
    pub fn build(self) -> VirtualCallIndex {
        let mut by_key: HashMap<LookupKey, usize> = HashMap::new();
        let mut by_text: HashMap<String, usize> = HashMap::new();
        let mut roots: Vec<Vec<(u32, ClassId)>> = Vec::new();
        let mut modules = Vec::with_capacity(self.modules.len());
        for (m, (types, code)) in self.modules.iter().enumerate() {
            let m = u32::try_from(m).unwrap_or(u32::MAX);
            let mut position_of = Vec::with_capacity(types.classes.len());
            for class in &types.classes {
                let at = match by_text.get(&class.raw_name) {
                    Some(&at) => at,
                    None => {
                        let next = roots.len();
                        let at = *by_key
                            .entry(lookup_key_of_rtti(&class.raw_name))
                            .or_insert(next);
                        if at == next {
                            roots.push(Vec::new());
                        }
                        by_text.insert(class.raw_name.clone(), at);
                        at
                    }
                };
                roots[at].push((m, class.id));
                position_of.push(at);
            }
            let mut module = index_module(types, code.as_ref());
            // The classes the module's exports make subclassable: each
            // exported name's class, by the same key the classes have.
            let exported: HashSet<usize> = code
                .iter()
                .flat_map(|code| code.exports.iter())
                .filter_map(|name| exported_class_key(name))
                .filter_map(|key| by_key.get(&key).copied())
                .collect();
            module.exported = position_of.iter().map(|p| exported.contains(p)).collect();
            modules.push(module);
        }
        VirtualCallIndex {
            modules,
            missing: self.missing.into(),
            whole_program: self.whole_program,
            by_key,
            by_text,
            roots,
        }
    }
}

fn index_module(types: &TypeInfo, code: Option<&SlotCode<'_>>) -> ModuleIndex {
    let n = types.classes.len();
    let mut decoded: HashMap<u64, Decoded> = HashMap::new();
    let mut vtables = Vec::new();
    let mut vtables_of = vec![Vec::new(); n];
    let mut bound = false;
    for vt in &types.vtables {
        let Some(class) = vt.class else { continue };
        let role = match vt.kind {
            VTableKind::Complete => VtRole::Own,
            VTableKind::Ambiguous => VtRole::Ambiguous,
            // A construction vtable is installed while a base is built; its
            // slots are the base's own overriders, which that base's
            // vtables already give.
            _ => continue,
        };
        if (class.0 as usize) >= n {
            continue;
        }
        bound |= !is_runtime_class(&types.classes[class.0 as usize].raw_name);
        let slots: Vec<SlotEntry> = vt
            .slots
            .iter()
            .map(|slot| {
                let (kind, target, how) = decoded
                    .entry(slot.va)
                    .or_insert_with(|| classify_slot(types.is_64_bit, slot, code))
                    .clone();
                SlotEntry {
                    value: slot.va,
                    kind,
                    target,
                    how,
                }
            })
            .collect();
        let position = u32::try_from(vtables.len()).unwrap_or(u32::MAX);
        vtables_of[class.0 as usize].push(position);
        vtables.push(VtEntry {
            id: vt.id,
            class,
            subobject_offset: vt.subobject_offset,
            role,
            end_stated: matches!(vt.ended_by, crate::rtti::VTableEnd::NextHeader { .. }),
            is_abstract: slots.iter().any(|s| s.kind == VirtualSlotKind::PureCall),
            slots,
        });
    }
    // The inverted closure, as a compressed list: count, prefix-sum, fill.
    let mut counts = vec![0u32; n];
    for d in 0..n {
        for base in types
            .hierarchy
            .try_all_bases(ClassId(d as u32))
            .unwrap_or(&[])
        {
            if let Some(c) = counts.get_mut(base.base.0 as usize) {
                *c += 1;
            }
        }
    }
    let mut derived_start = Vec::with_capacity(n + 1);
    let mut total = 0u32;
    for c in &counts {
        derived_start.push(total);
        total += c;
    }
    derived_start.push(total);
    let mut fill = derived_start.clone();
    let mut derived = vec![(ClassId(0), None); total as usize];
    for d in 0..n {
        for base in types
            .hierarchy
            .try_all_bases(ClassId(d as u32))
            .unwrap_or(&[])
        {
            let b = base.base.0 as usize;
            if b >= n {
                continue;
            }
            derived[fill[b] as usize] = (ClassId(d as u32), offset_in_complete(&base.offset));
            fill[b] += 1;
        }
    }
    let hierarchy_complete: Vec<bool> = types
        .classes
        .iter()
        .map(|c| c.hierarchy_status == HierarchyStatus::Complete)
        .collect();
    let incomplete = types
        .classes
        .iter()
        .filter(|c| match c.hierarchy_status {
            HierarchyStatus::Complete => false,
            HierarchyStatus::Degraded => true,
            // A thrown-only type with no hierarchy descriptor and no vtable
            // is not polymorphic as far as the image says; one with a vtable
            // and no descriptor has bases nobody stated.
            _ => !c.vtables.is_empty(),
        })
        .count();
    let mut by_length: Vec<u32> = (0..u32::try_from(vtables.len()).unwrap_or(u32::MAX)).collect();
    by_length.sort_by_key(|&p| std::cmp::Reverse(vtables[p as usize].slots.len()));
    ModuleIndex {
        vtables_of,
        vtables,
        hierarchy_complete,
        derived_start,
        derived,
        by_length,
        no_rtti: !bound,
        incomplete,
        exported: vec![false; n],
    }
}

/// A base's offset in a complete object of the class that lists it, when
/// the image settles it.
fn offset_in_complete(offset: &BaseOffset) -> Option<i64> {
    match offset {
        BaseOffset::Fixed(o) => Some(*o),
        BaseOffset::ThroughVbtable {
            resolved_in_complete_object,
            ..
        }
        | BaseOffset::ThroughVtable {
            resolved_in_complete_object,
            ..
        } => *resolved_in_complete_object,
    }
}

/// What a slot holds, as a call through it sees it: its kind, the target,
/// and the steps from the slot's value to the target.
type Decoded = (VirtualSlotKind, Option<u64>, Vec<ProofStep>);

/// What a slot's value is, as a call through it sees it.
fn classify_slot(is_64: bool, slot: &crate::rtti::Slot, code: Option<&SlotCode<'_>>) -> Decoded {
    if slot.symbol.as_deref() == Some("_purecall") {
        return (VirtualSlotKind::PureCall, None, Vec::new());
    }
    if slot.kind == SlotKind::Foreign {
        return (VirtualSlotKind::Foreign, Some(slot.va), Vec::new());
    }
    let Some(code) = code else {
        return (VirtualSlotKind::Undecoded, Some(slot.va), Vec::new());
    };
    decode_slot(slot.va, is_64, code)
}

/// The most instructions a thunk is read for: `movsxd`, `sub`, `sub`,
/// `jmp` is the longest shape MSVC emits.
const THUNK_INSTRUCTIONS: usize = 4;

/// Decode the code at `va`, following incremental-link jump stubs (at most
/// [`MAX_STUB_HOPS`]): see [`decode_once`] for the shapes told.
fn decode_slot(va: u64, is_64: bool, code: &SlotCode<'_>) -> Decoded {
    let mut at = va;
    let mut how = Vec::new();
    for _ in 0..=MAX_STUB_HOPS {
        match decode_once(at, is_64, code) {
            Once::Stub(to) if how.len() < MAX_STUB_HOPS => {
                how.push(ProofStep::JumpStubFollowed { from: at, to });
                at = to;
            }
            Once::Stub(_) => break,
            Once::Done(kind, target, step) => {
                how.extend(step);
                return (kind, target, how);
            }
        }
    }
    (VirtualSlotKind::Function, Some(at), how)
}

/// One decode: a stub to follow, or what the code is.
enum Once {
    /// An incremental-link jump stub to this address.
    Stub(u64),
    /// The kind, target and the one step that says how.
    Done(VirtualSlotKind, Option<u64>, Option<ProofStep>),
}

/// Whether the plain `jmp rel32` at `va` sits in a table of them: an
/// incremental-link thunk table, five-byte `E9` entries back to back. A
/// lone `jmp` is a function whose body is a tail call, and its own address
/// is the function a call reaches.
fn in_jump_table(va: u64, code: &SlotCode<'_>) -> bool {
    let mut b = [0u8; 1];
    let e9_at = |at: u64, b: &mut [u8; 1]| code.memory.read(at, b) && b[0] == 0xE9;
    e9_at(va.wrapping_add(5), &mut b) || (va >= 5 && e9_at(va - 5, &mut b))
}

/// Decode the code at `va`: an import stub (`jmp [iat]`), an adjustor
/// thunk (`sub this, k; jmp f`, also `add`, `lea`, and x86 `__stdcall`'s
/// `sub dword ptr [esp+4], k`), a vtordisp thunk (`sub this, [this-k]`,
/// x64 through `movsxd rax, [rcx-k]; sub rcx, rax`), an adjustor in front
/// of an import stub (an import: the function is in another module, and
/// the adjustment is the import's to make), an incremental-link stub, or a
/// function.
fn decode_once(va: u64, is_64: bool, code: &SlotCode<'_>) -> Once {
    let function = Once::Done(VirtualSlotKind::Function, Some(va), None);
    let mut bytes = [0u8; 32];
    // A function near the end of a mapped range: read what there is, down
    // to the shortest thunk (`sub ecx, 4; jmp rel32`, 8 bytes).
    let Some(len) = [32usize, 16, 8]
        .into_iter()
        .find(|&len| code.memory.read(va, &mut bytes[..len]))
    else {
        return function;
    };
    let bitness = if is_64 { 64 } else { 32 };
    let this = if is_64 { Register::RCX } else { Register::ECX };
    let mut decoder = Decoder::with_ip(bitness, &bytes[..len], va, DecoderOptions::NONE);
    let mut delta: i64 = 0;
    let mut vtordisp: Option<i32> = None;
    let mut loaded: Option<(Register, i32)> = None;
    let mut touched = false;
    for _ in 0..THUNK_INSTRUCTIONS {
        if !decoder.can_decode() {
            return function;
        }
        let i = decoder.decode();
        if i.is_invalid() {
            return function;
        }
        match i.mnemonic() {
            Mnemonic::Jmp
                if matches!(i.op0_kind(), OpKind::NearBranch64 | OpKind::NearBranch32) =>
            {
                if !touched {
                    // A plain jump: an incremental-link stub when it sits in
                    // a table of them (followed), else a function whose body
                    // is a tail call (its own address is the function).
                    return if in_jump_table(va, code) {
                        Once::Stub(i.near_branch_target())
                    } else {
                        function
                    };
                }
                let to = i.near_branch_target();
                let kind = match vtordisp {
                    None => VirtualSlotKind::AdjustorThunk { this_delta: delta },
                    Some(at) => VirtualSlotKind::VtordispThunk {
                        vtordisp_offset: at,
                        this_delta: delta,
                    },
                };
                let how = ProofStep::ThunkFollowed {
                    from: va,
                    delta,
                    vtordisp_offset: vtordisp,
                    to,
                };
                return Once::Done(kind, Some(to), Some(how));
            }
            Mnemonic::Jmp if i.op0_kind() == OpKind::Memory => {
                let iat = if i.is_ip_rel_memory_operand() {
                    i.ip_rel_memory_address()
                } else if i.memory_base() == Register::None && i.memory_index() == Register::None {
                    i.memory_displacement64()
                } else {
                    return function;
                };
                let name = code.imports.get(&iat).cloned();
                let how = Some(ProofStep::ImportStub { stub: va, iat });
                if name.as_deref() == Some("_purecall") {
                    return Once::Done(VirtualSlotKind::PureCall, None, how);
                }
                return Once::Done(VirtualSlotKind::Import { iat, name }, None, how);
            }
            Mnemonic::Sub | Mnemonic::Add
                if i.op0_kind() == OpKind::Register
                    && i.op0_register() == this
                    && matches!(
                        i.op1_kind(),
                        OpKind::Immediate8to32
                            | OpKind::Immediate8to64
                            | OpKind::Immediate32
                            | OpKind::Immediate32to64
                            | OpKind::Immediate8
                    ) =>
            {
                let k = i.immediate(1) as i64;
                let k = if is_64 { k } else { i64::from(k as i32) };
                delta = if i.mnemonic() == Mnemonic::Sub {
                    delta.wrapping_sub(k)
                } else {
                    delta.wrapping_add(k)
                };
                touched = true;
            }
            // x86 `__stdcall`: `this` is the first stack argument.
            Mnemonic::Sub | Mnemonic::Add
                if !is_64
                    && i.op0_kind() == OpKind::Memory
                    && i.memory_base() == Register::ESP
                    && i.memory_index() == Register::None
                    && i.memory_displacement64() == 4
                    && i.memory_size().size() == 4
                    && matches!(i.op1_kind(), OpKind::Immediate8to32 | OpKind::Immediate32) =>
            {
                let k = i64::from(i.immediate(1) as i32);
                delta = if i.mnemonic() == Mnemonic::Sub {
                    delta.wrapping_sub(k)
                } else {
                    delta.wrapping_add(k)
                };
                touched = true;
            }
            Mnemonic::Lea
                if i.op0_register() == this
                    && i.memory_base() == this
                    && i.memory_index() == Register::None =>
            {
                let disp = if is_64 {
                    i.memory_displacement64() as i64
                } else {
                    i64::from(i.memory_displacement32() as i32)
                };
                delta = delta.wrapping_add(disp);
                touched = true;
            }
            // x64 vtordisp: `movsxd rax, dword ptr [rcx - k]`, then
            // `sub rcx, rax`.
            Mnemonic::Movsxd
                if is_64
                    && i.op1_kind() == OpKind::Memory
                    && i.memory_base() == this
                    && i.memory_index() == Register::None =>
            {
                loaded = Some((
                    i.op0_register().full_register(),
                    (i.memory_displacement64() as i64).wrapping_neg() as i32,
                ));
                touched = true;
            }
            Mnemonic::Sub
                if i.op0_kind() == OpKind::Register
                    && i.op0_register() == this
                    && i.op1_kind() == OpKind::Register
                    && loaded.is_some_and(|(r, _)| r == i.op1_register().full_register()) =>
            {
                vtordisp = loaded.map(|(_, at)| at);
                touched = true;
            }
            // x86 vtordisp: `sub ecx, dword ptr [ecx - k]`.
            Mnemonic::Sub
                if !is_64
                    && i.op0_kind() == OpKind::Register
                    && i.op0_register() == this
                    && i.op1_kind() == OpKind::Memory
                    && i.memory_base() == this
                    && i.memory_index() == Register::None =>
            {
                vtordisp = Some((i.memory_displacement32() as i32).wrapping_neg());
                touched = true;
            }
            _ => return function,
        }
    }
    function
}

impl VirtualCallIndex {
    /// The index of one image, with no code (slots are
    /// [`VirtualSlotKind::Undecoded`]) and no other module named: the image
    /// is taken as the whole program. Use [`builder`](Self::builder) to add
    /// the code, or to name the modules of the process that are not in it.
    #[must_use]
    pub fn build(types: &TypeInfo) -> VirtualCallIndex {
        Self::builder().module(types).build()
    }

    /// The index of several modules of one process or dump, no code: the
    /// modules given are taken as every module of the process (see
    /// [`VirtualCallIndexBuilder::missing_module`] otherwise).
    #[must_use]
    pub fn build_many(modules: &[&TypeInfo]) -> VirtualCallIndex {
        modules
            .iter()
            .fold(Self::builder(), |b, types| b.module(types))
            .build()
    }

    /// A builder: modules with or without code, and the modules of the
    /// process that are missing.
    #[must_use]
    pub fn builder<'a>() -> VirtualCallIndexBuilder<'a> {
        VirtualCallIndexBuilder::default()
    }

    /// How many modules the index holds.
    #[must_use]
    pub fn module_count(&self) -> usize {
        self.modules.len()
    }

    /// Answer one query.
    #[must_use]
    pub fn resolve(&self, query: &VirtualCallQuery) -> VirtualCallAnswer {
        self.resolve_counted(query).0
    }

    /// Answer every query, in query order.
    #[must_use]
    pub fn resolve_all(&self, queries: &[VirtualCallQuery]) -> Vec<VirtualCallAnswer> {
        queries.iter().map(|q| self.resolve(q)).collect()
    }

    /// [`resolve_all`](Self::resolve_all) under the options' cancel probe
    /// (task R8's contract, `crate::cancel`): asked between queries, weighed
    /// by the work each took; once it answers `true` the call returns
    /// [`Cancelled`] and none of the answers.
    ///
    /// # Errors
    ///
    /// [`Cancelled`] when the probe answered `true` before the last query
    /// was answered.
    pub fn resolve_all_with(
        &self,
        queries: &[VirtualCallQuery],
        options: &ReadOptions,
    ) -> Result<Vec<VirtualCallAnswer>, Cancelled> {
        let checkpoint = options.checkpoint();
        let mut answers = checkpoint.heavy(Vec::with_capacity(queries.len()));
        let mut stride = checkpoint.stride(PER_ITEM);
        let mut previous = 1usize;
        for query in queries {
            // Asked before each query, weighed by the work the one before
            // took: never after the last, so a cancel that arrives once the
            // work is done is not a cancel (contract 3).
            if stride.tick_by(u32::try_from(previous).unwrap_or(u32::MAX)) {
                break;
            }
            let (answer, work) = self.resolve_counted(query);
            answers.push(answer);
            previous = work.max(1);
        }
        let answers = answers.into_inner();
        checkpoint.finish(answers)
    }

    /// The answer and the work it took (entries and slots visited).
    fn resolve_counted(&self, query: &VirtualCallQuery) -> (VirtualCallAnswer, usize) {
        let mut acc = Accumulator::default();
        match &query.receiver {
            Receiver::Class(key) => self.resolve_class(key, query.slot, &mut acc),
            Receiver::OneOf(keys) => {
                if keys.is_empty() {
                    acc.open(OpenReason::EmptyReceiverSet);
                }
                for key in keys {
                    self.resolve_class(key, query.slot, &mut acc);
                }
            }
            Receiver::Unknown { limit } => self.resolve_unknown(*limit, query.slot, &mut acc),
        }
        if !self.whole_program {
            acc.open(OpenReason::OpenWorld);
        }
        if !self.missing.is_empty() {
            acc.open(OpenReason::MissingModules {
                names: Arc::clone(&self.missing),
            });
        }
        let work = acc.work;
        let mut candidates = acc.candidates;
        candidates.sort_by_key(|c| (c.module, c.class, c.vtable));
        candidates.dedup_by_key(|c| (c.module, c.class, c.vtable));
        let completeness = if acc.reasons.is_empty() {
            Completeness::Closed
        } else {
            Completeness::Open {
                reasons: acc.reasons,
            }
        };
        let xfg = if query.xfg_hash.is_some() {
            XfgNarrowing::Unavailable
        } else {
            XfgNarrowing::NotAsked
        };
        (
            VirtualCallAnswer {
                candidates,
                completeness,
                xfg,
            },
            work,
        )
    }

    /// The classes a key names: `(module, class)`.
    fn roots(&self, key: &ClassKey) -> Result<Vec<(u32, ClassId)>, OpenReason> {
        let lookup = match key {
            ClassKey::Id(id) => {
                if self.modules.len() != 1 {
                    return Err(OpenReason::ClassIdAcrossModules);
                }
                return if (id.0 as usize) < self.modules[0].vtables_of.len() {
                    Ok(vec![(0, *id)])
                } else {
                    Err(OpenReason::ReceiverNotFound {
                        key: format!("ClassId({})", id.0),
                    })
                };
            }
            ClassKey::RttiName(text) | ClassKey::MangledClass(text)
                if text.len() > MAX_KEY_TEXT =>
            {
                // A name longer than any name a class key reads: refused
                // before the demangler sees it, and echoed cut.
                return Err(OpenReason::ReceiverUnreadable {
                    reason: format!(
                        "the key is {} bytes, longer than MAX_KEY_TEXT ({MAX_KEY_TEXT}): `{}`",
                        text.len(),
                        echo(text)
                    ),
                });
            }
            ClassKey::RttiName(text) => {
                if let Some(&at) = self.by_text.get(text) {
                    return Ok(self.roots[at].clone());
                }
                lookup_key_of_rtti(text)
            }
            ClassKey::MangledClass(symbol) => match class_name_of_member(symbol) {
                Ok(name) => LookupKey::Bytes(class_key_bytes(&name)),
                Err(refusal) => {
                    return Err(OpenReason::ReceiverUnreadable {
                        reason: echo(&refusal.to_string()),
                    });
                }
            },
        };
        match self.by_key.get(&lookup) {
            Some(&at) => Ok(self.roots[at].clone()),
            None => Err(OpenReason::ReceiverNotFound {
                key: match key {
                    ClassKey::RttiName(t) | ClassKey::MangledClass(t) => echo(t),
                    ClassKey::Id(id) => format!("ClassId({})", id.0),
                },
            }),
        }
    }

    fn resolve_class(&self, key: &ClassKey, slot: SlotRef, acc: &mut Accumulator) {
        let roots = match self.roots(key) {
            Ok(roots) => roots,
            Err(reason) => {
                acc.open(reason);
                return;
            }
        };
        self.open_for_world(acc);
        let index = slot.index();
        let vfptr = i64::from(slot.vfptr_offset());
        for (m, receiver) in roots {
            let module = &self.modules[m as usize];
            // The receiver's own vtable at the vfptr asked, when it has one:
            // a slot inside its run is a slot of the static type.
            let receiver_run = module.vtables_of[receiver.0 as usize]
                .iter()
                .map(|&p| &module.vtables[p as usize])
                .filter(|v| v.subobject_offset == vfptr)
                .map(|v| v.slots.len())
                .max();
            let slot_of_static_type = receiver_run.is_some_and(|len| (index as usize) < len);
            // Fix round 1, I2: a slot past the static type's own run is not
            // a slot of the static type. Either the dataflow's type is wrong
            // or the scan cut that run: open, and nothing proven.
            let beyond_static_type = receiver_run.filter(|&len| (index as usize) >= len);
            if let Some(run_len) = beyond_static_type {
                acc.open(OpenReason::SlotBeyondStaticType { run_len });
            }
            let start = module.derived_start[receiver.0 as usize] as usize;
            let end = module.derived_start[receiver.0 as usize + 1] as usize;
            let own = std::iter::once((receiver, Some(0i64)));
            let mut unplaced = Vec::new();
            let mut cut = Vec::new();
            let mut exported = Vec::new();
            for (class, offset) in own.chain(module.derived[start..end].iter().copied()) {
                acc.work += 1;
                if module.exported[class.0 as usize] {
                    exported.push(class);
                }
                let vts = &module.vtables_of[class.0 as usize];
                if vts.is_empty() {
                    // No vtable: no object has this dynamic type (an
                    // abstract `novtable` interface, a class never built).
                    continue;
                }
                let hierarchy_step = if class == receiver {
                    ProofStep::ReceiverClass { class }
                } else {
                    ProofStep::RttiHierarchy {
                        derived: class,
                        base: receiver,
                        offset,
                    }
                };
                let complete = module.hierarchy_complete[class.0 as usize];
                match offset {
                    Some(o) => {
                        let at = o.wrapping_add(vfptr);
                        let mut placed = false;
                        for &p in vts {
                            let vt = &module.vtables[p as usize];
                            acc.work += 1;
                            if vt.subobject_offset != at {
                                continue;
                            }
                            placed = true;
                            let Some(entry) = vt.slots.get(index as usize) else {
                                // Fix round 1, I1: a run shorter than the slot
                                // whose end the image does not state was cut by
                                // the scan, and the class's target is missing.
                                if !vt.end_stated {
                                    cut.push(class);
                                }
                                continue;
                            };
                            let proven = complete
                                && vt.role == VtRole::Own
                                && beyond_static_type.is_none()
                                && (vt.end_stated || slot_of_static_type);
                            let tier = if proven { Tier::Proven } else { Tier::Inferred };
                            let mut proof = vec![
                                hierarchy_step.clone(),
                                ProofStep::VtableSubobject {
                                    vtable: vt.id,
                                    subobject_offset: vt.subobject_offset,
                                },
                            ];
                            if vt.role == VtRole::Ambiguous {
                                proof.push(ProofStep::AmbiguousVtable { vtable: vt.id });
                            }
                            acc.push(m, vt, index, entry, tier, proof);
                        }
                        if !placed {
                            unplaced.push(class);
                        }
                    }
                    None => {
                        // The image does not place the receiver in `class`:
                        // every vtable of the class with the slot, a
                        // superset.
                        for &p in vts {
                            let vt = &module.vtables[p as usize];
                            acc.work += 1;
                            let Some(entry) = vt.slots.get(index as usize) else {
                                continue;
                            };
                            let proof = vec![
                                hierarchy_step.clone(),
                                ProofStep::SubobjectUnresolved { class },
                            ];
                            acc.push(m, vt, index, entry, Tier::Candidate, proof);
                        }
                    }
                }
            }
            for (classes, reason) in [
                (
                    unplaced,
                    (|module, classes| OpenReason::UnplacedSubobject { module, classes })
                        as fn(usize, Vec<ClassId>) -> OpenReason,
                ),
                (cut, |module, classes| OpenReason::SlotRunCut {
                    module,
                    classes,
                }),
                (exported, |module, classes| OpenReason::ExportedClass {
                    module,
                    classes,
                }),
            ] {
                let mut classes = classes;
                if !classes.is_empty() {
                    classes.sort_unstable();
                    classes.dedup();
                    acc.open(reason(m as usize, classes));
                }
            }
        }
    }

    /// The reasons every answer about a class is open, whatever the class:
    /// a module with no RTTI, a module with classes whose bases are not all
    /// stated.
    fn open_for_world(&self, acc: &mut Accumulator) {
        let no_rtti: Vec<usize> = self
            .modules
            .iter()
            .enumerate()
            .filter(|(_, m)| m.no_rtti)
            .map(|(i, _)| i)
            .collect();
        if !no_rtti.is_empty() {
            acc.open(OpenReason::NoRtti { modules: no_rtti });
        }
        for (i, m) in self.modules.iter().enumerate() {
            if m.incomplete > 0 {
                acc.open(OpenReason::IncompleteHierarchy {
                    module: i,
                    classes: m.incomplete,
                });
            }
        }
    }

    fn resolve_unknown(&self, limit: usize, slot: SlotRef, acc: &mut Accumulator) {
        let index = slot.index() as usize;
        let mut total = 0usize;
        for (m, module) in self.modules.iter().enumerate() {
            // `by_length` is longest first: the vtables with the slot are a
            // prefix, found by binary search.
            let count = module
                .by_length
                .partition_point(|&p| module.vtables[p as usize].slots.len() > index);
            total += count;
            for &p in &module.by_length[..count] {
                if acc.candidates.len() >= limit {
                    break;
                }
                acc.work += 1;
                let vt = &module.vtables[p as usize];
                let entry = &vt.slots[index];
                let proof = vec![ProofStep::SlotShapeOnly { vtable: vt.id }];
                acc.push(
                    u32::try_from(m).unwrap_or(u32::MAX),
                    vt,
                    slot.index(),
                    entry,
                    Tier::Candidate,
                    proof,
                );
            }
        }
        acc.open(OpenReason::UnknownReceiver {
            total,
            truncated: total > limit,
        });
    }
}

/// What a query collects.
#[derive(Default)]
struct Accumulator {
    candidates: Vec<VirtualTarget>,
    reasons: Vec<OpenReason>,
    work: usize,
}

impl Accumulator {
    fn open(&mut self, reason: OpenReason) {
        if !self.reasons.contains(&reason) {
            self.reasons.push(reason);
        }
    }

    fn push(
        &mut self,
        module: u32,
        vt: &VtEntry,
        index: u32,
        entry: &SlotEntry,
        tier: Tier,
        mut proof: Vec<ProofStep>,
    ) {
        self.work += 1;
        proof.push(ProofStep::VtableSlot {
            vtable: vt.id,
            index,
            value: entry.value,
        });
        proof.extend(entry.how.iter().cloned());
        self.candidates.push(VirtualTarget {
            target: entry.target,
            slot_value: entry.value,
            module: module as usize,
            class: vt.class,
            vtable: vt.id,
            index,
            kind: entry.kind.clone(),
            abstract_vtable: vt.is_abstract,
            tier,
            proof,
        });
    }
}

/// `text`, cut to [`MAX_ECHO`] characters with `…` and the count of what
/// was cut.
fn echo(text: &str) -> String {
    match text.char_indices().nth(MAX_ECHO) {
        None => text.to_string(),
        Some((at, _)) => format!("{}… ({} more bytes)", &text[..at], text.len() - at),
    }
}

/// Whether an RTTI name is the C++ runtime's own: `type_info`, or a class
/// whose outermost namespace is `std`, `stdext` or `Concurrency` (ConcRT).
/// Those classes carry RTTI even in an image built `/GR-`, because the
/// runtime is compiled `/GR`, so their presence says nothing about whether
/// the module's own classes are visible. Measured (task P4 fix round 1,
/// I3, cl 19.51):
/// - the class witness's `/GR-` builds (`/MD`) state exactly
///   `std::exception`, `std::bad_alloc`, `std::bad_array_new_length` and
///   `type_info`;
/// - a `/GR- /MT` program with `std::mutex` and `std::thread` states 11,
///   all `std::` and `type_info`;
/// - the same with ConcRT's `parallel_for` states 76, 61 of them
///   `Concurrency::` (`improper_lock`, `details::_Interruption_exception`,
///   …), none of the program's.
///
/// A static library from elsewhere, built `/GR`, is not recognisable this
/// way: see [`Completeness::Closed`].
fn is_runtime_class(raw_name: &str) -> bool {
    raw_name == ".?AVtype_info@@"
        || ["@std@@", "@stdext@@", "@Concurrency@@"]
            .iter()
            .any(|ns| raw_name.ends_with(ns))
}

#[cfg(test)]
mod tests;
