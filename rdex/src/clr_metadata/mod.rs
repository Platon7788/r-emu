//! The .NET metadata tables — wave 6 task 12: a managed image read as far
//! as its names and shapes, so a sample that is IL is not a blank page.
//!
//! # Why
//!
//! [`crate::pe_clr`] reads the CLR header and stops at the metadata root: a
//! managed image answers "this is .NET, IL-only, runtime 2.5, metadata at
//! this RVA" and nothing more. For such an image the native machinery of
//! this crate (`.pdata`, RTTI, pointer tables, the function map's native
//! half) has nothing to work on — one native stub at the entry point, and
//! the program is IL. The names are all in the metadata, and they are
//! *complete*: the compiler wrote them down. [`read_managed_image`] reads
//! them.
//!
//! # What is read (ECMA-335, Partition II, §22 and §24)
//!
//! * the metadata root (`BSJB`), its version string and stream headers;
//! * the streams: `#~` (or `#-`, uncompressed), `#Strings`, `#US`, `#GUID`,
//!   `#Blob` — `#US` is located and not read: a method's name does not need
//!   its user strings;
//! * the table stream's `HeapSizes`, `Valid` and `Sorted` masks and the row
//!   count of every table present, and from them the **width of every
//!   column**: a heap index is 2 or 4 bytes by its `HeapSizes` bit, a table
//!   index by whether that table has 2¹⁶ rows or more, and a coded index by
//!   whether the largest table it can name has 2^(16 − tag bits) rows or
//!   more. That is the part that is easy to get subtly wrong — a column one
//!   width off shifts every later column of every row — and
//!   `tests/clr_metadata_test.rs` pins both shapes with a fixture that
//!   crosses the 64 KiB `#Strings` boundary and the 2,048-row
//!   `HasCustomAttribute` boundary;
//! * the rows: `Module`, `TypeRef`, `TypeDef`, `Field`, `MethodDef` (name,
//!   RVA, flags, signature blob, and — for an IL body — the method header's
//!   code size), `Param`, `MemberRef`, `CustomAttribute`, `Assembly`,
//!   `AssemblyRef`, `NestedClass`, `GenericParam`. Every other table's rows
//!   are sized (a table's position depends on every table before it) and not
//!   read.
//!
//! # What is deliberately not here
//!
//! IL decoding, generic instantiation, `#US` strings, and anything that
//! would make this a decompiler. The claim is names and shapes, not
//! semantics. The rows keep each signature as its blob; [`sig`] decodes a
//! blob to a tree when a caller asks (task R9 slice T1), and
//! [`read_type_specs`] reads the `TypeSpec` rows beside the image rather
//! than into [`ManagedImage`], whose shape the function map's fingerprint
//! covers. So do the interop tables (`ImplMap`, `ModuleRef`, `ClassLayout`,
//! `FieldLayout`, `Constant`; [`interop::read_interop`]), and
//! [`attributes`] decodes a custom attribute's or a constant's value blob
//! when a caller asks (task R9 slice T2). **Nothing in this file
//! recurses**: a nested type's enclosing chain is followed by a loop
//! bounded by [`MAX_CLR_NESTING_DEPTH`]. The signature decoder recurses
//! once per nested type, and [`crate::limits::MAX_CLR_SIG_DEPTH`] bounds
//! it; the value decoder recurses once per boxed value, and
//! [`crate::limits::MAX_CLR_ATTR_DEPTH`] bounds it.
//!
//! # Refusals and ceilings
//!
//! Every refusal is a named [`ClrMetadataError`] variant with a registry
//! code — `PE0100` malformed, `PE0101` a ceiling, `PE0102` a limitation of
//! this reader — and nothing is returned beside one: a result is complete
//! or it is not given. The one thing read **per method** rather than per
//! image is an IL method header ([`ManagedMethod::il_body`]): the runtime
//! validates a body only when it compiles it, protectors encrypt bodies in
//! place and decrypt them at module initialisation, and so one unreadable
//! header must not cost every name in the image. Such a method keeps its
//! name, token and RVA, its body is the named [`IlBodyError`], and the
//! image counts them (`PE0105`). Every count the file declares is under a `MAX_CLR_*`
//! ceiling in [`crate::limits`], and every offset is checked arithmetic
//! followed by `get`. A name that is not UTF-8 is decoded the way
//! `System.Reflection.Metadata` decodes it (U+FFFD per invalid sequence)
//! and **counted** (`PE0104`), never passed off as the file's bytes.
//!
//! # The oracle
//!
//! `tests/clr_metadata_test.rs` holds the reader to the C# source the
//! fixture was compiled from; `tests/clr_metadata_host_oracle.rs` holds it,
//! row for row and name for name, to `System.Reflection.Metadata` — the
//! runtime's own reader — on the fixture and on every managed assembly the
//! host ships under the .NET Framework and .NET directories.

use core::fmt;

use crate::diagnostics::{self, Diagnostics, Refusal};
use crate::limits::{
    MAX_CLR_HEAP_BYTES_COPIED, MAX_CLR_NAME_LENGTH, MAX_CLR_NESTING_DEPTH, MAX_CLR_STREAMS,
    MAX_CLR_TABLE_ROWS, MAX_CLR_TOTAL_ROWS, MAX_CLR_VERSION_LENGTH,
};
use crate::pe_clr::{ClrHeader, read_clr_header_typed};
use crate::pe_file::FileView;
use crate::pe_provenance::PeProvenanceError;

pub mod attributes;
pub mod interop;
pub mod sig;

/// `BSJB`, the metadata root's signature.
pub const METADATA_SIGNATURE: u32 = 0x424A_5342;

/// The table numbers of ECMA-335 II.22, the high byte of a token.
pub mod table {
    /// `Module`.
    pub const MODULE: u8 = 0x00;
    /// `TypeRef`.
    pub const TYPE_REF: u8 = 0x01;
    /// `TypeDef`.
    pub const TYPE_DEF: u8 = 0x02;
    /// `FieldPtr` (edit-and-continue indirection).
    pub const FIELD_PTR: u8 = 0x03;
    /// `Field`.
    pub const FIELD: u8 = 0x04;
    /// `MethodPtr` (edit-and-continue indirection).
    pub const METHOD_PTR: u8 = 0x05;
    /// `MethodDef`.
    pub const METHOD_DEF: u8 = 0x06;
    /// `ParamPtr` (edit-and-continue indirection).
    pub const PARAM_PTR: u8 = 0x07;
    /// `Param`.
    pub const PARAM: u8 = 0x08;
    /// `InterfaceImpl`.
    pub const INTERFACE_IMPL: u8 = 0x09;
    /// `MemberRef`.
    pub const MEMBER_REF: u8 = 0x0A;
    /// `Constant`.
    pub const CONSTANT: u8 = 0x0B;
    /// `CustomAttribute`.
    pub const CUSTOM_ATTRIBUTE: u8 = 0x0C;
    /// `FieldMarshal`.
    pub const FIELD_MARSHAL: u8 = 0x0D;
    /// `DeclSecurity`.
    pub const DECL_SECURITY: u8 = 0x0E;
    /// `ClassLayout`.
    pub const CLASS_LAYOUT: u8 = 0x0F;
    /// `FieldLayout`.
    pub const FIELD_LAYOUT: u8 = 0x10;
    /// `StandAloneSig`.
    pub const STAND_ALONE_SIG: u8 = 0x11;
    /// `EventMap`.
    pub const EVENT_MAP: u8 = 0x12;
    /// `EventPtr` (edit-and-continue indirection).
    pub const EVENT_PTR: u8 = 0x13;
    /// `Event`.
    pub const EVENT: u8 = 0x14;
    /// `PropertyMap`.
    pub const PROPERTY_MAP: u8 = 0x15;
    /// `PropertyPtr` (edit-and-continue indirection).
    pub const PROPERTY_PTR: u8 = 0x16;
    /// `Property`.
    pub const PROPERTY: u8 = 0x17;
    /// `MethodSemantics`.
    pub const METHOD_SEMANTICS: u8 = 0x18;
    /// `MethodImpl`.
    pub const METHOD_IMPL: u8 = 0x19;
    /// `ModuleRef`.
    pub const MODULE_REF: u8 = 0x1A;
    /// `TypeSpec`.
    pub const TYPE_SPEC: u8 = 0x1B;
    /// `ImplMap`.
    pub const IMPL_MAP: u8 = 0x1C;
    /// `FieldRVA`.
    pub const FIELD_RVA: u8 = 0x1D;
    /// `ENCLog`.
    pub const ENC_LOG: u8 = 0x1E;
    /// `ENCMap`.
    pub const ENC_MAP: u8 = 0x1F;
    /// `Assembly`.
    pub const ASSEMBLY: u8 = 0x20;
    /// `AssemblyProcessor`.
    pub const ASSEMBLY_PROCESSOR: u8 = 0x21;
    /// `AssemblyOS`.
    pub const ASSEMBLY_OS: u8 = 0x22;
    /// `AssemblyRef`.
    pub const ASSEMBLY_REF: u8 = 0x23;
    /// `AssemblyRefProcessor`.
    pub const ASSEMBLY_REF_PROCESSOR: u8 = 0x24;
    /// `AssemblyRefOS`.
    pub const ASSEMBLY_REF_OS: u8 = 0x25;
    /// `File`.
    pub const FILE: u8 = 0x26;
    /// `ExportedType`.
    pub const EXPORTED_TYPE: u8 = 0x27;
    /// `ManifestResource`.
    pub const MANIFEST_RESOURCE: u8 = 0x28;
    /// `NestedClass`.
    pub const NESTED_CLASS: u8 = 0x29;
    /// `GenericParam`.
    pub const GENERIC_PARAM: u8 = 0x2A;
    /// `MethodSpec`.
    pub const METHOD_SPEC: u8 = 0x2B;
    /// `GenericParamConstraint`.
    pub const GENERIC_PARAM_CONSTRAINT: u8 = 0x2C;
    /// One past the last table ECMA-335 defines for a type-system image.
    pub const COUNT: u8 = 0x2D;
}

/// `MethodImplAttributes.CodeTypeMask`: the low two bits of a method's
/// implementation flags.
pub const METHOD_IMPL_CODE_TYPE_MASK: u16 = 0x0003;
/// `MethodImplAttributes.IL`: the RVA is an IL method body.
pub const METHOD_IMPL_CODE_TYPE_IL: u16 = 0x0000;
/// `MethodImplAttributes.Native`: the RVA is native code (C++/CLI).
pub const METHOD_IMPL_CODE_TYPE_NATIVE: u16 = 0x0001;

/// A metadata token: the table in the high byte, the 1-based row below it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Token(pub u32);

impl Token {
    /// The token of row `rid` of `table`. `rid` above [`MAX_CLR_TABLE_ROWS`]
    /// is masked to 24 bits, so this reader never passes one: a row read
    /// from the file is checked first — a coded index whose row does not
    /// fit 24 bits is [`ClrMetadataError::CodedIndexRowOutOfRange`], a
    /// simple index or a list is checked against its table's rows, and a
    /// token the file writes whole (`LocalVarSigTok`, the entry point) is
    /// kept as its 32 bits, never rebuilt through here.
    pub const fn new(table: u8, rid: u32) -> Token {
        Token(((table as u32) << 24) | (rid & 0x00FF_FFFF))
    }

    /// The table number.
    pub const fn table(self) -> u8 {
        (self.0 >> 24) as u8
    }

    /// The 1-based row; 0 is the nil token of its table.
    pub const fn rid(self) -> u32 {
        self.0 & 0x00FF_FFFF
    }

    /// Row 0: no row.
    pub const fn is_nil(self) -> bool {
        self.rid() == 0
    }
}

impl fmt::Display for Token {
    /// `0x06000001`, the spelling ildasm and the runtime print.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{:08X}", self.0)
    }
}

// ===========================================================================
// The result
// ===========================================================================

/// One stream header of the metadata root.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct ClrStream {
    /// `#~`, `#Strings`, … as the header spells it.
    pub name: String,
    /// Its offset from the metadata root.
    pub offset: u32,
    /// Its size in bytes.
    pub size: u32,
}

/// The `Module` row (there is exactly one).
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct ManagedModule {
    /// `Generation`, always 0.
    pub generation: u16,
    /// `Name`: the module's file name.
    pub name: String,
    /// `Mvid`: the module version id, or `None` at `#GUID` index 0.
    pub mvid: Option<[u8; 16]>,
}

/// A `GenericParam` row.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct ManagedGenericParam {
    /// Its token (`0x2A……`).
    pub token: Token,
    /// `Number`: its position, 0-based.
    pub number: u16,
    /// `Flags`: variance and constraints.
    pub flags: u16,
    /// `Name`: `T`, `TKey`.
    pub name: String,
}

/// A `Field` row.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct ManagedField {
    /// Its token (`0x04……`).
    pub token: Token,
    /// `Flags` (`FieldAttributes`).
    pub flags: u16,
    /// `Name`.
    pub name: String,
    /// `Signature`: the blob, undecoded.
    pub signature: Vec<u8>,
}

/// A `Param` row.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct ManagedParam {
    /// Its token (`0x08……`).
    pub token: Token,
    /// `Flags` (`ParamAttributes`).
    pub flags: u16,
    /// `Sequence`: 0 for the return value, 1.. for the parameters.
    pub sequence: u16,
    /// `Name`.
    pub name: String,
}

/// What an IL method's header says about its body (ECMA-335 II.25.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct IlBody {
    /// 1 for a tiny header, the fat header's stated size (12) otherwise.
    pub header_size: u32,
    /// `CodeSize`: the IL bytes after the header.
    pub code_size: u32,
    /// `MaxStack`: 8 for a tiny header.
    pub max_stack: u16,
    /// `LocalVarSigTok`, when a fat header names a `StandAloneSig` row:
    /// `None` for 0 and for the nil `0x11000000`, as
    /// `System.Reflection.Metadata` reads both; a token of any other table
    /// is [`IlBodyError::LocalSignatureNotStandAloneSig`].
    pub local_var_sig: Option<Token>,
    /// `CorILMethod_MoreSects`: exception-handling sections follow the code.
    pub more_sections: bool,
    /// `CorILMethod_InitLocals`.
    pub init_locals: bool,
}

impl IlBody {
    /// The header and the code, from the body's first byte: what an address
    /// inside this method's IL lies in. The exception sections after it, if
    /// any, are not counted.
    pub fn len(&self) -> u32 {
        self.header_size.saturating_add(self.code_size)
    }

    /// Never true: a header is at least one byte.
    pub fn is_empty(&self) -> bool {
        false
    }
}

/// Why one method's IL header was not read (ECMA-335 II.25.4). The method
/// keeps its name, token and RVA; only its body is missing, and
/// [`ManagedImage::diagnostics`] counts such methods (`PE0105`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum IlBodyError {
    /// The file holds no byte at the RVA: it is outside every section, or
    /// in a section's zero fill.
    HeaderNotInFile,
    /// The first byte's low two bits are neither tiny (`0b10`) nor fat
    /// (`0b11`).
    NeitherTinyNorFat {
        /// The byte.
        first: u8,
    },
    /// A fat header whose 12 bytes the file does not hold.
    FatHeaderNotInFile,
    /// A fat header stating a size other than its 12 bytes (three
    /// dwords): refused by `System.Reflection.Metadata` and by the runtime
    /// (measured, fix round 1b: the .NET Framework 4.8 CLR throws
    /// `InvalidProgramException` for 16 and `BadImageFormatException` for 8).
    FatHeaderNotTwelveBytes {
        /// The stated size, in bytes.
        size: u32,
    },
    /// `LocalVarSigTok` names a table other than `StandAloneSig` (`0x11`).
    LocalSignatureNotStandAloneSig {
        /// The token as written.
        token: u32,
    },
    /// The header and the code it declares run past what the file holds
    /// for the section the body starts in.
    CodeNotInFile {
        /// The header's size.
        header_size: u32,
        /// The declared `CodeSize`.
        code_size: u32,
    },
    /// The body (header and code) runs past its section's `VirtualSize`,
    /// though the file holds the bytes (`SizeOfRawData` is larger): SRM
    /// bounds a section by the smaller of the two, and the runtime refuses
    /// such a body although the Windows loader maps those bytes from the
    /// file (measured, fix round 1b).
    PastVirtualSize {
        /// The RVA one past the body's last byte.
        end: u32,
        /// The RVA one past the section's `VirtualSize`.
        virtual_end: u32,
    },
}

impl fmt::Display for IlBodyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IlBodyError::HeaderNotInFile => {
                write!(f, "the file does not hold the header's first byte")
            }
            IlBodyError::NeitherTinyNorFat { first } => write!(
                f,
                "the header's first byte 0x{first:02X} is neither tiny nor fat"
            ),
            IlBodyError::FatHeaderNotInFile => {
                write!(f, "the file does not hold the fat header's 12 bytes")
            }
            IlBodyError::FatHeaderNotTwelveBytes { size } => {
                write!(f, "the fat header states {size} bytes, not 12")
            }
            IlBodyError::LocalSignatureNotStandAloneSig { token } => write!(
                f,
                "LocalVarSigTok 0x{token:08X} is not a StandAloneSig token"
            ),
            IlBodyError::PastVirtualSize { end, virtual_end } => write!(
                f,
                "the body ends at RVA 0x{end:X}, past its section's VirtualSize (RVA 0x{virtual_end:X})"
            ),
            IlBodyError::CodeNotInFile {
                header_size,
                code_size,
            } => write!(
                f,
                "the {header_size}-byte header and {code_size} bytes of code run past what the file holds for the section"
            ),
        }
    }
}

impl std::error::Error for IlBodyError {}

/// A `MethodDef` row.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct ManagedMethod {
    /// Its token (`0x06……`).
    pub token: Token,
    /// `RVA`: the method body's, or `None` for a method with none (abstract,
    /// P/Invoke, runtime-implemented).
    pub rva: Option<u32>,
    /// `ImplFlags` (`MethodImplAttributes`).
    pub impl_flags: u16,
    /// `Flags` (`MethodAttributes`).
    pub flags: u16,
    /// `Name`: `.ctor`, `Main`, `System.IDisposable.Dispose` for an explicit
    /// interface implementation.
    pub name: String,
    /// `Signature`: the blob, undecoded.
    pub signature: Vec<u8>,
    /// Its IL body's header, for a method whose code type is IL and whose
    /// RVA is not 0 — `Ok` read, `Err` the named reason it could not be (a
    /// body encrypted in place, an RVA outside the file); `None` for a
    /// method with no IL body to read (no RVA, or a native method, whose
    /// RVA is machine code). [`read_clr_metadata`] reads no bodies.
    pub il_body: Option<std::result::Result<IlBody, IlBodyError>>,
    /// Its `Param` rows, in table order.
    pub params: Vec<ManagedParam>,
    /// Its `GenericParam` rows, by `Number`.
    pub generic_params: Vec<ManagedGenericParam>,
}

impl ManagedMethod {
    /// The code type in [`impl_flags`](Self::impl_flags) is
    /// [`METHOD_IMPL_CODE_TYPE_NATIVE`].
    pub fn is_native(&self) -> bool {
        self.impl_flags & METHOD_IMPL_CODE_TYPE_MASK == METHOD_IMPL_CODE_TYPE_NATIVE
    }

    /// The IL header, when it was read.
    pub fn il(&self) -> Option<&IlBody> {
        self.il_body.as_ref().and_then(|body| body.as_ref().ok())
    }
}

/// A `TypeDef` row, with the rows it owns.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct ManagedType {
    /// Its token (`0x02……`).
    pub token: Token,
    /// `Flags` (`TypeAttributes`).
    pub flags: u32,
    /// `TypeNamespace`: empty for a nested type and for `<Module>`.
    pub namespace: String,
    /// `TypeName`, with the compiler's arity suffix (`` Box`1 ``).
    pub name: String,
    /// The name with every enclosing type before it, reflection's spelling:
    /// `Ns.Outer+Inner`.
    pub full_name: String,
    /// `Extends`: the base type's token, `None` at nil (an interface,
    /// `<Module>`, `System.Object`).
    pub extends: Option<Token>,
    /// The enclosing type's token when a `NestedClass` row names this one.
    pub enclosing: Option<Token>,
    /// Its `GenericParam` rows, by `Number`.
    pub generic_params: Vec<ManagedGenericParam>,
    /// Its `Field` rows, in table order.
    pub fields: Vec<ManagedField>,
    /// Its `MethodDef` rows, in table order.
    pub methods: Vec<ManagedMethod>,
}

/// A `TypeRef` row.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct ManagedTypeRef {
    /// Its token (`0x01……`).
    pub token: Token,
    /// `ResolutionScope`: the `Module`, `ModuleRef`, `AssemblyRef` or
    /// enclosing `TypeRef`; `None` at nil (an exported type).
    pub resolution_scope: Option<Token>,
    /// `TypeNamespace`.
    pub namespace: String,
    /// `TypeName`.
    pub name: String,
}

/// A `MemberRef` row.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct ManagedMemberRef {
    /// Its token (`0x0A……`).
    pub token: Token,
    /// `Class`: the `TypeDef`, `TypeRef`, `ModuleRef`, `MethodDef` or
    /// `TypeSpec` it belongs to.
    pub parent: Token,
    /// `Name`.
    pub name: String,
    /// `Signature`: the blob, undecoded.
    pub signature: Vec<u8>,
}

/// A `CustomAttribute` row.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct ManagedCustomAttribute {
    /// Its token (`0x0C……`).
    pub token: Token,
    /// `Parent`: what the attribute is on.
    pub parent: Token,
    /// `Type`: the attribute's constructor, a `MethodDef` or `MemberRef`.
    pub constructor: Token,
    /// `Value`: the blob, undecoded.
    pub value: Vec<u8>,
}

/// A four-part assembly version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct AssemblyVersion {
    /// `MajorVersion`.
    pub major: u16,
    /// `MinorVersion`.
    pub minor: u16,
    /// `BuildNumber`.
    pub build: u16,
    /// `RevisionNumber`.
    pub revision: u16,
}

impl fmt::Display for AssemblyVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}.{}.{}.{}",
            self.major, self.minor, self.build, self.revision
        )
    }
}

/// The `Assembly` row, when the module is an assembly's manifest module.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct ManagedAssembly {
    /// `HashAlgId`.
    pub hash_algorithm: u32,
    /// The version.
    pub version: AssemblyVersion,
    /// `Flags` (`AssemblyFlags`).
    pub flags: u32,
    /// `PublicKey`: the blob.
    pub public_key: Vec<u8>,
    /// `Name`.
    pub name: String,
    /// `Culture`: empty for the neutral culture.
    pub culture: String,
}

/// An `AssemblyRef` row.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct ManagedAssemblyRef {
    /// Its token (`0x23……`).
    pub token: Token,
    /// The version.
    pub version: AssemblyVersion,
    /// `Flags` (`AssemblyFlags`).
    pub flags: u32,
    /// `PublicKeyOrToken`: the blob.
    pub public_key_or_token: Vec<u8>,
    /// `Name`.
    pub name: String,
    /// `Culture`.
    pub culture: String,
    /// `HashValue`: the blob.
    pub hash_value: Vec<u8>,
}

/// A `TypeSpec` row (ECMA-335 II.22.39): its token and its signature blob,
/// which [`sig::decode_type_spec_signature`] decodes. Read by
/// [`read_type_specs`], beside [`ManagedImage`] rather than in it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ManagedTypeSpec {
    /// Its token (`0x1B……`).
    pub token: Token,
    /// `Signature`: the blob.
    pub signature: Vec<u8>,
}

/// A managed image's metadata, as far as names and shapes — see the module
/// doc.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct ManagedImage {
    /// The metadata root's version string (`v4.0.30319`).
    pub version: String,
    /// The root's `MajorVersion.MinorVersion` (1.1 in every runtime).
    pub root_version: (u16, u16),
    /// Every stream header, in root order.
    pub streams: Vec<ClrStream>,
    /// `true` for `#-` (uncompressed), `false` for `#~`.
    pub uncompressed_tables: bool,
    /// The table stream's `MajorVersion.MinorVersion` (2.0).
    pub tables_version: (u8, u8),
    /// `HeapSizes`: bit 0 four-byte `#Strings` indexes, bit 1 `#GUID`,
    /// bit 2 `#Blob`.
    pub heap_sizes: u8,
    /// `Valid`: the tables present.
    pub valid: u64,
    /// `Sorted`: the tables the file says are sorted.
    pub sorted: u64,
    /// Every table ECMA-335 defines, by table number (`0x00..0x2C`): its
    /// rows (0 for absent), its row size as the column widths make it, and
    /// where its rows start — what `System.Reflection.Metadata`'s
    /// `GetTableRowCount`, `GetTableRowSize` and `GetTableMetadataOffset`
    /// answer, and what the host oracle compares.
    pub tables: Vec<ClrTable>,
    /// The size of each heap the root lists: `#Strings`, `#US`, `#GUID`,
    /// `#Blob` (0 when absent).
    pub heap_bytes: HeapBytes,
    /// The `Module` row.
    pub module: ManagedModule,
    /// Every `TypeDef` row, in table order, with its fields, methods and
    /// generic parameters.
    pub types: Vec<ManagedType>,
    /// Every `TypeRef` row.
    pub type_refs: Vec<ManagedTypeRef>,
    /// Every `MemberRef` row.
    pub member_refs: Vec<ManagedMemberRef>,
    /// Every `CustomAttribute` row.
    pub custom_attributes: Vec<ManagedCustomAttribute>,
    /// The `Assembly` row, when there is one.
    pub assembly: Option<ManagedAssembly>,
    /// Every `AssemblyRef` row.
    pub assembly_refs: Vec<ManagedAssemblyRef>,
    /// The CLR header's entry point, when it is a token (a `MethodDef`, or a
    /// `File` in a multi-module assembly); `None` for a library and when the
    /// entry point is native.
    pub entry_point: Option<Token>,
    /// The CLR header's entry point, when `COMIMAGE_FLAGS_NATIVE_ENTRYPOINT`
    /// makes it an RVA.
    pub native_entry_point: Option<u32>,
    /// `PE0104` when a name was not UTF-8, `PE0105` when an IL method
    /// header could not be read (the count, and the first such method by
    /// name); empty otherwise.
    pub diagnostics: Diagnostics,
}

/// The size of each heap stream, in bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct HeapBytes {
    /// `#Strings`.
    pub strings: u32,
    /// `#US`.
    pub user_strings: u32,
    /// `#GUID`.
    pub guid: u32,
    /// `#Blob`.
    pub blob: u32,
}

impl ManagedImage {
    /// Every method, with the type that owns it, in `MethodDef` order.
    pub fn methods(&self) -> impl Iterator<Item = (&ManagedType, &ManagedMethod)> {
        self.types
            .iter()
            .flat_map(|ty| ty.methods.iter().map(move |method| (ty, method)))
    }

    /// The type and method a `MethodDef` token names.
    pub fn method(&self, token: Token) -> Option<(&ManagedType, &ManagedMethod)> {
        if token.table() != table::METHOD_DEF {
            return None;
        }
        self.types.iter().find_map(|ty| {
            ty.methods
                .binary_search_by_key(&token, |m| m.token)
                .ok()
                .map(|at| (ty, &ty.methods[at]))
        })
    }

    /// The `TypeDef` a token names.
    pub fn type_def(&self, token: Token) -> Option<&ManagedType> {
        if token.table() != table::TYPE_DEF || token.is_nil() {
            return None;
        }
        self.types
            .get(usize::try_from(token.rid()).ok()?.checked_sub(1)?)
    }

    /// The row count of `table` (0 for absent or out of range).
    pub fn rows(&self, table: u8) -> u32 {
        self.tables.get(usize::from(table)).map_or(0, |t| t.rows)
    }
}

/// One metadata table's place in the table stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct ClrTable {
    /// Its rows; 0 when `Valid` does not list it.
    pub rows: u32,
    /// Its row size in bytes, from the column widths.
    pub row_size: u32,
    /// Where its first row is, from the metadata root (the table stream's
    /// offset plus the position in it).
    pub offset: u32,
}

// ===========================================================================
// Refusals
// ===========================================================================

/// Why the metadata was not read. Every variant names its number; the
/// registry code is [`code`](Self::code).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClrMetadataError {
    /// The PE or CLR header could not be read.
    Header(PeProvenanceError),
    /// The CLR header's `MetaData` directory is not held by the file.
    MetadataNotInFile {
        /// Its RVA.
        rva: u32,
        /// Its size.
        size: u32,
    },
    /// The root does not start with `BSJB`.
    BadSignature {
        /// The first four bytes, little-endian.
        found: u32,
    },
    /// The root ends before a field it must hold.
    RootTruncated {
        /// Which field.
        field: &'static str,
        /// The metadata's size.
        metadata_size: usize,
    },
    /// The root allots its version string more than
    /// [`MAX_CLR_VERSION_LENGTH`] bytes.
    VersionTooLong {
        /// The allotted `Length`.
        length: u32,
    },
    /// The root declares more than [`MAX_CLR_STREAMS`] streams.
    TooManyStreams {
        /// The declared count.
        count: u16,
    },
    /// A stream header's name has no terminator within 32 bytes or the root.
    StreamNameUnterminated {
        /// The header's index.
        index: u16,
    },
    /// A stream lies outside the metadata.
    StreamOutsideMetadata {
        /// Its name.
        name: String,
        /// Its offset.
        offset: u32,
        /// Its size.
        size: u32,
        /// The metadata's size.
        metadata_size: usize,
    },
    /// Two streams carry one name.
    DuplicateStream {
        /// The name.
        name: String,
    },
    /// Neither `#~` nor `#-` is present.
    NoTableStream,
    /// Both `#~` and `#-` are present.
    BothTableStreams,
    /// A `#JTD` stream is present: the runtime then reads every index four
    /// bytes wide, which this reader does not.
    JtdStream,
    /// The table stream ends before its header and row counts do.
    TableStreamTruncated {
        /// The bytes the header needs.
        needed: usize,
        /// The stream's size.
        size: usize,
    },
    /// `Valid` names a table ECMA-335 does not define for a type-system
    /// image.
    UnknownTable {
        /// The table number.
        table: u8,
    },
    /// An edit-and-continue indirection table has rows.
    IndirectionTable {
        /// The table number.
        table: u8,
        /// Its rows.
        rows: u32,
    },
    /// A compressed (`#~`) table stream lists, in `Valid`, a table only an
    /// uncompressed (`#-`) stream may carry — an indirection table
    /// (`FieldPtr`, `MethodPtr`, `ParamPtr`, `EventPtr`, `PropertyPtr`) or
    /// `ENCMap` — with rows or without (ECMA-335 II.24.2.6).
    /// `System.Reflection.Metadata` refuses such an image ("Illegal tables in
    /// compressed metadata stream"; measured by the `clr_metadata` fuzz
    /// target's batch oracle, task FUZZ); it allows `ENCLog`, which the
    /// runtime writes into a snapshot of an edited module, and so does this
    /// reader.
    TableNotAllowedInCompressedStream {
        /// The table number.
        table: u8,
    },
    /// A table declares more than [`MAX_CLR_TABLE_ROWS`] rows.
    TableRowsCeiling {
        /// The table number.
        table: u8,
        /// The declared rows.
        rows: u32,
    },
    /// All tables together declare more than [`MAX_CLR_TOTAL_ROWS`] rows.
    TotalRowsCeiling {
        /// The declared rows.
        rows: u64,
    },
    /// A table's rows run past the table stream.
    TablesPastStream {
        /// The table number.
        table: u8,
        /// Where its rows would end, from the stream's start.
        end: u64,
        /// The stream's size.
        size: usize,
    },
    /// The `Module` table does not have exactly one row.
    ModuleRows {
        /// Its rows.
        rows: u32,
    },
    /// The `Assembly` table has more than one row.
    AssemblyRows {
        /// Its rows.
        rows: u32,
    },
    /// A `#Strings` offset past the heap.
    StringOffsetOutsideHeap {
        /// The offset.
        offset: u32,
        /// The heap's size.
        heap_size: usize,
    },
    /// A name longer than [`MAX_CLR_NAME_LENGTH`].
    NameTooLong {
        /// The offset.
        offset: u32,
    },
    /// A `#Blob` offset past the heap.
    BlobOffsetOutsideHeap {
        /// The offset.
        offset: u32,
        /// The heap's size.
        heap_size: usize,
    },
    /// A blob's length runs past the heap. (A length that is not one of
    /// the three encodings is the empty blob, as SRM reads it: task FUZZ.)
    BlobMalformed {
        /// The offset.
        offset: u32,
    },
    /// A `#GUID` index past the heap.
    GuidIndexOutsideHeap {
        /// The 1-based index.
        index: u32,
        /// The heap's size.
        heap_size: usize,
    },
    /// The heap bytes this read copies would pass
    /// [`MAX_CLR_HEAP_BYTES_COPIED`].
    HeapBytesCeiling {
        /// What the copy would bring the total to.
        needed: u64,
    },
    /// A coded index whose tag names no table.
    CodedIndexTagInvalid {
        /// The row's token.
        row: Token,
        /// The coded index's name.
        coded: &'static str,
        /// The tag.
        tag: u32,
    },
    /// A coded index whose row part does not fit a token's 24 bits — what
    /// `System.Reflection.Metadata` refuses as "Invalid coded index", and
    /// what masking to 24 bits would turn into a plausible row the file
    /// never named. (The row is **not** checked against the named table's
    /// row count: SRM does not, and the runtime reads such an image; a
    /// dangling row is answered as the token it is.)
    CodedIndexRowOutOfRange {
        /// The row's token.
        row: Token,
        /// The coded index's name.
        coded: &'static str,
        /// The row part, as decoded.
        value: u32,
    },
    /// A member list (`FieldList`, `MethodList`, `ParamList`) past the table
    /// it indexes (one past the last row is allowed: an empty list).
    ListOutOfRange {
        /// The owning row.
        row: Token,
        /// The column.
        list: &'static str,
        /// The value.
        value: u32,
        /// The indexed table's rows.
        target_rows: u32,
    },
    /// A member list below its predecessor's.
    ListNotAscending {
        /// The owning row.
        row: Token,
        /// The column.
        list: &'static str,
        /// The value.
        value: u32,
        /// The previous row's value.
        previous: u32,
    },
    /// Rows of a member table no owner's list reaches (the first owner's
    /// list starts after row 1).
    MembersOwnedByNobody {
        /// The member table.
        table: u8,
        /// How many rows.
        rows: u32,
    },
    /// A `NestedClass` row naming a `TypeDef` that is not there.
    NestedClassOutOfRange {
        /// The `NestedClass` row's token.
        row: Token,
        /// The value.
        value: u32,
    },
    /// Two `NestedClass` rows for one nested type. The whole read is
    /// refused, where the interop reader withholds one key of a duplicate
    /// and keeps the rest (`interop::InteropDeparture::DuplicateKey`, task
    /// R9 slice T2 fix round 1): a nested type's enclosing chain is part of
    /// every full name the image answers, and two chains leave no full name
    /// of it, or of any type nested in it, that is not a guess; an interop
    /// key costs its one lookup and nothing else.
    NestedClassDuplicate {
        /// The nested type.
        nested: Token,
    },
    /// A type with more than [`MAX_CLR_NESTING_DEPTH`] enclosing types, or
    /// a `NestedClass` cycle (which never ends, so it passes the ceiling).
    NestingTooDeep {
        /// The type whose chain was walked.
        nested: Token,
    },
    /// A `GenericParam` row whose owner is not a row.
    GenericParamOwnerOutOfRange {
        /// The `GenericParam` row's token.
        row: Token,
        /// The owner.
        owner: Token,
    },
    /// All tables together declare more rows than the caller's budget
    /// ([`interop::ClrReadLimits::with_total_rows`]), where that budget is
    /// not [`MAX_CLR_TOTAL_ROWS`] (task R9 slice T2).
    RowsBudget {
        /// The declared rows.
        rows: u64,
        /// The caller's budget.
        budget: u64,
    },
}

impl ClrMetadataError {
    /// The registry code: `PE0100` malformed, `PE0101` a ceiling, `PE0102` a
    /// limitation of this reader.
    pub fn code(&self) -> &'static str {
        use ClrMetadataError as E;
        match self {
            E::VersionTooLong { .. }
            | E::TooManyStreams { .. }
            | E::TableRowsCeiling { .. }
            | E::TotalRowsCeiling { .. }
            | E::NameTooLong { .. }
            | E::HeapBytesCeiling { .. }
            | E::RowsBudget { .. }
            | E::NestingTooDeep { .. } => diagnostics::CLR_METADATA_CEILING,
            E::JtdStream | E::UnknownTable { .. } | E::IndirectionTable { .. } => {
                diagnostics::CLR_METADATA_UNSUPPORTED
            }
            E::Header(_)
            | E::MetadataNotInFile { .. }
            | E::BadSignature { .. }
            | E::RootTruncated { .. }
            | E::StreamNameUnterminated { .. }
            | E::StreamOutsideMetadata { .. }
            | E::DuplicateStream { .. }
            | E::NoTableStream
            | E::BothTableStreams
            | E::TableStreamTruncated { .. }
            | E::TablesPastStream { .. }
            | E::ModuleRows { .. }
            | E::AssemblyRows { .. }
            | E::StringOffsetOutsideHeap { .. }
            | E::BlobOffsetOutsideHeap { .. }
            | E::BlobMalformed { .. }
            | E::GuidIndexOutsideHeap { .. }
            | E::CodedIndexTagInvalid { .. }
            | E::ListOutOfRange { .. }
            | E::ListNotAscending { .. }
            | E::MembersOwnedByNobody { .. }
            | E::NestedClassOutOfRange { .. }
            | E::NestedClassDuplicate { .. }
            | E::TableNotAllowedInCompressedStream { .. }
            | E::CodedIndexRowOutOfRange { .. }
            | E::GenericParamOwnerOutOfRange { .. } => diagnostics::CLR_METADATA_MALFORMED,
        }
    }

    /// This refusal as a [`Refusal`] on the COM descriptor.
    pub fn to_refusal(&self) -> Refusal {
        Refusal::new(
            diagnostics::Severity::Refused,
            "directory 14 (COM_DESCRIPTOR) metadata",
            self.to_string(),
            self.code(),
        )
    }
}

fn table_name(table: u8) -> &'static str {
    const NAMES: [&str; table::COUNT as usize] = [
        "Module",
        "TypeRef",
        "TypeDef",
        "FieldPtr",
        "Field",
        "MethodPtr",
        "MethodDef",
        "ParamPtr",
        "Param",
        "InterfaceImpl",
        "MemberRef",
        "Constant",
        "CustomAttribute",
        "FieldMarshal",
        "DeclSecurity",
        "ClassLayout",
        "FieldLayout",
        "StandAloneSig",
        "EventMap",
        "EventPtr",
        "Event",
        "PropertyMap",
        "PropertyPtr",
        "Property",
        "MethodSemantics",
        "MethodImpl",
        "ModuleRef",
        "TypeSpec",
        "ImplMap",
        "FieldRVA",
        "ENCLog",
        "ENCMap",
        "Assembly",
        "AssemblyProcessor",
        "AssemblyOS",
        "AssemblyRef",
        "AssemblyRefProcessor",
        "AssemblyRefOS",
        "File",
        "ExportedType",
        "ManifestResource",
        "NestedClass",
        "GenericParam",
        "MethodSpec",
        "GenericParamConstraint",
    ];
    NAMES.get(usize::from(table)).copied().unwrap_or("unknown")
}

impl fmt::Display for ClrMetadataError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use ClrMetadataError as E;
        match self {
            E::Header(error) => write!(f, "the CLR header could not be read: {error}"),
            E::MetadataNotInFile { rva, size } => write!(
                f,
                "the CLR header's metadata at RVA 0x{rva:X}+0x{size:X} is not held by the file"
            ),
            E::BadSignature { found } => write!(
                f,
                "the metadata root's signature is 0x{found:08X}, not BSJB (0x{METADATA_SIGNATURE:08X})"
            ),
            E::RootTruncated {
                field,
                metadata_size,
            } => write!(
                f,
                "the metadata root ({metadata_size} bytes) ends before its {field}"
            ),
            E::VersionTooLong { length } => write!(
                f,
                "the metadata root allots {length} bytes to its version string, above MAX_CLR_VERSION_LENGTH ({MAX_CLR_VERSION_LENGTH})"
            ),
            E::TooManyStreams { count } => write!(
                f,
                "the metadata root declares {count} streams, above MAX_CLR_STREAMS ({MAX_CLR_STREAMS})"
            ),
            E::StreamNameUnterminated { index } => write!(
                f,
                "stream header {index}'s name has no terminator within 32 bytes"
            ),
            E::StreamOutsideMetadata {
                name,
                offset,
                size,
                metadata_size,
            } => write!(
                f,
                "stream {name:?} at 0x{offset:X}+0x{size:X} lies outside the metadata's {metadata_size} bytes"
            ),
            E::DuplicateStream { name } => write!(
                f,
                "two streams are named {name:?}; which one the runtime reads is not this reader's to guess"
            ),
            E::NoTableStream => write!(f, "the metadata has no #~ or #- table stream"),
            E::BothTableStreams => write!(f, "the metadata has both a #~ and a #- table stream"),
            E::JtdStream => write!(
                f,
                "the metadata carries a #JTD stream, under which the runtime reads every index four bytes wide; this reader does not"
            ),
            E::TableStreamTruncated { needed, size } => write!(
                f,
                "the table stream's header and row counts need {needed} bytes and the stream has {size}"
            ),
            E::UnknownTable { table } => write!(
                f,
                "the table stream declares table 0x{table:02X}, which ECMA-335 does not define for a type-system image; its rows cannot be sized, so no later table can be found"
            ),
            E::IndirectionTable { table, rows } => write!(
                f,
                "the edit-and-continue indirection table {} (0x{table:02X}) has {rows} rows; this reader does not follow indirection tables",
                table_name(*table)
            ),
            E::TableNotAllowedInCompressedStream { table } => write!(
                f,
                "the compressed (#~) table stream lists {} (0x{table:02X}), which only an uncompressed (#-) stream may carry",
                table_name(*table)
            ),
            E::TableRowsCeiling { table, rows } => write!(
                f,
                "table {} (0x{table:02X}) declares {rows} rows, above MAX_CLR_TABLE_ROWS (0x{MAX_CLR_TABLE_ROWS:X}): no token can name them",
                table_name(*table)
            ),
            E::TotalRowsCeiling { rows } => write!(
                f,
                "the tables declare {rows} rows in all, above MAX_CLR_TOTAL_ROWS ({MAX_CLR_TOTAL_ROWS})"
            ),
            E::TablesPastStream { table, end, size } => write!(
                f,
                "table {} (0x{table:02X})'s rows end at 0x{end:X}, past the table stream's {size} bytes",
                table_name(*table)
            ),
            E::ModuleRows { rows } => write!(
                f,
                "the Module table has {rows} rows; a module has exactly one"
            ),
            E::AssemblyRows { rows } => write!(
                f,
                "the Assembly table has {rows} rows; a module has at most one"
            ),
            E::StringOffsetOutsideHeap { offset, heap_size } => write!(
                f,
                "#Strings offset 0x{offset:X} lies outside the {heap_size}-byte heap"
            ),
            E::NameTooLong { offset } => write!(
                f,
                "the #Strings name at 0x{offset:X} is longer than MAX_CLR_NAME_LENGTH ({MAX_CLR_NAME_LENGTH}) bytes"
            ),
            E::BlobOffsetOutsideHeap { offset, heap_size } => write!(
                f,
                "#Blob offset 0x{offset:X} lies outside the {heap_size}-byte heap"
            ),
            E::BlobMalformed { offset } => write!(
                f,
                "the #Blob entry at 0x{offset:X} has a length that runs past the heap"
            ),
            E::GuidIndexOutsideHeap { index, heap_size } => write!(
                f,
                "#GUID index {index} lies outside the {heap_size}-byte heap"
            ),
            E::HeapBytesCeiling { needed } => write!(
                f,
                "reading the names and blobs would copy {needed} heap bytes, above MAX_CLR_HEAP_BYTES_COPIED ({MAX_CLR_HEAP_BYTES_COPIED})"
            ),
            E::CodedIndexTagInvalid { row, coded, tag } => write!(
                f,
                "row {row}'s {coded} coded index has tag {tag}, which names no table"
            ),
            E::CodedIndexRowOutOfRange { row, coded, value } => write!(
                f,
                "row {row}'s {coded} coded index names row 0x{value:X}, which does not fit a token's 24 bits"
            ),
            E::ListOutOfRange {
                row,
                list,
                value,
                target_rows,
            } => write!(
                f,
                "row {row}'s {list} is {value}, past the {target_rows} rows it indexes"
            ),
            E::ListNotAscending {
                row,
                list,
                value,
                previous,
            } => write!(
                f,
                "row {row}'s {list} is {value}, below the previous row's {previous}; member lists ascend"
            ),
            E::MembersOwnedByNobody { table, rows } => write!(
                f,
                "{rows} rows of {} (0x{table:02X}) lie before the first owner's list and belong to no owner",
                table_name(*table)
            ),
            E::NestedClassOutOfRange { row, value } => write!(
                f,
                "NestedClass row {row} names TypeDef row {value}, which is not there"
            ),
            E::NestedClassDuplicate { nested } => {
                write!(f, "two NestedClass rows name {nested} as the nested type")
            }
            E::NestingTooDeep { nested } => write!(
                f,
                "{nested} has more than MAX_CLR_NESTING_DEPTH ({MAX_CLR_NESTING_DEPTH}) enclosing types, or its enclosing types form a cycle"
            ),
            E::GenericParamOwnerOutOfRange { row, owner } => {
                write!(f, "GenericParam row {row}'s owner {owner} is not a row")
            }
            E::RowsBudget { rows, budget } => write!(
                f,
                "the tables declare {rows} rows in all, above the caller's budget of {budget} rows"
            ),
        }
    }
}

impl std::error::Error for ClrMetadataError {}

impl From<PeProvenanceError> for ClrMetadataError {
    fn from(error: PeProvenanceError) -> Self {
        ClrMetadataError::Header(error)
    }
}

type Result<T> = std::result::Result<T, ClrMetadataError>;

// ===========================================================================
// The schema: every table's columns, ECMA-335 II.22
// ===========================================================================

/// A coded index (ECMA-335 II.24.2.6): a tag in the low bits selecting a
/// table, the row above it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Coded {
    TypeDefOrRef,
    HasConstant,
    HasCustomAttribute,
    HasFieldMarshal,
    HasDeclSecurity,
    MemberRefParent,
    HasSemantics,
    MethodDefOrRef,
    MemberForwarded,
    Implementation,
    CustomAttributeType,
    ResolutionScope,
    TypeOrMethodDef,
}

impl Coded {
    /// The tables the tags select, in tag order; `None` for a tag the
    /// standard leaves unused.
    fn tables(self) -> &'static [Option<u8>] {
        use table as t;
        match self {
            Coded::TypeDefOrRef => &[Some(t::TYPE_DEF), Some(t::TYPE_REF), Some(t::TYPE_SPEC)],
            Coded::HasConstant => &[Some(t::FIELD), Some(t::PARAM), Some(t::PROPERTY)],
            Coded::HasCustomAttribute => &[
                Some(t::METHOD_DEF),
                Some(t::FIELD),
                Some(t::TYPE_REF),
                Some(t::TYPE_DEF),
                Some(t::PARAM),
                Some(t::INTERFACE_IMPL),
                Some(t::MEMBER_REF),
                Some(t::MODULE),
                Some(t::DECL_SECURITY),
                Some(t::PROPERTY),
                Some(t::EVENT),
                Some(t::STAND_ALONE_SIG),
                Some(t::MODULE_REF),
                Some(t::TYPE_SPEC),
                Some(t::ASSEMBLY),
                Some(t::ASSEMBLY_REF),
                Some(t::FILE),
                Some(t::EXPORTED_TYPE),
                Some(t::MANIFEST_RESOURCE),
                Some(t::GENERIC_PARAM),
                Some(t::GENERIC_PARAM_CONSTRAINT),
                Some(t::METHOD_SPEC),
            ],
            Coded::HasFieldMarshal => &[Some(t::FIELD), Some(t::PARAM)],
            Coded::HasDeclSecurity => &[Some(t::TYPE_DEF), Some(t::METHOD_DEF), Some(t::ASSEMBLY)],
            Coded::MemberRefParent => &[
                Some(t::TYPE_DEF),
                Some(t::TYPE_REF),
                Some(t::MODULE_REF),
                Some(t::METHOD_DEF),
                Some(t::TYPE_SPEC),
            ],
            Coded::HasSemantics => &[Some(t::EVENT), Some(t::PROPERTY)],
            Coded::MethodDefOrRef => &[Some(t::METHOD_DEF), Some(t::MEMBER_REF)],
            Coded::MemberForwarded => &[Some(t::FIELD), Some(t::METHOD_DEF)],
            Coded::Implementation => {
                &[Some(t::FILE), Some(t::ASSEMBLY_REF), Some(t::EXPORTED_TYPE)]
            }
            Coded::CustomAttributeType => {
                &[None, None, Some(t::METHOD_DEF), Some(t::MEMBER_REF), None]
            }
            Coded::ResolutionScope => &[
                Some(t::MODULE),
                Some(t::MODULE_REF),
                Some(t::ASSEMBLY_REF),
                Some(t::TYPE_REF),
            ],
            Coded::TypeOrMethodDef => &[Some(t::TYPE_DEF), Some(t::METHOD_DEF)],
        }
    }

    /// The tag's width in bits: enough for every tag, used or not.
    fn tag_bits(self) -> u32 {
        let tags = self.tables().len() as u32;
        u32::BITS - (tags - 1).leading_zeros()
    }

    fn name(self) -> &'static str {
        match self {
            Coded::TypeDefOrRef => "TypeDefOrRef",
            Coded::HasConstant => "HasConstant",
            Coded::HasCustomAttribute => "HasCustomAttribute",
            Coded::HasFieldMarshal => "HasFieldMarshal",
            Coded::HasDeclSecurity => "HasDeclSecurity",
            Coded::MemberRefParent => "MemberRefParent",
            Coded::HasSemantics => "HasSemantics",
            Coded::MethodDefOrRef => "MethodDefOrRef",
            Coded::MemberForwarded => "MemberForwarded",
            Coded::Implementation => "Implementation",
            Coded::CustomAttributeType => "CustomAttributeType",
            Coded::ResolutionScope => "ResolutionScope",
            Coded::TypeOrMethodDef => "TypeOrMethodDef",
        }
    }
}

/// One column's kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Col {
    /// Two bytes (the `Constant` table's type byte and its pad count as one).
    U16,
    /// Four bytes.
    U32,
    /// A `#Strings` index.
    Str,
    /// A `#GUID` index.
    Guid,
    /// A `#Blob` index.
    Blob,
    /// A simple index into a table.
    Idx(u8),
    /// A coded index.
    Coded(Coded),
}

/// The columns of table `number`, or `None` for a number ECMA-335 does not
/// define for a type-system image.
fn schema(number: u8) -> Option<&'static [Col]> {
    use self::Coded as C;
    use Col::*;
    use table as t;
    Some(match number {
        t::MODULE => &[U16, Str, Guid, Guid, Guid],
        t::TYPE_REF => &[Coded(C::ResolutionScope), Str, Str],
        t::TYPE_DEF => &[
            U32,
            Str,
            Str,
            Coded(C::TypeDefOrRef),
            Idx(t::FIELD),
            Idx(t::METHOD_DEF),
        ],
        t::FIELD_PTR => &[Idx(t::FIELD)],
        t::FIELD => &[U16, Str, Blob],
        t::METHOD_PTR => &[Idx(t::METHOD_DEF)],
        t::METHOD_DEF => &[U32, U16, U16, Str, Blob, Idx(t::PARAM)],
        t::PARAM_PTR => &[Idx(t::PARAM)],
        t::PARAM => &[U16, U16, Str],
        t::INTERFACE_IMPL => &[Idx(t::TYPE_DEF), Coded(C::TypeDefOrRef)],
        t::MEMBER_REF => &[Coded(C::MemberRefParent), Str, Blob],
        t::CONSTANT => &[U16, Coded(C::HasConstant), Blob],
        t::CUSTOM_ATTRIBUTE => &[
            Coded(C::HasCustomAttribute),
            Coded(C::CustomAttributeType),
            Blob,
        ],
        t::FIELD_MARSHAL => &[Coded(C::HasFieldMarshal), Blob],
        t::DECL_SECURITY => &[U16, Coded(C::HasDeclSecurity), Blob],
        t::CLASS_LAYOUT => &[U16, U32, Idx(t::TYPE_DEF)],
        t::FIELD_LAYOUT => &[U32, Idx(t::FIELD)],
        t::STAND_ALONE_SIG => &[Blob],
        t::EVENT_MAP => &[Idx(t::TYPE_DEF), Idx(t::EVENT)],
        t::EVENT_PTR => &[Idx(t::EVENT)],
        t::EVENT => &[U16, Str, Coded(C::TypeDefOrRef)],
        t::PROPERTY_MAP => &[Idx(t::TYPE_DEF), Idx(t::PROPERTY)],
        t::PROPERTY_PTR => &[Idx(t::PROPERTY)],
        t::PROPERTY => &[U16, Str, Blob],
        t::METHOD_SEMANTICS => &[U16, Idx(t::METHOD_DEF), Coded(C::HasSemantics)],
        t::METHOD_IMPL => &[
            Idx(t::TYPE_DEF),
            Coded(C::MethodDefOrRef),
            Coded(C::MethodDefOrRef),
        ],
        t::MODULE_REF => &[Str],
        t::TYPE_SPEC => &[Blob],
        t::IMPL_MAP => &[U16, Coded(C::MemberForwarded), Str, Idx(t::MODULE_REF)],
        t::FIELD_RVA => &[U32, Idx(t::FIELD)],
        t::ENC_LOG => &[U32, U32],
        t::ENC_MAP => &[U32],
        t::ASSEMBLY => &[U32, U16, U16, U16, U16, U32, Blob, Str, Str],
        t::ASSEMBLY_PROCESSOR => &[U32],
        t::ASSEMBLY_OS => &[U32, U32, U32],
        t::ASSEMBLY_REF => &[U16, U16, U16, U16, U32, Blob, Str, Str, Blob],
        t::ASSEMBLY_REF_PROCESSOR => &[U32, Idx(t::ASSEMBLY_REF)],
        t::ASSEMBLY_REF_OS => &[U32, U32, U32, Idx(t::ASSEMBLY_REF)],
        t::FILE => &[U32, Str, Blob],
        t::EXPORTED_TYPE => &[U32, U32, Str, Str, Coded(C::Implementation)],
        t::MANIFEST_RESOURCE => &[U32, U32, Str, Coded(C::Implementation)],
        t::NESTED_CLASS => &[Idx(t::TYPE_DEF), Idx(t::TYPE_DEF)],
        t::GENERIC_PARAM => &[U16, U16, Coded(C::TypeOrMethodDef), Str],
        t::METHOD_SPEC => &[Coded(C::MethodDefOrRef), Blob],
        t::GENERIC_PARAM_CONSTRAINT => &[Idx(t::GENERIC_PARAM), Coded(C::TypeDefOrRef)],
        _ => return None,
    })
}

/// `HeapSizes` bit 0: `#Strings` indexes are four bytes.
const HEAP_STRINGS_WIDE: u8 = 0x01;
/// `HeapSizes` bit 1: `#GUID` indexes are four bytes.
const HEAP_GUID_WIDE: u8 = 0x02;
/// `HeapSizes` bit 2: `#Blob` indexes are four bytes.
const HEAP_BLOB_WIDE: u8 = 0x04;
/// `HeapSizes` bit 6: four bytes of extra data follow the row counts (the
/// runtime's `EXTRA_DATA`; `System.Reflection.Metadata` reads it too).
const HEAP_EXTRA_DATA: u8 = 0x40;

/// The column widths the row counts and heap sizes imply.
#[derive(Clone, Debug)]
struct Widths {
    rows: [u32; 64],
    heap_sizes: u8,
}

impl Widths {
    fn of(&self, col: Col) -> usize {
        let wide = |bit: u8| if self.heap_sizes & bit != 0 { 4 } else { 2 };
        match col {
            Col::U16 => 2,
            Col::U32 => 4,
            Col::Str => wide(HEAP_STRINGS_WIDE),
            Col::Guid => wide(HEAP_GUID_WIDE),
            Col::Blob => wide(HEAP_BLOB_WIDE),
            Col::Idx(t) => {
                if self.rows[usize::from(t)] < (1 << 16) {
                    2
                } else {
                    4
                }
            }
            Col::Coded(coded) => {
                let largest = coded
                    .tables()
                    .iter()
                    .flatten()
                    .map(|&t| self.rows[usize::from(t)])
                    .max()
                    .unwrap_or(0);
                if u64::from(largest) < (1u64 << (16 - coded.tag_bits())) {
                    2
                } else {
                    4
                }
            }
        }
    }
}

/// Where a table's rows are in the table stream, and its column offsets.
#[derive(Clone, Debug)]
struct Layout {
    start: usize,
    row_size: usize,
    /// `(offset in the row, width)` per column.
    columns: Vec<(usize, usize)>,
}

/// The table stream, sized.
struct Tables<'a> {
    stream: &'a [u8],
    widths: Widths,
    layouts: Vec<Option<Layout>>,
}

impl Tables<'_> {
    fn rows(&self, table: u8) -> u32 {
        self.widths.rows[usize::from(table)]
    }

    /// Column `col` of row `rid` (1-based) of `table`. Every range was
    /// checked against the stream when the layouts were built; the `get`s
    /// here are the second line, and a miss is the same refusal.
    fn cell(&self, table: u8, rid: u32, col: usize) -> Result<u32> {
        let past = || ClrMetadataError::TablesPastStream {
            table,
            end: u64::MAX,
            size: self.stream.len(),
        };
        let layout = self
            .layouts
            .get(usize::from(table))
            .and_then(Option::as_ref)
            .ok_or_else(past)?;
        let &(offset, width) = layout.columns.get(col).ok_or_else(past)?;
        let row = usize::try_from(rid.checked_sub(1).ok_or_else(past)?).map_err(|_| past())?;
        let at = row
            .checked_mul(layout.row_size)
            .and_then(|r| r.checked_add(layout.start))
            .and_then(|r| r.checked_add(offset))
            .ok_or_else(past)?;
        let bytes = self
            .stream
            .get(at..at.checked_add(width).ok_or_else(past)?)
            .ok_or_else(past)?;
        Ok(match bytes {
            [a, b] => u32::from(u16::from_le_bytes([*a, *b])),
            [a, b, c, d] => u32::from_le_bytes([*a, *b, *c, *d]),
            _ => return Err(past()),
        })
    }

    /// A coded-index cell decoded to a token (nil when the row part is 0).
    fn coded(&self, table: u8, rid: u32, col: usize, coded: Coded) -> Result<Token> {
        let raw = self.cell(table, rid, col)?;
        let bits = coded.tag_bits();
        let tag = raw & ((1 << bits) - 1);
        let row = raw >> bits;
        let Some(target) = coded.tables().get(tag as usize).copied().flatten() else {
            return Err(ClrMetadataError::CodedIndexTagInvalid {
                row: Token::new(table, rid),
                coded: coded.name(),
                tag,
            });
        };
        // A four-byte coded index carries up to 31 row bits; a token has
        // 24. Masked, the rest would name a row the file never did.
        if row > MAX_CLR_TABLE_ROWS {
            return Err(ClrMetadataError::CodedIndexRowOutOfRange {
                row: Token::new(table, rid),
                coded: coded.name(),
                value: row,
            });
        }
        Ok(Token::new(target, row))
    }
}

// ===========================================================================
// The heaps
// ===========================================================================

struct Heaps<'a> {
    strings: &'a [u8],
    blob: &'a [u8],
    guid: &'a [u8],
    copied: u64,
    not_utf8: u32,
}

thread_local! {
    /// Every heap byte [`Heaps::charge`] let a read copy on this thread,
    /// cumulative: [`heap_bytes_copied_on_this_thread`].
    static HEAP_BYTES_COPIED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// The heap bytes (names, blobs) the reads of this module have copied on
/// this thread since it started, whether the read then answered or refused.
/// A read's copies are bounded by `MAX_CLR_HEAP_BYTES_COPIED`; this says how
/// much a read that refused actually copied, which its error does not. **A
/// test hook** for the `clr_metadata` fuzz target's memory oracle (task FUZZ
/// fix round 1, review I2), `#[doc(hidden)]`, not in `rdex::facts`: a later
/// version may rename or remove it.
#[doc(hidden)]
pub fn heap_bytes_copied_on_this_thread() -> u64 {
    HEAP_BYTES_COPIED.with(std::cell::Cell::get)
}

impl Heaps<'_> {
    fn charge(&mut self, bytes: usize) -> Result<()> {
        let needed = self.copied.saturating_add(bytes as u64);
        if needed > MAX_CLR_HEAP_BYTES_COPIED {
            return Err(ClrMetadataError::HeapBytesCeiling { needed });
        }
        self.copied = needed;
        HEAP_BYTES_COPIED.with(|c| c.set(c.get().saturating_add(bytes as u64)));
        Ok(())
    }

    /// The name at `offset` of the **trimmed** `#Strings` heap
    /// ([`trim_string_heap`]): an offset one past its last byte is the
    /// empty name, and one further — inside the alignment padding the trim
    /// removed, or past the stream — is refused. That is where
    /// `System.Reflection.Metadata` draws the line (measured through the
    /// host oracle's helper, 2026-09-22: `GetString` at the trimmed size
    /// answers "", one past it throws "Read out of bounds").
    ///
    /// Offset 0 is read like any other (task FUZZ, the `clr_metadata`
    /// target's batch oracle): ECMA-335 II.24.2.3 has the heap begin with
    /// the empty string, and on a heap that does, the name at 0 is "" — but
    /// SRM does not assume it, it reads the bytes there (measured: a heap
    /// whose first byte is `Z` gives every nil name as `Z<Module>`, the
    /// bytes up to the first terminator). rdex answered "" for offset 0
    /// whatever the heap held, a name the file does not contain.
    fn string(&mut self, offset: u32) -> Result<String> {
        let heap_size = self.strings.len();
        let rest = usize::try_from(offset)
            .ok()
            .and_then(|at| self.strings.get(at..))
            .ok_or(ClrMetadataError::StringOffsetOutsideHeap { offset, heap_size })?;
        if rest.is_empty() {
            return Ok(String::new());
        }
        let window = &rest[..rest.len().min(MAX_CLR_NAME_LENGTH.saturating_add(1))];
        // No terminator before the heap ends: the name is the rest of the
        // heap, as SRM reads it (`GetUtf8NullTerminatedLength` stops at
        // the end; measured, fix round 1b) — within the name ceiling.
        let len = match memchr::memchr(0, window) {
            Some(len) => len,
            None if rest.len() > MAX_CLR_NAME_LENGTH => {
                return Err(ClrMetadataError::NameTooLong { offset });
            }
            None => rest.len(),
        };
        self.charge(len)?;
        let bytes = &window[..len];
        Ok(match std::str::from_utf8(bytes) {
            Ok(text) => text.to_string(),
            Err(_) => {
                self.not_utf8 = self.not_utf8.saturating_add(1);
                String::from_utf8_lossy(bytes).into_owned()
            }
        })
    }

    /// The blob at `offset`, read as `System.Reflection.Metadata` reads it
    /// (`BlobHeap.GetBytes`; measured by the `clr_metadata` fuzz target's
    /// batch oracle, task FUZZ): an offset past the heap is refused; at the
    /// heap's end, or where the bytes there are not a compressed length (a
    /// first byte `111xxxxx`, or a two- or four-byte length the heap's end
    /// cuts short), the blob is **empty**, as SRM answers it; a length that
    /// runs past the heap is refused. An empty or absent heap answers the
    /// empty blob at offset 0 by the same rule.
    fn blob(&mut self, offset: u32) -> Result<Vec<u8>> {
        let heap_size = self.blob.len();
        let rest = usize::try_from(offset)
            .ok()
            .and_then(|at| self.blob.get(at..))
            .ok_or(ClrMetadataError::BlobOffsetOutsideHeap { offset, heap_size })?;
        let Some((len, header)) = compressed_u32(rest) else {
            return Ok(Vec::new());
        };
        let malformed = ClrMetadataError::BlobMalformed { offset };
        let len = usize::try_from(len).map_err(|_| malformed.clone())?;
        let bytes = header
            .checked_add(len)
            .and_then(|end| rest.get(header..end))
            .ok_or(malformed)?;
        self.charge(len)?;
        Ok(bytes.to_vec())
    }

    fn guid(&mut self, index: u32) -> Result<Option<[u8; 16]>> {
        if index == 0 {
            return Ok(None);
        }
        let heap_size = self.guid.len();
        let outside = ClrMetadataError::GuidIndexOutsideHeap { index, heap_size };
        let start = usize::try_from(index - 1)
            .ok()
            .and_then(|i| i.checked_mul(16))
            .ok_or(outside.clone())?;
        let bytes = start
            .checked_add(16)
            .and_then(|end| self.guid.get(start..end))
            .ok_or(outside)?;
        let mut out = [0u8; 16];
        out.copy_from_slice(bytes);
        Ok(Some(out))
    }
}

/// The `#Strings` heap as `System.Reflection.Metadata` reads it
/// (`StringHeap.TrimEnd` in dotnet/runtime): the trailing zero bytes are
/// alignment padding, so the heap ends one byte after its last non-zero
/// byte — at that name's terminator. A heap whose last byte is not zero is
/// kept whole; an all-zero heap is its one empty name.
fn trim_string_heap(heap: &[u8]) -> &[u8] {
    match heap.iter().rposition(|&b| b != 0) {
        None => heap.get(..1).unwrap_or(heap),
        Some(last) => heap.get(..last.saturating_add(2)).unwrap_or(heap),
    }
}

/// An ECMA-335 II.23.2 compressed unsigned integer at the start of
/// `bytes`: the value and how many bytes it took.
fn compressed_u32(bytes: &[u8]) -> Option<(u32, usize)> {
    let first = *bytes.first()?;
    if first & 0x80 == 0 {
        Some((u32::from(first), 1))
    } else if first & 0xC0 == 0x80 {
        let second = *bytes.get(1)?;
        Some(((u32::from(first & 0x3F) << 8) | u32::from(second), 2))
    } else if first & 0xE0 == 0xC0 {
        let rest = bytes.get(1..4)?;
        Some((
            (u32::from(first & 0x1F) << 24)
                | (u32::from(rest[0]) << 16)
                | (u32::from(rest[1]) << 8)
                | u32::from(rest[2]),
            4,
        ))
    } else {
        None
    }
}

// ===========================================================================
// Reading
// ===========================================================================

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    bytes
        .get(at..at.checked_add(2)?)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    bytes
        .get(at..at.checked_add(4)?)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    let low = u32_at(bytes, at)?;
    let high = u32_at(bytes, at.checked_add(4)?)?;
    Some(u64::from(low) | (u64::from(high) << 32))
}

/// The managed image in `file`: `Ok(None)` for a native image (no COM
/// descriptor), the metadata read in full, or a named refusal. The IL
/// method headers are read from the file at their RVAs.
pub fn read_managed_image(file: &[u8]) -> Result<Option<ManagedImage>> {
    let Some(header) = read_clr_header_typed(file)? else {
        return Ok(None);
    };
    header.read_metadata(file).map(Some)
}

/// The `TypeSpec` rows of the managed image in `file` ([`ManagedTypeSpec`]):
/// `Ok(None)` for a native image, as [`read_managed_image`] answers. The
/// metadata is located and its header read and refused as
/// [`read_managed_image`] does it; only the `TypeSpec` table's rows are
/// walked (see [`read_clr_type_specs`]).
pub fn read_type_specs(file: &[u8]) -> Result<Option<Vec<ManagedTypeSpec>>> {
    let Some(header) = read_clr_header_typed(file)? else {
        return Ok(None);
    };
    let view = FileView::parse(file)?;
    read_clr_type_specs(header.metadata_root(&view)?).map(Some)
}

impl ClrHeader {
    /// The bytes this header's [`metadata`](Self::metadata) directory
    /// names, from `view`.
    fn metadata_root<'a>(&self, view: &FileView<'a>) -> Result<&'a [u8]> {
        let (rva, size) = self.metadata;
        usize::try_from(size)
            .ok()
            .and_then(|len| view.bytes_at_rva(rva, len))
            .ok_or(ClrMetadataError::MetadataNotInFile { rva, size })
    }

    /// The metadata this header's [`metadata`](Self::metadata) directory
    /// points at, read from `file` — the reader that follows the header
    /// (see [`crate::clr_metadata`]).
    pub fn read_metadata(&self, file: &[u8]) -> Result<ManagedImage> {
        let view = FileView::parse(file)?;
        let mut image = read_clr_metadata(self.metadata_root(&view)?)?;
        if self.has_native_entry_point() {
            image.native_entry_point = Some(self.entry_point_token_or_rva);
        } else if self.entry_point_token_or_rva != 0 {
            image.entry_point = Some(Token(self.entry_point_token_or_rva));
        }
        // Per method: an unreadable header costs that method its body,
        // never the image its names (see the module doc).
        let mut unreadable = 0u32;
        let mut first_unreadable = None;
        for ty in &mut image.types {
            for method in &mut ty.methods {
                let Some(rva) = method.rva else { continue };
                if method.impl_flags & METHOD_IMPL_CODE_TYPE_MASK != METHOD_IMPL_CODE_TYPE_IL {
                    continue;
                }
                let body = read_il_body(&view, rva);
                if let Err(error) = body {
                    unreadable = unreadable.saturating_add(1);
                    first_unreadable.get_or_insert_with(|| {
                        format!(
                            "{}::{} ({}) at RVA 0x{rva:X}: {error}",
                            ty.full_name, method.name, method.token
                        )
                    });
                }
                method.il_body = Some(body);
            }
        }
        if let Some(first) = first_unreadable {
            image.diagnostics.push(Refusal::degraded(
                "directory 14 (COM_DESCRIPTOR) metadata",
                format!(
                    "IL method headers unreadable: {unreadable} (the first: {first}); each such method keeps its name, token and RVA and has no body and no extent"
                ),
                diagnostics::CLR_IL_BODY_UNREADABLE,
            ));
        }
        Ok(image)
    }
}

/// `CorILMethod_TinyFormat`.
const IL_TINY: u8 = 0x2;
/// `CorILMethod_FatFormat`.
const IL_FAT: u8 = 0x3;
/// `CorILMethod_MoreSects`.
const IL_MORE_SECTS: u16 = 0x08;
/// `CorILMethod_InitLocals`.
const IL_INIT_LOCALS: u16 = 0x10;

/// The IL method header at `rva` (ECMA-335 II.25.4.2–3), its code held to
/// the file.
fn read_il_body(view: &FileView<'_>, rva: u32) -> std::result::Result<IlBody, IlBodyError> {
    let first = *view
        .bytes_at_rva(rva, 1)
        .and_then(<[u8]>::first)
        .ok_or(IlBodyError::HeaderNotInFile)?;
    // SRM's `GetSectionData` bounds a body by the section's `VirtualSize`
    // (the smaller of it and `SizeOfRawData`), and the runtime refuses a
    // body past it (measured, fix round 1b); a header outside every
    // section's virtual extent — in the headers, or in the raw bytes past
    // `VirtualSize` — is outside the body's section altogether.
    let virtual_end = view
        .section_virtual_end(rva)
        .ok_or(IlBodyError::HeaderNotInFile)?;
    let body = match first & 0x3 {
        IL_TINY => IlBody {
            header_size: 1,
            code_size: u32::from(first >> 2),
            max_stack: 8,
            local_var_sig: None,
            more_sections: false,
            init_locals: false,
        },
        IL_FAT => {
            let fat = view
                .bytes_at_rva(rva, 12)
                .ok_or(IlBodyError::FatHeaderNotInFile)?;
            let flags = u16::from_le_bytes([fat[0], fat[1]]);
            let header_size = u32::from(flags >> 12) * 4;
            if header_size != 12 {
                return Err(IlBodyError::FatHeaderNotTwelveBytes { size: header_size });
            }
            let local = u32::from_le_bytes([fat[8], fat[9], fat[10], fat[11]]);
            // `System.Reflection.Metadata`'s rule (`MethodBodyBlock.Create`):
            // 0 is no signature, a `StandAloneSig` token is its row — row 0
            // the nil handle, no signature either — and a token of any other
            // table is a bad body.
            let token = Token(local);
            let local_var_sig = if local == 0 {
                None
            } else if token.table() == table::STAND_ALONE_SIG {
                (!token.is_nil()).then_some(token)
            } else {
                return Err(IlBodyError::LocalSignatureNotStandAloneSig { token: local });
            };
            IlBody {
                header_size,
                code_size: u32::from_le_bytes([fat[4], fat[5], fat[6], fat[7]]),
                max_stack: u16::from_le_bytes([fat[2], fat[3]]),
                local_var_sig,
                more_sections: flags & IL_MORE_SECTS != 0,
                init_locals: flags & IL_INIT_LOCALS != 0,
            }
        }
        _ => return Err(IlBodyError::NeitherTinyNorFat { first }),
    };
    let not_in_file = IlBodyError::CodeNotInFile {
        header_size: body.header_size,
        code_size: body.code_size,
    };
    let total = usize::try_from(body.header_size)
        .ok()
        .zip(usize::try_from(body.code_size).ok())
        .and_then(|(h, c)| h.checked_add(c))
        .ok_or(not_in_file)?;
    view.bytes_at_rva(rva, total).ok_or(not_in_file)?;
    let end = u32::try_from(total)
        .ok()
        .and_then(|total| rva.checked_add(total))
        .ok_or(not_in_file)?;
    if end > virtual_end {
        return Err(IlBodyError::PastVirtualSize { end, virtual_end });
    }
    Ok(body)
}

/// The standard stream names.
const STREAM_TABLES: &str = "#~";
const STREAM_TABLES_UNCOMPRESSED: &str = "#-";
const STREAM_STRINGS: &str = "#Strings";
const STREAM_USER_STRINGS: &str = "#US";
const STREAM_GUID: &str = "#GUID";
const STREAM_BLOB: &str = "#Blob";
const STREAM_JTD: &str = "#JTD";

/// The metadata at `root` — the bytes from `BSJB` for the directory's
/// size — read without the file around it: the IL method headers are not
/// read ([`ManagedMethod::il_body`] is `None` throughout) and there is no
/// entry point. [`read_managed_image`] is the whole read.
pub fn read_clr_metadata(root: &[u8]) -> Result<ManagedImage> {
    let (reader, header) = open_root(root, MAX_CLR_TOTAL_ROWS)?;
    reader.read(header)
}

/// The `TypeSpec` rows of the metadata at `root` (see
/// [`read_clr_metadata`]), in table order. The root, its streams and the
/// table stream are read and refused exactly as [`read_clr_metadata`]
/// reads and refuses them — one function does it for both — and then only
/// the `TypeSpec` table's rows are walked, each blob charged to the same
/// `MAX_CLR_HEAP_BYTES_COPIED` budget.
pub fn read_clr_type_specs(root: &[u8]) -> Result<Vec<ManagedTypeSpec>> {
    let (mut reader, _) = open_root(root, MAX_CLR_TOTAL_ROWS)?;
    let rows = reader.tables.rows(table::TYPE_SPEC);
    let mut specs = Vec::with_capacity(rows as usize);
    for rid in 1..=rows {
        specs.push(ManagedTypeSpec {
            token: Token::new(table::TYPE_SPEC, rid),
            signature: reader.blob(table::TYPE_SPEC, rid, 0)?,
        });
    }
    Ok(specs)
}

/// The root, its streams and the sized table stream: everything a read of
/// rows needs, every header-level refusal made. The one place the row
/// counts are held to `MAX_CLR_TABLE_ROWS` and to a total: `budget`, which
/// is `MAX_CLR_TOTAL_ROWS` for every reader but the interop reader, whose
/// caller may pass its own ([`interop::ClrReadLimits`]; the R9 prototype
/// reader, slice T4, is to pass its `MAX_PROTOTYPE_DB_ROWS` there).
fn open_root(root: &[u8], budget: u64) -> Result<(Reader<'_>, ReadHeader)> {
    let metadata_size = root.len();
    let truncated = |field| ClrMetadataError::RootTruncated {
        field,
        metadata_size,
    };
    let signature = u32_at(root, 0).ok_or(truncated("signature"))?;
    if signature != METADATA_SIGNATURE {
        return Err(ClrMetadataError::BadSignature { found: signature });
    }
    let root_version = (
        u16_at(root, 4).ok_or(truncated("major version"))?,
        u16_at(root, 6).ok_or(truncated("minor version"))?,
    );
    let version_length = u32_at(root, 12).ok_or(truncated("version length"))?;
    if version_length > MAX_CLR_VERSION_LENGTH {
        return Err(ClrMetadataError::VersionTooLong {
            length: version_length,
        });
    }
    let version_end = 16 + version_length as usize;
    let version_bytes = root
        .get(16..version_end)
        .ok_or(truncated("version string"))?;
    let version_text = version_bytes
        .split(|&b| b == 0)
        .next()
        .unwrap_or(version_bytes);
    let version = String::from_utf8_lossy(version_text).into_owned();
    let stream_count = u16_at(root, version_end + 2).ok_or(truncated("stream count"))?;
    if stream_count > MAX_CLR_STREAMS {
        return Err(ClrMetadataError::TooManyStreams {
            count: stream_count,
        });
    }
    let mut at = version_end + 4;
    let mut streams: Vec<ClrStream> = Vec::with_capacity(usize::from(stream_count));
    for index in 0..stream_count {
        let offset = u32_at(root, at).ok_or(truncated("stream headers"))?;
        let size = u32_at(root, at + 4).ok_or(truncated("stream headers"))?;
        let name_start = at + 8;
        let window = root
            .get(name_start..root.len().min(name_start + 32))
            .ok_or(truncated("stream headers"))?;
        let len =
            memchr::memchr(0, window).ok_or(ClrMetadataError::StreamNameUnterminated { index })?;
        let name = String::from_utf8_lossy(&window[..len]).into_owned();
        // The name and its terminator, padded to four bytes.
        at = name_start + (len + 1).div_ceil(4) * 4;
        let end = u64::from(offset) + u64::from(size);
        if end > metadata_size as u64 {
            return Err(ClrMetadataError::StreamOutsideMetadata {
                name,
                offset,
                size,
                metadata_size,
            });
        }
        if streams.iter().any(|s| s.name == name) {
            return Err(ClrMetadataError::DuplicateStream { name });
        }
        streams.push(ClrStream { name, offset, size });
    }
    let bytes_of = |name: &str| -> &[u8] {
        streams
            .iter()
            .find(|s| s.name == name)
            .and_then(|s| root.get(s.offset as usize..(s.offset as usize + s.size as usize)))
            .unwrap_or(&[])
    };
    let size_of = |name: &str| {
        streams
            .iter()
            .find(|s| s.name == name)
            .map_or(0, |s| s.size)
    };
    if streams.iter().any(|s| s.name == STREAM_JTD) {
        return Err(ClrMetadataError::JtdStream);
    }
    let has = |name: &str| streams.iter().any(|s| s.name == name);
    let uncompressed_tables = match (has(STREAM_TABLES), has(STREAM_TABLES_UNCOMPRESSED)) {
        (true, true) => return Err(ClrMetadataError::BothTableStreams),
        (false, false) => return Err(ClrMetadataError::NoTableStream),
        (compressed, _) => !compressed,
    };
    let stream = bytes_of(if uncompressed_tables {
        STREAM_TABLES_UNCOMPRESSED
    } else {
        STREAM_TABLES
    });
    let heap_bytes = HeapBytes {
        strings: size_of(STREAM_STRINGS),
        user_strings: size_of(STREAM_USER_STRINGS),
        guid: size_of(STREAM_GUID),
        blob: size_of(STREAM_BLOB),
    };
    let heaps = Heaps {
        strings: trim_string_heap(bytes_of(STREAM_STRINGS)),
        blob: bytes_of(STREAM_BLOB),
        guid: bytes_of(STREAM_GUID),
        copied: 0,
        not_utf8: 0,
    };

    // --- The table stream's header (II.24.2.6).
    let size = stream.len();
    let short = |needed| ClrMetadataError::TableStreamTruncated { needed, size };
    let tables_version = (
        *stream.get(4).ok_or(short(24))?,
        *stream.get(5).ok_or(short(24))?,
    );
    let heap_sizes = *stream.get(6).ok_or(short(24))?;
    let valid = u64_at(stream, 8).ok_or(short(24))?;
    let sorted = u64_at(stream, 16).ok_or(short(24))?;
    let mut rows = [0u32; 64];
    let mut at = 24usize;
    let mut total: u64 = 0;
    for number in 0..64u8 {
        if valid & (1u64 << number) == 0 {
            continue;
        }
        if schema(number).is_none() {
            return Err(ClrMetadataError::UnknownTable { table: number });
        }
        let count = u32_at(stream, at).ok_or(short(at + 4))?;
        at += 4;
        if count > MAX_CLR_TABLE_ROWS {
            return Err(ClrMetadataError::TableRowsCeiling {
                table: number,
                rows: count,
            });
        }
        total += u64::from(count);
        rows[usize::from(number)] = count;
    }
    if total > budget {
        return Err(if budget == MAX_CLR_TOTAL_ROWS {
            ClrMetadataError::TotalRowsCeiling { rows: total }
        } else {
            ClrMetadataError::RowsBudget {
                rows: total,
                budget,
            }
        });
    }
    if heap_sizes & HEAP_EXTRA_DATA != 0 {
        at += 4;
        if at > size {
            return Err(short(at));
        }
    }
    if !uncompressed_tables
        && let Some(number) = [
            table::FIELD_PTR,
            table::METHOD_PTR,
            table::PARAM_PTR,
            table::EVENT_PTR,
            table::PROPERTY_PTR,
            table::ENC_MAP,
        ]
        .into_iter()
        .find(|&number| valid & (1u64 << number) != 0)
    {
        return Err(ClrMetadataError::TableNotAllowedInCompressedStream { table: number });
    }
    for number in [
        table::FIELD_PTR,
        table::METHOD_PTR,
        table::PARAM_PTR,
        table::EVENT_PTR,
        table::PROPERTY_PTR,
    ] {
        let count = rows[usize::from(number)];
        if count != 0 {
            return Err(ClrMetadataError::IndirectionTable {
                table: number,
                rows: count,
            });
        }
    }
    let widths = Widths { rows, heap_sizes };
    let mut layouts: Vec<Option<Layout>> = vec![None; 64];
    let mut start = at;
    for number in 0..table::COUNT {
        let Some(columns) = schema(number) else {
            continue;
        };
        let mut offset = 0usize;
        let columns: Vec<(usize, usize)> = columns
            .iter()
            .map(|&col| {
                let width = widths.of(col);
                let here = offset;
                offset += width;
                (here, width)
            })
            .collect();
        let row_size = offset;
        let end = start as u64 + u64::from(rows[usize::from(number)]) * row_size as u64;
        if end > size as u64 {
            return Err(ClrMetadataError::TablesPastStream {
                table: number,
                end,
                size,
            });
        }
        layouts[usize::from(number)] = Some(Layout {
            start,
            row_size,
            columns,
        });
        // `end` is at most the stream's size, a `usize`.
        start = end as usize;
    }
    let stream_offset = streams
        .iter()
        .find(|s| s.name == STREAM_TABLES || s.name == STREAM_TABLES_UNCOMPRESSED)
        .map_or(0, |s| s.offset);
    let table_places = (0..table::COUNT)
        .map(|number| {
            let layout = layouts[usize::from(number)].as_ref();
            ClrTable {
                rows: rows[usize::from(number)],
                // A row is at most nine four-byte columns; the stream's
                // offset plus a position in it is inside the metadata,
                // whose size is a `u32`.
                row_size: layout.map_or(0, |l| l.row_size as u32),
                offset: layout.map_or(0, |l| stream_offset.saturating_add(l.start as u32)),
            }
        })
        .collect();
    let tables = Tables {
        stream,
        widths,
        layouts,
    };
    Ok((
        Reader { tables, heaps },
        ReadHeader {
            table_places,
            version,
            root_version,
            streams,
            uncompressed_tables,
            tables_version,
            heap_sizes,
            valid,
            sorted,
            heap_bytes,
        },
    ))
}

struct ReadHeader {
    table_places: Vec<ClrTable>,
    version: String,
    root_version: (u16, u16),
    streams: Vec<ClrStream>,
    uncompressed_tables: bool,
    tables_version: (u8, u8),
    heap_sizes: u8,
    valid: u64,
    sorted: u64,
    heap_bytes: HeapBytes,
}

/// The generic parameters of each method that has any, by `MethodDef` row.
type MethodGenerics = std::collections::BTreeMap<u32, Vec<ManagedGenericParam>>;

struct Reader<'a> {
    tables: Tables<'a>,
    heaps: Heaps<'a>,
}

impl Reader<'_> {
    fn string(&mut self, table: u8, rid: u32, col: usize) -> Result<String> {
        let offset = self.tables.cell(table, rid, col)?;
        self.heaps.string(offset)
    }

    fn blob(&mut self, table: u8, rid: u32, col: usize) -> Result<Vec<u8>> {
        let offset = self.tables.cell(table, rid, col)?;
        self.heaps.blob(offset)
    }

    /// The `[first, next)` row ranges an owner table's list column cuts
    /// its member table into — ascending, inside the member table, and
    /// covering it from row 1, or refused.
    fn lists(
        &self,
        owner: u8,
        col: usize,
        member: u8,
        list: &'static str,
    ) -> Result<Vec<std::ops::Range<u32>>> {
        let owners = self.tables.rows(owner);
        let members = self.tables.rows(member);
        let mut starts = Vec::with_capacity(owners as usize);
        let mut previous = 1u32;
        for rid in 1..=owners {
            // One past the last row is an empty list.
            let value = self.tables.cell(owner, rid, col)?;
            if value > members.saturating_add(1) {
                return Err(ClrMetadataError::ListOutOfRange {
                    row: Token::new(owner, rid),
                    list,
                    value,
                    target_rows: members,
                });
            }
            if value < previous {
                return Err(ClrMetadataError::ListNotAscending {
                    row: Token::new(owner, rid),
                    list,
                    value,
                    previous,
                });
            }
            previous = value;
            starts.push(value);
        }
        if let Some(&first) = starts.first()
            && first > 1
        {
            return Err(ClrMetadataError::MembersOwnedByNobody {
                table: member,
                rows: first - 1,
            });
        }
        if owners == 0 && members > 0 {
            return Err(ClrMetadataError::MembersOwnedByNobody {
                table: member,
                rows: members,
            });
        }
        Ok(starts
            .iter()
            .enumerate()
            .map(|(i, &begin)| {
                let end = starts.get(i + 1).copied().unwrap_or(members + 1);
                begin..end
            })
            .collect())
    }

    fn generic_params(&mut self) -> Result<(Vec<Vec<ManagedGenericParam>>, MethodGenerics)> {
        let t = table::GENERIC_PARAM;
        let type_rows = self.tables.rows(table::TYPE_DEF);
        let method_rows = self.tables.rows(table::METHOD_DEF);
        let mut of_types: Vec<Vec<ManagedGenericParam>> = vec![Vec::new(); type_rows as usize];
        let mut of_methods = MethodGenerics::new();
        for rid in 1..=self.tables.rows(t) {
            let number = self.tables.cell(t, rid, 0)? as u16;
            let flags = self.tables.cell(t, rid, 1)? as u16;
            let owner = self.tables.coded(t, rid, 2, Coded::TypeOrMethodDef)?;
            let name = self.string(t, rid, 3)?;
            let param = ManagedGenericParam {
                token: Token::new(t, rid),
                number,
                flags,
                name,
            };
            let out_of_range = ClrMetadataError::GenericParamOwnerOutOfRange {
                row: Token::new(t, rid),
                owner,
            };
            match owner.table() {
                table::TYPE_DEF if (1..=type_rows).contains(&owner.rid()) => {
                    of_types[(owner.rid() - 1) as usize].push(param);
                }
                table::METHOD_DEF if (1..=method_rows).contains(&owner.rid()) => {
                    of_methods.entry(owner.rid()).or_default().push(param);
                }
                _ => return Err(out_of_range),
            }
        }
        for list in of_types.iter_mut().chain(of_methods.values_mut()) {
            list.sort_by_key(|p| (p.number, p.token));
        }
        Ok((of_types, of_methods))
    }

    fn read(mut self, header: ReadHeader) -> Result<ManagedImage> {
        use table as t;
        // --- Module: exactly one row.
        let module_rows = self.tables.rows(t::MODULE);
        if module_rows != 1 {
            return Err(ClrMetadataError::ModuleRows { rows: module_rows });
        }
        let module = ManagedModule {
            generation: self.tables.cell(t::MODULE, 1, 0)? as u16,
            name: self.string(t::MODULE, 1, 1)?,
            mvid: {
                let index = self.tables.cell(t::MODULE, 1, 2)?;
                self.heaps.guid(index)?
            },
        };

        // --- TypeRef.
        let mut type_refs = Vec::with_capacity(self.tables.rows(t::TYPE_REF) as usize);
        for rid in 1..=self.tables.rows(t::TYPE_REF) {
            let scope = self
                .tables
                .coded(t::TYPE_REF, rid, 0, Coded::ResolutionScope)?;
            type_refs.push(ManagedTypeRef {
                token: Token::new(t::TYPE_REF, rid),
                resolution_scope: (!scope.is_nil()).then_some(scope),
                name: self.string(t::TYPE_REF, rid, 1)?,
                namespace: self.string(t::TYPE_REF, rid, 2)?,
            });
        }

        // --- Generic parameters, then the owner lists.
        let (mut type_generics, mut method_generics) = self.generic_params()?;
        let field_lists = self.lists(t::TYPE_DEF, 4, t::FIELD, "FieldList")?;
        let method_lists = self.lists(t::TYPE_DEF, 5, t::METHOD_DEF, "MethodList")?;
        let param_lists = self.lists(t::METHOD_DEF, 5, t::PARAM, "ParamList")?;

        // --- Param rows, grouped per method by the lists.
        let mut params_of: Vec<Vec<ManagedParam>> = Vec::with_capacity(param_lists.len());
        for range in &param_lists {
            let mut params = Vec::with_capacity(range.len());
            for rid in range.clone() {
                params.push(ManagedParam {
                    token: Token::new(t::PARAM, rid),
                    flags: self.tables.cell(t::PARAM, rid, 0)? as u16,
                    sequence: self.tables.cell(t::PARAM, rid, 1)? as u16,
                    name: self.string(t::PARAM, rid, 2)?,
                });
            }
            params_of.push(params);
        }

        // --- NestedClass: nested -> enclosing.
        let type_rows = self.tables.rows(t::TYPE_DEF);
        let mut enclosing: Vec<Option<u32>> = vec![None; type_rows as usize];
        for rid in 1..=self.tables.rows(t::NESTED_CLASS) {
            let row = Token::new(t::NESTED_CLASS, rid);
            let nested = self.tables.cell(t::NESTED_CLASS, rid, 0)?;
            let outer = self.tables.cell(t::NESTED_CLASS, rid, 1)?;
            for value in [nested, outer] {
                if !(1..=type_rows).contains(&value) {
                    return Err(ClrMetadataError::NestedClassOutOfRange { row, value });
                }
            }
            let slot = &mut enclosing[(nested - 1) as usize];
            if slot.is_some() {
                return Err(ClrMetadataError::NestedClassDuplicate {
                    nested: Token::new(t::TYPE_DEF, nested),
                });
            }
            *slot = Some(outer);
        }

        // --- TypeDef, with its fields and methods.
        let mut types = Vec::with_capacity(type_rows as usize);
        for rid in 1..=type_rows {
            let token = Token::new(t::TYPE_DEF, rid);
            let index = (rid - 1) as usize;
            let flags = self.tables.cell(t::TYPE_DEF, rid, 0)?;
            let name = self.string(t::TYPE_DEF, rid, 1)?;
            let namespace = self.string(t::TYPE_DEF, rid, 2)?;
            let extends = self
                .tables
                .coded(t::TYPE_DEF, rid, 3, Coded::TypeDefOrRef)?;
            let mut fields = Vec::with_capacity(field_lists[index].len());
            for frid in field_lists[index].clone() {
                fields.push(ManagedField {
                    token: Token::new(t::FIELD, frid),
                    flags: self.tables.cell(t::FIELD, frid, 0)? as u16,
                    name: self.string(t::FIELD, frid, 1)?,
                    signature: self.blob(t::FIELD, frid, 2)?,
                });
            }
            let mut methods = Vec::with_capacity(method_lists[index].len());
            for mrid in method_lists[index].clone() {
                let rva = self.tables.cell(t::METHOD_DEF, mrid, 0)?;
                methods.push(ManagedMethod {
                    token: Token::new(t::METHOD_DEF, mrid),
                    rva: (rva != 0).then_some(rva),
                    impl_flags: self.tables.cell(t::METHOD_DEF, mrid, 1)? as u16,
                    flags: self.tables.cell(t::METHOD_DEF, mrid, 2)? as u16,
                    name: self.string(t::METHOD_DEF, mrid, 3)?,
                    signature: self.blob(t::METHOD_DEF, mrid, 4)?,
                    il_body: None,
                    params: std::mem::take(&mut params_of[(mrid - 1) as usize]),
                    generic_params: method_generics.remove(&mrid).unwrap_or_default(),
                });
            }
            types.push(ManagedType {
                token,
                flags,
                namespace,
                name,
                full_name: String::new(),
                extends: (!extends.is_nil()).then_some(extends),
                enclosing: enclosing[index].map(|outer| Token::new(t::TYPE_DEF, outer)),
                generic_params: std::mem::take(&mut type_generics[index]),
                fields,
                methods,
            });
        }
        // Full names: a loop up the enclosing chain, bounded — never a
        // recursion over the file's graph.
        let mut full_names = Vec::with_capacity(types.len());
        for (index, ty) in types.iter().enumerate() {
            // The type, then its enclosing types outwards: at most
            // MAX_CLR_NESTING_DEPTH of those, so at most one more part.
            let mut parts: Vec<&ManagedType> = vec![ty];
            let mut enclosing_types = 0usize;
            let mut at = enclosing[index];
            while let Some(outer) = at {
                if enclosing_types == MAX_CLR_NESTING_DEPTH {
                    return Err(ClrMetadataError::NestingTooDeep { nested: ty.token });
                }
                enclosing_types += 1;
                let outer_index = (outer - 1) as usize;
                parts.push(&types[outer_index]);
                at = enclosing[outer_index];
            }
            // Charged before it is built: a chain of long names is up to
            // MAX_CLR_NESTING_DEPTH times MAX_CLR_NAME_LENGTH bytes per
            // type, and the budget is what bounds that over every type.
            let outermost = parts[parts.len() - 1];
            let full_name_len =
                parts.iter().map(|p| p.name.len() + 1).sum::<usize>() + outermost.namespace.len();
            self.heaps.charge(full_name_len)?;
            let mut name = String::with_capacity(full_name_len);
            if !outermost.namespace.is_empty() {
                name.push_str(&outermost.namespace);
                name.push('.');
            }
            name.push_str(&outermost.name);
            for inner in parts.iter().rev().skip(1) {
                name.push('+');
                name.push_str(&inner.name);
            }
            full_names.push(name);
        }
        for (ty, name) in types.iter_mut().zip(full_names) {
            ty.full_name = name;
        }

        // --- MemberRef.
        let mut member_refs = Vec::with_capacity(self.tables.rows(t::MEMBER_REF) as usize);
        for rid in 1..=self.tables.rows(t::MEMBER_REF) {
            member_refs.push(ManagedMemberRef {
                token: Token::new(t::MEMBER_REF, rid),
                parent: self
                    .tables
                    .coded(t::MEMBER_REF, rid, 0, Coded::MemberRefParent)?,
                name: self.string(t::MEMBER_REF, rid, 1)?,
                signature: self.blob(t::MEMBER_REF, rid, 2)?,
            });
        }

        // --- CustomAttribute.
        let mut custom_attributes =
            Vec::with_capacity(self.tables.rows(t::CUSTOM_ATTRIBUTE) as usize);
        for rid in 1..=self.tables.rows(t::CUSTOM_ATTRIBUTE) {
            custom_attributes.push(ManagedCustomAttribute {
                token: Token::new(t::CUSTOM_ATTRIBUTE, rid),
                parent: self.tables.coded(
                    t::CUSTOM_ATTRIBUTE,
                    rid,
                    0,
                    Coded::HasCustomAttribute,
                )?,
                constructor: self.tables.coded(
                    t::CUSTOM_ATTRIBUTE,
                    rid,
                    1,
                    Coded::CustomAttributeType,
                )?,
                value: self.blob(t::CUSTOM_ATTRIBUTE, rid, 2)?,
            });
        }

        // --- Assembly (at most one) and AssemblyRef.
        let version_at = |tables: &Tables<'_>, table: u8, rid: u32, first: usize| {
            Ok::<_, ClrMetadataError>(AssemblyVersion {
                major: tables.cell(table, rid, first)? as u16,
                minor: tables.cell(table, rid, first + 1)? as u16,
                build: tables.cell(table, rid, first + 2)? as u16,
                revision: tables.cell(table, rid, first + 3)? as u16,
            })
        };
        let assembly = match self.tables.rows(t::ASSEMBLY) {
            0 => None,
            1 => Some(ManagedAssembly {
                hash_algorithm: self.tables.cell(t::ASSEMBLY, 1, 0)?,
                version: version_at(&self.tables, t::ASSEMBLY, 1, 1)?,
                flags: self.tables.cell(t::ASSEMBLY, 1, 5)?,
                public_key: self.blob(t::ASSEMBLY, 1, 6)?,
                name: self.string(t::ASSEMBLY, 1, 7)?,
                culture: self.string(t::ASSEMBLY, 1, 8)?,
            }),
            rows => return Err(ClrMetadataError::AssemblyRows { rows }),
        };
        let mut assembly_refs = Vec::with_capacity(self.tables.rows(t::ASSEMBLY_REF) as usize);
        for rid in 1..=self.tables.rows(t::ASSEMBLY_REF) {
            assembly_refs.push(ManagedAssemblyRef {
                token: Token::new(t::ASSEMBLY_REF, rid),
                version: version_at(&self.tables, t::ASSEMBLY_REF, rid, 0)?,
                flags: self.tables.cell(t::ASSEMBLY_REF, rid, 4)?,
                public_key_or_token: self.blob(t::ASSEMBLY_REF, rid, 5)?,
                name: self.string(t::ASSEMBLY_REF, rid, 6)?,
                culture: self.string(t::ASSEMBLY_REF, rid, 7)?,
                hash_value: self.blob(t::ASSEMBLY_REF, rid, 8)?,
            });
        }

        let mut diagnostics = Diagnostics::new();
        if self.heaps.not_utf8 > 0 {
            diagnostics.push(Refusal::note(
                "directory 14 (COM_DESCRIPTOR) metadata",
                format!(
                    "#Strings names not UTF-8: {}; each was read with every invalid sequence replaced by U+FFFD, as System.Reflection.Metadata reads it",
                    self.heaps.not_utf8
                ),
                diagnostics::CLR_NAME_NOT_UTF8,
            ));
        }
        Ok(ManagedImage {
            version: header.version,
            root_version: header.root_version,
            streams: header.streams,
            uncompressed_tables: header.uncompressed_tables,
            tables_version: header.tables_version,
            heap_sizes: header.heap_sizes,
            valid: header.valid,
            sorted: header.sorted,
            tables: header.table_places,
            heap_bytes: header.heap_bytes,
            module,
            types,
            type_refs,
            member_refs,
            custom_attributes,
            assembly,
            assembly_refs,
            entry_point: None,
            native_entry_point: None,
            diagnostics,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The tag widths ECMA-335 II.24.2.6 lists.
    #[test]
    fn every_coded_index_has_the_tag_width_the_standard_lists() {
        for (coded, bits) in [
            (Coded::TypeDefOrRef, 2),
            (Coded::HasConstant, 2),
            (Coded::HasCustomAttribute, 5),
            (Coded::HasFieldMarshal, 1),
            (Coded::HasDeclSecurity, 2),
            (Coded::MemberRefParent, 3),
            (Coded::HasSemantics, 1),
            (Coded::MethodDefOrRef, 1),
            (Coded::MemberForwarded, 1),
            (Coded::Implementation, 2),
            (Coded::CustomAttributeType, 3),
            (Coded::ResolutionScope, 2),
            (Coded::TypeOrMethodDef, 1),
        ] {
            assert_eq!(coded.tag_bits(), bits, "{coded:?}");
        }
    }

    /// A coded index turns four bytes wide when the largest table it can
    /// name reaches 2^(16 − tag bits) rows, and not a row before.
    #[test]
    fn a_coded_index_widens_at_its_own_boundary() {
        let mut widths = Widths {
            rows: [0; 64],
            heap_sizes: 0,
        };
        // HasCustomAttribute: 5 bits, so 2^11 = 2048 rows.
        widths.rows[usize::from(table::METHOD_DEF)] = 2047;
        assert_eq!(widths.of(Col::Coded(Coded::HasCustomAttribute)), 2);
        widths.rows[usize::from(table::METHOD_DEF)] = 2048;
        assert_eq!(widths.of(Col::Coded(Coded::HasCustomAttribute)), 4);
        // TypeOrMethodDef: 1 bit, 2^15.
        assert_eq!(widths.of(Col::Coded(Coded::TypeOrMethodDef)), 2);
        widths.rows[usize::from(table::METHOD_DEF)] = 1 << 15;
        assert_eq!(widths.of(Col::Coded(Coded::TypeOrMethodDef)), 4);
        // A simple index: 2^16.
        assert_eq!(widths.of(Col::Idx(table::METHOD_DEF)), 2);
        widths.rows[usize::from(table::METHOD_DEF)] = 1 << 16;
        assert_eq!(widths.of(Col::Idx(table::METHOD_DEF)), 4);
        // Heap indexes follow HeapSizes alone.
        assert_eq!(widths.of(Col::Str), 2);
        widths.heap_sizes = HEAP_STRINGS_WIDE | HEAP_BLOB_WIDE;
        assert_eq!(widths.of(Col::Str), 4);
        assert_eq!(widths.of(Col::Guid), 2);
        assert_eq!(widths.of(Col::Blob), 4);
    }

    #[test]
    fn every_defined_table_has_a_schema_and_nothing_past_them_does() {
        for number in 0..table::COUNT {
            assert!(schema(number).is_some(), "table 0x{number:02X}");
            assert_ne!(table_name(number), "unknown");
        }
        for number in table::COUNT..64 {
            assert!(schema(number).is_none(), "table 0x{number:02X}");
        }
    }

    #[test]
    fn compressed_integers_decode_in_all_three_widths() {
        assert_eq!(compressed_u32(&[0x03]), Some((3, 1)));
        assert_eq!(compressed_u32(&[0x7F]), Some((0x7F, 1)));
        assert_eq!(compressed_u32(&[0x80, 0x80]), Some((0x80, 2)));
        assert_eq!(compressed_u32(&[0xBF, 0xFF]), Some((0x3FFF, 2)));
        assert_eq!(compressed_u32(&[0xC0, 0x00, 0x40, 0x00]), Some((0x4000, 4)));
        assert_eq!(
            compressed_u32(&[0xDF, 0xFF, 0xFF, 0xFF]),
            Some((0x1FFF_FFFF, 4))
        );
        assert_eq!(compressed_u32(&[0xE0]), None);
        assert_eq!(compressed_u32(&[0x80]), None);
        assert_eq!(compressed_u32(&[]), None);
    }

    #[test]
    fn a_token_splits_into_its_table_and_row() {
        let token = Token::new(table::METHOD_DEF, 0x12);
        assert_eq!(token.0, 0x0600_0012);
        assert_eq!(token.table(), table::METHOD_DEF);
        assert_eq!(token.rid(), 0x12);
        assert_eq!(token.to_string(), "0x06000012");
        assert!(Token::new(table::TYPE_DEF, 0).is_nil());
    }

    /// The budget refuses the copy that would pass it, naming the total —
    /// and not the one before (the fixture never comes near 64 MiB, so the
    /// boundary is exercised here, on the one function every copy goes
    /// through).
    #[test]
    fn the_heap_budget_refuses_past_its_ceiling_by_name() {
        let mut heaps = Heaps {
            strings: &[],
            blob: &[],
            guid: &[],
            copied: MAX_CLR_HEAP_BYTES_COPIED - 3,
            not_utf8: 0,
        };
        assert!(heaps.charge(3).is_ok());
        let error = heaps.charge(1).expect_err("one byte past the budget");
        assert_eq!(
            error,
            ClrMetadataError::HeapBytesCeiling {
                needed: MAX_CLR_HEAP_BYTES_COPIED + 1
            }
        );
        assert_eq!(error.code(), diagnostics::CLR_METADATA_CEILING);
        assert!(error.to_string().contains("MAX_CLR_HEAP_BYTES_COPIED"));
    }

    #[test]
    fn every_refusal_has_a_registered_code() {
        let samples = [
            ClrMetadataError::NoTableStream,
            ClrMetadataError::JtdStream,
            ClrMetadataError::TooManyStreams { count: 17 },
        ];
        for error in samples {
            let code = error.code();
            assert!(
                diagnostics::REGISTRY.iter().any(|e| e.code == code),
                "{code}"
            );
        }
    }
}
