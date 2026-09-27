//! ECMA-335 signature blobs decoded to a tree — task R9 slice T1.
//!
//! # What this reads
//!
//! The four signatures a prototype is made of (ECMA-335 Partition II,
//! §23.2):
//!
//! * a `MethodDef` signature ([`decode_method_signature`], II.23.2.1);
//! * a `Field` signature ([`decode_field_signature`], II.23.2.4);
//! * a `MemberRef` signature, which is either of the two by its header
//!   ([`decode_member_ref_signature`], II.23.2.2 and II.23.2.4);
//! * a `TypeSpec` signature ([`decode_type_spec_signature`], II.23.2.14),
//!   whose rows [`super::read_type_specs`] reads.
//!
//! Each is decoded to a [`SigType`] tree, **custom modifiers kept**
//! ([`SigType::Modified`]): `modreq`/`modopt` are where metadata puts
//! `const`, `volatile`, calling-convention and `in` marks, and a reader that
//! drops them cannot say two prototypes differ only there. Tokens are kept
//! as tokens ([`Token`]); resolving them is the type universe's job (slice
//! T3a), not the decoder's.
//!
//! # Whose grammar
//!
//! The decoder reads what `System.Reflection.Metadata`'s `SignatureDecoder`
//! reads, the reader the .NET tooling and Roslyn are built on, because that
//! is what `tests/clr_metadata_host_oracle.rs` holds it to, blob for blob.
//! Where SRM is **looser than the standard**, the looseness is kept in the
//! tree or in [`Decoded`], never erased, so a later reader can refuse it by
//! name. Seeds are the prototype database (slice T4) and `ManagedSeeds`
//! (slice T8), and they refuse all of it. Each loose place:
//!
//! * **The element type is read as a compressed integer**, so `80 08` reads
//!   as `I4`. ECMA-335 II.23.1.16 and II.23.2.12 make an element type one
//!   byte, and the CLR reads one byte there. Every element type or
//!   `SENTINEL` written in more than one byte is recorded in
//!   [`Decoded::non_canonical`] ([`NonCanonicalKind::WideElementType`]).
//!   Counts, numbers and tokens written wider than needed are not recorded:
//!   II.23.2 makes those compressed integers, and the CLR reads them so.
//! * **An `ARRAY` of rank 0, or with more sizes or lower bounds than its
//!   rank.** II.23.2.13 wants a rank of 1 or more, and at most one size and
//!   one bound per dimension. These are recorded in
//!   [`Decoded::non_canonical`].
//! * **A custom modifier's token may name a `TypeSpec`.** II.23.2.7 names a
//!   `TypeDef` or `TypeRef`. It is kept: the token's table says it. The
//!   token after `CLASS` or `VALUETYPE` may not be a `TypeSpec` for SRM
//!   either (the rule that keeps `TypeSpec` chains acyclic).
//! * **`GENERICINST` takes any type as its generic type.** II.23.2.12 wants
//!   a `CLASS` or `VALUETYPE`. It is kept in [`SigType::GenericInst`]'s
//!   `generic`. At least one argument is required, by SRM too.
//! * **A method signature's header may be any method calling convention or
//!   `PROPERTY`.** A `MethodDef`'s is `DEFAULT` or `VARARG` in II.23.2.1. It
//!   is kept in [`MethodSig::header`]. A `MemberRef`'s header is a method one
//!   or `FIELD`, and a field signature's is `FIELD`.
//! * **`SENTINEL` may stand once, before any parameter, whatever the calling
//!   convention.** II.23.2.2 allows it only in a `VARARG` `MethodRefSig`. It
//!   is kept as `required_params < params.len()`.
//! * **Bytes after the signature are not an error.** They are counted in
//!   [`Decoded::trailing`].
//!
//! Where this decoder is **stricter** than SRM, it is on purpose, named, and
//! pinned by the host oracle as a measured divergence:
//! * a type token whose row does not fit a token's 24 bits is refused (SRM
//!   ORs the high bits into the table byte);
//! * the three ceilings below refuse what SRM would walk.
//!
//! # Ceilings
//!
//! A blob longer than [`MAX_CLR_SIG_BYTES`] is refused before a byte of it
//! is read. Every tree node consumes at least one blob byte, so this bounds
//! the tree's size and memory as well. The decoder recurses once per nested
//! type, and the file chooses the nesting: [`MAX_CLR_SIG_DEPTH`] bounds it,
//! and so the stack. Every list count is held to [`MAX_CLR_SIG_PARAMS`]
//! before an entry is read, and no list reserves from the count it
//! declares: each grows as its entries decode (task R9 slice T2 fix round
//! 2), so a signature that fails holds what it read.
//!
//! Each refusal is a named [`SigError`] with its registry code (`PE0106`
//! malformed, `PE0107` a ceiling), and it refuses that signature only.

use core::fmt;

use super::{Token, compressed_u32, table};
use crate::diagnostics::{self, Refusal};
use crate::limits::{MAX_CLR_SIG_BYTES, MAX_CLR_SIG_DEPTH, MAX_CLR_SIG_PARAMS, MAX_CLR_TABLE_ROWS};

/// `ELEMENT_TYPE_*` (ECMA-335 II.23.1.16).
pub mod element {
    /// `ELEMENT_TYPE_END`.
    pub const END: u32 = 0x00;
    /// `ELEMENT_TYPE_VOID`.
    pub const VOID: u32 = 0x01;
    /// `ELEMENT_TYPE_BOOLEAN`.
    pub const BOOLEAN: u32 = 0x02;
    /// `ELEMENT_TYPE_CHAR`.
    pub const CHAR: u32 = 0x03;
    /// `ELEMENT_TYPE_I1`.
    pub const I1: u32 = 0x04;
    /// `ELEMENT_TYPE_U1`.
    pub const U1: u32 = 0x05;
    /// `ELEMENT_TYPE_I2`.
    pub const I2: u32 = 0x06;
    /// `ELEMENT_TYPE_U2`.
    pub const U2: u32 = 0x07;
    /// `ELEMENT_TYPE_I4`.
    pub const I4: u32 = 0x08;
    /// `ELEMENT_TYPE_U4`.
    pub const U4: u32 = 0x09;
    /// `ELEMENT_TYPE_I8`.
    pub const I8: u32 = 0x0A;
    /// `ELEMENT_TYPE_U8`.
    pub const U8: u32 = 0x0B;
    /// `ELEMENT_TYPE_R4`.
    pub const R4: u32 = 0x0C;
    /// `ELEMENT_TYPE_R8`.
    pub const R8: u32 = 0x0D;
    /// `ELEMENT_TYPE_STRING`.
    pub const STRING: u32 = 0x0E;
    /// `ELEMENT_TYPE_PTR`.
    pub const PTR: u32 = 0x0F;
    /// `ELEMENT_TYPE_BYREF`.
    pub const BYREF: u32 = 0x10;
    /// `ELEMENT_TYPE_VALUETYPE`.
    pub const VALUETYPE: u32 = 0x11;
    /// `ELEMENT_TYPE_CLASS`.
    pub const CLASS: u32 = 0x12;
    /// `ELEMENT_TYPE_VAR`.
    pub const VAR: u32 = 0x13;
    /// `ELEMENT_TYPE_ARRAY`.
    pub const ARRAY: u32 = 0x14;
    /// `ELEMENT_TYPE_GENERICINST`.
    pub const GENERICINST: u32 = 0x15;
    /// `ELEMENT_TYPE_TYPEDBYREF`.
    pub const TYPEDBYREF: u32 = 0x16;
    /// `ELEMENT_TYPE_I`.
    pub const I: u32 = 0x18;
    /// `ELEMENT_TYPE_U`.
    pub const U: u32 = 0x19;
    /// `ELEMENT_TYPE_FNPTR`.
    pub const FNPTR: u32 = 0x1B;
    /// `ELEMENT_TYPE_OBJECT`.
    pub const OBJECT: u32 = 0x1C;
    /// `ELEMENT_TYPE_SZARRAY`.
    pub const SZARRAY: u32 = 0x1D;
    /// `ELEMENT_TYPE_MVAR`.
    pub const MVAR: u32 = 0x1E;
    /// `ELEMENT_TYPE_CMOD_REQD`.
    pub const CMOD_REQD: u32 = 0x1F;
    /// `ELEMENT_TYPE_CMOD_OPT`.
    pub const CMOD_OPT: u32 = 0x20;
    /// `ELEMENT_TYPE_SENTINEL`.
    pub const SENTINEL: u32 = 0x41;
    /// `ELEMENT_TYPE_PINNED`.
    pub const PINNED: u32 = 0x45;
}

/// The signature header's kind and calling convention (ECMA-335
/// II.23.2.1–II.23.2.4): the header byte's low nibble.
pub mod header {
    /// The mask of the low nibble.
    pub const KIND_MASK: u8 = 0x0F;
    /// `DEFAULT`.
    pub const DEFAULT: u8 = 0x00;
    /// `C`.
    pub const C: u8 = 0x01;
    /// `STDCALL`.
    pub const STDCALL: u8 = 0x02;
    /// `THISCALL`.
    pub const THISCALL: u8 = 0x03;
    /// `FASTCALL`.
    pub const FASTCALL: u8 = 0x04;
    /// `VARARG`.
    pub const VARARG: u8 = 0x05;
    /// `FIELD`.
    pub const FIELD: u8 = 0x06;
    /// `LOCAL_SIG`.
    pub const LOCAL_SIG: u8 = 0x07;
    /// `PROPERTY`.
    pub const PROPERTY: u8 = 0x08;
    /// `UNMANAGED` (the unmanaged calling convention of a function pointer,
    /// whose actual convention is in its modifiers).
    pub const UNMANAGED: u8 = 0x09;
    /// `GENERICINST` (a `MethodSpec` blob).
    pub const METHOD_SPEC: u8 = 0x0A;
    /// `GENERIC`: a generic parameter count follows the header.
    pub const GENERIC: u8 = 0x10;
    /// `HASTHIS`.
    pub const HAS_THIS: u8 = 0x20;
    /// `EXPLICITTHIS`.
    pub const EXPLICIT_THIS: u8 = 0x40;

    /// Whether the low nibble is a method calling convention: `DEFAULT`
    /// through `VARARG`, or `UNMANAGED` — the kinds
    /// `System.Reflection.Metadata`'s `SignatureHeader.Kind` calls `Method`.
    pub const fn is_method_kind(raw: u8) -> bool {
        let kind = raw & KIND_MASK;
        kind <= VARARG || kind == UNMANAGED
    }
}

/// A primitive type: one element-type byte, nothing after it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Primitive {
    /// `void`.
    Void,
    /// `bool`.
    Boolean,
    /// `char` (UTF-16 code unit).
    Char,
    /// `int8`.
    I1,
    /// `unsigned int8`.
    U1,
    /// `int16`.
    I2,
    /// `unsigned int16`.
    U2,
    /// `int32`.
    I4,
    /// `unsigned int32`.
    U4,
    /// `int64`.
    I8,
    /// `unsigned int64`.
    U8,
    /// `float32`.
    R4,
    /// `float64`.
    R8,
    /// `string`.
    String,
    /// `typedref`.
    TypedReference,
    /// `native int`.
    I,
    /// `native unsigned int`.
    U,
    /// `object`.
    Object,
}

impl Primitive {
    /// The primitive an element type names, if it names one.
    pub const fn from_element(code: u32) -> Option<Primitive> {
        use element as e;
        Some(match code {
            e::VOID => Primitive::Void,
            e::BOOLEAN => Primitive::Boolean,
            e::CHAR => Primitive::Char,
            e::I1 => Primitive::I1,
            e::U1 => Primitive::U1,
            e::I2 => Primitive::I2,
            e::U2 => Primitive::U2,
            e::I4 => Primitive::I4,
            e::U4 => Primitive::U4,
            e::I8 => Primitive::I8,
            e::U8 => Primitive::U8,
            e::R4 => Primitive::R4,
            e::R8 => Primitive::R8,
            e::STRING => Primitive::String,
            e::TYPEDBYREF => Primitive::TypedReference,
            e::I => Primitive::I,
            e::U => Primitive::U,
            e::OBJECT => Primitive::Object,
            _ => return None,
        })
    }

    /// Its element type.
    pub const fn element(self) -> u32 {
        use element as e;
        match self {
            Primitive::Void => e::VOID,
            Primitive::Boolean => e::BOOLEAN,
            Primitive::Char => e::CHAR,
            Primitive::I1 => e::I1,
            Primitive::U1 => e::U1,
            Primitive::I2 => e::I2,
            Primitive::U2 => e::U2,
            Primitive::I4 => e::I4,
            Primitive::U4 => e::U4,
            Primitive::I8 => e::I8,
            Primitive::U8 => e::U8,
            Primitive::R4 => e::R4,
            Primitive::R8 => e::R8,
            Primitive::String => e::STRING,
            Primitive::TypedReference => e::TYPEDBYREF,
            Primitive::I => e::I,
            Primitive::U => e::U,
            Primitive::Object => e::OBJECT,
        }
    }
}

/// A general array's shape (ECMA-335 II.23.2.13): the rank, then the sizes
/// and the lower bounds the signature gives, each list as long as the file
/// wrote it (either may be shorter than the rank).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ArrayShape {
    /// The number of dimensions.
    pub rank: u32,
    /// The sizes given, dimension by dimension from the first.
    pub sizes: Vec<u32>,
    /// The lower bounds given (signed), dimension by dimension.
    pub lower_bounds: Vec<i32>,
}

/// A type in a signature (ECMA-335 II.23.2.12), as a tree.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SigType {
    /// A primitive.
    Primitive(Primitive),
    /// `PTR`: an unmanaged pointer to the type.
    Pointer(Box<SigType>),
    /// `BYREF`: a managed reference to the type.
    ByRef(Box<SigType>),
    /// `PINNED`: the type, pinned (a local's; allowed anywhere by the host
    /// reader).
    Pinned(Box<SigType>),
    /// `SZARRAY`: a single-dimensional, zero-based array of the type.
    SzArray(Box<SigType>),
    /// `ARRAY`: a general array of the element type.
    Array {
        /// The element type.
        element: Box<SigType>,
        /// Its shape.
        shape: ArrayShape,
    },
    /// `FNPTR`: a function pointer with this signature.
    FnPtr(Box<MethodSig>),
    /// `CMOD_REQD` / `CMOD_OPT`: the type with a custom modifier.
    Modified {
        /// `true` for `modreq`, `false` for `modopt`.
        required: bool,
        /// The modifier type: a `TypeDef`, `TypeRef` or `TypeSpec` token.
        modifier: Token,
        /// The modified type.
        ty: Box<SigType>,
    },
    /// `GENERICINST`: the generic type instantiated with the arguments.
    GenericInst {
        /// The generic type (a `CLASS` or `VALUETYPE` in every compiler's
        /// output; the grammar the host reader follows allows any type).
        generic: Box<SigType>,
        /// The type arguments, at least one.
        args: Vec<SigType>,
    },
    /// `VAR`: the generic type parameter of this number.
    Var(u32),
    /// `MVAR`: the generic method parameter of this number.
    MVar(u32),
    /// `CLASS`: a reference type, by its `TypeDef` or `TypeRef` token.
    Class(Token),
    /// `VALUETYPE`: a value type, by its `TypeDef` or `TypeRef` token.
    ValueType(Token),
}

/// A method signature (ECMA-335 II.23.2.1–II.23.2.3), also a function
/// pointer's and a property's.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct MethodSig {
    /// The header byte: the calling convention (or `PROPERTY`) in the low
    /// nibble, and `GENERIC`, `HASTHIS` and `EXPLICITTHIS` above it (see
    /// [`header`]).
    pub header: u8,
    /// The generic parameter count (0 when the header is not `GENERIC`).
    pub generic_params: u32,
    /// How many of [`params`](Self::params) come before the `SENTINEL`: all
    /// of them when there is none.
    pub required_params: u32,
    /// The return type.
    pub ret: SigType,
    /// The parameter types, the ones after the `SENTINEL` included.
    pub params: Vec<SigType>,
}

impl MethodSig {
    /// The low nibble: the calling convention (or `PROPERTY`).
    pub const fn calling_convention(&self) -> u8 {
        self.header & header::KIND_MASK
    }

    /// `HASTHIS`.
    pub const fn has_this(&self) -> bool {
        self.header & header::HAS_THIS != 0
    }

    /// `EXPLICITTHIS`.
    pub const fn explicit_this(&self) -> bool {
        self.header & header::EXPLICIT_THIS != 0
    }

    /// `GENERIC`.
    pub const fn is_generic(&self) -> bool {
        self.header & header::GENERIC != 0
    }

    /// `VARARG`.
    pub const fn is_vararg(&self) -> bool {
        self.calling_convention() == header::VARARG
    }
}

/// A field signature (ECMA-335 II.23.2.4).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct FieldSig {
    /// The header byte (`FIELD` in its low nibble).
    pub header: u8,
    /// The field's type.
    pub ty: SigType,
}

/// A `MemberRef` signature: a method's or a field's, by its header.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MemberRefSig {
    /// A method (or vararg call site) reference.
    Method(MethodSig),
    /// A field reference.
    Field(FieldSig),
}

/// A decoded signature, how many bytes of its blob were left after it, and
/// where it departs from the standard's encoding.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Decoded<T> {
    /// The signature.
    pub value: T,
    /// Bytes of the blob after the signature's end (0 for every blob a
    /// compiler writes; not an error — see the module doc).
    pub trailing: usize,
    /// Every place the blob is read as the host's reader reads it where
    /// ECMA-335 says otherwise, in blob order (empty for every blob a
    /// compiler writes; see the module doc). A seed built from a signature
    /// with any is refused by name (R9 slices T4 and T8).
    pub non_canonical: Vec<NonCanonical>,
}

impl<T> Decoded<T> {
    /// Whether the blob is written as the standard writes it: no
    /// [`non_canonical`](Self::non_canonical) place and nothing trailing.
    pub fn is_canonical(&self) -> bool {
        self.non_canonical.is_empty() && self.trailing == 0
    }
}

/// One place a signature departs from ECMA-335's encoding and was read as
/// `System.Reflection.Metadata` reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct NonCanonical {
    /// The byte offset in the blob.
    pub at: usize,
    /// What departs.
    pub kind: NonCanonicalKind,
}

/// What departs from the standard's encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NonCanonicalKind {
    /// An element type (or `SENTINEL`) written in more than one byte:
    /// II.23.1.16 makes it one byte, and the CLR reads one byte there.
    WideElementType {
        /// The value read.
        code: u32,
        /// The bytes it took (2 or 4).
        width: u8,
    },
    /// An `ARRAY` of rank 0 (II.23.2.13: "Rank shall be 1 or more").
    ArrayRankZero,
    /// An `ARRAY` with more sizes than dimensions (II.23.2.13).
    ArraySizesPastRank {
        /// The rank.
        rank: u32,
        /// The sizes given.
        sizes: u32,
    },
    /// An `ARRAY` with more lower bounds than dimensions (II.23.2.13).
    ArrayBoundsPastRank {
        /// The rank.
        rank: u32,
        /// The lower bounds given.
        bounds: u32,
    },
}

/// Why one signature blob was not decoded. Every variant names the byte
/// offset in the blob where the decoder stood; the registry code is
/// [`code`](Self::code).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SigError {
    /// The blob ended before the signature did.
    Truncated {
        /// Where the next byte was needed.
        at: usize,
    },
    /// A compressed integer whose first byte is `111xxxxx` (II.23.2).
    BadCompressedInteger {
        /// Its offset.
        at: usize,
        /// Its first byte.
        byte: u8,
    },
    /// A header whose kind the position does not allow.
    UnexpectedHeader {
        /// Its offset.
        at: usize,
        /// The header byte.
        header: u8,
        /// What the position allows.
        expected: &'static str,
    },
    /// An element type the position does not allow (`END`, `SENTINEL`
    /// outside a parameter list, `INTERNAL`, or no element type at all).
    UnexpectedElementType {
        /// Its offset.
        at: usize,
        /// The value read.
        code: u32,
    },
    /// A `TypeDefOrRefOrSpecEncoded` token that is nil or whose tag is 3.
    BadTypeToken {
        /// Its offset.
        at: usize,
        /// The encoded value.
        value: u32,
    },
    /// A type token whose row does not fit a token's 24 bits.
    TypeTokenRowOutOfRange {
        /// Its offset.
        at: usize,
        /// The encoded value.
        value: u32,
    },
    /// A `TypeSpec` token after `CLASS` or `VALUETYPE`, where only a
    /// `TypeDef` or `TypeRef` may stand.
    TypeSpecAfterClassOrValueType {
        /// Its offset.
        at: usize,
        /// The token.
        token: Token,
    },
    /// A `GENERICINST` with no type argument.
    EmptyTypeArguments {
        /// The count's offset.
        at: usize,
    },
    /// A type nested past [`MAX_CLR_SIG_DEPTH`].
    DepthCeiling {
        /// The offset of the type that would have been one level too deep.
        at: usize,
    },
    /// A list longer than [`MAX_CLR_SIG_PARAMS`].
    ListCeiling {
        /// The count's offset.
        at: usize,
        /// Which list.
        list: &'static str,
        /// The count the blob declares.
        count: u32,
    },
    /// A blob longer than [`MAX_CLR_SIG_BYTES`], refused before it is read.
    BlobCeiling {
        /// The blob's length.
        len: usize,
    },
}

impl SigError {
    /// The registry code: `PE0106` malformed, `PE0107` a ceiling.
    pub fn code(&self) -> &'static str {
        match self {
            SigError::DepthCeiling { .. }
            | SigError::ListCeiling { .. }
            | SigError::BlobCeiling { .. } => diagnostics::CLR_SIGNATURE_CEILING,
            SigError::Truncated { .. }
            | SigError::BadCompressedInteger { .. }
            | SigError::UnexpectedHeader { .. }
            | SigError::UnexpectedElementType { .. }
            | SigError::BadTypeToken { .. }
            | SigError::TypeTokenRowOutOfRange { .. }
            | SigError::TypeSpecAfterClassOrValueType { .. }
            | SigError::EmptyTypeArguments { .. } => diagnostics::CLR_SIGNATURE_MALFORMED,
        }
    }

    /// This refusal as a [`Refusal`] on `subject` (the row whose signature
    /// it is, as the caller names it).
    pub fn to_refusal(&self, subject: impl Into<String>) -> Refusal {
        Refusal::new(
            diagnostics::Severity::Refused,
            subject,
            self.to_string(),
            self.code(),
        )
    }
}

impl fmt::Display for SigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SigError::Truncated { at } => {
                write!(
                    f,
                    "the signature blob ends at byte {at}, inside the signature"
                )
            }
            SigError::BadCompressedInteger { at, byte } => write!(
                f,
                "byte {at} of the signature blob starts a compressed integer with 0x{byte:02X}, which no encoding of ECMA-335 II.23.2 has"
            ),
            SigError::UnexpectedHeader {
                at,
                header,
                expected,
            } => write!(
                f,
                "byte {at} of the signature blob is the header 0x{header:02X}, where {expected} must stand"
            ),
            SigError::UnexpectedElementType { at, code } => write!(
                f,
                "byte {at} of the signature blob holds the element type 0x{code:02X}, which does not stand there"
            ),
            SigError::BadTypeToken { at, value } => write!(
                f,
                "byte {at} of the signature blob encodes the type token 0x{value:X}, which is nil or names no TypeDef, TypeRef or TypeSpec"
            ),
            SigError::TypeTokenRowOutOfRange { at, value } => write!(
                f,
                "byte {at} of the signature blob encodes the type token 0x{value:X}, whose row 0x{:X} does not fit a token's 24 bits",
                value >> 2
            ),
            SigError::TypeSpecAfterClassOrValueType { at, token } => write!(
                f,
                "byte {at} of the signature blob names the TypeSpec {token} after CLASS or VALUETYPE, where only a TypeDef or TypeRef may stand"
            ),
            SigError::EmptyTypeArguments { at } => write!(
                f,
                "byte {at} of the signature blob gives a GENERICINST no type argument"
            ),
            SigError::DepthCeiling { at } => write!(
                f,
                "byte {at} of the signature blob starts a type nested deeper than MAX_CLR_SIG_DEPTH ({MAX_CLR_SIG_DEPTH}) levels"
            ),
            SigError::ListCeiling { at, list, count } => write!(
                f,
                "byte {at} of the signature blob declares {count} {list}, more than MAX_CLR_SIG_PARAMS ({MAX_CLR_SIG_PARAMS})"
            ),
            SigError::BlobCeiling { len } => write!(
                f,
                "the signature blob is {len} bytes long, more than MAX_CLR_SIG_BYTES ({MAX_CLR_SIG_BYTES}); it was not read"
            ),
        }
    }
}

impl std::error::Error for SigError {}

type Result<T> = std::result::Result<T, SigError>;

/// Decode a `MethodDef` signature (also a function pointer's or a
/// property's: the header may be any method calling convention or
/// `PROPERTY`).
pub fn decode_method_signature(blob: &[u8]) -> Result<Decoded<MethodSig>> {
    let mut cursor = Cursor::open(blob)?;
    let value = cursor.method()?;
    Ok(cursor.finish(value))
}

/// Decode a `Field` signature: a `FIELD` header and a type.
pub fn decode_field_signature(blob: &[u8]) -> Result<Decoded<FieldSig>> {
    let mut cursor = Cursor::open(blob)?;
    let value = cursor.field()?;
    Ok(cursor.finish(value))
}

/// Decode a `MemberRef` signature: a method signature when the header's
/// kind is a method calling convention, a field signature when it is
/// `FIELD`, and refused otherwise (`PROPERTY` included — a `MemberRef`
/// names a method or a field).
pub fn decode_member_ref_signature(blob: &[u8]) -> Result<Decoded<MemberRefSig>> {
    let mut cursor = Cursor::open(blob)?;
    let first = *blob.first().ok_or(SigError::Truncated { at: 0 })?;
    let value = if header::is_method_kind(first) {
        MemberRefSig::Method(cursor.method()?)
    } else if first & header::KIND_MASK == header::FIELD {
        MemberRefSig::Field(cursor.field()?)
    } else {
        return Err(SigError::UnexpectedHeader {
            at: 0,
            header: first,
            expected: "a method or field header",
        });
    };
    Ok(cursor.finish(value))
}

/// Decode a `TypeSpec` signature: one type.
pub fn decode_type_spec_signature(blob: &[u8]) -> Result<Decoded<SigType>> {
    let mut cursor = Cursor::open(blob)?;
    let value = cursor.ty()?;
    Ok(cursor.finish(value))
}

/// The decoder's position in one blob.
struct Cursor<'a> {
    blob: &'a [u8],
    at: usize,
    /// Types being read, outermost first: at most [`MAX_CLR_SIG_DEPTH`].
    depth: usize,
    /// What [`Decoded::non_canonical`] will hold.
    non_canonical: Vec<NonCanonical>,
}

impl<'a> Cursor<'a> {
    fn new(blob: &'a [u8]) -> Cursor<'a> {
        Cursor {
            blob,
            at: 0,
            depth: 0,
            non_canonical: Vec::new(),
        }
    }

    /// A cursor over `blob`, or the ceiling's refusal before any of it is
    /// read: [`MAX_CLR_SIG_BYTES`] bounds the tree (every node takes a byte)
    /// and so what one decode may allocate.
    fn open(blob: &'a [u8]) -> Result<Cursor<'a>> {
        if blob.len() > MAX_CLR_SIG_BYTES {
            return Err(SigError::BlobCeiling { len: blob.len() });
        }
        Ok(Cursor::new(blob))
    }

    fn finish<T>(self, value: T) -> Decoded<T> {
        Decoded {
            value,
            trailing: self.blob.len() - self.at,
            non_canonical: self.non_canonical,
        }
    }

    fn note(&mut self, at: usize, kind: NonCanonicalKind) {
        self.non_canonical.push(NonCanonical { at, kind });
    }

    /// An element type (or `SENTINEL`): a compressed integer, as the host
    /// reader reads it, noted when it took more than the one byte ECMA-335
    /// gives it.
    fn element_type(&mut self) -> Result<(u32, usize)> {
        let at = self.at;
        let (code, width) = self.compressed_with_width()?;
        if width > 1 {
            self.note(
                at,
                NonCanonicalKind::WideElementType {
                    code,
                    width: width as u8,
                },
            );
        }
        Ok((code, at))
    }

    fn byte(&mut self) -> Result<u8> {
        let byte = *self
            .blob
            .get(self.at)
            .ok_or(SigError::Truncated { at: self.at })?;
        self.at += 1;
        Ok(byte)
    }

    /// A compressed unsigned integer and the bytes it took.
    fn compressed_with_width(&mut self) -> Result<(u32, usize)> {
        let at = self.at;
        let rest = &self.blob[at..];
        match compressed_u32(rest) {
            Some((value, width)) => {
                self.at += width;
                Ok((value, width))
            }
            None => match rest.first() {
                Some(&byte) if byte & 0xE0 == 0xE0 => {
                    Err(SigError::BadCompressedInteger { at, byte })
                }
                _ => Err(SigError::Truncated {
                    at: self.blob.len(),
                }),
            },
        }
    }

    fn compressed(&mut self) -> Result<u32> {
        self.compressed_with_width().map(|(value, _)| value)
    }

    /// A compressed signed integer (II.23.2): the value rotated left by one
    /// with the sign in bit 0, sign-extended from the width it was written
    /// in — 6, 13 or 28 bits.
    fn signed(&mut self) -> Result<i32> {
        let (raw, width) = self.compressed_with_width()?;
        // `raw` is at most 0x1FFF_FFFF, so the shift leaves 28 bits.
        let magnitude = (raw >> 1) as i32;
        if raw & 1 == 0 {
            return Ok(magnitude);
        }
        let extension: u32 = match width {
            1 => 0xFFFF_FFC0,
            2 => 0xFFFF_E000,
            _ => 0xF000_0000,
        };
        Ok(magnitude | extension as i32)
    }

    /// A list count, held to [`MAX_CLR_SIG_PARAMS`]. Nothing is reserved
    /// from it: lists nested one in another may each declare the ceiling, so
    /// each grows as its entries decode and a decode holds what it read,
    /// failing or not (task R9 slice T2 fix round 2, re-review m1).
    fn count(&mut self, list: &'static str) -> Result<u32> {
        let at = self.at;
        let count = self.compressed()?;
        if count > MAX_CLR_SIG_PARAMS {
            return Err(SigError::ListCeiling { at, list, count });
        }
        Ok(count)
    }

    /// A `TypeDefOrRefOrSpecEncoded` token (II.23.2.8).
    fn type_token(&mut self, spec_allowed: bool) -> Result<Token> {
        let at = self.at;
        let value = self.compressed()?;
        let table = match value & 0x3 {
            0 => table::TYPE_DEF,
            1 => table::TYPE_REF,
            2 => table::TYPE_SPEC,
            _ => return Err(SigError::BadTypeToken { at, value }),
        };
        let row = value >> 2;
        if row == 0 {
            return Err(SigError::BadTypeToken { at, value });
        }
        if row > MAX_CLR_TABLE_ROWS {
            return Err(SigError::TypeTokenRowOutOfRange { at, value });
        }
        let token = Token::new(table, row);
        if table == table::TYPE_SPEC && !spec_allowed {
            return Err(SigError::TypeSpecAfterClassOrValueType { at, token });
        }
        Ok(token)
    }

    /// A type, its element type read here.
    fn ty(&mut self) -> Result<SigType> {
        let (code, at) = self.element_type()?;
        self.ty_after(code, at)
    }

    /// A type whose element type `code`, at `at`, was already read.
    fn ty_after(&mut self, code: u32, at: usize) -> Result<SigType> {
        if self.depth == MAX_CLR_SIG_DEPTH {
            return Err(SigError::DepthCeiling { at });
        }
        self.depth += 1;
        let ty = self.ty_body(code, at);
        self.depth -= 1;
        ty
    }

    fn ty_body(&mut self, code: u32, at: usize) -> Result<SigType> {
        use element as e;
        if let Some(primitive) = Primitive::from_element(code) {
            return Ok(SigType::Primitive(primitive));
        }
        Ok(match code {
            e::PTR => SigType::Pointer(Box::new(self.ty()?)),
            e::BYREF => SigType::ByRef(Box::new(self.ty()?)),
            e::PINNED => SigType::Pinned(Box::new(self.ty()?)),
            e::SZARRAY => SigType::SzArray(Box::new(self.ty()?)),
            e::VALUETYPE => SigType::ValueType(self.type_token(false)?),
            e::CLASS => SigType::Class(self.type_token(false)?),
            e::VAR => SigType::Var(self.compressed()?),
            e::MVAR => SigType::MVar(self.compressed()?),
            e::FNPTR => SigType::FnPtr(Box::new(self.method()?)),
            e::CMOD_REQD | e::CMOD_OPT => {
                let modifier = self.type_token(true)?;
                let ty = self.ty()?;
                SigType::Modified {
                    required: code == e::CMOD_REQD,
                    modifier,
                    ty: Box::new(ty),
                }
            }
            e::GENERICINST => {
                let generic = self.ty()?;
                let count_at = self.at;
                let count = self.count("generic arguments")?;
                if count == 0 {
                    return Err(SigError::EmptyTypeArguments { at: count_at });
                }
                let mut args = Vec::new();
                for _ in 0..count {
                    args.push(self.ty()?);
                }
                SigType::GenericInst {
                    generic: Box::new(generic),
                    args,
                }
            }
            e::ARRAY => {
                let element = self.ty()?;
                let rank_at = self.at;
                let rank = self.compressed()?;
                if rank == 0 {
                    self.note(rank_at, NonCanonicalKind::ArrayRankZero);
                }
                let sizes_at = self.at;
                let count = self.count("array sizes")?;
                if count > rank {
                    self.note(
                        sizes_at,
                        NonCanonicalKind::ArraySizesPastRank { rank, sizes: count },
                    );
                }
                let mut sizes = Vec::new();
                for _ in 0..count {
                    sizes.push(self.compressed()?);
                }
                let bounds_at = self.at;
                let count = self.count("array lower bounds")?;
                if count > rank {
                    self.note(
                        bounds_at,
                        NonCanonicalKind::ArrayBoundsPastRank {
                            rank,
                            bounds: count,
                        },
                    );
                }
                let mut lower_bounds = Vec::new();
                for _ in 0..count {
                    lower_bounds.push(self.signed()?);
                }
                SigType::Array {
                    element: Box::new(element),
                    shape: ArrayShape {
                        rank,
                        sizes,
                        lower_bounds,
                    },
                }
            }
            _ => return Err(SigError::UnexpectedElementType { at, code }),
        })
    }

    /// A method signature (II.23.2.1–3).
    fn method(&mut self) -> Result<MethodSig> {
        let at = self.at;
        let raw = self.byte()?;
        let kind = raw & header::KIND_MASK;
        if !(header::is_method_kind(raw) || kind == header::PROPERTY) {
            return Err(SigError::UnexpectedHeader {
                at,
                header: raw,
                expected: "a method or property header",
            });
        }
        let generic_params = if raw & header::GENERIC != 0 {
            self.compressed()?
        } else {
            0
        };
        let count = self.count("parameters")?;
        let ret = self.ty()?;
        let mut params = Vec::new();
        let mut required_params = count;
        // Before the sentinel: each parameter's element type is read here,
        // so a `SENTINEL` in its place ends the required ones. After it,
        // a second `SENTINEL` is an element type like any other: refused.
        let mut index = 0u32;
        while index < count {
            let (code, at) = self.element_type()?;
            if code == element::SENTINEL {
                required_params = index;
                break;
            }
            params.push(self.ty_after(code, at)?);
            index += 1;
        }
        while index < count {
            params.push(self.ty()?);
            index += 1;
        }
        Ok(MethodSig {
            header: raw,
            generic_params,
            required_params,
            ret,
            params,
        })
    }

    /// A field signature (II.23.2.4).
    fn field(&mut self) -> Result<FieldSig> {
        let at = self.at;
        let raw = self.byte()?;
        if raw & header::KIND_MASK != header::FIELD {
            return Err(SigError::UnexpectedHeader {
                at,
                header: raw,
                expected: "a field header",
            });
        }
        Ok(FieldSig {
            header: raw,
            ty: self.ty()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ty(blob: &[u8]) -> Result<SigType> {
        decode_type_spec_signature(blob).map(|d| {
            assert_eq!(d.trailing, 0, "{blob:02X?}");
            d.value
        })
    }

    fn i4() -> SigType {
        SigType::Primitive(Primitive::I4)
    }

    #[test]
    fn every_primitive_round_trips_through_its_element_type() {
        for code in 0..=0xFFu32 {
            if let Some(p) = Primitive::from_element(code) {
                assert_eq!(p.element(), code);
                assert_eq!(ty(&[code as u8]), Ok(SigType::Primitive(p)));
            }
        }
    }

    /// Custom modifiers are kept, in order, `modreq` apart from `modopt`,
    /// and a modifier may name a `TypeSpec`.
    #[test]
    fn custom_modifiers_are_kept_with_their_kind_and_token() {
        // modreq(TypeRef 3) modopt(TypeSpec 1) int32
        let decoded = ty(&[0x1F, 0x0D, 0x20, 0x06, 0x08]).expect("decodes");
        assert_eq!(
            decoded,
            SigType::Modified {
                required: true,
                modifier: Token::new(table::TYPE_REF, 3),
                ty: Box::new(SigType::Modified {
                    required: false,
                    modifier: Token::new(table::TYPE_SPEC, 1),
                    ty: Box::new(i4()),
                }),
            }
        );
    }

    #[test]
    fn a_type_spec_after_class_or_valuetype_is_refused_by_name() {
        assert_eq!(
            ty(&[0x12, 0x06]),
            Err(SigError::TypeSpecAfterClassOrValueType {
                at: 1,
                token: Token::new(table::TYPE_SPEC, 1)
            })
        );
        assert!(matches!(
            ty(&[0x11, 0x03]),
            Err(SigError::BadTypeToken { at: 1, value: 3 })
        ));
        assert!(matches!(
            ty(&[0x11, 0x00]),
            Err(SigError::BadTypeToken { at: 1, value: 0 })
        ));
    }

    #[test]
    fn a_general_array_keeps_its_rank_sizes_and_signed_lower_bounds() {
        // int32[rank 3; sizes 5, 0x80; lower bounds -1, 0x3F, -0x2000]
        let blob = [
            0x14, 0x08, 0x03, 0x02, 0x05, 0x80, 0x80, 0x03, 0x7F, 0x7E, 0x80, 0x01,
        ];
        let decoded = ty(&blob).expect("decodes");
        assert_eq!(
            decoded,
            SigType::Array {
                element: Box::new(i4()),
                shape: ArrayShape {
                    rank: 3,
                    sizes: vec![5, 0x80],
                    lower_bounds: vec![-1, 0x3F, -0x2000],
                },
            }
        );
    }

    /// II.23.2's signed examples, every width.
    #[test]
    fn signed_compressed_integers_decode_as_the_standard_lists_them() {
        for (bytes, value) in [
            (&[0x06][..], 3),
            (&[0x7B][..], -3),
            (&[0x80, 0x80][..], 64),
            (&[0x01][..], -64),
            (&[0xC0, 0x00, 0x40, 0x00][..], 8192),
            (&[0x80, 0x01][..], -8192),
            (&[0xDF, 0xFF, 0xFF, 0xFE][..], 268_435_455),
            (&[0xC0, 0x00, 0x00, 0x01][..], -268_435_456),
        ] {
            let mut cursor = Cursor::new(bytes);
            assert_eq!(cursor.signed(), Ok(value), "{bytes:02X?}");
            assert_eq!(cursor.at, bytes.len());
        }
    }

    #[test]
    fn a_generic_instantiation_needs_an_argument() {
        // GENERICINST CLASS TypeRef 1, 2 args: int32, !0
        let decoded = ty(&[0x15, 0x12, 0x05, 0x02, 0x08, 0x13, 0x00]).expect("decodes");
        assert_eq!(
            decoded,
            SigType::GenericInst {
                generic: Box::new(SigType::Class(Token::new(table::TYPE_REF, 1))),
                args: vec![i4(), SigType::Var(0)],
            }
        );
        assert_eq!(
            ty(&[0x15, 0x12, 0x05, 0x00]),
            Err(SigError::EmptyTypeArguments { at: 3 })
        );
    }

    /// `SENTINEL` ends the required parameters, is not one, and stands at
    /// most once.
    #[test]
    fn the_sentinel_splits_the_parameters_and_is_not_one() {
        // VARARG, 3 params, void (int32, SENTINEL, int32, string)
        let decoded =
            decode_method_signature(&[0x05, 0x03, 0x01, 0x08, 0x41, 0x08, 0x0E]).expect("decodes");
        assert_eq!(decoded.value.required_params, 1);
        assert_eq!(decoded.value.params.len(), 3);
        assert!(decoded.value.is_vararg());
        // A second sentinel is an element type like any other.
        assert!(matches!(
            decode_method_signature(&[0x05, 0x02, 0x01, 0x41, 0x41, 0x08]),
            Err(SigError::UnexpectedElementType { at: 4, code: 0x41 })
        ));
        // And never the return type.
        assert!(matches!(
            decode_method_signature(&[0x00, 0x00, 0x41]),
            Err(SigError::UnexpectedElementType { at: 2, code: 0x41 })
        ));
    }

    #[test]
    fn headers_are_checked_by_kind() {
        // A property header is a method signature's; a field header is not.
        assert!(decode_method_signature(&[0x28, 0x00, 0x08]).is_ok());
        assert!(matches!(
            decode_method_signature(&[0x06, 0x00, 0x08]),
            Err(SigError::UnexpectedHeader { header: 0x06, .. })
        ));
        // A MemberRef is a method or a field, never a property.
        assert!(matches!(
            decode_member_ref_signature(&[0x06, 0x08]).map(|d| d.value),
            Ok(MemberRefSig::Field(_))
        ));
        assert!(matches!(
            decode_member_ref_signature(&[0x29, 0x00, 0x01]).map(|d| d.value),
            Ok(MemberRefSig::Method(_))
        ));
        assert!(matches!(
            decode_member_ref_signature(&[0x08, 0x00, 0x01]),
            Err(SigError::UnexpectedHeader { header: 0x08, .. })
        ));
        // Only the low nibble decides a field header, as it does for the
        // host reader.
        assert!(decode_field_signature(&[0x26, 0x08]).is_ok());
    }

    #[test]
    fn trailing_bytes_are_counted_not_refused() {
        let decoded = decode_field_signature(&[0x06, 0x08, 0xFF, 0xFF]).expect("decodes");
        assert_eq!(decoded.trailing, 2);
    }

    /// Level 64 is read and level 65 refused, naming the offset of the
    /// type that would have been the 65th.
    #[test]
    fn the_depth_ceiling_reads_its_last_level_and_refuses_the_next() {
        let at_ceiling: Vec<u8> = std::iter::repeat_n(0x0F, MAX_CLR_SIG_DEPTH - 1)
            .chain([0x08])
            .collect();
        assert!(ty(&at_ceiling).is_ok());
        let past: Vec<u8> = std::iter::repeat_n(0x0F, MAX_CLR_SIG_DEPTH)
            .chain([0x08])
            .collect();
        let error = ty(&past).expect_err("one level past");
        assert_eq!(
            error,
            SigError::DepthCeiling {
                at: MAX_CLR_SIG_DEPTH
            }
        );
        assert_eq!(error.code(), diagnostics::CLR_SIGNATURE_CEILING);
        assert!(error.to_string().contains("MAX_CLR_SIG_DEPTH"));
    }

    /// A function pointer's types sit one level below it.
    #[test]
    fn a_function_pointers_types_count_toward_the_depth() {
        // (depth - 2) PTRs, FNPTR, then its return type int32: level 64.
        let mut blob: Vec<u8> = std::iter::repeat_n(0x0F, MAX_CLR_SIG_DEPTH - 2).collect();
        blob.extend([0x1B, 0x00, 0x00, 0x08]);
        assert!(ty(&blob).is_ok());
        blob.insert(0, 0x0F);
        assert!(matches!(ty(&blob), Err(SigError::DepthCeiling { .. })));
    }

    #[test]
    fn the_list_ceiling_reads_its_last_entry_and_refuses_the_next() {
        let method = |count: u32| {
            let mut blob = vec![0x00];
            match count {
                0..=0x7F => blob.push(count as u8),
                _ => blob.extend([0x80 | (count >> 8) as u8, count as u8]),
            }
            blob.push(0x01);
            blob.extend(std::iter::repeat_n(0x08, count as usize));
            blob
        };
        let decoded = decode_method_signature(&method(MAX_CLR_SIG_PARAMS)).expect("at the ceiling");
        assert_eq!(decoded.value.params.len(), MAX_CLR_SIG_PARAMS as usize);
        let error =
            decode_method_signature(&method(MAX_CLR_SIG_PARAMS + 1)).expect_err("one past it");
        assert_eq!(
            error,
            SigError::ListCeiling {
                at: 1,
                list: "parameters",
                count: MAX_CLR_SIG_PARAMS + 1
            }
        );
        assert_eq!(error.code(), diagnostics::CLR_SIGNATURE_CEILING);
        assert!(error.to_string().contains("MAX_CLR_SIG_PARAMS"));
    }

    /// A count the blob cannot hold reserves nothing it has not got.
    #[test]
    fn a_count_larger_than_the_blob_is_refused_without_reserving_it() {
        // GENERICINST CLASS TypeRef 1, 1,000 arguments, none there.
        let blob = [0x15, 0x12, 0x05, 0x83, 0xE8];
        assert_eq!(ty(&blob), Err(SigError::Truncated { at: 5 }));
    }

    /// The one place this decoder is stricter than the host's: a row that
    /// does not fit 24 bits.
    #[test]
    fn a_type_token_row_past_24_bits_is_refused() {
        // CLASS, TypeRef row 0x0100_0000: (0x0100_0000 << 2) | 1.
        let value: u32 = (0x0100_0000 << 2) | 1;
        let bytes = (0xC000_0000 | value).to_be_bytes();
        let blob = [0x12, bytes[0], bytes[1], bytes[2], bytes[3]];
        assert_eq!(
            ty(&blob),
            Err(SigError::TypeTokenRowOutOfRange { at: 1, value })
        );
    }

    #[test]
    fn a_malformed_compressed_integer_is_named_apart_from_a_short_blob() {
        assert_eq!(
            ty(&[0xE0]),
            Err(SigError::BadCompressedInteger { at: 0, byte: 0xE0 })
        );
        assert_eq!(ty(&[0x80]), Err(SigError::Truncated { at: 1 }));
        assert_eq!(ty(&[]), Err(SigError::Truncated { at: 0 }));
        // The element type is read as a compressed integer too, as the host
        // reader reads it: 0x80 0x08 is I4 (and marked; see below).
        assert_eq!(ty(&[0x80, 0x08]), Ok(i4()));
    }

    /// II.23.1.16 gives an element type one byte; the host reader takes a
    /// compressed integer. rdex reads what the host reads and marks where.
    #[test]
    fn a_wide_element_type_is_read_as_the_host_reads_it_and_marked() {
        let wide = |code, width| NonCanonicalKind::WideElementType { code, width };
        let decoded = decode_type_spec_signature(&[0x80, 0x08]).expect("decodes");
        assert_eq!(decoded.value, i4());
        assert_eq!(
            decoded.non_canonical,
            vec![NonCanonical {
                at: 0,
                kind: wide(0x08, 2)
            }]
        );
        assert!(!decoded.is_canonical());
        let decoded = decode_type_spec_signature(&[0x0F, 0xC0, 0, 0, 0x08]).expect("decodes");
        assert_eq!(decoded.value, SigType::Pointer(Box::new(i4())));
        assert_eq!(
            decoded.non_canonical,
            vec![NonCanonical {
                at: 1,
                kind: wide(0x08, 4)
            }]
        );
        // A sentinel written in two bytes is still the sentinel, and marked.
        let decoded =
            decode_method_signature(&[0x05, 0x02, 0x01, 0x08, 0x80, 0x41, 0x0E]).expect("decodes");
        assert_eq!(decoded.value.required_params, 1);
        assert_eq!(
            decoded.non_canonical,
            vec![NonCanonical {
                at: 4,
                kind: wide(element::SENTINEL, 2)
            }]
        );
        // One byte each: canonical. A number written wide is not an element
        // type, and II.23.2 makes it a compressed integer: not marked.
        assert!(
            decode_type_spec_signature(&[0x0F, 0x08])
                .expect("decodes")
                .is_canonical()
        );
        assert!(
            decode_type_spec_signature(&[0x13, 0x80, 0x7F])
                .expect("decodes")
                .is_canonical()
        );
    }

    /// II.23.2.13: rank 1 or more, at most one size and one lower bound per
    /// dimension. Read, and marked.
    #[test]
    fn an_array_shape_past_the_standard_is_read_and_marked() {
        let marks = |blob: &[u8]| {
            let decoded = decode_type_spec_signature(blob).expect("decodes");
            decoded
                .non_canonical
                .iter()
                .map(|n| (n.at, n.kind))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            marks(&[0x14, 0x08, 0x00, 0x00, 0x00]),
            vec![(2, NonCanonicalKind::ArrayRankZero)]
        );
        assert_eq!(
            marks(&[0x14, 0x08, 0x01, 0x02, 0x03, 0x04, 0x00]),
            vec![(
                3,
                NonCanonicalKind::ArraySizesPastRank { rank: 1, sizes: 2 }
            )]
        );
        assert_eq!(
            marks(&[0x14, 0x08, 0x01, 0x00, 0x02, 0x00, 0x00]),
            vec![(
                4,
                NonCanonicalKind::ArrayBoundsPastRank { rank: 1, bounds: 2 }
            )]
        );
        assert_eq!(
            marks(&[0x14, 0x08, 0x02, 0x02, 0x03, 0x04, 0x02, 0x00, 0x00]),
            vec![]
        );
    }

    /// A blob of `MAX_CLR_SIG_BYTES` is read; one byte more is refused
    /// before a byte of it is.
    #[test]
    fn the_blob_ceiling_reads_its_last_byte_and_refuses_the_next() {
        let mut blob = vec![0x08];
        blob.resize(MAX_CLR_SIG_BYTES, 0);
        let decoded = decode_type_spec_signature(&blob).expect("at the ceiling");
        assert_eq!(decoded.trailing, MAX_CLR_SIG_BYTES - 1);
        blob.push(0);
        let error = decode_type_spec_signature(&blob).expect_err("one byte past");
        assert_eq!(
            error,
            SigError::BlobCeiling {
                len: MAX_CLR_SIG_BYTES + 1
            }
        );
        assert_eq!(error.code(), diagnostics::CLR_SIGNATURE_CEILING);
        assert!(error.to_string().contains("MAX_CLR_SIG_BYTES"));
        for decode in [
            |b: &[u8]| decode_method_signature(b).map(|_| ()),
            |b: &[u8]| decode_field_signature(b).map(|_| ()),
            |b: &[u8]| decode_member_ref_signature(b).map(|_| ()),
        ] {
            assert!(matches!(decode(&blob), Err(SigError::BlobCeiling { .. })));
        }
    }

    #[test]
    fn every_refusal_has_a_registered_code() {
        for error in [
            SigError::Truncated { at: 0 },
            SigError::DepthCeiling { at: 0 },
        ] {
            let code = error.code();
            assert!(
                diagnostics::REGISTRY.iter().any(|e| e.code == code),
                "{code}"
            );
            assert_eq!(error.to_refusal("MethodDef 0x06000001").code, code);
        }
    }
}
