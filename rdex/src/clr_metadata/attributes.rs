//! Custom-attribute values and constants decoded — task R9 slice T2.
//!
//! # What this reads
//!
//! * A `CustomAttribute` row's value blob (ECMA-335 II.23.3), against its
//!   constructor's signature: the fixed arguments, then the named ones
//!   ([`decode_attribute_value`], and [`AttributeContext::decode`] for a row
//!   of a read image). This is where Win32 metadata keeps what a prototype
//!   needs besides its types: `SupportedArchitecture`, `NativeTypedef`,
//!   `Const`, `NativeBitfield` (one attribute per bit-field, several on one
//!   storage field), `NativeArrayInfo`, `MemorySize`, `RAIIFree`,
//!   `DoesNotReturn`, `Guid`, `UnmanagedFunctionPointer` and the rest.
//! * A `Constant` row's value blob (II.22.9, [`decode_constant`]): an enum's
//!   constants, a field's or a parameter's default.
//!
//! Types are kept as the blob names them — a token, or a serialized type
//! name — and resolved by the caller through [`AttributeTypes`]: whether a
//! type is `System.Type`, and an enum's underlying type. [`LocalTypes`]
//! answers from one image's own `TypeDef`s and `TypeRef`s; resolving a
//! reference into another file is the type universe's (slice T3a).
//!
//! # Whose grammar
//!
//! `System.Reflection.Metadata`'s `CustomAttribute.DecodeValue` and
//! `BlobReader.ReadConstant`, which `tests/clr_metadata_host_oracle.rs`
//! holds this to value for value. Where SRM is **looser** than ECMA-335 the
//! place is kept in [`DecodedValue::non_canonical`] (a type code written in
//! more than one byte, a boolean byte other than 0 or 1, a constructor
//! header other than `HASTHIS`, a `STRING` constant of an odd length), and
//! bytes after the value in [`DecodedValue::trailing`]; nothing is accepted
//! silently. A string is its bytes decoded as UTF-8 with each invalid
//! sequence replaced, NULs included — measured: SRM 10.0 keeps a trailing
//! NUL (`"ends in NUL\0"` in the fixture), though older SRM sources trim
//! it.
//!
//! Where this decoder is **stricter**, it is named: a type token whose row
//! does not fit 24 bits, and the ceilings below.
//!
//! # Ceilings
//!
//! A value blob longer than [`MAX_CLR_ATTR_BLOB_BYTES`] is refused before a
//! byte of it is read. Every argument, array element and named argument
//! consumes at least one byte, and an array's count is held to the bytes
//! left before anything is reserved, so this bounds the tree's size and
//! memory. A boxed `object` argument may hold an array of boxed arguments,
//! and so on: [`MAX_CLR_ATTR_DEPTH`] bounds that nesting and the stack
//! (SRM has no bound). The constructor's parameter count is held to
//! [`MAX_CLR_SIG_PARAMS`], its signature to [`MAX_CLR_SIG_BYTES`]. A
//! constant needs no ceiling of its own ([`decode_constant`]).
//!
//! Each refusal is a named [`AttrError`] with its registry code, and it
//! refuses that one attribute or constant: `PE0130` malformed, `PE0131` a
//! ceiling, `PE0132` a type the caller could not resolve (codes allocated at
//! merge).

use core::fmt;

use super::interop::ConstantRow;
use super::sig::{self, Primitive, SigType, header};
use super::{
    ManagedCustomAttribute, ManagedImage, ManagedMemberRef, ManagedTypeSpec, Token, compressed_u32,
    table,
};
use crate::diagnostics::{self, Refusal};
use crate::limits::{
    MAX_CLR_ATTR_BLOB_BYTES, MAX_CLR_ATTR_DEPTH, MAX_CLR_NESTING_DEPTH, MAX_CLR_SIG_BYTES,
    MAX_CLR_SIG_DEPTH, MAX_CLR_SIG_PARAMS, MAX_CLR_TABLE_ROWS,
};

/// `SerializationTypeCode`s past the element types (ECMA-335 II.23.3).
pub mod serialization {
    /// `SZARRAY`, as the element type.
    pub const SZARRAY: u32 = 0x1D;
    /// `System.Type`, written as its serialized name.
    pub const TYPE: u32 = 0x50;
    /// A boxed value: its type code, then the value.
    pub const TAGGED_OBJECT: u32 = 0x51;
    /// A named argument that is a field.
    pub const FIELD: u32 = 0x53;
    /// A named argument that is a property.
    pub const PROPERTY: u32 = 0x54;
    /// An enum, written as its serialized type name.
    pub const ENUM: u32 = 0x55;
}

/// An enum type as an attribute names it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EnumName {
    /// A constructor parameter's `TypeDef` or `TypeRef`.
    Token(Token),
    /// A named argument's (or a boxed value's) serialized type name, as
    /// written.
    Serialized(String),
}

/// An argument's declared type.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AttrType {
    /// `bool`, `char`, the integers, the floats, or `string`.
    Primitive(Primitive),
    /// `System.Type`: the constructor parameter's token, or `None` for a
    /// named argument's type code `0x50`.
    SystemType(Option<Token>),
    /// `object`: the value is boxed, its own type written before it.
    Object,
    /// An enum, and its underlying type as the caller resolved it.
    Enum {
        /// The enum.
        name: EnumName,
        /// Its underlying type.
        underlying: Primitive,
    },
    /// A single-dimensional array of the element type.
    SzArray(Box<AttrType>),
}

/// An argument's value.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AttrValue {
    /// A `bool` (any non-zero byte is `true`, as SRM reads it; one other
    /// than 1 is recorded in [`DecodedValue::non_canonical`]).
    Bool(bool),
    /// A `char`: a UTF-16 code unit.
    Char(u16),
    /// `int8`.
    I1(i8),
    /// `unsigned int8`.
    U1(u8),
    /// `int16`.
    I2(i16),
    /// `unsigned int16`.
    U2(u16),
    /// `int32`.
    I4(i32),
    /// `unsigned int32`.
    U4(u32),
    /// `int64`.
    I8(i64),
    /// `unsigned int64`.
    U8(u64),
    /// `float32`, its bits.
    R4(u32),
    /// `float64`, its bits.
    R8(u64),
    /// A string (`None`: the null string, `0xFF`).
    String(Option<String>),
    /// A `System.Type`, its serialized name (`None`: null).
    Type(Option<String>),
    /// An array (`None`: the null array, length `0xFFFFFFFF`): its
    /// elements, each under the array's element type (an `object[]`'s
    /// elements are [`AttrValue::Boxed`], each with its own type).
    Array(Option<Vec<AttrValue>>),
    /// A boxed value (an argument of type `object`): its own type and value
    /// (SRM's `CustomAttributeTypedArgument` carries this inner type as the
    /// argument's type).
    Boxed(Box<AttrArg>),
}

/// One argument: its declared type and its value. An enum's value is its
/// underlying type's.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct AttrArg {
    /// The declared type.
    pub ty: AttrType,
    /// The value.
    pub value: AttrValue,
}

/// Whether a named argument sets a field or a property.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NamedArgKind {
    /// `FIELD` (0x53).
    Field,
    /// `PROPERTY` (0x54).
    Property,
}

/// One named argument.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct NamedArg {
    /// Field or property.
    pub kind: NamedArgKind,
    /// Its name (`None`: written as the null string).
    pub name: Option<String>,
    /// Its type and value.
    pub arg: AttrArg,
}

/// A custom attribute's value.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct AttributeValue {
    /// The fixed arguments, one per constructor parameter.
    pub fixed: Vec<AttrArg>,
    /// The named arguments, in blob order.
    pub named: Vec<NamedArg>,
}

/// A `Constant`'s value (ECMA-335 II.22.9).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ConstantValue {
    /// `BOOLEAN`.
    Bool(bool),
    /// `CHAR`.
    Char(u16),
    /// `I1`.
    I1(i8),
    /// `U1`.
    U1(u8),
    /// `I2`.
    I2(i16),
    /// `U2`.
    U2(u16),
    /// `I4`.
    I4(i32),
    /// `U4`.
    U4(u32),
    /// `I8`.
    I8(i64),
    /// `U8`.
    U8(u64),
    /// `R4`, its bits.
    R4(u32),
    /// `R8`, its bits.
    R8(u64),
    /// `STRING`: the UTF-16 code units, as written (a lone surrogate kept).
    String(Vec<u16>),
    /// `CLASS` with a four-byte zero: the null reference.
    NullRef,
}

impl ConstantValue {
    /// An integral or boolean or character constant as its 64-bit
    /// two's-complement image, read with its own type's signedness (what an
    /// enum value is stored as, design §1); `None` for a float, a string
    /// or null.
    pub fn bits(&self) -> Option<u64> {
        Some(match *self {
            ConstantValue::Bool(b) => u64::from(b),
            ConstantValue::Char(c) => u64::from(c),
            ConstantValue::I1(v) => v as i64 as u64,
            ConstantValue::U1(v) => u64::from(v),
            ConstantValue::I2(v) => v as i64 as u64,
            ConstantValue::U2(v) => u64::from(v),
            ConstantValue::I4(v) => v as i64 as u64,
            ConstantValue::U4(v) => u64::from(v),
            ConstantValue::I8(v) => v as u64,
            ConstantValue::U8(v) => v,
            _ => return None,
        })
    }
}

/// A decoded value, how many bytes of its blob were left after it, and
/// where it departs from ECMA-335's encoding.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct DecodedValue<T> {
    /// The value.
    pub value: T,
    /// Bytes of the value blob after the value (0 for every blob a
    /// compiler writes).
    pub trailing: usize,
    /// Every place read as the host's reader reads it where ECMA-335 says
    /// otherwise, in reading order (empty for every blob a compiler
    /// writes).
    pub non_canonical: Vec<ValueNonCanonical>,
}

impl<T> DecodedValue<T> {
    /// No [`non_canonical`](Self::non_canonical) place and nothing
    /// trailing.
    pub fn is_canonical(&self) -> bool {
        self.non_canonical.is_empty() && self.trailing == 0
    }
}

/// Which blob a position is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Blob {
    /// The constructor's signature.
    Signature,
    /// The value blob.
    Value,
    /// The generic attribute's `TypeSpec` (its type arguments).
    GenericContext,
}

impl fmt::Display for Blob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Blob::Signature => "the constructor's signature",
            Blob::Value => "the value blob",
            Blob::GenericContext => "the attribute type's TypeSpec",
        })
    }
}

/// One place a value departs from ECMA-335's encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ValueNonCanonical {
    /// The blob.
    pub blob: Blob,
    /// The byte offset in it.
    pub at: usize,
    /// What departs.
    pub kind: ValueNonCanonicalKind,
}

/// What departs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ValueNonCanonicalKind {
    /// A type code (an element type, a serialization type, a named
    /// argument's kind) written in more than one byte; ECMA-335 makes each
    /// one byte.
    WideTypeCode {
        /// The value read.
        code: u32,
        /// The bytes it took.
        width: u8,
    },
    /// A boolean byte other than 0 or 1 (read as `true`).
    BooleanByte {
        /// The byte.
        byte: u8,
    },
    /// A constructor signature whose header is not `HASTHIS DEFAULT`
    /// (0x20), as II.23.3 has it.
    ConstructorHeader {
        /// The header.
        header: u8,
    },
    /// A `STRING` constant of an odd number of bytes: the last byte is not
    /// a code unit and is not read.
    OddStringLength,
}

/// Why one attribute's or one constant's value was not decoded. Each names
/// the blob and the byte offset; the registry code is
/// [`code`](Self::code).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AttrError {
    /// A blob ended before the value did.
    Truncated {
        /// The blob.
        blob: Blob,
        /// Where the next byte was needed.
        at: usize,
    },
    /// A compressed integer whose first byte no encoding has.
    BadCompressedInteger {
        /// The blob.
        blob: Blob,
        /// Its offset.
        at: usize,
        /// The byte.
        byte: u8,
    },
    /// The value blob does not start with the prolog `0x0001`.
    BadProlog {
        /// The two bytes, little-endian.
        found: u16,
    },
    /// The constructor's signature header is not a non-generic method's.
    ConstructorHeader {
        /// The header.
        header: u8,
    },
    /// The constructor does not return `void`.
    ConstructorReturn {
        /// Its offset.
        at: usize,
        /// The element type read.
        code: u32,
    },
    /// The constructor token is neither a `MethodDef` nor a `MemberRef`,
    /// or names no row of its table.
    Constructor {
        /// The token.
        token: Token,
    },
    /// A type the position does not allow: a parameter type no attribute
    /// argument can have, a serialization type code, an enum's underlying
    /// type that is no attribute argument type, or a `STRING`/`CLASS`
    /// constant's type byte past the standard's.
    UnexpectedType {
        /// The blob.
        blob: Blob,
        /// Its offset.
        at: usize,
        /// The code read.
        code: u32,
    },
    /// A type token that is nil, of no `TypeDef`/`TypeRef` table, or that
    /// names no row of its table ([`AttributeTypes::names_a_row`]).
    BadTypeToken {
        /// The blob.
        blob: Blob,
        /// Its offset.
        at: usize,
        /// The encoded value.
        value: u32,
    },
    /// A type token whose row does not fit a token's 24 bits: refused, where
    /// SRM ORs the high bits into the table byte (and so reads TypeRef row
    /// 0x1000001 as row 1 — measured by the host oracle).
    TypeTokenRowOutOfRange {
        /// The blob.
        blob: Blob,
        /// Its offset.
        at: usize,
        /// The encoded value.
        value: u32,
    },
    /// An array of arrays (`SZARRAY SZARRAY`), which II.23.3 does not
    /// allow.
    JaggedArray {
        /// The blob.
        blob: Blob,
        /// Its offset.
        at: usize,
    },
    /// An array length below -1.
    NegativeArrayLength {
        /// Its offset.
        at: usize,
        /// The length.
        length: i32,
    },
    /// A named argument's kind is neither `FIELD` nor `PROPERTY`.
    NamedArgumentKind {
        /// Its offset.
        at: usize,
        /// The code read.
        code: u32,
    },
    /// A string's first byte is neither a compressed length nor `0xFF`.
    BadString {
        /// The blob.
        blob: Blob,
        /// Its offset.
        at: usize,
        /// The byte.
        byte: u8,
    },
    /// A generic parameter (`VAR`) with no generic attribute type to read
    /// it from, or whose number is not below the type's argument count, or
    /// a generic attribute type that is no `GENERICINST` of a class or
    /// value type.
    GenericParameter {
        /// The blob.
        blob: Blob,
        /// Its offset.
        at: usize,
    },
    /// The caller could not say whether a type is an enum, or what its
    /// underlying type is ([`AttributeTypes`]).
    Unresolved {
        /// The type as the blob names it.
        name: EnumName,
    },
    /// A `NullRef` constant whose four bytes are not zero.
    NullReferenceNotZero {
        /// The value read.
        value: u32,
    },
    /// A `Constant` row whose value the `#Blob` heap does not hold: its
    /// offset is past the heap, or its length runs past it
    /// ([`super::interop::InteropDeparture::ConstantValueNotInHeap`]; task
    /// FUZZ). SRM's `ReadConstant` of it throws.
    ValueNotInHeap {
        /// The `#Blob` offset the row names.
        offset: u32,
    },
    /// An attribute's value blob longer than [`MAX_CLR_ATTR_BLOB_BYTES`], or
    /// a constructor signature (or generic attribute `TypeSpec`) longer
    /// than [`MAX_CLR_SIG_BYTES`], refused before it is read.
    BlobCeiling {
        /// The blob.
        blob: Blob,
        /// Its length.
        len: usize,
    },
    /// Boxed values nested past [`MAX_CLR_ATTR_DEPTH`], or a generic
    /// context's type nested past [`MAX_CLR_SIG_DEPTH`].
    DepthCeiling {
        /// The blob.
        blob: Blob,
        /// Where the level too deep starts.
        at: usize,
    },
    /// A constructor with more than [`MAX_CLR_SIG_PARAMS`] parameters.
    ParamsCeiling {
        /// The count's offset.
        at: usize,
        /// The count.
        count: u32,
    },
}

impl AttrError {
    /// The registry code: `PE0130` malformed, `PE0131` a ceiling, `PE0132`
    /// an unresolved type.
    pub fn code(&self) -> &'static str {
        match self {
            AttrError::BlobCeiling { .. }
            | AttrError::DepthCeiling { .. }
            | AttrError::ParamsCeiling { .. } => diagnostics::CLR_VALUE_CEILING,
            AttrError::TypeTokenRowOutOfRange { .. } => diagnostics::CLR_VALUE_MALFORMED,
            AttrError::Unresolved { .. } => diagnostics::CLR_VALUE_TYPE_UNRESOLVED,
            AttrError::Truncated { .. }
            | AttrError::BadCompressedInteger { .. }
            | AttrError::BadProlog { .. }
            | AttrError::ConstructorHeader { .. }
            | AttrError::ConstructorReturn { .. }
            | AttrError::Constructor { .. }
            | AttrError::UnexpectedType { .. }
            | AttrError::BadTypeToken { .. }
            | AttrError::JaggedArray { .. }
            | AttrError::NegativeArrayLength { .. }
            | AttrError::NamedArgumentKind { .. }
            | AttrError::BadString { .. }
            | AttrError::GenericParameter { .. }
            | AttrError::NullReferenceNotZero { .. }
            | AttrError::ValueNotInHeap { .. } => diagnostics::CLR_VALUE_MALFORMED,
        }
    }

    /// This refusal as a [`Refusal`] on `subject` (the row, as the caller
    /// names it).
    pub fn to_refusal(&self, subject: impl Into<String>) -> Refusal {
        Refusal::new(
            diagnostics::Severity::Refused,
            subject,
            self.to_string(),
            self.code(),
        )
    }
}

impl fmt::Display for AttrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AttrError::Truncated { blob, at } => {
                write!(f, "{blob} ends at byte {at}, inside the value")
            }
            AttrError::BadCompressedInteger { blob, at, byte } => write!(
                f,
                "byte {at} of {blob} starts a compressed integer with 0x{byte:02X}, which no encoding of ECMA-335 II.23.2 has"
            ),
            AttrError::BadProlog { found } => write!(
                f,
                "the value blob starts with 0x{found:04X}, not the prolog 0x0001"
            ),
            AttrError::ConstructorHeader { header } => write!(
                f,
                "the constructor's signature header 0x{header:02X} is not a non-generic method's"
            ),
            AttrError::ConstructorReturn { at, code } => write!(
                f,
                "byte {at} of the constructor's signature gives it the return type 0x{code:02X}, not void"
            ),
            AttrError::Constructor { token } => write!(
                f,
                "the constructor {token} is not a MethodDef or MemberRef row of this module"
            ),
            AttrError::UnexpectedType { blob, at, code } => write!(
                f,
                "byte {at} of {blob} holds the type code 0x{code:02X}, which no attribute argument or constant has there"
            ),
            AttrError::BadTypeToken { blob, at, value } => write!(
                f,
                "byte {at} of {blob} encodes the type token 0x{value:X}, which is nil or names no TypeDef or TypeRef row"
            ),
            AttrError::TypeTokenRowOutOfRange { blob, at, value } => write!(
                f,
                "byte {at} of {blob} encodes the type token 0x{value:X}, whose row 0x{:X} does not fit a token's 24 bits",
                value >> 2
            ),
            AttrError::JaggedArray { blob, at } => write!(
                f,
                "byte {at} of {blob} makes an array of arrays, which ECMA-335 II.23.3 does not allow"
            ),
            AttrError::NegativeArrayLength { at, length } => write!(
                f,
                "byte {at} of the value blob gives an array the length {length}"
            ),
            AttrError::NamedArgumentKind { at, code } => write!(
                f,
                "byte {at} of the value blob gives a named argument the kind 0x{code:02X}, neither FIELD (0x53) nor PROPERTY (0x54)"
            ),
            AttrError::BadString { blob, at, byte } => write!(
                f,
                "byte {at} of {blob} starts a string with 0x{byte:02X}, neither a compressed length nor 0xFF"
            ),
            AttrError::GenericParameter { blob, at } => write!(
                f,
                "byte {at} of {blob} names a generic parameter the attribute's type does not supply"
            ),
            AttrError::Unresolved { name } => match name {
                EnumName::Token(token) => write!(
                    f,
                    "the argument type {token} is not System.Type, and the caller did not resolve it to an enum"
                ),
                EnumName::Serialized(name) => {
                    write!(f, "the enum type {name:?} was not resolved by the caller")
                }
            },
            AttrError::NullReferenceNotZero { value } => write!(
                f,
                "a null-reference constant holds 0x{value:08X}, not four zero bytes"
            ),
            AttrError::ValueNotInHeap { offset } => write!(
                f,
                "the constant's value at #Blob offset 0x{offset:X} is not in the heap (past it, or running past it)"
            ),
            AttrError::BlobCeiling { blob, len } => write!(
                f,
                "{blob} is {len} bytes long, more than {} ({}); it was not read",
                if *blob == Blob::Value {
                    "MAX_CLR_ATTR_BLOB_BYTES"
                } else {
                    "MAX_CLR_SIG_BYTES"
                },
                if *blob == Blob::Value {
                    MAX_CLR_ATTR_BLOB_BYTES
                } else {
                    MAX_CLR_SIG_BYTES
                }
            ),
            AttrError::DepthCeiling { blob, at } => write!(
                f,
                "byte {at} of {blob} starts a value nested deeper than {} ({}) levels",
                if *blob == Blob::Value {
                    "MAX_CLR_ATTR_DEPTH"
                } else {
                    "MAX_CLR_SIG_DEPTH"
                },
                if *blob == Blob::Value {
                    MAX_CLR_ATTR_DEPTH
                } else {
                    MAX_CLR_SIG_DEPTH
                }
            ),
            AttrError::ParamsCeiling { at, count } => write!(
                f,
                "byte {at} of the constructor's signature declares {count} parameters, more than MAX_CLR_SIG_PARAMS ({MAX_CLR_SIG_PARAMS})"
            ),
        }
    }
}

impl std::error::Error for AttrError {}

type Result<T> = std::result::Result<T, AttrError>;

/// What the decoder asks about a type it cannot know from the blob: the
/// caller's type universe.
pub trait AttributeTypes {
    /// Whether the `TypeDef` or `TypeRef` `ty` is a row of its table: one
    /// that is not is refused ([`AttrError::BadTypeToken`]), as SRM refuses
    /// it when it reads the row.
    fn names_a_row(&mut self, ty: Token) -> bool;
    /// Whether the `TypeDef` or `TypeRef` `ty` is `System.Type` (its
    /// argument is then a serialized type name).
    fn is_system_type(&mut self, ty: Token) -> bool;
    /// The underlying type of the enum `ty` (a `TypeDef` or `TypeRef`), or
    /// `None` when it is not known to be an enum.
    fn enum_underlying(&mut self, ty: Token) -> Option<Primitive>;
    /// The underlying type of the enum a serialized type name names
    /// (`Ns.Outer+Inner, Assembly, …`), or `None`.
    fn enum_underlying_by_name(&mut self, name: &str) -> Option<Primitive>;
}

/// The part of a serialized type name before its assembly: the text before
/// the first `,` outside `[...]` (a generic's type arguments carry their
/// own assembly names: ``Ns.G`1+E[[System.Int32, mscorlib]], Asm``).
pub fn serialized_type_name(name: &str) -> &str {
    let mut depth = 0i32;
    for (at, c) in name.char_indices() {
        match c {
            '[' => depth += 1,
            ']' => depth -= 1,
            ',' if depth == 0 => return &name[..at],
            _ => {}
        }
    }
    name
}

/// [`AttributeTypes`] from one image alone: its own `TypeDef`s answer as
/// enums, by token and by name; `System.Type` is a top-level `TypeRef` or
/// `TypeDef` named `System.Type`; a `TypeRef` to any other type is not
/// resolved (that is the type universe's, slice T3a).
///
/// An enum is a `TypeDef` whose base is `System.Enum` (a `TypeRef` or
/// `TypeDef` of that name); its underlying type is its first instance
/// field's (`value__`), when that field's signature is a primitive.
#[derive(Debug)]
pub struct LocalTypes<'a> {
    image: &'a ManagedImage,
    by_name: std::collections::BTreeMap<String, Option<Primitive>>,
}

impl<'a> LocalTypes<'a> {
    /// The resolver of `image`.
    pub fn new(image: &'a ManagedImage) -> LocalTypes<'a> {
        let mut by_name = std::collections::BTreeMap::new();
        for ty in &image.types {
            if let Some(underlying) = enum_underlying_of(image, ty.token) {
                by_name
                    .entry(ty.full_name.clone())
                    .and_modify(|seen: &mut Option<Primitive>| {
                        if *seen != Some(underlying) {
                            *seen = None;
                        }
                    })
                    .or_insert(Some(underlying));
            }
        }
        LocalTypes { image, by_name }
    }

    /// Every enum of the image by full name (`Ns.Outer+Inner`) and its
    /// underlying type; `None` where two enums of one name disagree.
    pub fn enums(&self) -> &std::collections::BTreeMap<String, Option<Primitive>> {
        &self.by_name
    }
}

/// `(namespace, name, is nested)` of a `TypeDef` or `TypeRef` of `image`.
fn type_name(image: &ManagedImage, ty: Token) -> Option<(&str, &str, bool)> {
    match ty.table() {
        table::TYPE_DEF => image
            .type_def(ty)
            .map(|t| (t.namespace.as_str(), t.name.as_str(), t.enclosing.is_some())),
        table::TYPE_REF if !ty.is_nil() => {
            let r = image.type_refs.get(ty.rid() as usize - 1)?;
            let nested = r
                .resolution_scope
                .is_some_and(|s| s.table() == table::TYPE_REF);
            Some((r.namespace.as_str(), r.name.as_str(), nested))
        }
        _ => None,
    }
}

/// The full name (`Ns.Outer+Inner`) of a `TypeRef` of `image`, its
/// enclosing `TypeRef`s followed by a loop bounded by
/// [`MAX_CLR_NESTING_DEPTH`]; `None` past it.
pub fn type_ref_full_name(image: &ManagedImage, ty: Token) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    let mut at = ty;
    loop {
        if at.table() != table::TYPE_REF || at.is_nil() || parts.len() > MAX_CLR_NESTING_DEPTH {
            return None;
        }
        let r = image.type_refs.get(at.rid() as usize - 1)?;
        parts.push(&r.name);
        match r.resolution_scope {
            Some(scope) if scope.table() == table::TYPE_REF => at = scope,
            _ => {
                let mut name = String::new();
                if !r.namespace.is_empty() {
                    name.push_str(&r.namespace);
                    name.push('.');
                }
                for (i, part) in parts.iter().rev().enumerate() {
                    if i > 0 {
                        name.push('+');
                    }
                    name.push_str(part);
                }
                return Some(name);
            }
        }
    }
}

/// Whether the `TypeDef` or `TypeRef` `ty` is a row of `image`.
pub fn names_a_row(image: &ManagedImage, ty: Token) -> bool {
    let rows = match ty.table() {
        table::TYPE_DEF => image.types.len(),
        table::TYPE_REF => image.type_refs.len(),
        _ => 0,
    };
    (1..=rows).contains(&(ty.rid() as usize))
}

/// Whether `ty` of `image` is a top-level type named `System.Type`.
pub fn is_system_type(image: &ManagedImage, ty: Token) -> bool {
    type_name(image, ty)
        .is_some_and(|(ns, name, nested)| !nested && ns == "System" && name == "Type")
}

/// The underlying type of the enum `TypeDef` `ty` of `image` (see
/// [`LocalTypes`]), or `None`.
pub fn enum_underlying_of(image: &ManagedImage, ty: Token) -> Option<Primitive> {
    let def = image.type_def(ty)?;
    let base = def.extends?;
    let (ns, name, nested) = type_name(image, base)?;
    if nested || ns != "System" || name != "Enum" {
        return None;
    }
    // `FieldAttributes.Static`.
    let field = def.fields.iter().find(|f| f.flags & 0x0010 == 0)?;
    match sig::decode_field_signature(&field.signature).ok()?.value.ty {
        SigType::Primitive(p) => Some(p),
        _ => None,
    }
}

impl AttributeTypes for LocalTypes<'_> {
    fn names_a_row(&mut self, ty: Token) -> bool {
        names_a_row(self.image, ty)
    }

    fn is_system_type(&mut self, ty: Token) -> bool {
        is_system_type(self.image, ty)
    }

    fn enum_underlying(&mut self, ty: Token) -> Option<Primitive> {
        enum_underlying_of(self.image, ty)
    }

    fn enum_underlying_by_name(&mut self, name: &str) -> Option<Primitive> {
        self.by_name
            .get(serialized_type_name(name))
            .copied()
            .flatten()
    }
}

/// An image's rows indexed for decoding its attributes: each
/// `CustomAttribute` row's constructor signature, and a generic attribute
/// type's `TypeSpec`, found by row number.
#[derive(Debug)]
pub struct AttributeContext<'a> {
    methods: Vec<&'a [u8]>,
    member_refs: &'a [ManagedMemberRef],
    type_specs: &'a [ManagedTypeSpec],
}

impl<'a> AttributeContext<'a> {
    /// The context of `image`, with its `TypeSpec` rows
    /// ([`super::read_type_specs`]).
    pub fn new(image: &'a ManagedImage, type_specs: &'a [ManagedTypeSpec]) -> AttributeContext<'a> {
        AttributeContext {
            methods: image
                .methods()
                .map(|(_, m)| m.signature.as_slice())
                .collect(),
            member_refs: &image.member_refs,
            type_specs,
        }
    }

    /// Decode `attribute`'s value against its constructor, resolving types
    /// through `types`.
    pub fn decode(
        &self,
        attribute: &ManagedCustomAttribute,
        types: &mut dyn AttributeTypes,
    ) -> Result<DecodedValue<AttributeValue>> {
        let ctor = attribute.constructor;
        let missing = AttrError::Constructor { token: ctor };
        let row = (ctor.rid() as usize)
            .checked_sub(1)
            .ok_or(missing.clone())?;
        let (signature, context) = match ctor.table() {
            table::METHOD_DEF => (*self.methods.get(row).ok_or(missing)?, None),
            table::MEMBER_REF => {
                let r = self.member_refs.get(row).ok_or(missing)?;
                let context = if r.parent.table() == table::TYPE_SPEC {
                    let spec = (r.parent.rid() as usize)
                        .checked_sub(1)
                        .and_then(|at| self.type_specs.get(at))
                        .ok_or(AttrError::Constructor { token: r.parent })?;
                    Some(spec.signature.as_slice())
                } else {
                    None
                };
                (r.signature.as_slice(), context)
            }
            _ => return Err(missing),
        };
        decode_attribute_value(signature, context, &attribute.value, types)
    }
}

/// Decode a custom attribute's value blob against its constructor's
/// signature, and — for a constructor of a generic attribute type — that
/// type's `TypeSpec` signature, which supplies what a `VAR` parameter is.
pub fn decode_attribute_value(
    ctor_signature: &[u8],
    generic_context: Option<&[u8]>,
    value: &[u8],
    types: &mut dyn AttributeTypes,
) -> Result<DecodedValue<AttributeValue>> {
    if value.len() > MAX_CLR_ATTR_BLOB_BYTES {
        return Err(AttrError::BlobCeiling {
            blob: Blob::Value,
            len: value.len(),
        });
    }
    for (blob, bytes) in [
        (Blob::Signature, Some(ctor_signature)),
        (Blob::GenericContext, generic_context),
    ] {
        if let Some(bytes) = bytes
            && bytes.len() > MAX_CLR_SIG_BYTES
        {
            return Err(AttrError::BlobCeiling {
                blob,
                len: bytes.len(),
            });
        }
    }
    let mut d = Decoder {
        sig: Reader::new(Blob::Signature, ctor_signature),
        value: Reader::new(Blob::Value, value),
        types,
        non_canonical: Vec::new(),
    };
    let prolog = d.value.u16()?;
    if prolog != 1 {
        return Err(AttrError::BadProlog { found: prolog });
    }
    let raw = d.sig.byte()?;
    if !header::is_method_kind(raw) || raw & header::GENERIC != 0 {
        return Err(AttrError::ConstructorHeader { header: raw });
    }
    if raw != header::HAS_THIS {
        d.note(
            Blob::Signature,
            0,
            ValueNonCanonicalKind::ConstructorHeader { header: raw },
        );
    }
    let count_at = d.sig.at;
    let count = d.sig.compressed()?;
    if count > MAX_CLR_SIG_PARAMS {
        return Err(AttrError::ParamsCeiling {
            at: count_at,
            count,
        });
    }
    let (code, at) = d.sig_type_code()?;
    if code != sig::element::VOID {
        return Err(AttrError::ConstructorReturn { at, code });
    }
    let context = match generic_context {
        Some(bytes) => d.generic_context(bytes)?,
        None => None,
    };
    // No list reserves from a count the file declares: each grows as its
    // entries decode, so what a decode holds is what it read, on a failing
    // path as on a succeeding one (fix round 1, review I1).
    let mut fixed = Vec::new();
    for _ in 0..count {
        let ty = d.fixed_type(context.as_ref(), false)?;
        fixed.push(d.argument(ty, 0)?);
    }
    let named_count = d.value.u16()?;
    let mut named = Vec::new();
    for _ in 0..named_count {
        let (code, at) = d.serialization_code(Blob::Value)?;
        let kind = match code {
            serialization::FIELD => NamedArgKind::Field,
            serialization::PROPERTY => NamedArgKind::Property,
            _ => return Err(AttrError::NamedArgumentKind { at, code }),
        };
        let ty = d.named_type(false)?;
        let name = d.string()?;
        let arg = d.argument(ty, 0)?;
        named.push(NamedArg { kind, name, arg });
    }
    Ok(DecodedValue {
        value: AttributeValue { fixed, named },
        trailing: d.value.left(),
        non_canonical: d.non_canonical,
    })
}

/// A position in one blob.
#[derive(Clone)]
struct Reader<'a> {
    blob: Blob,
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn new(blob: Blob, bytes: &'a [u8]) -> Reader<'a> {
        Reader { blob, bytes, at: 0 }
    }

    fn left(&self) -> usize {
        self.bytes.len() - self.at
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let bytes = self
            .at
            .checked_add(n)
            .and_then(|end| self.bytes.get(self.at..end))
            .ok_or(AttrError::Truncated {
                blob: self.blob,
                at: self.bytes.len(),
            })?;
        self.at += n;
        Ok(bytes)
    }

    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self) -> Result<u64> {
        let b = self.take(8)?;
        let mut out = [0u8; 8];
        out.copy_from_slice(b);
        Ok(u64::from_le_bytes(out))
    }

    /// A compressed integer and its width, or `None` without moving when
    /// the bytes here are not one (SRM's `ReadCompressedIntegerOrInvalid`).
    fn try_compressed(&mut self) -> Option<(u32, usize)> {
        let (value, width) = compressed_u32(&self.bytes[self.at..])?;
        self.at += width;
        Some((value, width))
    }

    /// A compressed integer, refused when the bytes here are not one.
    fn compressed(&mut self) -> Result<u32> {
        match self.try_compressed() {
            Some((value, _)) => Ok(value),
            None => Err(self.bad_compressed()),
        }
    }

    fn bad_compressed(&self) -> AttrError {
        match self.bytes.get(self.at) {
            Some(&byte) if byte & 0xE0 == 0xE0 => AttrError::BadCompressedInteger {
                blob: self.blob,
                at: self.at,
                byte,
            },
            _ => AttrError::Truncated {
                blob: self.blob,
                at: self.bytes.len(),
            },
        }
    }
}

/// The generic attribute type's arguments: its `TypeSpec` read past
/// `GENERICINST`, the kind and the type token, standing at the count.
struct GenericContext<'a> {
    args: Reader<'a>,
}

struct Decoder<'a, 't> {
    sig: Reader<'a>,
    value: Reader<'a>,
    types: &'t mut dyn AttributeTypes,
    non_canonical: Vec<ValueNonCanonical>,
}

/// The primitives an attribute argument (or an enum under one) may be.
fn is_argument_primitive(p: Primitive) -> bool {
    matches!(
        p,
        Primitive::Boolean
            | Primitive::Char
            | Primitive::I1
            | Primitive::U1
            | Primitive::I2
            | Primitive::U2
            | Primitive::I4
            | Primitive::U4
            | Primitive::I8
            | Primitive::U8
            | Primitive::R4
            | Primitive::R8
            | Primitive::String
    )
}

impl<'a> Decoder<'a, '_> {
    fn note(&mut self, blob: Blob, at: usize, kind: ValueNonCanonicalKind) {
        self.non_canonical
            .push(ValueNonCanonical { blob, at, kind });
    }

    /// A type code read as SRM's `ReadSignatureTypeCode` or
    /// `ReadSerializationTypeCode` reads it: a compressed integer, where a
    /// malformed one or one past a byte is no code at all (`u32::MAX`);
    /// noted when it took more than one byte.
    fn code_in(&mut self, which: Blob) -> (u32, usize) {
        let reader = match which {
            Blob::Signature => &mut self.sig,
            _ => &mut self.value,
        };
        let at = reader.at;
        // The reader's own blob, not `which`: while a `VAR` is resolved the
        // generic context's reader stands in `self.sig` (fix round 1,
        // review M5).
        let blob = reader.blob;
        match reader.try_compressed() {
            Some((code, width)) if code <= 0xFF => {
                if width > 1 {
                    self.note(
                        blob,
                        at,
                        ValueNonCanonicalKind::WideTypeCode {
                            code,
                            width: width as u8,
                        },
                    );
                }
                (code, at)
            }
            _ => (u32::MAX, at),
        }
    }

    fn sig_type_code(&mut self) -> Result<(u32, usize)> {
        Ok(self.code_in(Blob::Signature))
    }

    fn serialization_code(&mut self, which: Blob) -> Result<(u32, usize)> {
        Ok(self.code_in(which))
    }

    /// A `TypeDefOrRefEncoded` token in `reader` (II.23.2.8): a `TypeDef`
    /// or `TypeRef` whose row is not nil and fits 24 bits.
    fn type_token(reader: &mut Reader<'_>) -> Result<Token> {
        let at = reader.at;
        let Some((value, _)) = reader.try_compressed() else {
            return Err(AttrError::BadTypeToken {
                blob: reader.blob,
                at,
                value: u32::MAX,
            });
        };
        let bad = AttrError::BadTypeToken {
            blob: reader.blob,
            at,
            value,
        };
        let table = match value & 3 {
            0 => table::TYPE_DEF,
            1 => table::TYPE_REF,
            _ => return Err(bad),
        };
        let row = value >> 2;
        if row == 0 {
            return Err(bad);
        }
        if row > MAX_CLR_TABLE_ROWS {
            return Err(AttrError::TypeTokenRowOutOfRange {
                blob: reader.blob,
                at,
                value,
            });
        }
        Ok(Token::new(table, row))
    }

    /// The generic attribute type's `TypeSpec`: `GENERICINST`, `CLASS` or
    /// `VALUETYPE`, the type token, and the arguments after it; `None`
    /// when the `TypeSpec` is not a `GENERICINST` (SRM then has no context
    /// to read a `VAR` from).
    fn generic_context(&mut self, bytes: &'a [u8]) -> Result<Option<GenericContext<'a>>> {
        let mut r = Reader::new(Blob::GenericContext, bytes);
        match r.try_compressed() {
            Some((code, _)) if code == sig::element::GENERICINST => {}
            _ => return Ok(None),
        }
        let at = r.at;
        let kind = r.compressed()?;
        if kind != sig::element::CLASS && kind != sig::element::VALUETYPE {
            return Err(AttrError::GenericParameter {
                blob: Blob::GenericContext,
                at,
            });
        }
        // The type token: read and not judged, as SRM reads it.
        let _ = r.try_compressed();
        Ok(Some(GenericContext { args: r }))
    }

    /// A constructor parameter's type (SRM's `DecodeFixedArgumentType`),
    /// read from the signature, or — for a `VAR` — from the generic
    /// context's argument it names.
    fn fixed_type(
        &mut self,
        context: Option<&GenericContext<'a>>,
        element: bool,
    ) -> Result<AttrType> {
        let (code, at) = self.sig_type_code()?;
        self.fixed_type_after(code, at, context, element)
    }

    fn fixed_type_after(
        &mut self,
        code: u32,
        at: usize,
        context: Option<&GenericContext<'a>>,
        element: bool,
    ) -> Result<AttrType> {
        use sig::element as e;
        let blob = self.sig.blob;
        if code == e::OBJECT {
            return Ok(AttrType::Object);
        }
        if let Some(p) = Primitive::from_element(code)
            && is_argument_primitive(p)
        {
            return Ok(AttrType::Primitive(p));
        }
        match code {
            e::CLASS | e::VALUETYPE => {
                let token_at = self.sig.at;
                let token = Self::type_token(&mut self.sig)?;
                if !self.types.names_a_row(token) {
                    return Err(AttrError::BadTypeToken {
                        blob: self.sig.blob,
                        at: token_at,
                        value: token.0,
                    });
                }
                if self.types.is_system_type(token) {
                    return Ok(AttrType::SystemType(Some(token)));
                }
                let underlying =
                    self.types
                        .enum_underlying(token)
                        .ok_or(AttrError::Unresolved {
                            name: EnumName::Token(token),
                        })?;
                Ok(AttrType::Enum {
                    name: EnumName::Token(token),
                    underlying,
                })
            }
            e::SZARRAY => {
                if element {
                    return Err(AttrError::JaggedArray { blob, at });
                }
                Ok(AttrType::SzArray(Box::new(self.fixed_type(context, true)?)))
            }
            e::VAR => {
                let Some(context) = context else {
                    return Err(AttrError::GenericParameter { blob, at });
                };
                let index = self.sig.compressed()?;
                let mut args = context.args.clone();
                let count = args.compressed()?;
                if index >= count {
                    return Err(AttrError::GenericParameter { blob, at });
                }
                for _ in 0..index {
                    skip_type(&mut args, 0)?;
                }
                // The argument is read as a parameter type is, from the
                // context and with no context of its own.
                let saved = std::mem::replace(&mut self.sig, args);
                let ty = self.fixed_type(None, element);
                self.sig = saved;
                ty
            }
            _ => Err(AttrError::UnexpectedType { blob, at, code }),
        }
    }

    /// A named argument's (or a boxed value's) type, from the value blob
    /// (SRM's `DecodeNamedArgumentType`).
    fn named_type(&mut self, element: bool) -> Result<AttrType> {
        let (code, at) = self.serialization_code(Blob::Value)?;
        if let Some(p) = Primitive::from_element(code)
            && is_argument_primitive(p)
        {
            return Ok(AttrType::Primitive(p));
        }
        match code {
            serialization::TYPE => Ok(AttrType::SystemType(None)),
            serialization::TAGGED_OBJECT => Ok(AttrType::Object),
            serialization::SZARRAY => {
                if element {
                    return Err(AttrError::JaggedArray {
                        blob: Blob::Value,
                        at,
                    });
                }
                Ok(AttrType::SzArray(Box::new(self.named_type(true)?)))
            }
            serialization::ENUM => {
                let name = self.string()?;
                let Some(name) = name else {
                    return Err(AttrError::Unresolved {
                        name: EnumName::Serialized(String::new()),
                    });
                };
                let underlying = self.types.enum_underlying_by_name(&name).ok_or_else(|| {
                    AttrError::Unresolved {
                        name: EnumName::Serialized(name.clone()),
                    }
                })?;
                Ok(AttrType::Enum {
                    name: EnumName::Serialized(name),
                    underlying,
                })
            }
            _ => Err(AttrError::UnexpectedType {
                blob: Blob::Value,
                at,
                code,
            }),
        }
    }

    /// A `SerString` (II.23.3): a compressed length and UTF-8, or `0xFF`
    /// for null. Decoded as SRM decodes it: invalid UTF-8 replaced, every
    /// character kept.
    fn string(&mut self) -> Result<Option<String>> {
        let at = self.value.at;
        let Some((len, _)) = self.value.try_compressed() else {
            // Not a length: `0xFF` is the null string, any other `111xxxxx`
            // first byte is no string, and a length cut short by the blob's
            // end is a truncation (fix round 1, review N3).
            return match self.value.bad_compressed() {
                AttrError::BadCompressedInteger { byte: 0xFF, .. } => {
                    self.value.at += 1;
                    Ok(None)
                }
                AttrError::BadCompressedInteger { byte, .. } => Err(AttrError::BadString {
                    blob: Blob::Value,
                    at,
                    byte,
                }),
                truncated => Err(truncated),
            };
        };
        let bytes = self.value.take(len as usize)?;
        Ok(Some(String::from_utf8_lossy(bytes).into_owned()))
    }

    /// An argument of type `ty` (SRM's `DecodeArgument`).
    fn argument(&mut self, ty: AttrType, depth: usize) -> Result<AttrArg> {
        let value = self.value_of(&ty, depth)?;
        Ok(AttrArg { ty, value })
    }

    /// A value of type `ty`; `depth` counts the boxed values around it.
    fn value_of(&mut self, ty: &AttrType, depth: usize) -> Result<AttrValue> {
        let at = self.value.at;
        Ok(match ty {
            AttrType::Object => {
                // A boxed value is one level: at most MAX_CLR_ATTR_DEPTH of
                // them around any value (a boxed `object[]` holds boxed
                // values).
                if depth == MAX_CLR_ATTR_DEPTH {
                    return Err(AttrError::DepthCeiling {
                        blob: Blob::Value,
                        at,
                    });
                }
                let inner = self.named_type(false)?;
                // A box's own type is never `object` again: SRM reads the
                // value under the type it just read, and has no case for a
                // second tag.
                if inner == AttrType::Object {
                    return Err(AttrError::UnexpectedType {
                        blob: Blob::Value,
                        at,
                        code: serialization::TAGGED_OBJECT,
                    });
                }
                AttrValue::Boxed(Box::new(self.argument(inner, depth + 1)?))
            }
            AttrType::Primitive(p) => self.primitive(*p, at)?,
            AttrType::Enum { underlying, .. } => {
                if !is_argument_primitive(*underlying) {
                    return Err(AttrError::UnexpectedType {
                        blob: Blob::Value,
                        at,
                        code: underlying.element(),
                    });
                }
                self.primitive(*underlying, at)?
            }
            AttrType::SystemType(_) => AttrValue::Type(self.string()?),
            AttrType::SzArray(element) => {
                let length = self.value.u32()? as i32;
                match length {
                    -1 => AttrValue::Array(None),
                    length if length < 0 => {
                        return Err(AttrError::NegativeArrayLength { at, length });
                    }
                    length => {
                        // Every element takes a byte at least: a count the
                        // blob cannot hold is refused at once. Nothing is
                        // reserved from the count: arrays open one inside
                        // another may each claim every byte left, so the
                        // elements grow as they decode, and what the decode
                        // holds is what it read (fix round 1, review I1).
                        // The elements are values under the one element
                        // type, so memory is per byte read.
                        if length as usize > self.value.left() {
                            return Err(AttrError::Truncated {
                                blob: Blob::Value,
                                at: self.value.bytes.len(),
                            });
                        }
                        let mut elements = Vec::new();
                        for _ in 0..length {
                            elements.push(self.value_of(element, depth)?);
                        }
                        AttrValue::Array(Some(elements))
                    }
                }
            }
        })
    }

    fn primitive(&mut self, p: Primitive, at: usize) -> Result<AttrValue> {
        let v = &mut self.value;
        Ok(match p {
            Primitive::Boolean => {
                let byte = v.byte()?;
                if byte > 1 {
                    self.note(Blob::Value, at, ValueNonCanonicalKind::BooleanByte { byte });
                }
                AttrValue::Bool(byte != 0)
            }
            Primitive::Char => AttrValue::Char(v.u16()?),
            Primitive::I1 => AttrValue::I1(v.byte()? as i8),
            Primitive::U1 => AttrValue::U1(v.byte()?),
            Primitive::I2 => AttrValue::I2(v.u16()? as i16),
            Primitive::U2 => AttrValue::U2(v.u16()?),
            Primitive::I4 => AttrValue::I4(v.u32()? as i32),
            Primitive::U4 => AttrValue::U4(v.u32()?),
            Primitive::I8 => AttrValue::I8(v.u64()? as i64),
            Primitive::U8 => AttrValue::U8(v.u64()?),
            Primitive::R4 => AttrValue::R4(v.u32()?),
            Primitive::R8 => AttrValue::R8(v.u64()?),
            Primitive::String => AttrValue::String(self.string()?),
            other => {
                return Err(AttrError::UnexpectedType {
                    blob: Blob::Value,
                    at,
                    code: other.element(),
                });
            }
        })
    }
}

/// Skip one type of a generic context's argument list (ECMA-335
/// II.23.2.12), bounded by [`MAX_CLR_SIG_DEPTH`].
fn skip_type(r: &mut Reader<'_>, depth: usize) -> Result<()> {
    use sig::element as e;
    let at = r.at;
    if depth == MAX_CLR_SIG_DEPTH {
        return Err(AttrError::DepthCeiling { blob: r.blob, at });
    }
    let code = r.compressed()?;
    if Primitive::from_element(code).is_some() {
        return Ok(());
    }
    match code {
        e::PTR | e::BYREF | e::PINNED | e::SZARRAY => skip_type(r, depth + 1),
        e::CLASS | e::VALUETYPE => {
            r.compressed()?;
            Ok(())
        }
        e::VAR | e::MVAR => {
            r.compressed()?;
            Ok(())
        }
        e::CMOD_REQD | e::CMOD_OPT => {
            r.compressed()?;
            skip_type(r, depth + 1)
        }
        e::ARRAY => {
            skip_type(r, depth + 1)?;
            r.compressed()?;
            for _ in 0..r.compressed()? {
                r.compressed()?;
            }
            for _ in 0..r.compressed()? {
                r.compressed()?;
            }
            Ok(())
        }
        e::GENERICINST => {
            skip_type(r, depth + 1)?;
            for _ in 0..r.compressed()? {
                skip_type(r, depth + 1)?;
            }
            Ok(())
        }
        e::FNPTR => {
            let raw = r.byte()?;
            if raw & header::GENERIC != 0 {
                r.compressed()?;
            }
            let count = r.compressed()?;
            skip_type(r, depth + 1)?;
            for _ in 0..count {
                skip_type(r, depth + 1)?;
            }
            Ok(())
        }
        _ => Err(AttrError::UnexpectedType {
            blob: r.blob,
            at,
            code,
        }),
    }
}

/// Decode a `Constant` row's value (ECMA-335 II.22.9), as SRM's
/// `ReadConstant` reads it: the type byte names a primitive, `STRING`
/// (every byte of the blob, UTF-16) or `CLASS` (a null reference, four zero
/// bytes). Bytes after a primitive or a null reference are counted in
/// [`DecodedValue::trailing`].
///
/// No ceiling of its own: the value holds at most the blob's own bytes (a
/// string's code units), so the work and the memory are the blob's, which
/// the reader that copied it charged to `MAX_CLR_HEAP_BYTES_COPIED`. The
/// longest `Constant` measured is 84,314 bytes, an XSD schema string in
/// the Framework's `System.Design.dll` (task R9 slice T2's host oracle).
pub fn decode_constant(type_code: u8, value: &[u8]) -> Result<DecodedValue<ConstantValue>> {
    use sig::element as e;
    let mut r = Reader::new(Blob::Value, value);
    let mut non_canonical = Vec::new();
    let code = u32::from(type_code);
    let decoded = match code {
        e::BOOLEAN => {
            let byte = r.byte()?;
            if byte > 1 {
                non_canonical.push(ValueNonCanonical {
                    blob: Blob::Value,
                    at: 0,
                    kind: ValueNonCanonicalKind::BooleanByte { byte },
                });
            }
            ConstantValue::Bool(byte != 0)
        }
        e::CHAR => ConstantValue::Char(r.u16()?),
        e::I1 => ConstantValue::I1(r.byte()? as i8),
        e::U1 => ConstantValue::U1(r.byte()?),
        e::I2 => ConstantValue::I2(r.u16()? as i16),
        e::U2 => ConstantValue::U2(r.u16()?),
        e::I4 => ConstantValue::I4(r.u32()? as i32),
        e::U4 => ConstantValue::U4(r.u32()?),
        e::I8 => ConstantValue::I8(r.u64()? as i64),
        e::U8 => ConstantValue::U8(r.u64()?),
        e::R4 => ConstantValue::R4(r.u32()?),
        e::R8 => ConstantValue::R8(r.u64()?),
        e::STRING => {
            if !value.len().is_multiple_of(2) {
                non_canonical.push(ValueNonCanonical {
                    blob: Blob::Value,
                    at: value.len() - 1,
                    kind: ValueNonCanonicalKind::OddStringLength,
                });
            }
            let units = value
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&pair| u16::from_le_bytes(pair))
                .collect();
            r.at = value.len();
            ConstantValue::String(units)
        }
        e::CLASS => {
            let word = r.u32()?;
            if word != 0 {
                return Err(AttrError::NullReferenceNotZero { value: word });
            }
            ConstantValue::NullRef
        }
        _ => {
            return Err(AttrError::UnexpectedType {
                blob: Blob::Value,
                at: 0,
                code,
            });
        }
    };
    Ok(DecodedValue {
        value: decoded,
        trailing: r.left(),
        non_canonical,
    })
}

impl ConstantRow {
    /// This row's value ([`decode_constant`]); refused
    /// ([`AttrError::ValueNotInHeap`]) when the heap does not hold it.
    pub fn decode(&self) -> Result<DecodedValue<ConstantValue>> {
        if let Some(offset) = self.value_not_in_heap {
            return Err(AttrError::ValueNotInHeap { offset });
        }
        decode_constant(self.type_code, &self.value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A resolver with two enums: `TypeDef` row 1 is an `int8` enum, and
    /// the name `E64` a `uint64` one; `TypeRef` row 1 is `System.Type`.
    struct Fixed;

    impl AttributeTypes for Fixed {
        fn names_a_row(&mut self, _: Token) -> bool {
            true
        }
        fn is_system_type(&mut self, ty: Token) -> bool {
            ty == Token::new(table::TYPE_REF, 1)
        }
        fn enum_underlying(&mut self, ty: Token) -> Option<Primitive> {
            (ty == Token::new(table::TYPE_DEF, 1)).then_some(Primitive::I1)
        }
        fn enum_underlying_by_name(&mut self, name: &str) -> Option<Primitive> {
            (name == "E64").then_some(Primitive::U8)
        }
    }

    fn decode(sig: &[u8], value: &[u8]) -> Result<DecodedValue<AttributeValue>> {
        decode_attribute_value(sig, None, value, &mut Fixed)
    }

    /// `.ctor(E8)` with `E8` the `int8` enum `TypeDef` 1: the value is one
    /// byte, read signed — an enum's underlying width decides how much of
    /// the blob the argument takes.
    #[test]
    fn an_enum_argument_is_read_at_its_underlying_width() {
        let decoded = decode(&[0x20, 1, 1, 0x11, 0x04], &[1, 0, 0xFE, 0, 0]).expect("decodes");
        assert_eq!(decoded.value.fixed[0].value, AttrValue::I1(-2));
        assert!(decoded.is_canonical());
        // A named uint64 enum property: eight bytes.
        let mut value = vec![1, 0, 1, 0, 0x54, 0x55, 3, b'E', b'6', b'4', 1, b'P'];
        value.extend_from_slice(&u64::MAX.to_le_bytes());
        let decoded = decode(&[0x20, 0, 1], &value).expect("decodes");
        assert_eq!(decoded.value.named[0].arg.value, AttrValue::U8(u64::MAX));
        assert_eq!(decoded.value.named[0].name.as_deref(), Some("P"));
    }

    /// A string of 128 bytes takes a two-byte length (0x80 0x80): a
    /// one-byte read of it is a different string and a different tail.
    #[test]
    fn a_string_length_is_a_compressed_integer() {
        let mut value = vec![1, 0, 0x80, 0x80];
        value.extend_from_slice(&[b'x'; 128]);
        value.extend_from_slice(&[0, 0]);
        let decoded = decode(&[0x20, 1, 1, 0x0E], &value).expect("decodes");
        assert_eq!(
            decoded.value.fixed[0].value,
            AttrValue::String(Some("x".repeat(128)))
        );
        assert_eq!(decoded.trailing, 0);
    }

    /// The value ceiling: a blob of exactly `MAX_CLR_ATTR_BLOB_BYTES` is
    /// read, one byte more is refused before it is.
    #[test]
    fn the_value_blob_ceiling_is_exact() {
        let mut value = vec![1, 0, 0, 0];
        value.resize(MAX_CLR_ATTR_BLOB_BYTES, 0);
        let decoded = decode(&[0x20, 0, 1], &value).expect("at the ceiling");
        assert_eq!(decoded.trailing, MAX_CLR_ATTR_BLOB_BYTES - 4);
        value.push(0);
        assert_eq!(
            decode(&[0x20, 0, 1], &value).expect_err("past the ceiling"),
            AttrError::BlobCeiling {
                blob: Blob::Value,
                len: MAX_CLR_ATTR_BLOB_BYTES + 1
            }
        );
    }

    /// The depth ceiling: `object` boxing an `object[]` of one `object`
    /// boxing an `object[]` … Each boxed value is one level.
    #[test]
    fn the_boxing_depth_ceiling_is_exact() {
        let nest = |levels: usize| {
            let mut value = vec![1, 0];
            for _ in 0..levels - 1 {
                // A boxed object[] of one element.
                value.extend_from_slice(&[0x1D, 0x51, 1, 0, 0, 0]);
            }
            // The innermost: a boxed int32.
            value.extend_from_slice(&[0x08, 7, 0, 0, 0]);
            value.extend_from_slice(&[0, 0]);
            decode(&[0x20, 1, 1, 0x1C], &value)
        };
        let decoded = nest(MAX_CLR_ATTR_DEPTH).expect("at the ceiling");
        assert!(decoded.is_canonical());
        let error = nest(MAX_CLR_ATTR_DEPTH + 1).expect_err("past the ceiling");
        assert!(
            matches!(
                error,
                AttrError::DepthCeiling {
                    blob: Blob::Value,
                    ..
                }
            ),
            "{error:?}"
        );
        assert_eq!(error.code(), diagnostics::CLR_VALUE_CEILING);
    }

    #[test]
    fn the_parameter_ceiling_is_exact() {
        // 1,024 bool parameters, all false.
        let mut sig = vec![0x20, 0x84, 0x00, 1];
        sig.extend(std::iter::repeat_n(0x02, 1024));
        let mut value = vec![1, 0];
        value.extend(std::iter::repeat_n(0, 1024));
        value.extend_from_slice(&[0, 0]);
        assert_eq!(
            decode(&sig, &value)
                .expect("at the ceiling")
                .value
                .fixed
                .len(),
            1024
        );
        let mut sig = vec![0x20, 0x84, 0x01, 1];
        sig.extend(std::iter::repeat_n(0x02, 1025));
        assert_eq!(
            decode(&sig, &value).expect_err("past the ceiling"),
            AttrError::ParamsCeiling { at: 1, count: 1025 }
        );
    }

    #[test]
    fn looseness_is_recorded_and_not_refused() {
        // A wide VOID, a boolean byte of 2, an explicit-this header, and a
        // byte after the value; a string's trailing NULs are its own.
        let decoded = decode(
            &[0x60, 2, 0x80, 0x01, 0x02, 0x0E],
            &[1, 0, 2, 3, b'a', 0, 0, 0, 0, 9],
        )
        .expect("decodes");
        assert_eq!(decoded.value.fixed[0].value, AttrValue::Bool(true));
        assert_eq!(
            decoded.value.fixed[1].value,
            AttrValue::String(Some("a\0\0".into()))
        );
        assert_eq!(decoded.trailing, 1);
        let kinds: Vec<_> = decoded.non_canonical.iter().map(|n| n.kind).collect();
        assert_eq!(
            kinds,
            vec![
                ValueNonCanonicalKind::ConstructorHeader { header: 0x60 },
                ValueNonCanonicalKind::WideTypeCode { code: 1, width: 2 },
                ValueNonCanonicalKind::BooleanByte { byte: 2 },
            ]
        );
    }

    /// A wide type code inside a generic attribute's `TypeSpec` is named in
    /// that blob, at its offset there (fix round 1, review M5).
    #[test]
    fn a_wide_code_in_the_generic_context_is_named_in_that_blob() {
        // `Attr<int32>` with the `I4` written in two bytes, at offset 4.
        let spec = [0x15, 0x12, 0x0D, 1, 0x80, 0x08];
        let decoded = decode_attribute_value(
            &[0x20, 1, 1, 0x13, 0],
            Some(&spec),
            &[1, 0, 7, 0, 0, 0, 0, 0],
            &mut Fixed,
        )
        .expect("decodes");
        assert_eq!(decoded.value.fixed[0].value, AttrValue::I4(7));
        assert_eq!(
            decoded.non_canonical,
            vec![ValueNonCanonical {
                blob: Blob::GenericContext,
                at: 4,
                kind: ValueNonCanonicalKind::WideTypeCode { code: 8, width: 2 }
            }]
        );
    }

    #[test]
    fn a_serialized_type_name_ends_at_its_first_comma_outside_brackets() {
        assert_eq!(serialized_type_name("Ns.E, Asm, Version=1.0.0.0"), "Ns.E");
        assert_eq!(
            serialized_type_name("Ns.G`1+E[[System.Int32, mscorlib]], Asm"),
            "Ns.G`1+E[[System.Int32, mscorlib]]"
        );
        assert_eq!(serialized_type_name("Ns.E"), "Ns.E");
    }

    /// A string whose first byte is neither a length nor `0xFF` is no
    /// string; a length cut short by the blob's end is a truncation.
    #[test]
    fn a_string_that_is_not_one_and_a_cut_length_are_named_apart() {
        let sig = [0x20, 1, 1, 0x0E];
        assert!(matches!(
            decode(&sig, &[1, 0, 0xE5, 0, 0]),
            Err(AttrError::BadString { byte: 0xE5, .. })
        ));
        assert!(matches!(
            decode(&sig, &[1, 0, 0x80]),
            Err(AttrError::Truncated {
                blob: Blob::Value,
                ..
            })
        ));
        assert_eq!(
            decode(&sig, &[1, 0, 0xFF, 0, 0]).expect("null").value.fixed[0].value,
            AttrValue::String(None)
        );
    }

    #[test]
    fn a_type_the_caller_cannot_resolve_is_named() {
        let error = decode(&[0x20, 1, 1, 0x11, 0x08], &[1, 0, 0, 0, 0, 0]).expect_err("unresolved");
        assert_eq!(
            error,
            AttrError::Unresolved {
                name: EnumName::Token(Token::new(table::TYPE_DEF, 2))
            }
        );
        assert_eq!(error.code(), diagnostics::CLR_VALUE_TYPE_UNRESOLVED);
    }

    #[test]
    fn constants_read_as_the_standard_writes_them() {
        assert_eq!(
            decode_constant(0x08, &(-5i32).to_le_bytes())
                .expect("i4")
                .value,
            ConstantValue::I4(-5)
        );
        assert_eq!(ConstantValue::I4(-5).bits(), Some(u64::MAX - 4));
        assert_eq!(ConstantValue::U8(u64::MAX).bits(), Some(u64::MAX));
        assert_eq!(
            decode_constant(0x0E, &[b'h', 0, b'i', 0])
                .expect("string")
                .value,
            ConstantValue::String(vec![u16::from(b'h'), u16::from(b'i')])
        );
        assert_eq!(
            decode_constant(0x12, &[0, 0, 0, 0]).expect("null").value,
            ConstantValue::NullRef
        );
        assert_eq!(
            decode_constant(0x12, &[1, 0, 0, 0]).expect_err("not zero"),
            AttrError::NullReferenceNotZero { value: 1 }
        );
        assert!(decode_constant(0x1C, &[0]).is_err());
        let wide = decode_constant(0x04, &[1, 2]).expect("i1 and a byte after");
        assert_eq!((wide.value, wide.trailing), (ConstantValue::I1(1), 1));
    }
}
