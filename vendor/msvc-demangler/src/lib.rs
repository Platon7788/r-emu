//! msvc-demangler is a crate for Rust that can demangle C++ symbols which use
//! the MSVC mangling scheme.  These are emitted by the Microsoft C++ compiler
//! for Windows as well as some others.
//!
//! # Example
//!
//! ```
//! use msvc_demangler;
//! let flags = msvc_demangler::DemangleFlags::llvm();
//! let result = msvc_demangler::demangle("??_0klass@@QEAAHH@Z", flags).unwrap();
//! println!("{}", result);
//! ```
//!
//! # Behavior
//!
//! It's functionality is similar to `undname` on Windows and the underlying
//! `UnDecorateSymbolName` function.  Since Microsoft does not document the
//! mangling scheme this is likely not to be entirely accurate.  When unclear
//! the implementation tries to follow what LLVM does.
//!
//! # License
//!
//! This msvc-demangler is dual licensed under the MIT and the University of
//! Illinois Open Source Licenses.

#![no_std]
#![deny(missing_debug_implementations)]
#![deny(unsafe_code)]
// A dependency this crate declares and never uses is a compile error (task
// DEPS, fix round 1). The instrument that found rdex's dead `memmap2` was
// rustc's own `unused_crate_dependencies` lint on the library target, and
// `cargo udeps` missed it because a test used the crate. Denying the lint here
// makes both clippy steps of the gate enforce it. `not(test)`: the unit-test
// build of this target also receives every dev-dependency, which the library
// is not supposed to use.
#![cfg_attr(not(test), deny(unused_crate_dependencies))]

extern crate alloc;

use alloc::borrow::Cow;
use alloc::boxed::Box;
use alloc::rc::Rc; // rdex
use alloc::string::String;
use alloc::string::{FromUtf8Error, ToString};
use alloc::vec::Vec;
use alloc::{format, vec};
use bitflags::bitflags;
use core::cmp::min;
use core::error;
use core::fmt;
use core::mem;
use core::result;
use core::str;
use core::str::Utf8Error;

pub struct Error {
    repr: ErrorRepr,
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::Debug::fmt(&self.repr, f)
    }
}

#[derive(Debug)]
pub enum ErrorRepr {
    FromUtf8(FromUtf8Error),
    Utf8(Utf8Error),
    ParseError(Cow<'static, str>, String, usize),
    Other(String),
    /// rdex: the name nests deeper than the parser's depth limit
    /// ([`MAX_DEPTH`]); `offset` is where the limit was reached.
    DepthExceeded {
        limit: usize,
        offset: usize,
    },
    /// rdex: the rendering reached the output cap ([`MAX_OUTPUT`], or the
    /// limit passed to [`demangle_with_output_limit`]). `written` is how
    /// many bytes were stored; the buffer is never longer than the cap.
    OutputExceeded {
        limit: usize,
        written: usize,
        capacity: usize,
    },
}

impl Error {
    /// Creates a simple error message.
    pub fn new<S: Into<String>>(s: S) -> Error {
        Error {
            repr: ErrorRepr::Other(s.into()),
        }
    }

    fn new_parse_error(s: Cow<'static, str>, input: &str, offset: usize) -> Error {
        let context = Cow::Borrowed(input.as_bytes().get(offset..).unwrap_or(&[]));
        let context = if context.len() > 20 {
            Cow::Owned(format!("{}...", String::from_utf8_lossy(&context[..20])))
        } else {
            String::from_utf8_lossy(&context)
        };
        Error {
            repr: ErrorRepr::ParseError(s, context.to_string(), offset),
        }
    }

    /// Returns the offset in the input where the error happened.
    pub fn offset(&self) -> Option<usize> {
        match self.repr {
            ErrorRepr::ParseError(_, _, offset) => Some(offset),
            ErrorRepr::DepthExceeded { offset, .. } => Some(offset),
            _ => None,
        }
    }

    /// rdex: whether this is the depth-limit refusal ([`MAX_DEPTH`]) rather
    /// than a malformed name.
    pub fn is_depth_exceeded(&self) -> bool {
        matches!(self.repr, ErrorRepr::DepthExceeded { .. })
    }

    /// rdex: whether the serializer stopped because the rendering reached
    /// its output cap. The bytes kept are [`Self::output_written`], never
    /// more than the cap.
    pub fn is_output_exceeded(&self) -> bool {
        matches!(self.repr, ErrorRepr::OutputExceeded { .. })
    }

    /// rdex: bytes stored before an [`Self::is_output_exceeded`] stop.
    /// `None` for every other error.
    pub fn output_written(&self) -> Option<usize> {
        match self.repr {
            ErrorRepr::OutputExceeded { written, .. } => Some(written),
            _ => None,
        }
    }

    /// rdex: `Vec` capacity of that buffer. Allocator rounding may put it a
    /// little above the cap; the length ([`Self::output_written`]) does not.
    pub fn output_capacity(&self) -> Option<usize> {
        match self.repr {
            ErrorRepr::OutputExceeded { capacity, .. } => Some(capacity),
            _ => None,
        }
    }
}

/// rdex: the deepest a name may nest, counted by the parser and including
/// the depth a back-reference replays — see README.md ("The depth counter").
/// A name that would nest deeper is refused with
/// [`Error::is_depth_exceeded`] instead of being parsed, cloned, compared,
/// serialised or dropped at that depth, so the stack this crate uses is
/// bounded by construction, whatever the name. 64 is about three times the
/// deepest real name measured (22, over 211,753 MSVC names: every type
/// descriptor of rdex's demangle oracle sample and every `?` name in 73
/// Microsoft PDBs — README.md).
pub const MAX_DEPTH: usize = 64;

/// rdex: the most bytes [`demangle`] and [`serialize`] will render.
/// [`demangle_with_output_limit`] takes the same cap as a parameter so a
/// caller (rdex's `MAX_DEMANGLED_LEN`) sets it. One past the cap is
/// [`Error::is_output_exceeded`]; the buffer never grows past it.
pub const MAX_OUTPUT: usize = 65_536;

impl From<Utf8Error> for Error {
    fn from(err: Utf8Error) -> Error {
        Error {
            repr: ErrorRepr::Utf8(err),
        }
    }
}

impl From<FromUtf8Error> for Error {
    fn from(err: FromUtf8Error) -> Error {
        Error {
            repr: ErrorRepr::FromUtf8(err),
        }
    }
}

impl error::Error for Error {
    fn source(&self) -> Option<&(dyn error::Error + 'static)> {
        match self.repr {
            ErrorRepr::FromUtf8(ref e) => Some(e),
            ErrorRepr::Utf8(ref e) => Some(e),
            ErrorRepr::ParseError(..) => None,
            ErrorRepr::Other(_) => None,
            ErrorRepr::DepthExceeded { .. } => None, // rdex: task H1, README.md
            ErrorRepr::OutputExceeded { .. } => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self.repr {
            ErrorRepr::FromUtf8(ref e) => fmt::Display::fmt(e, f),
            ErrorRepr::Utf8(ref e) => fmt::Display::fmt(e, f),
            ErrorRepr::ParseError(ref msg, ref context, offset) => {
                write!(f, "{} (offset: {}, remaining: {:?})", msg, offset, context)
            }
            ErrorRepr::Other(ref msg) => write!(f, "{}", msg),
            ErrorRepr::DepthExceeded { limit, offset } => write!( // rdex: task H1, README.md
                f,
                "the name nests deeper than the demangler's depth limit of {} (MAX_DEPTH) at offset {}",
                limit, offset
            ),
            ErrorRepr::OutputExceeded {
                limit, written, ..
            } => write!(
                f,
                "the rendering reached the output limit of {limit} bytes (MAX_OUTPUT) after {written} bytes and was stopped"
            ),
        }
    }
}

type Result<T> = result::Result<T, Error>;

bitflags! {
    #[derive(Clone, Copy, Debug, PartialEq)]
    pub struct StorageClass: u32 {
        const CONST       = 0b0_0000_0001;
        const VOLATILE    = 0b0_0000_0010;
        const FAR         = 0b0_0000_0100;
        const HUGE        = 0b0_0000_1000;
        const UNALIGNED   = 0b0_0001_0000;
        const RESTRICT    = 0b0_0010_0000;
        const PTR64       = 0b0_0100_0000;
        const LVALUE_QUAL = 0b0_1000_0000;
        const RVALUE_QUAL = 0b1_0000_0000;
    }
}

bitflags! {
    #[derive(Clone, Copy)]
    pub struct DemangleFlags: u32 {
        /// Undecorate 32-bit decorated names.
        const DECODE_32_BIT = 0x0800;
        /// Enable full undecoration.
        const COMPLETE = 0x0000;
        /// Undecorate only the name for primary declaration. Returns [scope::]name. Does expand template parameters.
        const NAME_ONLY = 0x1000;
        /// Disable expansion of access specifiers for members.
        const NO_ACCESS_SPECIFIERS = 0x0080;
        // /// Disable expansion of the declaration language specifier.
        // const NO_ALLOCATION_LANGUAGE = 0x0010;
        // /// Disable expansion of the declaration model.
        // const NO_ALLOCATION_MODEL = 0x0008;
        // /// Do not undecorate function arguments.
        // const NO_ARGUMENTS = 0x2000;
        /// Disable expansion of CodeView modifiers on the this type for primary declaration.
        const NO_CV_THISTYPE = 0x0040;
        /// Disable expansion of return types for primary declarations.
        const NO_FUNCTION_RETURNS = 0x0004;
        // /// Remove leading underscores from Microsoft keywords.
        // const NO_LEADING_UNDERSCORES = 0x0001;
        /// Disable expansion of the static or virtual attribute of members.
        const NO_MEMBER_TYPE = 0x0200;
        /// Disable expansion of Microsoft keywords.
        const NO_MS_KEYWORDS = 0x0002;
        /// Disable expansion of Microsoft keywords on the this type for primary declaration.
        const NO_MS_THISTYPE = 0x0020;
        /// Enable Microsoft type names.
        const MS_TYPENAMES = 0x0400;
        // /// Disable expansion of the Microsoft model for user-defined type returns.
        // const NO_RETURN_UDT_MODEL = 0x0400;
        // /// Do not undecorate special names, such as vtable, vcall, vector, metatype, and so on.
        // const NO_SPECIAL_SYMS = 0x4000;
        /// Disable all modifiers on the this type.
        const NO_THISTYPE = Self::NO_MS_THISTYPE.bits() | Self::NO_CV_THISTYPE.bits();
        // /// Disable expansion of throw-signatures for functions and pointers to functions.
        // const NO_THROW_SIGNATURES = 0x0100;
        /// Disable output of struct/union/class/enum specifiers.
        // (Not sure if this duplicates an existing flag)
        const NO_CLASS_TYPE = 0x10_0000;
        /// Insert a space after each comma.
        const SPACE_AFTER_COMMA = 0x20_0000;
        /// Make * and & hug the type name.
        const HUG_TYPE = 0x40_0000;
        /// Insert a space before pointers.
        const SPACE_BEFORE_POINTER = 0x80_0000;
        /// Add ptr64 to output.  This is disabled by default because it's also not
        /// added by LLVM.  This is in a way the inverse of the DIA `UNDNAME_NO_PTR64`
        const WITH_PTR64 = 0x100_0000;
    }
}

impl DemangleFlags {
    pub fn llvm() -> DemangleFlags {
        DemangleFlags::COMPLETE
            | DemangleFlags::SPACE_AFTER_COMMA
            | DemangleFlags::SPACE_BEFORE_POINTER
            | DemangleFlags::MS_TYPENAMES
            | DemangleFlags::HUG_TYPE
    }
}

// Calling conventions
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum CallingConv {
    Cdecl,
    Pascal,
    Thiscall,
    Stdcall,
    Fastcall,
    _Regcall,
}

bitflags! {
    #[derive(Clone, Debug, PartialEq)]
    pub struct FuncClass: u32 {
        const PUBLIC     = 0b0000_0001;
        const PROTECTED  = 0b0000_0010;
        const PRIVATE    = 0b0000_0100;
        const GLOBAL     = 0b0000_1000;
        const STATIC     = 0b0001_0000;
        const VIRTUAL    = 0b0010_0000;
        const FAR        = 0b0100_0000;
        const THUNK      = 0b1000_0000;
    }
}

// The kind of variable storage. In LLVM this is called storage class.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum VarStorageKind {
    PrivateStatic,
    ProtectedStatic,
    PublicStatic,
    Global,
    FunctionLocalStatic,
}

// Represents an identifier which may be a template.
#[derive(Clone, PartialEq)]
pub enum Name<'a> {
    Md5(&'a [u8]),
    Operator(Operator<'a>),
    NonTemplate(&'a [u8]),
    AsInterface(&'a [u8]),
    Template(Box<Name<'a>>, Params<'a>),
    Discriminator(i32),
    ParsedName(Box<ParseResult<'a>>),
    AnonymousNamespace(Option<Rc<str>>), // rdex: task H1, README.md
}

impl fmt::Debug for Name<'_> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            Name::Md5(s) => f
                .debug_tuple("Md5")
                .field(&String::from_utf8_lossy(s))
                .finish(),
            Name::Operator(ref op) => f.debug_tuple("Operator").field(&op).finish(),
            Name::NonTemplate(s) => f
                .debug_tuple("NonTemplate")
                .field(&String::from_utf8_lossy(s))
                .finish(),
            Name::AsInterface(s) => f
                .debug_tuple("AsInterface")
                .field(&String::from_utf8_lossy(s))
                .finish(),
            Name::Template(ref name, ref params) => {
                f.debug_tuple("Template").field(name).field(params).finish()
            }
            Name::Discriminator(i) => f.debug_tuple("Discriminator").field(&i).finish(),
            Name::ParsedName(ref res) => f.debug_tuple("ParsedName").field(res).finish(),
            Name::AnonymousNamespace(ref name) => {
                f.debug_tuple("AnonymousNamespace").field(name).finish()
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Operator<'a> {
    Ctor,
    Dtor,
    New,
    Delete,
    Equal,
    RShift,
    LShift,
    Bang,
    EqualEqual,
    BangEqual,
    Subscript,
    Conversion, // TODO
    Arrow,
    Star,
    PlusPlus,
    MinusMinus,
    Minus,
    Plus,
    Amp,
    ArrowStar,
    Slash,
    Percent,
    Less,
    LessEqual,
    Greater,
    GreaterEqual,
    Comma,
    Call,
    Tilde,
    Caret,
    Pipe,
    AmpAmp,
    PipePipe,
    StarEqual,
    PlusEqual,
    MinusEqual,
    SlashEqual,
    PercentEqual,
    GreaterGreaterEqual,
    LessLessEqual,
    AmpEqual,
    PipeEqual,
    CaretEqual,

    VFTable,
    VBTable,
    VCall,
    Typeof,
    LocalStaticGuard(Option<u32>),
    String,
    VBaseDtor,
    VectorDeletingDtor,
    DefaultCtorClosure,
    ScalarDeletingDtor,
    VectorCtorIterator,
    VectorDtorIterator,
    VectorVBaseCtorIterator,
    VirtualDisplacementMap,
    EHVectorCtorIterator,
    EHVectorDtorIterator,
    EHVectorVBaseCtorIterator,
    CopyCtorClosure,

    LocalVFTable,
    LocalVFTableCtorClosure,
    ArrayNew,
    ArrayDelete,
    PlacementDeleteClosure,
    PlacementArrayDeleteClosure,

    CoroutineAwait,
    LiteralOperatorName,

    RTTITypeDescriptor(StorageClass, Box<Type<'a>>),
    RTTIBaseClassDescriptor(i32, i32, i32, i32),
    RTTIBaseClassArray,
    RTTIClassHierarchyDescriptor,
    RTTIClassCompleteObjectLocator,

    DynamicInitializer,
    DynamicAtexitDtor,
    LocalStaticThreadGuard(Option<u32>),
}

/// Scope components (`C::B::A`). The vector is an `Rc` for the same reason (rdex: task H1, README.md.)
/// as [`Params`]: a back-reference must not copy one name per component.
#[derive(Clone, Debug)]
pub struct NameSequence<'a> {
    pub names: Rc<Vec<Name<'a>>>, // rdex
}

impl PartialEq for NameSequence<'_> {
    // rdex
    fn eq(&self, other: &Self) -> bool {
        if Rc::ptr_eq(&self.names, &other.names) {
            return true;
        }
        self.names.as_slice() == other.names.as_slice()
    }
}

/// A function or template parameter list.
///
/// The vector sits in an `Rc` so a back-reference replays the list by
/// bumping that count. Copying the `Type` shell (the calling convention,
/// the return type) stays, and it is a constant amount of work; the list
/// that used to be copied once per parameter digit is not. Two lists that
/// are the same allocation compare equal without a walk. Two that are not
/// still compare element by element, so the first ten distinct entries
/// upstream would have memorised are the same ten.
#[derive(Clone, Debug)]
pub struct Params<'a> {
    pub types: Rc<Vec<Type<'a>>>, // rdex
}

impl PartialEq for Params<'_> {
    fn eq(&self, other: &Self) -> bool {
        if Rc::ptr_eq(&self.types, &other.types) {
            return true;
        }
        self.types.as_slice() == other.types.as_slice()
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Symbol<'a> {
    pub name: Name<'a>,
    pub scope: NameSequence<'a>,
}

// The type class. Mangled symbols are first parsed and converted to
// this type and then converted to string.
#[derive(Clone, Debug, PartialEq)]
pub enum Type<'a> {
    None,
    MemberFunction(
        FuncClass,
        CallingConv,
        Params<'a>,
        StorageClass,
        Box<Type<'a>>,
    ), // StorageClass is for the 'this' pointer
    MemberFunctionPointer(
        Symbol<'a>,
        FuncClass,
        CallingConv,
        Params<'a>,
        StorageClass,
        Box<Type<'a>>,
    ),
    NonMemberFunction(CallingConv, Params<'a>, StorageClass, Box<Type<'a>>),
    CXXVBTable(NameSequence<'a>, StorageClass),
    CXXVFTable(NameSequence<'a>, StorageClass),
    VCallThunk(i32, CallingConv),
    TemplateParameterWithIndex(i32),
    ThreadSafeStaticGuard(i32),
    Constant(i32),
    ConstantString(Vec<u8>),
    Ptr(Box<Type<'a>>, StorageClass),
    Ref(Box<Type<'a>>, StorageClass),
    RValueRef(Box<Type<'a>>, StorageClass),
    Array(i32, Box<Type<'a>>, StorageClass),
    Var(Box<Type<'a>>, VarStorageKind, StorageClass),

    Alias(Symbol<'a>, StorageClass),
    Struct(Symbol<'a>, StorageClass),
    Union(Symbol<'a>, StorageClass),
    Class(Symbol<'a>, StorageClass),
    Enum(Symbol<'a>, StorageClass),

    Void(StorageClass),
    Bool(StorageClass),
    Char(StorageClass),
    Schar(StorageClass),
    Uchar(StorageClass),
    Short(StorageClass),
    Ushort(StorageClass),
    Int(StorageClass),
    Uint(StorageClass),
    Long(StorageClass),
    Ulong(StorageClass),
    Int64(StorageClass),
    Uint64(StorageClass),
    Int128(StorageClass),
    Uint128(StorageClass),
    Wchar(StorageClass),
    Char8(StorageClass),
    Char16(StorageClass),
    Char32(StorageClass),
    Float(StorageClass),
    Double(StorageClass),
    Ldouble(StorageClass),
    VarArgs,
    EmptyParameterPack,
    Nullptr,
    RTTIType,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ParseResult<'a> {
    pub symbol: Symbol<'a>,
    pub symbol_type: Type<'a>,
}

// Demangler class takes the main role in demangling symbols.
// It has a set of functions to parse mangled symbols into Type instnaces.
// It also has a set of functions to cnovert Type instances to strings.
struct ParserState<'a> {
    // Mangled symbol. read_* functions shorten this string
    // as they parse it.
    remaining: &'a [u8],

    // The original input
    input: &'a str,

    // how many bytes we advanced
    offset: usize,

    // The first 10 names in a mangled name can be back-referenced by
    // special name @[0-9]. This is a storage for the first 10 names.
    memorized_names: Vec<Name<'a>>,

    memorized_types: Vec<Type<'a>>,

    // rdex: the depth counter (README.md, "The depth counter").
    //
    // `depth` is how many counted functions are on the stack (`parse`,
    // `read_var_type`, `read_template_name`, `read_nested_array` — every
    // recursive cycle of the parser passes through one of them). `high` is
    // the deepest *effective* depth reached in the current measuring window:
    // a counted entry reaches `depth`, a replayed back-reference reaches
    // `depth` plus the depth recorded for the slot it replays. The two
    // `*_depths` vectors run parallel to the memorized vectors and hold, per
    // slot, the effective depth of the tree stored there. Nothing may reach
    // an effective depth past `limit`, so no tree this parser builds —
    // including one assembled from replayed slots — is deeper than
    // `limit` (times the constant number of tree levels per counted level).
    depth: usize,
    high: usize,
    limit: usize,
    /// Nodes entered by `memorize_*`'s "already stored?" compare.
    compare_steps: usize,
    memorized_name_depths: Vec<usize>,
    memorized_type_depths: Vec<usize>,
}

impl<'a> ParserState<'a> {
    /// rdex: reach effective depth `at`, refusing past the limit.
    fn reach(&mut self, at: usize) -> Result<()> {
        if at > self.limit {
            return Err(Error {
                repr: ErrorRepr::DepthExceeded {
                    limit: self.limit,
                    offset: self.offset,
                },
            });
        }
        if at > self.high {
            self.high = at;
        }
        Ok(())
    }

    /// rdex: one more counted function on the stack.
    fn enter(&mut self) -> Result<()> {
        self.depth += 1;
        let at = self.depth;
        let reached = self.reach(at);
        if reached.is_err() {
            self.depth -= 1;
        }
        reached
    }

    /// rdex: run `f` and also return the effective depth it reached relative
    /// to the current depth — what a slot memorizing its result records.
    fn measured<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T>) -> Result<(T, usize)> {
        let start = self.depth;
        let saved = mem::replace(&mut self.high, start);
        let result = f(self);
        let relative = self.high - start;
        if saved > self.high {
            self.high = saved;
        }
        Ok((result?, relative))
    }

    fn fail(&self, s: &'static str) -> Error {
        Error::new_parse_error(Cow::Borrowed(s), self.input, self.offset)
    }

    fn fail_args(&self, args: fmt::Arguments) -> Error {
        Error::new_parse_error(Cow::Owned(format!("{}", args)), self.input, self.offset)
    }

    // rdex: counted (README.md, "The depth counter").
    fn parse(&mut self) -> Result<ParseResult<'a>> {
        self.enter()?; // rdex
        let result = self.parse_uncounted();
        self.depth -= 1;
        result
    }

    fn parse_uncounted(&mut self) -> Result<ParseResult<'a>> {
        // MSVC-style mangled symbols must start with b'?'.
        if !self.consume(b"?") {
            return Err(self.fail("does not start with b'?'"));
        }

        if self.consume(b"?@") {
            let name = self.read_md5_name()?;
            return Ok(ParseResult {
                symbol: Symbol {
                    name,
                    scope: NameSequence {
                        // rdex: task H1, README.md
                        names: Rc::new(Vec::new()),
                    },
                },
                symbol_type: Type::None,
            });
        }

        if self.consume(b"$") {
            if self.consume(b"TSS") {
                let mut guard_num: i32 = i32::from(
                    self.read_digit()
                        .ok_or_else(|| self.fail("missing digit"))?,
                );
                while !self.consume(b"@") {
                    guard_num = guard_num * 10
                        + i32::from(
                            self.read_digit()
                                .ok_or_else(|| self.fail("missing digit"))?,
                        );
                }
                let name = self.read_nested_name()?;
                let scope = self.read_scope()?;
                self.expect(b"4HA")?;
                return Ok(ParseResult {
                    symbol: Symbol { name, scope },
                    symbol_type: Type::ThreadSafeStaticGuard(guard_num),
                });
            }
            let name = self.read_template_name()?;
            return Ok(ParseResult {
                symbol: Symbol {
                    name,
                    scope: NameSequence {
                        // rdex: task H1, README.md
                        names: Rc::new(Vec::new()),
                    },
                },
                symbol_type: Type::None,
            });
        }

        // What follows is a main symbol name. This may include
        // namespaces or class names.
        let mut symbol = self.read_name(true)?;

        // Special case for some weird cases where extra data is tacked on
        // after the main symbol but belongs into the symbol.
        match symbol.name {
            Name::Operator(Operator::LocalStaticGuard(ref mut scope_index))
            | Name::Operator(Operator::LocalStaticThreadGuard(ref mut scope_index)) => {
                let _is_visible = if self.consume(b"4IA") {
                    false
                } else if self.consume(b"5") {
                    true
                } else {
                    return Err(self.fail("unexpected local guard marker"));
                };
                if !self.remaining.is_empty() {
                    *scope_index = Some(self.read_unsigned()?);
                };
            }
            _ => {}
        }

        if let Ok(c) = self.get() {
            let symbol_type = match c {
                b'0'..=b'4' => {
                    // Read a variable.
                    let kind = match c {
                        b'0' => VarStorageKind::PrivateStatic,
                        b'1' => VarStorageKind::ProtectedStatic,
                        b'2' => VarStorageKind::PublicStatic,
                        b'3' => VarStorageKind::Global,
                        b'4' => VarStorageKind::FunctionLocalStatic,
                        _ => unreachable!(),
                    };
                    let ty = self.read_var_type(StorageClass::empty())?;
                    let sc = self.read_storage_class();
                    Type::Var(Box::new(ty), kind, sc)
                }
                b'6' => {
                    let access_class = self.read_qualifier();
                    let scope = self.read_scope()?;
                    Type::CXXVFTable(scope, access_class)
                }
                b'7' => {
                    let access_class = self.read_qualifier();
                    let scope = self.read_scope()?;
                    Type::CXXVBTable(scope, access_class)
                }
                b'9' => {
                    // extern "C" names have their class and type omitted.
                    Type::None
                }
                b'Y' => {
                    // Read a non-member function.
                    let calling_conv = self.read_calling_conv()?;
                    let storage_class = self.read_storage_class_for_return()?;
                    let return_type = self.read_var_type(storage_class)?;
                    let params = self.read_func_params()?;
                    Type::NonMemberFunction(
                        calling_conv,
                        params,
                        StorageClass::empty(),
                        Box::new(return_type),
                    )
                }
                b'_' => {
                    // Read an encoded string.
                    let char_bytes = match self.get()? {
                        b'0' => 1, // char
                        b'1' => 2, // wchar_t
                        _ => {
                            return Err(self.fail("unknown string character type"));
                        }
                    };
                    self.read_encoded_string(char_bytes)?
                }
                b'$' => {
                    self.expect(b"B")?;
                    let vftable_offset = self.read_number()?;
                    self.expect(b"A")?;
                    let calling_conv = self.read_calling_conv()?;
                    Type::VCallThunk(vftable_offset, calling_conv)
                }
                b'8' => Type::RTTIType,
                c => {
                    // Read a member function.
                    let func_class = self.read_func_class(c)?;
                    let access_class = if func_class.contains(FuncClass::STATIC) {
                        StorageClass::empty()
                    } else {
                        self.read_func_qualifiers()?
                    };

                    let calling_conv = self.read_calling_conv()?;
                    let storage_class_for_return = self.read_storage_class_for_return()?;
                    let return_type = self.read_func_return_type(storage_class_for_return)?;
                    let params = self.read_func_params()?;
                    Type::MemberFunction(
                        func_class,
                        calling_conv,
                        params,
                        access_class,
                        Box::new(return_type),
                    )
                }
            };
            Ok(ParseResult {
                symbol,
                symbol_type,
            })
        } else {
            Ok(ParseResult {
                symbol,
                symbol_type: Type::None,
            })
        }
    }

    fn peek(&self) -> Option<u8> {
        self.remaining.first().cloned()
    }

    fn get(&mut self) -> Result<u8> {
        match self.peek() {
            Some(first) => {
                self.advance(1);
                Ok(first)
            }
            None => Err(self.fail("unexpected end of input")),
        }
    }

    fn consume(&mut self, s: &[u8]) -> bool {
        if self.remaining.starts_with(s) {
            self.advance(s.len());
            true
        } else {
            false
        }
    }

    fn advance(&mut self, len: usize) {
        let new_remaining = self.remaining.get(len..).unwrap_or(&[]);
        self.offset += self.remaining.len() - new_remaining.len();
        self.remaining = new_remaining;
    }

    fn expect(&mut self, s: &[u8]) -> Result<()> {
        if !self.consume(s) {
            Err(self.fail_args(format_args!("{} expected", str::from_utf8(s)?,)))
        } else {
            Ok(())
        }
    }

    /// An MD5 mangled name is `??@` followed by 32 characters and a terminating `@`.
    ///
    /// See https://github.com/llvm/llvm-project/blob/818cf30b83305fa4a2f75821349210b0f7aff4a4/llvm/lib/Demangle/MicrosoftDemangle.cpp#L754
    fn read_md5_name(&mut self) -> Result<Name<'a>> {
        let start_offset = self.offset;

        while self.read_hex_digit().is_some() {}
        let end_offset = self.offset;

        if self.offset - start_offset != 32 || !self.consume(b"@") {
            return Err(self.fail("expected MD5 mangled name of length 32"));
        }
        Ok(Name::Md5(&self.input.as_bytes()[start_offset..end_offset]))
    }

    fn read_digit(&mut self) -> Option<u8> {
        match self.peek() {
            Some(first) => {
                if char::from(first).is_ascii_digit() {
                    self.advance(1);
                    Some(first - b'0')
                } else {
                    None
                }
            }
            None => None,
        }
    }

    fn read_hex_digit(&mut self) -> Option<char> {
        match self.peek() {
            Some(first) => {
                if char::from(first).is_ascii_hexdigit() {
                    self.advance(1);
                    Some(first as char)
                } else {
                    None
                }
            }
            None => None,
        }
    }

    /// rdex: one hex digit of a `?$XY` string escape, `A` (0) to `P` (15).
    fn hex_digit_a_to_p(&mut self) -> Result<u8> {
        match self.get()? {
            c @ b'A'..=b'P' => Ok(c - b'A'),
            c => Err(self.fail_args(format_args!(
                "the string escape ?$ takes two hex digits A to P, not {}",
                char::from(c)
            ))),
        }
    }

    fn read_encoded_string(&mut self, char_bytes: i32) -> Result<Type<'a>> {
        let byte_length = self.read_number()?; // including null terminator
        let _crc = self.read_number()?;
        let bytes = min(byte_length, char_bytes * 32);

        let mut collected = vec![];
        for _i in 0..bytes {
            let c = self.get()?;
            let byte: u8 = match c {
                b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z' | b'_' | b'$' => c,
                b'?' => {
                    let c = self.get()?;
                    match c {
                        b'A'..=b'Z' => c - b'A' + 0xe1,
                        b'a'..=b'z' => c - b'A' + 0xc1,
                        b'0'..=b'9' => {
                            let v = b",/\\:. \n\t'-";
                            v[(c - b'0') as usize]
                        }
                        // rdex: `?$XY` is one byte as two hex digits
                        // spelled `A`..`P`; a digit outside that range is
                        // refused. Upstream subtracted `b'A'` unchecked,
                        // which panics in a debug build and wraps in a
                        // release build (README.md, "The string escape").
                        b'$' => {
                            let high = self.hex_digit_a_to_p()?; // rdex
                            let low = self.hex_digit_a_to_p()?;
                            (high << 4) | low
                        }
                        _ => {
                            return Err(self.fail_args(format_args!(
                                "unknown escaped encoded string character {}",
                                char::from(c)
                            )));
                        }
                    }
                }
                _ => {
                    return Err(self.fail_args(format_args!(
                        "unknown escaped encoded string character {}",
                        char::from(c)
                    )));
                }
            };
            collected.push(byte);
        }

        Ok(Type::ConstantString(collected))
    }

    // Sometimes numbers are encoded in mangled symbols. For example,
    // "int (*x)[20]" is a valid C type (x is a pointer to an array of
    // length 20), so we need some way to embed numbers as part of symbols.
    // This function parses it.
    //
    // <number>               ::= [?] <non-negative integer>
    //
    // <non-negative integer> ::= <decimal digit> # when 1 <= Number <= 10
    //                        ::= <hex digit>+ @  # when Numbrer == 0 or >= 10
    //
    // <hex-digit>            ::= [A-P]           # A = 0, B = 1, ...
    fn read_number(&mut self) -> Result<i32> {
        let neg = self.consume(b"?");

        if let Some(digit) = self.read_digit() {
            let ret = digit + 1;
            return Ok(if neg { -i32::from(ret) } else { i32::from(ret) });
        }

        let mut i = 0;
        let mut ret = 0i32;
        for c in self.remaining {
            match *c {
                b'@' => {
                    self.advance(i + 1);
                    return Ok(if neg { ret.wrapping_neg() } else { ret });
                }
                b'A'..=b'P' => {
                    ret = (ret << 4) + i32::from(c - b'A');
                    i += 1;
                }
                _ => {
                    return Err(self.fail("bad number"));
                }
            }
        }
        Err(self.fail("bad number"))
    }

    fn read_unsigned(&mut self) -> Result<u32> {
        let num = self.read_number()?;
        if num < 0 {
            return Err(self.fail("expected unsigned"));
        }
        Ok(num as u32)
    }

    // Read until the next b'@'.
    fn read_string(&mut self) -> Result<&'a [u8]> {
        if let Some(pos) = self.remaining.iter().position(|&x| x == b'@') {
            let ret = &self.remaining[0..pos];
            self.advance(pos + 1);
            Ok(ret)
        } else {
            Err(self.fail("read_string: missing b'@'"))
        }
    }

    // First 10 strings can be referenced by special names ?0, ?1, ..., ?9.
    // Memorize it.
    // rdex: `depth` is the effective depth of the tree `n` (0 for a leaf
    // name), recorded beside it for a replay to add (README.md).
    fn memorize_name(&mut self, n: &Name<'a>, depth: usize) {
        // At most ten slots, and once they are full nothing is compared.
        // While they fill, each new name is compared with every name already
        // stored. A shared list counts as one step.
        if self.memorized_names.len() >= 10 {
            return;
        }
        let mut extra = 0usize;
        let found = self
            .memorized_names
            .iter()
            .any(|stored| counted_eq_name(stored, n, &mut extra));
        debug_assert_eq!(found, self.memorized_names.contains(n));
        self.compare_steps += extra;
        if !found {
            self.memorized_names.push(n.clone());
            self.memorized_name_depths.push(depth); // rdex
        }
    }
    fn memorize_type(&mut self, t: &Type<'a>, depth: usize) {
        // rdex
        if self.memorized_types.len() >= 10 {
            return;
        }
        let mut extra = 0usize;
        let found = self
            .memorized_types
            .iter()
            .any(|stored| counted_eq_type(stored, t, &mut extra));
        debug_assert_eq!(found, self.memorized_types.contains(t));
        self.compare_steps += extra;
        if !found {
            self.memorized_types.push(t.clone());
            self.memorized_type_depths.push(depth); // rdex
        }
    }

    // rdex: counted.
    fn read_template_name(&mut self) -> Result<Name<'a>> {
        self.enter()?; // rdex
        let result = self.read_template_name_uncounted();
        self.depth -= 1;
        result
    }

    fn read_template_name_uncounted(&mut self) -> Result<Name<'a>> {
        // Templates have their own context for backreferences.
        let saved_memorized_names = mem::take(&mut self.memorized_names);
        let saved_memorized_types = mem::take(&mut self.memorized_types);
        // rdex: the slot depths belong to the same context.
        let saved_name_depths = mem::take(&mut self.memorized_name_depths);
        let saved_type_depths = mem::take(&mut self.memorized_type_depths);
        let name = self.read_unqualified_name(false)?; // how does wine deal with ??$?DM@std@@YA?AV?$complex@M@0@ABMABV10@@Z
        let template_params = self.read_params()?;
        let _ = mem::replace(&mut self.memorized_names, saved_memorized_names);
        let _ = mem::replace(&mut self.memorized_types, saved_memorized_types);
        self.memorized_name_depths = saved_name_depths; // rdex
        self.memorized_type_depths = saved_type_depths;
        Ok(Name::Template(Box::new(name), template_params))
    }

    fn read_nested_name(&mut self) -> Result<Name<'a>> {
        let name = if let Some(i) = self.read_digit() {
            let i = i as usize;
            if i >= self.memorized_names.len() {
                return Err(self.fail("name reference too large"));
            }
            // rdex: a replay reaches the slot's recorded depth below here.
            let replayed = self.depth + self.memorized_name_depths[i];
            self.reach(replayed)?;
            self.memorized_names[i].clone()
        } else if self.consume(b"?") {
            match self.peek() {
                Some(b'?') => Name::ParsedName(Box::new(self.parse()?)),
                _ => {
                    if self.consume(b"$") {
                        let (name, depth) = self.measured(|s| s.read_template_name())?; // rdex
                        self.memorize_name(&name, depth);
                        name
                    } else if self.consume(b"A") {
                        let id = if self.consume(b"0x") {
                            let mut name = String::from("0x");
                            while let Some(c) = self.read_hex_digit() {
                                name.push(c);
                            }
                            Some(name)
                        } else {
                            None
                        };
                        self.expect(b"@")?;
                        let memorize = id.is_some();
                        let name = Name::AnonymousNamespace(id.map(Rc::<str>::from)); // rdex: task H1, README.md
                        if memorize {
                            self.memorize_name(&name, 0); // rdex
                        }
                        name
                    } else if self.consume(b"Q") {
                        let name = self.read_string()?;
                        self.expect(b"@")?;
                        let name = Name::AsInterface(name);
                        self.memorize_name(&name, 0); // rdex
                        name
                    } else {
                        let discriminator = self.read_number()?;
                        Name::Discriminator(discriminator)
                    }
                }
            }
        } else {
            // Non-template functions or classes.
            let name = self.read_string()?;
            let name = Name::NonTemplate(name);
            self.memorize_name(&name, 0); // rdex: task H1, README.md
            name
        };
        Ok(name)
    }

    fn read_unqualified_name(&mut self, function: bool) -> Result<Name<'a>> {
        let name = if let Some(i) = self.read_digit() {
            let i = i as usize;
            if i >= self.memorized_names.len() {
                return Err(self.fail("name reference too large"));
            }
            // rdex: a replay reaches the slot's recorded depth below here.
            let replayed = self.depth + self.memorized_name_depths[i];
            self.reach(replayed)?;
            self.memorized_names[i].clone()
        } else if self.consume(b"?$") {
            let (name, depth) = self.measured(|s| s.read_template_name())?; // rdex
            if !function {
                self.memorize_name(&name, depth); // rdex
            }
            name
        } else if self.consume(b"?") {
            self.read_special_name()?
        } else {
            // Non-template functions or classes.
            let name = self.read_string()?;
            let name = Name::NonTemplate(name);
            self.memorize_name(&name, 0); // rdex: task H1, README.md
            name
        };
        Ok(name)
    }

    fn read_scope(&mut self) -> Result<NameSequence<'a>> {
        let mut names = Vec::new();
        while !self.consume(b"@") {
            let name = self.read_nested_name()?;
            names.push(name);
        }
        Ok(NameSequence {
            // rdex: task H1, README.md
            names: Rc::new(names),
        })
    }

    // Parses a name in the form of A@B@C@@ which represents C::B::A.
    fn read_name(&mut self, function: bool) -> Result<Symbol<'a>> {
        let name = self.read_unqualified_name(function)?;
        let scope = self.read_scope()?;

        Ok(Symbol { name, scope })
    }

    fn read_func_qualifiers(&mut self) -> Result<StorageClass> {
        let ptr64 = if self.consume(b"E") {
            StorageClass::PTR64
        } else {
            StorageClass::empty()
        };
        let restrict = if self.consume(b"I") {
            StorageClass::RESTRICT
        } else {
            StorageClass::empty()
        };
        let unaligned = if self.consume(b"F") {
            StorageClass::UNALIGNED
        } else {
            StorageClass::empty()
        };
        let ref_qualifiers = match self.peek() {
            Some(b'G') => {
                self.expect(b"G")?;
                StorageClass::LVALUE_QUAL
            }
            Some(b'H') => {
                self.expect(b"H")?;
                StorageClass::RVALUE_QUAL
            }
            _ => StorageClass::empty(),
        };
        Ok(self.read_qualifier() | ptr64 | restrict | unaligned | ref_qualifiers)
    }

    fn read_func_type(&mut self, read_qualifiers: bool) -> Result<Type<'a>> {
        let sc = if read_qualifiers {
            self.read_func_qualifiers()?
        } else {
            StorageClass::empty()
        };
        let calling_conv = self.read_calling_conv()?;
        // this might have to be conditional on template context.  For now
        // this does not cause issues.  For more information see
        // https://github.com/mstange/msvc-demangler-rust/issues/21
        let var_sc = if self.consume(b"?") {
            self.read_storage_class()
        } else {
            StorageClass::empty()
        };
        let return_type = self.read_var_type(var_sc)?;
        let params = self.read_func_params()?;
        Ok(Type::NonMemberFunction(
            calling_conv,
            params,
            sc,
            Box::new(return_type),
        ))
    }

    fn read_special_name(&mut self) -> Result<Name<'a>> {
        Ok(Name::Operator(match self.get()? {
            b'0' => Operator::Ctor,
            b'1' => Operator::Dtor,
            b'2' => Operator::New,
            b'3' => Operator::Delete,
            b'4' => Operator::Equal,
            b'5' => Operator::RShift,
            b'6' => Operator::LShift,
            b'7' => Operator::Bang,
            b'8' => Operator::EqualEqual,
            b'9' => Operator::BangEqual,
            b'A' => Operator::Subscript,
            b'B' => Operator::Conversion,
            b'C' => Operator::Arrow,
            b'D' => Operator::Star,
            b'E' => Operator::PlusPlus,
            b'F' => Operator::MinusMinus,
            b'G' => Operator::Minus,
            b'H' => Operator::Plus,
            b'I' => Operator::Amp,
            b'J' => Operator::ArrowStar,
            b'K' => Operator::Slash,
            b'L' => Operator::Percent,
            b'M' => Operator::Less,
            b'N' => Operator::LessEqual,
            b'O' => Operator::Greater,
            b'P' => Operator::GreaterEqual,
            b'Q' => Operator::Comma,
            b'R' => Operator::Call,
            b'S' => Operator::Tilde,
            b'T' => Operator::Caret,
            b'U' => Operator::Pipe,
            b'V' => Operator::AmpAmp,
            b'W' => Operator::PipePipe,
            b'X' => Operator::StarEqual,
            b'Y' => Operator::PlusEqual,
            b'Z' => Operator::MinusEqual,
            b'_' => match self.get()? {
                b'0' => Operator::SlashEqual,
                b'1' => Operator::PercentEqual,
                b'2' => Operator::GreaterGreaterEqual,
                b'3' => Operator::LessLessEqual,
                b'4' => Operator::AmpEqual,
                b'5' => Operator::PipeEqual,
                b'6' => Operator::CaretEqual,
                b'7' => Operator::VFTable,
                b'8' => Operator::VBTable,
                b'9' => Operator::VCall,
                b'A' => Operator::Typeof,
                b'B' => Operator::LocalStaticGuard(None),
                b'C' => Operator::String,
                b'D' => Operator::VBaseDtor,
                b'E' => Operator::VectorDeletingDtor,
                b'F' => Operator::DefaultCtorClosure,
                b'G' => Operator::ScalarDeletingDtor,
                b'H' => Operator::VectorCtorIterator,
                b'I' => Operator::VectorDtorIterator,
                b'J' => Operator::VectorVBaseCtorIterator,
                b'K' => Operator::VirtualDisplacementMap,
                b'L' => Operator::EHVectorCtorIterator,
                b'M' => Operator::EHVectorDtorIterator,
                b'N' => Operator::EHVectorVBaseCtorIterator,
                b'O' => Operator::CopyCtorClosure,
                b'R' => {
                    let c = self.get()?;
                    match c {
                        b'0' => {
                            self.expect(b"?")?;
                            let storage_class = self.read_storage_class();
                            let t = self.read_var_type(storage_class)?;
                            Operator::RTTITypeDescriptor(storage_class, Box::new(t))
                        }
                        b'1' => {
                            let nv_offset = self.read_number()?;
                            let vbptr_offset = self.read_number()?;
                            let vbtable_offset = self.read_number()?;
                            let flags = self.read_number()?;
                            Operator::RTTIBaseClassDescriptor(
                                nv_offset,
                                vbptr_offset,
                                vbtable_offset,
                                flags,
                            )
                        }
                        b'2' => Operator::RTTIBaseClassArray,
                        b'3' => Operator::RTTIClassHierarchyDescriptor,
                        b'4' => Operator::RTTIClassCompleteObjectLocator,
                        _ => {
                            return Err(self.fail("unknown RTTI Operator name"));
                        }
                    }
                }
                b'S' => Operator::LocalVFTable,
                b'T' => Operator::LocalVFTableCtorClosure,
                b'U' => Operator::ArrayNew,
                b'V' => Operator::ArrayDelete,
                b'X' => Operator::PlacementDeleteClosure,
                b'Y' => Operator::PlacementArrayDeleteClosure,
                b'_' => {
                    if self.consume(b"L") {
                        Operator::CoroutineAwait
                    } else if self.consume(b"E") {
                        Operator::DynamicInitializer
                    } else if self.consume(b"F") {
                        Operator::DynamicAtexitDtor
                    } else if self.consume(b"J") {
                        Operator::LocalStaticThreadGuard(None)
                    } else if self.consume(b"K") {
                        Operator::LiteralOperatorName // TODO: read <source-name>, that's the operator name
                    } else {
                        return Err(self.fail("unknown operator name"));
                    }
                }
                _ => {
                    return Err(self.fail("unknown operator name"));
                }
            },
            _ => {
                return Err(self.fail("unknown operator name"));
            }
        }))
    }

    fn read_func_class(&mut self, c: u8) -> Result<FuncClass> {
        // TODO: need to figure out how to wrap up the adjustment.
        let mut read_thunk = |func_class| -> Result<FuncClass> {
            let _adjustment = self.read_number()?;
            Ok(func_class | FuncClass::THUNK)
        };

        Ok(match c {
            b'A' => FuncClass::PRIVATE,
            b'B' => FuncClass::PRIVATE | FuncClass::FAR,
            b'C' => FuncClass::PRIVATE | FuncClass::STATIC,
            b'D' => FuncClass::PRIVATE | FuncClass::STATIC,
            b'E' => FuncClass::PRIVATE | FuncClass::VIRTUAL,
            b'F' => FuncClass::PRIVATE | FuncClass::VIRTUAL,
            // TODO(mitsuhiko): llvm uses adjustor here instead of virtual
            b'G' => read_thunk(FuncClass::PRIVATE | FuncClass::VIRTUAL)?,
            // TODO(mitsuhiko): llvm uses adjustor here instead of virtual
            b'H' => read_thunk(FuncClass::PRIVATE | FuncClass::VIRTUAL | FuncClass::FAR)?,
            b'I' => FuncClass::PROTECTED,
            b'J' => FuncClass::PROTECTED | FuncClass::FAR,
            b'K' => FuncClass::PROTECTED | FuncClass::STATIC,
            b'L' => FuncClass::PROTECTED | FuncClass::STATIC | FuncClass::FAR,
            b'M' => FuncClass::PROTECTED | FuncClass::VIRTUAL,
            b'N' => FuncClass::PROTECTED | FuncClass::VIRTUAL | FuncClass::FAR,
            // TODO(mitsuhiko): llvm uses adjustor here instead of virtual
            b'O' => read_thunk(FuncClass::PROTECTED | FuncClass::VIRTUAL)?,
            // TODO(mitsuhiko): llvm uses adjustor here instead of virtual
            b'P' => read_thunk(FuncClass::PROTECTED | FuncClass::VIRTUAL | FuncClass::FAR)?,
            b'Q' => FuncClass::PUBLIC,
            b'R' => FuncClass::PUBLIC | FuncClass::FAR,
            b'S' => FuncClass::PUBLIC | FuncClass::STATIC,
            b'T' => FuncClass::PUBLIC | FuncClass::STATIC | FuncClass::FAR,
            b'U' => FuncClass::PUBLIC | FuncClass::VIRTUAL,
            b'V' => FuncClass::PUBLIC | FuncClass::VIRTUAL | FuncClass::FAR,
            // TODO(mitsuhiko): llvm uses adjustor here instead of virtual
            b'W' => read_thunk(FuncClass::PUBLIC | FuncClass::VIRTUAL)?,
            // TODO(mitsuhiko): llvm uses adjustor here instead of virtual
            b'X' => read_thunk(FuncClass::PUBLIC | FuncClass::VIRTUAL | FuncClass::FAR)?,
            b'Y' => FuncClass::GLOBAL,
            b'Z' => FuncClass::GLOBAL | FuncClass::FAR,
            _ => {
                return Err(self.fail("unknown func class"));
            }
        })
    }

    fn read_qualifier(&mut self) -> StorageClass {
        let access_class = match self.peek() {
            Some(b'A') => StorageClass::empty(),
            Some(b'B') => StorageClass::CONST,
            Some(b'C') => StorageClass::VOLATILE,
            Some(b'D') => StorageClass::CONST | StorageClass::VOLATILE,
            Some(b'Q') => StorageClass::empty(),
            Some(b'R') => StorageClass::CONST,
            Some(b'S') => StorageClass::VOLATILE,
            Some(b'T') => StorageClass::CONST | StorageClass::VOLATILE,
            _ => return StorageClass::empty(),
        };
        self.advance(1);
        access_class
    }

    fn read_calling_conv(&mut self) -> Result<CallingConv> {
        Ok(match self.get()? {
            b'A' => CallingConv::Cdecl,
            b'B' => CallingConv::Cdecl,
            b'C' => CallingConv::Pascal,
            b'E' => CallingConv::Thiscall,
            b'G' => CallingConv::Stdcall,
            b'I' => CallingConv::Fastcall,
            _ => {
                return Err(self.fail("unknown calling conv"));
            }
        })
    }

    // <return-type> ::= <type>
    //               ::= @ # structors (they have no declared return type)
    fn read_func_return_type(&mut self, storage_class: StorageClass) -> Result<Type<'a>> {
        if self.consume(b"@") {
            Ok(Type::None)
        } else {
            self.read_var_type(storage_class)
        }
    }

    fn read_storage_class(&mut self) -> StorageClass {
        let storage_class = match self.peek() {
            Some(b'A') => StorageClass::empty(),
            Some(b'B') => StorageClass::CONST,
            Some(b'C') => StorageClass::VOLATILE,
            Some(b'D') => StorageClass::CONST | StorageClass::VOLATILE,
            Some(b'E') => StorageClass::FAR,
            Some(b'F') => StorageClass::CONST | StorageClass::FAR,
            Some(b'G') => StorageClass::VOLATILE | StorageClass::FAR,
            Some(b'H') => StorageClass::CONST | StorageClass::VOLATILE | StorageClass::FAR,
            Some(b'Q') => StorageClass::empty(),
            Some(b'R') => StorageClass::CONST,
            Some(b'S') => StorageClass::VOLATILE,
            Some(b'T') => StorageClass::CONST | StorageClass::VOLATILE,
            _ => return StorageClass::empty(),
        };
        self.advance(1);
        storage_class
    }

    fn read_storage_class_for_return(&mut self) -> Result<StorageClass> {
        if !self.consume(b"?") {
            return Ok(StorageClass::empty());
        }

        Ok(match self.get()? {
            b'A' => StorageClass::empty(),
            b'B' => StorageClass::CONST,
            b'C' => StorageClass::VOLATILE,
            b'D' => StorageClass::CONST | StorageClass::VOLATILE,
            _ => {
                return Err(self.fail("unknown storage class"));
            }
        })
    }

    fn read_member_function_pointer(&mut self, read_qualifiers: bool) -> Result<Type<'a>> {
        let symbol = self.read_name(true)?;
        let ptr64 = if self.consume(b"E") {
            StorageClass::PTR64
        } else {
            StorageClass::empty()
        };
        let (access_class, func_class) = if read_qualifiers {
            (self.read_qualifier() | ptr64, FuncClass::empty())
        } else {
            let c = self.get()?;
            (ptr64, self.read_func_class(c)?)
        };
        let calling_conv = self.read_calling_conv()?;
        let storage_class_for_return = self.read_storage_class_for_return()?;
        let return_type = self.read_func_return_type(storage_class_for_return)?;
        let params = self.read_func_params()?;
        Ok(Type::MemberFunctionPointer(
            symbol,
            func_class,
            calling_conv,
            params,
            access_class,
            Box::new(return_type),
        ))
    }

    // Reads a variable type.
    // rdex: counted.
    fn read_var_type(&mut self, sc: StorageClass) -> Result<Type<'a>> {
        self.enter()?;
        let result = self.read_var_type_uncounted(sc);
        self.depth -= 1;
        result
    }

    fn read_var_type_uncounted(&mut self, mut sc: StorageClass) -> Result<Type<'a>> {
        if self.consume(b"W4") {
            let name = self.read_name(false)?;
            return Ok(Type::Enum(name, sc));
        }

        if self.consume(b"A6") {
            let func_type = self.read_func_type(false)?;
            return Ok(Type::Ref(Box::new(func_type), sc));
        }

        if self.consume(b"P6") {
            let func_type = self.read_func_type(false)?;
            return Ok(Type::Ptr(Box::new(func_type), sc));
        }

        if self.consume(b"P8") {
            return self.read_member_function_pointer(true);
        }

        if self.consume(b"$") {
            if self.consume(b"0") {
                let n = self.read_number()?;
                return Ok(Type::Constant(n));
            }
            if self.consume(b"D") {
                let n = self.read_number()?;
                return Ok(Type::TemplateParameterWithIndex(n));
            }
            if self.consume(b"$BY") {
                return self.read_array();
            }
            if self.consume(b"$Q") {
                return Ok(Type::RValueRef(Box::new(self.read_pointee()?), sc));
            }
            if self.consume(b"S")
                || self.consume(b"$V")
                || self.consume(b"$Z")
                || self.consume(b"$$V")
            {
                return Ok(Type::EmptyParameterPack);
            }
            if self.consume(b"$T") {
                return Ok(Type::Nullptr);
            }
            if self.consume(b"$A6") {
                return self.read_func_type(false);
            }
            if self.consume(b"$A8@@") {
                return self.read_func_type(true);
            }
            if self.consume(b"$Y") {
                let name = self.read_name(true)?;
                return Ok(Type::Alias(name, sc));
            }
            // These next cases can fallthrough, so be careful adding new ones!
            if self.consume(b"$C") {
                sc = self.read_qualifier();
            } else if let Some(b'1' | b'H' | b'I' | b'J') = self.peek() {
                // Inheritance specifiers, which we don't need to remember.
                self.advance(1);
                self.expect(b"?")?;
                return self.read_member_function_pointer(false);
            }
        }

        if self.consume(b"?") {
            let n = self.read_number()?;
            return Ok(Type::TemplateParameterWithIndex(-n));
        }

        if let Some(n) = self.read_digit() {
            if n as usize >= self.memorized_types.len() {
                return Err(self.fail_args(format_args!("invalid backreference: {}", n)));
            }

            // rdex: a replay reaches the slot's recorded depth below here.
            let replayed = self.depth + self.memorized_type_depths[n as usize];
            self.reach(replayed)?;
            return Ok(self.memorized_types[n as usize].clone());
        }

        Ok(match self.get()? {
            b'T' => Type::Union(self.read_name(false)?, sc),
            b'U' => Type::Struct(self.read_name(false)?, sc),
            b'V' => Type::Class(self.read_name(false)?, sc),
            b'A' => Type::Ref(Box::new(self.read_pointee()?), sc),
            b'B' => Type::Ref(Box::new(self.read_pointee()?), StorageClass::VOLATILE),
            b'P' => Type::Ptr(Box::new(self.read_pointee()?), sc),
            b'Q' => Type::Ptr(Box::new(self.read_pointee()?), StorageClass::CONST),
            b'R' => Type::Ptr(Box::new(self.read_pointee()?), StorageClass::VOLATILE),
            b'S' => Type::Ptr(
                Box::new(self.read_pointee()?),
                StorageClass::CONST | StorageClass::VOLATILE,
            ),
            b'Y' => self.read_array()?,
            b'X' => Type::Void(sc),
            b'D' => Type::Char(sc),
            b'C' => Type::Schar(sc),
            b'E' => Type::Uchar(sc),
            b'F' => Type::Short(sc),
            b'G' => Type::Ushort(sc),
            b'H' => Type::Int(sc),
            b'I' => Type::Uint(sc),
            b'J' => Type::Long(sc),
            b'K' => Type::Ulong(sc),
            b'M' => Type::Float(sc),
            b'N' => Type::Double(sc),
            b'O' => Type::Ldouble(sc),
            b'_' => match self.get()? {
                b'N' => Type::Bool(sc),
                b'J' => Type::Int64(sc),
                b'K' => Type::Uint64(sc),
                b'L' => Type::Int128(sc),
                b'M' => Type::Uint128(sc),
                b'W' => Type::Wchar(sc),
                b'Q' => Type::Char8(sc),
                b'S' => Type::Char16(sc),
                b'U' => Type::Char32(sc),
                _ => {
                    return Err(self.fail("unknown primitive type"));
                }
            },
            _c => {
                return Err(self.fail("unknown primitive type"));
            }
        })
    }

    fn read_pointee(&mut self) -> Result<Type<'a>> {
        let ptr64 = if self.consume(b"E") {
            StorageClass::PTR64
        } else {
            StorageClass::empty()
        };
        let storage_class = self.read_storage_class();
        self.read_var_type(storage_class | ptr64)
    }

    fn read_array(&mut self) -> Result<Type<'a>> {
        let dimension = self.read_number()?;
        if dimension <= 0 {
            return Err(self.fail_args(format_args!("invalid array dimension: {}", dimension)));
        }
        let (array, _) = self.read_nested_array(dimension)?;
        Ok(array)
    }

    // rdex: counted.
    fn read_nested_array(&mut self, dimension: i32) -> Result<(Type<'a>, StorageClass)> {
        self.enter()?; // rdex
        let result = self.read_nested_array_uncounted(dimension);
        self.depth -= 1;
        result
    }

    fn read_nested_array_uncounted(&mut self, dimension: i32) -> Result<(Type<'a>, StorageClass)> {
        if dimension > 0 {
            let len = self.read_number()?;
            let (inner_array, storage_class) = self.read_nested_array(dimension - 1)?;
            Ok((
                Type::Array(len, Box::new(inner_array), storage_class),
                storage_class,
            ))
        } else {
            let storage_class = if self.consume(b"$$C") {
                if self.consume(b"B") {
                    StorageClass::CONST
                } else if self.consume(b"C") || self.consume(b"D") {
                    StorageClass::CONST | StorageClass::VOLATILE
                } else if !self.consume(b"A") {
                    return Err(self.fail("unknown storage class"));
                } else {
                    StorageClass::empty()
                }
            } else {
                StorageClass::empty()
            };

            Ok((self.read_var_type(StorageClass::empty())?, storage_class))
        }
    }

    // Reads a function or a template parameters.
    fn read_params(&mut self) -> Result<Params<'a>> {
        // println!("read_params on {}", str::from_utf8(self.input)?);
        // Within the same parameter list, you can backreference the first 10 types.
        // let mut backref: Vec<Type<'a>> = Vec::with_capacity(10);

        let mut params: Vec<Type<'a>> = Vec::new();

        while !self.remaining.starts_with(b"@")
            && !self.remaining.starts_with(b"Z")
            && !self.remaining.is_empty()
        {
            if let Some(n) = self.read_digit() {
                if n as usize >= self.memorized_types.len() {
                    return Err(self.fail_args(format_args!("invalid backreference: {}", n)));
                }
                // println!("reading a type from memorized_types[{}]. full list: {:#?}", n, self.memorized_types);
                // rdex: a replay reaches the slot's recorded depth below here.
                let replayed = self.depth + self.memorized_type_depths[n as usize];
                self.reach(replayed)?;
                params.push(self.memorized_types[n as usize].clone());
                continue;
            }

            let len = self.remaining.len();

            // rdex: measured, so a memorized slot records its depth.
            let (param_type, depth) = self.measured(|s| s.read_var_type(StorageClass::empty()))?;

            // Single-letter types are ignored for backreferences because
            // memorizing them doesn't save anything.
            if len - self.remaining.len() > 1 {
                self.memorize_type(&param_type, depth); // rdex
            }
            params.push(param_type);
        }

        if self.consume(b"Z") {
            params.push(Type::VarArgs);
        } else if self.remaining.is_empty() {
            // this is needed to handle the weird standalone template manglings
        } else {
            self.expect(b"@")?;
        }
        Ok(Params {
            // rdex: task H1, README.md
            types: Rc::new(params),
        })
    }

    // Reads a function parameters.
    fn read_func_params(&mut self) -> Result<Params<'a>> {
        let params = if self.consume(b"X") {
            Params {
                types: Rc::new(vec![Type::Void(StorageClass::empty())]), // rdex
            }
        } else {
            self.read_params()?
        };

        self.expect(b"Z")?;

        Ok(params)
    }
}

/// How much work one demangle did. Counts, not time. (rdex)
///
/// `nodes` is the type and name nodes of the parsed tree, with a shared
/// parameter list counted once. `visits` is how many times the serializer
/// entered a type. `capacity` is the rendering buffer's `Vec` capacity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DemangleWork {
    pub nodes: usize,
    pub visits: usize,
    pub capacity: usize,
    pub output_exceeded: bool,
    /// Nodes entered while deciding whether a name or type was already one
    /// of the ten memorised slots. A shared list is one step.
    pub compare_steps: usize,
}

/// Serializer entries allowed per byte of the output cap. A name that
/// writes bytes hits [`MAX_OUTPUT`] first. A node that writes nothing
/// still stops, at `limit` times this.
pub const VISITS_PER_OUTPUT_BYTE: usize = 32;

pub fn visit_budget(limit: usize) -> usize {
    if limit > usize::MAX / VISITS_PER_OUTPUT_BYTE {
        usize::MAX
    } else {
        limit.saturating_mul(VISITS_PER_OUTPUT_BYTE)
    }
}

/// [`demangle_with_output_limit`] plus the counters in [`DemangleWork`].
/// A rendering past `limit` is still [`DemangleWork::output_exceeded`];
/// the counts are what the walk actually did, and parse failures are the
/// `Err`.
pub fn demangle_work(input: &str, flags: DemangleFlags, limit: usize) -> Result<DemangleWork> {
    let (parsed, _, compare_steps) = parse_with_limit(input, MAX_DEPTH)?;
    let nodes = ast_nodes(&parsed);
    let (writer, visits) = render(&parsed, flags, limit);
    Ok(DemangleWork {
        nodes,
        visits,
        capacity: writer.buf.capacity(),
        output_exceeded: writer.exceeded,
        compare_steps,
    })
}

/// Type and name nodes in `parsed`. A parameter list that several
/// back-references share is walked once.
pub fn ast_nodes(parsed: &ParseResult<'_>) -> usize {
    let mut seen = Vec::new();
    let mut nodes = 0usize;
    walk_symbol(&parsed.symbol, &mut seen, &mut nodes);
    walk_type(&parsed.symbol_type, &mut seen, &mut nodes);
    nodes
}

fn walk_symbol(symbol: &Symbol<'_>, seen: &mut Vec<*const u8>, nodes: &mut usize) {
    walk_name(&symbol.name, seen, nodes);
    walk_name_sequence(&symbol.scope, seen, nodes);
}

fn walk_name_sequence(names: &NameSequence<'_>, seen: &mut Vec<*const u8>, nodes: &mut usize) {
    if names.names.is_empty() {
        return;
    }
    let key = names.names.as_ptr() as *const u8;
    if seen.contains(&key) {
        return;
    }
    seen.push(key);
    for name in names.names.iter() {
        walk_name(name, seen, nodes);
    }
}

fn walk_name(name: &Name<'_>, seen: &mut Vec<*const u8>, nodes: &mut usize) {
    *nodes += 1;
    match name {
        Name::Operator(op) => {
            if let Operator::RTTITypeDescriptor(_, ty) = op {
                walk_type(ty, seen, nodes);
            }
        }
        Name::Template(inner, params) => {
            walk_name(inner, seen, nodes);
            walk_params(params, seen, nodes);
        }
        Name::ParsedName(inner) => {
            walk_symbol(&inner.symbol, seen, nodes);
            walk_type(&inner.symbol_type, seen, nodes);
        }
        Name::Md5(_)
        | Name::NonTemplate(_)
        | Name::AsInterface(_)
        | Name::Discriminator(_)
        | Name::AnonymousNamespace(_) => {}
    }
}

fn walk_params(params: &Params<'_>, seen: &mut Vec<*const u8>, nodes: &mut usize) {
    let key = params.types.as_ptr() as *const u8;
    if seen.contains(&key) {
        return;
    }
    seen.push(key);
    for ty in params.types.iter() {
        walk_type(ty, seen, nodes);
    }
}

fn walk_type(ty: &Type<'_>, seen: &mut Vec<*const u8>, nodes: &mut usize) {
    *nodes += 1;
    match ty {
        Type::MemberFunction(_, _, params, _, inner)
        | Type::NonMemberFunction(_, params, _, inner) => {
            walk_params(params, seen, nodes);
            walk_type(inner, seen, nodes);
        }
        Type::MemberFunctionPointer(symbol, _, _, params, _, inner) => {
            walk_symbol(symbol, seen, nodes);
            walk_params(params, seen, nodes);
            walk_type(inner, seen, nodes);
        }
        Type::Ptr(inner, _)
        | Type::Ref(inner, _)
        | Type::RValueRef(inner, _)
        | Type::Array(_, inner, _)
        | Type::Var(inner, _, _) => walk_type(inner, seen, nodes),
        Type::CXXVBTable(names, _) | Type::CXXVFTable(names, _) => {
            walk_name_sequence(names, seen, nodes);
        }
        Type::Alias(symbol, _)
        | Type::Struct(symbol, _)
        | Type::Union(symbol, _)
        | Type::Class(symbol, _)
        | Type::Enum(symbol, _) => walk_symbol(symbol, seen, nodes),
        Type::None
        | Type::VCallThunk(_, _)
        | Type::TemplateParameterWithIndex(_)
        | Type::ThreadSafeStaticGuard(_)
        | Type::Constant(_)
        | Type::ConstantString(_)
        | Type::Void(_)
        | Type::Bool(_)
        | Type::Char(_)
        | Type::Schar(_)
        | Type::Uchar(_)
        | Type::Short(_)
        | Type::Ushort(_)
        | Type::Int(_)
        | Type::Uint(_)
        | Type::Long(_)
        | Type::Ulong(_)
        | Type::Int64(_)
        | Type::Uint64(_)
        | Type::Int128(_)
        | Type::Uint128(_)
        | Type::Wchar(_)
        | Type::Char8(_)
        | Type::Char16(_)
        | Type::Char32(_)
        | Type::Float(_)
        | Type::Double(_)
        | Type::Ldouble(_)
        | Type::VarArgs
        | Type::EmptyParameterPack
        | Type::Nullptr
        | Type::RTTIType => {}
    }
}

fn counted_eq_params(a: &Params<'_>, b: &Params<'_>, steps: &mut usize) -> bool {
    *steps += 1;
    if Rc::ptr_eq(&a.types, &b.types) {
        return true;
    }
    if a.types.len() != b.types.len() {
        return false;
    }
    a.types
        .iter()
        .zip(b.types.iter())
        .all(|(left, right)| counted_eq_type(left, right, steps))
}

fn counted_eq_seq(a: &NameSequence<'_>, b: &NameSequence<'_>, steps: &mut usize) -> bool {
    *steps += 1;
    if Rc::ptr_eq(&a.names, &b.names) {
        return true;
    }
    if a.names.len() != b.names.len() {
        return false;
    }
    a.names
        .iter()
        .zip(b.names.iter())
        .all(|(left, right)| counted_eq_name(left, right, steps))
}

fn counted_eq_symbol(a: &Symbol<'_>, b: &Symbol<'_>, steps: &mut usize) -> bool {
    *steps += 1;
    counted_eq_name(&a.name, &b.name, steps) && counted_eq_seq(&a.scope, &b.scope, steps)
}

fn counted_eq_operator(a: &Operator<'_>, b: &Operator<'_>, steps: &mut usize) -> bool {
    *steps += 1;
    match (a, b) {
        (Operator::RTTITypeDescriptor(sa, ta), Operator::RTTITypeDescriptor(sb, tb)) => {
            sa == sb && counted_eq_type(ta, tb, steps)
        }
        _ => a == b,
    }
}

fn counted_eq_name(a: &Name<'_>, b: &Name<'_>, steps: &mut usize) -> bool {
    *steps += 1;
    match (a, b) {
        (Name::Md5(x), Name::Md5(y))
        | (Name::NonTemplate(x), Name::NonTemplate(y))
        | (Name::AsInterface(x), Name::AsInterface(y)) => x == y,
        (Name::Operator(x), Name::Operator(y)) => counted_eq_operator(x, y, steps),
        (Name::Template(xa, pa), Name::Template(xb, pb)) => {
            counted_eq_name(xa, xb, steps) && counted_eq_params(pa, pb, steps)
        }
        (Name::Discriminator(x), Name::Discriminator(y)) => x == y,
        (Name::ParsedName(xa), Name::ParsedName(xb)) => {
            counted_eq_symbol(&xa.symbol, &xb.symbol, steps)
                && counted_eq_type(&xa.symbol_type, &xb.symbol_type, steps)
        }
        (Name::AnonymousNamespace(x), Name::AnonymousNamespace(y)) => x == y,
        _ => false,
    }
}

fn counted_eq_type(a: &Type<'_>, b: &Type<'_>, steps: &mut usize) -> bool {
    *steps += 1;
    match (a, b) {
        (Type::None, Type::None)
        | (Type::VarArgs, Type::VarArgs)
        | (Type::EmptyParameterPack, Type::EmptyParameterPack)
        | (Type::Nullptr, Type::Nullptr)
        | (Type::RTTIType, Type::RTTIType) => true,
        (Type::VCallThunk(xa, ca), Type::VCallThunk(xb, cb)) => xa == xb && ca == cb,
        (Type::TemplateParameterWithIndex(x), Type::TemplateParameterWithIndex(y))
        | (Type::ThreadSafeStaticGuard(x), Type::ThreadSafeStaticGuard(y))
        | (Type::Constant(x), Type::Constant(y)) => x == y,
        (Type::ConstantString(x), Type::ConstantString(y)) => x == y,
        (Type::Void(x), Type::Void(y))
        | (Type::Bool(x), Type::Bool(y))
        | (Type::Char(x), Type::Char(y))
        | (Type::Schar(x), Type::Schar(y))
        | (Type::Uchar(x), Type::Uchar(y))
        | (Type::Short(x), Type::Short(y))
        | (Type::Ushort(x), Type::Ushort(y))
        | (Type::Int(x), Type::Int(y))
        | (Type::Uint(x), Type::Uint(y))
        | (Type::Long(x), Type::Long(y))
        | (Type::Ulong(x), Type::Ulong(y))
        | (Type::Int64(x), Type::Int64(y))
        | (Type::Uint64(x), Type::Uint64(y))
        | (Type::Int128(x), Type::Int128(y))
        | (Type::Uint128(x), Type::Uint128(y))
        | (Type::Wchar(x), Type::Wchar(y))
        | (Type::Char8(x), Type::Char8(y))
        | (Type::Char16(x), Type::Char16(y))
        | (Type::Char32(x), Type::Char32(y))
        | (Type::Float(x), Type::Float(y))
        | (Type::Double(x), Type::Double(y))
        | (Type::Ldouble(x), Type::Ldouble(y)) => x == y,
        (Type::Ptr(xa, sa), Type::Ptr(xb, sb))
        | (Type::Ref(xa, sa), Type::Ref(xb, sb))
        | (Type::RValueRef(xa, sa), Type::RValueRef(xb, sb)) => {
            sa == sb && counted_eq_type(xa, xb, steps)
        }
        (Type::Array(la, xa, sa), Type::Array(lb, xb, sb)) => {
            la == lb && sa == sb && counted_eq_type(xa, xb, steps)
        }
        (Type::Var(xa, ka, sa), Type::Var(xb, kb, sb)) => {
            ka == kb && sa == sb && counted_eq_type(xa, xb, steps)
        }
        (Type::CXXVBTable(na, sa), Type::CXXVBTable(nb, sb))
        | (Type::CXXVFTable(na, sa), Type::CXXVFTable(nb, sb)) => {
            sa == sb && counted_eq_seq(na, nb, steps)
        }
        (Type::Alias(xa, sa), Type::Alias(xb, sb))
        | (Type::Struct(xa, sa), Type::Struct(xb, sb))
        | (Type::Union(xa, sa), Type::Union(xb, sb))
        | (Type::Class(xa, sa), Type::Class(xb, sb))
        | (Type::Enum(xa, sa), Type::Enum(xb, sb)) => sa == sb && counted_eq_symbol(xa, xb, steps),
        (Type::MemberFunction(fa, ca, pa, sa, ra), Type::MemberFunction(fb, cb, pb, sb, rb)) => {
            fa == fb
                && ca == cb
                && sa == sb
                && counted_eq_params(pa, pb, steps)
                && counted_eq_type(ra, rb, steps)
        }
        (Type::NonMemberFunction(ca, pa, sa, ra), Type::NonMemberFunction(cb, pb, sb, rb)) => {
            ca == cb
                && sa == sb
                && counted_eq_params(pa, pb, steps)
                && counted_eq_type(ra, rb, steps)
        }
        (
            Type::MemberFunctionPointer(xa, fa, ca, pa, sa, ra),
            Type::MemberFunctionPointer(xb, fb, cb, pb, sb, rb),
        ) => {
            fa == fb
                && ca == cb
                && sa == sb
                && counted_eq_symbol(xa, xb, steps)
                && counted_eq_params(pa, pb, steps)
                && counted_eq_type(ra, rb, steps)
        }
        _ => false,
    }
}

pub fn demangle(input: &str, flags: DemangleFlags) -> Result<String> {
    demangle_with_output_limit(input, flags, MAX_OUTPUT) // rdex
}

/// rdex: [`demangle`] with the caller's output cap. A rendering that would
/// pass `limit` bytes is [`Error::is_output_exceeded`] and nothing longer
/// than `limit` is allocated for it. `limit` is what rdex sets
/// (`MAX_DEMANGLED_LEN`); [`MAX_OUTPUT`] is the same number for [`demangle`].
pub fn demangle_with_output_limit(
    input: &str,
    flags: DemangleFlags,
    limit: usize,
) -> Result<String> {
    serialize_limited(&parse(input)?, flags, limit)
}

pub fn parse(input: &str) -> Result<ParseResult<'_>> {
    parse_with_limit(input, MAX_DEPTH).map(|(result, _, _)| result)
}

/// rdex: the effective depth `input` reaches under [`MAX_DEPTH`].
///
/// The same limit as [`parse`]: a name that would nest deeper is
/// [`Error::is_depth_exceeded`], not a walk of the whole string. Calling
/// this on an untrusted name cannot overflow the stack.
pub fn max_depth(input: &str) -> Result<usize> {
    parse_with_limit(input, MAX_DEPTH).map(|(_, depth, _)| depth)
}

fn parse_with_limit(input: &str, limit: usize) -> Result<(ParseResult<'_>, usize, usize)> {
    let mut state = ParserState {
        remaining: input.as_bytes(),
        input,
        offset: 0,
        memorized_names: Vec::with_capacity(10),
        memorized_types: Vec::with_capacity(10),
        depth: 0, // rdex
        high: 0,
        limit,
        memorized_name_depths: Vec::with_capacity(10),
        memorized_type_depths: Vec::with_capacity(10),
        compare_steps: 0,
    };
    let result = state.parse()?; // rdex
    Ok((result, state.high, state.compare_steps))
}

pub fn serialize(input: &ParseResult, flags: DemangleFlags) -> String {
    // Upstream's contract: the whole rendering, and this function does not (rdex)
    // fail. `usize::MAX` is that budget. Invalid UTF-8 in a copied name is
    // replaced the way `String::from_utf8_lossy` always did, not dropped.
    // The bounded entry points are [`demangle`] and
    // [`demangle_with_output_limit`].
    let (writer, _) = render(input, flags, usize::MAX);
    String::from_utf8_lossy(&writer.buf).into_owned()
}

fn render(input: &ParseResult, flags: DemangleFlags, limit: usize) -> (OutputWriter, usize) {
    let mut w = OutputWriter::new(limit);
    let visits = {
        let mut serializer = Serializer {
            flags,
            w: &mut w,
            visits: 0,
            visit_limit: visit_budget(limit),
        };
        serializer.serialize(input);
        serializer.visits // rdex
    };
    (w, visits)
}

fn serialize_limited(input: &ParseResult, flags: DemangleFlags, limit: usize) -> Result<String> {
    let (w, _) = render(input, flags, limit);
    if w.exceeded {
        return Err(Error {
            repr: ErrorRepr::OutputExceeded {
                limit,
                written: w.buf.len(),
                capacity: w.buf.capacity(),
            },
        });
    }
    String::from_utf8(w.buf).map_err(Into::into)
}

/// The serializer's buffer. A write that would pass `limit` is refused
/// whole (nothing of that chunk is stored) and [`OutputWriter::exceeded`]
/// sticks, so the `Vec` never grows past the cap.
struct OutputWriter {
    buf: Vec<u8>,
    limit: usize,
    exceeded: bool,
}

impl OutputWriter {
    fn new(limit: usize) -> Self {
        // A small start. `fits` doubles, and stops at `limit`, so a short
        // name does not reserve the cap and a long one never passes it.
        let start = 64.min(limit);
        OutputWriter {
            buf: Vec::with_capacity(start),
            limit,
            exceeded: false,
        }
    }

    fn last(&self) -> Option<&u8> {
        self.buf.last()
    }

    fn push(&mut self, byte: u8) {
        if !self.fits(1) {
            return;
        }
        self.buf.push(byte);
    }

    fn extend(&mut self, bytes: &[u8]) {
        if !self.fits(bytes.len()) {
            return;
        }
        self.buf.extend_from_slice(bytes);
    }

    /// True when `extra` more bytes fit. A chunk that would pass the cap
    /// sets `exceeded` and is not written, so `buf.len()` stays `<= limit`
    /// and the `Vec` is asked only for capacity up to `limit`.
    fn fits(&mut self, extra: usize) -> bool {
        if self.exceeded {
            return false;
        }
        let Some(need) = self.buf.len().checked_add(extra) else {
            self.exceeded = true;
            return false;
        };
        if need > self.limit {
            self.exceeded = true;
            return false;
        }
        if need > self.buf.capacity() {
            let mut cap = self.buf.capacity().max(64.min(self.limit)).max(1);
            while cap < need {
                let next = cap.saturating_mul(2);
                if next > self.limit || next <= cap {
                    cap = self.limit;
                    break;
                }
                cap = next;
            }
            self.buf.reserve_exact(cap - self.buf.len());
        }
        true
    }
    // rdex: upstream lines removed here (README.md)
}

// Converts an AST to a string.
//
// Converting an AST representing a C++ type to a string is tricky due
// to the bad grammar of the C++ declaration inherited from C. You have
// to construct a string from inside to outside. For example, if a type
// X is a pointer to a function returning int, the order you create a
// string becomes something like this:
//
//   (1) X is a pointer: *X
//   (2) (1) is a function returning int: int (*X)()
//
// So you cannot construct a result just by appending strings to a result.
//
// To deal with this, we split the function into two. write_pre() writes
// the "first half" of type declaration, and write_post() writes the
// "second half". For example, write_pre() writes a return type for a
// function and write_post() writes an parameter list.
struct Serializer<'a> {
    flags: DemangleFlags,
    w: &'a mut OutputWriter, // rdex: task H1, README.md
    visits: usize,
    visit_limit: usize,
}

impl Serializer<'_> {
    fn serialize(&mut self, parse_result: &ParseResult) {
        if self.w.exceeded {
            // rdex
            return;
        }
        if !self
            .flags
            .intersects(DemangleFlags::NAME_ONLY | DemangleFlags::NO_FUNCTION_RETURNS)
        {
            self.write_pre(&parse_result.symbol_type);
        }
        self.write_name(&parse_result.symbol, Some(&parse_result.symbol_type));
        if !self.flags.contains(DemangleFlags::NAME_ONLY) {
            self.write_post(&parse_result.symbol_type);
        }
    }

    fn write_calling_conv(&mut self, calling_conv: &CallingConv) {
        if self.w.exceeded {
            // rdex: task H1, README.md
            return;
        }
        match self.w.last() {
            Some(b' ') | Some(b'(') => {}
            _ => self.w.push(b' '),
        }
        if !self.flags.contains(DemangleFlags::NO_MS_KEYWORDS) {
            match calling_conv {
                CallingConv::Cdecl => {
                    self.w.extend(b"__cdecl ");
                }
                CallingConv::Pascal => {
                    self.w.extend(b"__pascal ");
                }
                CallingConv::Thiscall => {
                    self.w.extend(b"__thiscall ");
                }
                CallingConv::Stdcall => {
                    self.w.extend(b"__stdcall ");
                }
                CallingConv::Fastcall => {
                    self.w.extend(b"__fastcall ");
                }
                CallingConv::_Regcall => {
                    self.w.extend(b"__regcall ");
                }
            };
        }
    }

    /// One entry into a type. `false` once the output cap or the visit (rdex: task H1, README.md.)
    /// cap has been hit, so a node that writes no bytes cannot be walked
    /// without a ceiling.
    fn note_visit(&mut self) -> bool {
        if self.w.exceeded {
            return false;
        }
        self.visits = self.visits.saturating_add(1);
        if self.visits > self.visit_limit {
            self.w.exceeded = true;
            return false;
        }
        true
    }

    // Write the "first half" of a given type.
    fn write_pre(&mut self, t: &Type) {
        if !self.note_visit() {
            // rdex
            return;
        }
        let storage_class = match t {
            Type::None => return,
            Type::MemberFunction(func_class, calling_conv, _, _, ref inner) => {
                if func_class.contains(FuncClass::THUNK) {
                    self.w.extend(b"[thunk]: ")
                }
                if !self.flags.contains(DemangleFlags::NO_ACCESS_SPECIFIERS) {
                    if func_class.contains(FuncClass::PRIVATE) {
                        self.w.extend(b"private: ")
                    }
                    if func_class.contains(FuncClass::PROTECTED) {
                        self.w.extend(b"protected: ")
                    }
                    if func_class.contains(FuncClass::PUBLIC) {
                        self.w.extend(b"public: ")
                    }
                }
                if !self.flags.contains(DemangleFlags::NO_MEMBER_TYPE) {
                    if func_class.contains(FuncClass::STATIC) {
                        self.w.extend(b"static ")
                    }
                    if func_class.contains(FuncClass::VIRTUAL) {
                        self.w.extend(b"virtual ");
                    }
                }
                self.write_pre(inner);
                self.write_calling_conv(calling_conv);
                return;
            }
            Type::MemberFunctionPointer(ref symbol, _, calling_conv, _, _, ref inner) => {
                self.write_pre(inner);
                self.write_space();
                self.w.push(b'(');
                self.write_calling_conv(calling_conv);
                self.write_space();
                self.write_space();
                self.write_name(symbol, None);
                self.w.extend(b"::*");
                return;
            }
            Type::NonMemberFunction(calling_conv, _, _, ref inner) => {
                self.write_pre(inner);
                self.write_calling_conv(calling_conv);
                return;
            }
            Type::VCallThunk(_, calling_conv) => {
                self.w.extend(b"[thunk]: ");
                self.write_calling_conv(calling_conv);
                return;
            }
            Type::CXXVBTable(_, sc) => sc,
            Type::CXXVFTable(_, sc) => sc,
            Type::TemplateParameterWithIndex(n) => {
                self.w.extend(b"`template-parameter");
                self.w.extend(itoa::Buffer::new().format(*n).as_bytes());
                self.w.push(b'\'');
                return;
            }
            Type::ThreadSafeStaticGuard(num) => {
                self.w.extend(b"TSS");
                self.w.extend(itoa::Buffer::new().format(*num).as_bytes());
                return;
            }
            Type::Constant(n) => {
                self.w.extend(itoa::Buffer::new().format(*n).as_bytes());
                return;
            }
            Type::ConstantString(_) => {
                // We have no idea what the original encoding of the string is,
                // and undname doesn't even try to display anything.
                //self.w.extend(s);
                return;
            }
            Type::VarArgs => {
                self.w.extend(b"...");
                return;
            }
            Type::Ptr(ref inner, storage_class)
            | Type::Ref(ref inner, storage_class)
            | Type::RValueRef(ref inner, storage_class) => {
                // "[]" and "()" (for function parameters) take precedence over "*",
                // so "int *x(int)" means "x is a function returning int *". We need
                // parentheses to supercede the default precedence. (e.g. we want to
                // emit something like "int (*x)(int)".)
                match *inner.as_ref() {
                    Type::MemberFunction(_, calling_conv, _, _, ref inner)
                    | Type::NonMemberFunction(calling_conv, _, _, ref inner) => {
                        self.write_pre(inner);
                        self.write_space();
                        self.w.push(b'(');
                        self.write_calling_conv(&calling_conv);
                    }
                    Type::Array(_, _, _) => {
                        self.write_pre(inner);
                        self.write_space();
                        self.w.push(b'(');
                    }
                    _ => {
                        self.write_pre(inner);
                    }
                }

                match t {
                    Type::Ptr(_, _) => {
                        if !self.flags.contains(DemangleFlags::HUG_TYPE) {
                            self.write_space();
                        } else if self.flags.contains(DemangleFlags::SPACE_BEFORE_POINTER) {
                            self.write_space_ptr();
                        }
                        self.w.push(b'*')
                    }
                    Type::Ref(_, _) => {
                        if !self.flags.contains(DemangleFlags::HUG_TYPE) {
                            self.write_space();
                        } else if self.flags.contains(DemangleFlags::SPACE_BEFORE_POINTER) {
                            self.write_space_ptr();
                        }
                        self.w.push(b'&')
                    }
                    Type::RValueRef(_, _) => {
                        if !self.flags.contains(DemangleFlags::HUG_TYPE) {
                            self.write_space();
                        } else if self.flags.contains(DemangleFlags::SPACE_BEFORE_POINTER) {
                            self.write_space_ptr();
                        }
                        self.w.extend(b"&&")
                    }
                    _ => {}
                }

                storage_class
            }
            Type::Array(_len, ref inner, storage_class) => {
                self.write_pre(inner);
                storage_class
            }
            Type::Var(ref inner, kind, sc) => {
                match kind {
                    VarStorageKind::PrivateStatic => self.w.extend(b"private: static "),
                    VarStorageKind::ProtectedStatic => self.w.extend(b"protected: static "),
                    VarStorageKind::PublicStatic => self.w.extend(b"public: static "),
                    VarStorageKind::Global | VarStorageKind::FunctionLocalStatic => {}
                }
                self.write_pre(inner);
                sc
            }
            Type::Alias(ref names, sc) => {
                self.write_name(names, None);
                sc
            }
            Type::Struct(ref names, sc) => {
                self.write_class(names, "struct");
                sc
            }
            Type::Union(ref names, sc) => {
                self.write_class(names, "union");
                sc
            }
            Type::Class(ref names, sc) => {
                self.write_class(names, "class");
                sc
            }
            Type::Enum(ref names, sc) => {
                self.write_class(names, "enum");
                sc
            }
            Type::Void(sc) => {
                self.w.extend(b"void");
                sc
            }
            Type::Bool(sc) => {
                self.w.extend(b"bool");
                sc
            }
            Type::Char(sc) => {
                self.w.extend(b"char");
                sc
            }
            Type::Schar(sc) => {
                self.w.extend(b"signed char");
                sc
            }
            Type::Uchar(sc) => {
                self.w.extend(b"unsigned char");
                sc
            }
            Type::Short(sc) => {
                self.w.extend(b"short");
                sc
            }
            Type::Ushort(sc) => {
                self.w.extend(b"unsigned short");
                sc
            }
            Type::Int(sc) => {
                self.w.extend(b"int");
                sc
            }
            Type::Uint(sc) => {
                self.w.extend(b"unsigned int");
                sc
            }
            Type::Long(sc) => {
                self.w.extend(b"long");
                sc
            }
            Type::Ulong(sc) => {
                self.w.extend(b"unsigned long");
                sc
            }
            Type::Int64(sc) => {
                if self.flags.contains(DemangleFlags::MS_TYPENAMES) {
                    self.w.extend(b"__int64");
                } else {
                    self.w.extend(b"int64_t");
                }
                sc
            }
            Type::Uint64(sc) => {
                if self.flags.contains(DemangleFlags::MS_TYPENAMES) {
                    self.w.extend(b"unsigned __int64");
                } else {
                    self.w.extend(b"uint64_t");
                }
                sc
            }
            Type::Int128(sc) => {
                if self.flags.contains(DemangleFlags::MS_TYPENAMES) {
                    self.w.extend(b"__int128");
                } else {
                    self.w.extend(b"int128_t");
                }
                sc
            }
            Type::Uint128(sc) => {
                if self.flags.contains(DemangleFlags::MS_TYPENAMES) {
                    self.w.extend(b"unsigned __int128");
                } else {
                    self.w.extend(b"uint128_t");
                }
                sc
            }
            Type::Wchar(sc) => {
                self.w.extend(b"wchar_t");
                sc
            }
            Type::Float(sc) => {
                self.w.extend(b"float");
                sc
            }
            Type::Double(sc) => {
                self.w.extend(b"double");
                sc
            }
            Type::Ldouble(sc) => {
                self.w.extend(b"long double");
                sc
            }
            Type::Char8(sc) => {
                self.w.extend(b"char8_t");
                sc
            }
            Type::Char16(sc) => {
                self.w.extend(b"char16_t");
                sc
            }
            Type::Char32(sc) => {
                self.w.extend(b"char32_t");
                sc
            }
            Type::Nullptr => {
                self.w.extend(b"std::nullptr_t");
                return;
            }
            Type::EmptyParameterPack => return,
            Type::RTTIType => return,
        };

        if storage_class.contains(StorageClass::CONST) {
            if self.flags.contains(DemangleFlags::SPACE_BEFORE_POINTER) {
                self.write_space_ptr();
            } else {
                self.write_space();
            }
            self.w.extend(b"const");
        }
        if storage_class.contains(StorageClass::VOLATILE) {
            if self.flags.contains(DemangleFlags::SPACE_BEFORE_POINTER) {
                self.write_space_ptr();
            } else {
                self.write_space();
            }
            self.w.extend(b"volatile");
        }
    }

    fn write_memfn_qualifiers(&mut self, sc: StorageClass) {
        if self.w.exceeded {
            // rdex: task H1, README.md
            return;
        }
        let with_ptr64 = self.flags.contains(DemangleFlags::WITH_PTR64);
        if self.flags.contains(DemangleFlags::NO_THISTYPE) {
            // TODO: should probably check for NO_CV_THISTYPE and NO_MS_THISTYPE
            // separately but I don't know what exactly those affect.
            return;
        }
        let mut write_one_qual = |flag, s: &[u8]| {
            if sc.contains(flag) {
                self.write_space();
                self.w.extend(s);
            }
        };

        write_one_qual(StorageClass::CONST, b"const");
        write_one_qual(StorageClass::VOLATILE, b"volatile");
        if with_ptr64 {
            write_one_qual(StorageClass::PTR64, b"__ptr64");
        }
        // __restrict is different than `restrict`, keep the underscores!
        write_one_qual(StorageClass::RESTRICT, b"__restrict");
        // TODO: undname prints ref-qualifiers tightly to previous qualifiers.
        write_one_qual(StorageClass::LVALUE_QUAL, b"&");
        write_one_qual(StorageClass::RVALUE_QUAL, b"&&");
    }

    // Write the "second half" of a given type.
    fn write_post(&mut self, t: &Type) {
        if !self.note_visit() {
            // rdex: task H1, README.md
            return;
        }
        match *t {
            Type::MemberFunction(_, _, ref params, sc, ref return_type)
            | Type::NonMemberFunction(_, ref params, sc, ref return_type) => {
                self.w.push(b'(');
                self.write_types(params.types.as_slice()); // rdex
                self.w.push(b')');

                self.write_memfn_qualifiers(sc);
                self.write_post(return_type);
            }
            Type::MemberFunctionPointer(_, _, _, ref params, sc, ref return_type) => {
                self.w.extend(b")(");
                self.write_types(params.types.as_slice()); // rdex: task H1, README.md
                self.w.push(b')');

                self.write_post(return_type);

                if sc.contains(StorageClass::CONST) {
                    self.write_space();
                    self.w.extend(b"const");
                }
            }
            Type::CXXVBTable(ref names, _sc) => {
                self.write_scope(names);
                self.w.extend(b"\'}}"); // the rest of the "operator"
            }
            Type::Ptr(ref inner, _sc) | Type::Ref(ref inner, _sc) => {
                match *inner.as_ref() {
                    Type::MemberFunction(_, _, _, _, _)
                    | Type::NonMemberFunction(_, _, _, _)
                    | Type::Array(_, _, _) => {
                        self.w.push(b')');
                    }
                    _ => {}
                }
                self.write_post(inner);
            }
            Type::Array(len, ref inner, _sc) => {
                self.w.push(b'[');
                self.w.extend(itoa::Buffer::new().format(len).as_bytes());
                self.w.push(b']');
                self.write_post(inner);
            }
            Type::Var(ref inner, _kind, _sc) => {
                self.write_post(inner);
            }
            Type::CXXVFTable(ref names, _) => {
                if !names.names.is_empty() {
                    self.w.extend(b"{for `");
                    self.write_scope(names);
                    self.w.extend(b"'}");
                }
            }
            Type::VCallThunk(offset, _) => {
                self.w.push(b'{');
                self.w.extend(itoa::Buffer::new().format(offset).as_bytes());
                self.w.push(b',');
                if self.flags.contains(DemangleFlags::SPACE_AFTER_COMMA) {
                    self.w.push(b' ');
                }
                self.w.extend(b"{flat}}");
            }
            _ => {}
        }
    }

    // Write a function or template parameter list.
    fn write_types(&mut self, types: &[Type]) {
        for (idx, param) in types
            .iter()
            .filter(|x| **x != Type::EmptyParameterPack)
            .enumerate()
        {
            if self.w.exceeded {
                // rdex: task H1, README.md
                return;
            }
            if idx > 0 {
                self.w.push(b',');
                if self.flags.contains(DemangleFlags::SPACE_AFTER_COMMA) {
                    self.w.push(b' ');
                }
            }
            self.write_pre(param);
            self.write_post(param);
        }
    }

    fn write_class(&mut self, names: &Symbol, s: &str) {
        if self.w.exceeded {
            // rdex: task H1, README.md
            return;
        }
        if !self.flags.contains(DemangleFlags::NO_CLASS_TYPE) {
            self.w.extend(s.as_bytes());
            self.w.push(b' ');
        }
        self.write_name(names, None);
    }

    fn write_space_pre(&mut self) {
        if let Some(&c) = self.w.last() {
            if char::from(c).is_ascii_alphabetic() || c == b'&' || c == b'>' || c == b')' {
                self.w.push(b' ');
            }
        }
    }

    fn write_space_ptr(&mut self) {
        if let Some(&c) = self.w.last() {
            if char::from(c).is_ascii_alphabetic() || c == b'>' || c == b')' {
                self.w.push(b' ');
            }
        }
    }

    fn write_space(&mut self) {
        if let Some(&c) = self.w.last() {
            if char::from(c).is_ascii_alphabetic()
                || c == b'*'
                || c == b'&'
                || c == b'>'
                || c == b')'
            {
                self.w.push(b' ');
            }
        }
    }

    fn write_operator_name(&mut self, op: &Operator) {
        let s = match *op {
            Operator::Ctor => "ctor",
            Operator::Dtor => "dtor",
            Operator::New => "operator new",
            Operator::Delete => "operator delete",
            Operator::Equal => "operator=",
            Operator::RShift => "operator>>",
            Operator::LShift => "operator<<",
            Operator::Bang => "operator!",
            Operator::EqualEqual => "operator==",
            Operator::BangEqual => "operator!=",
            Operator::Subscript => "operator[]",

            // this is special cased for most situations unless demangling
            // produced something really wacky
            Operator::Conversion => "operatorcast",
            Operator::Arrow => "operator->",
            Operator::Star => "operator*",
            Operator::PlusPlus => "operator++",
            Operator::MinusMinus => "operator--",
            Operator::Minus => "operator-",
            Operator::Plus => "operator+",
            Operator::Amp => "operator&",
            Operator::ArrowStar => "operator->*",
            Operator::Slash => "operator/",
            Operator::Percent => "operator%",
            Operator::Less => "operator<",
            Operator::LessEqual => "operator<=",
            Operator::Greater => "operator>",
            Operator::GreaterEqual => "operator>=",
            Operator::Comma => "operator,",
            Operator::Call => "operator()",
            Operator::Tilde => "operator~",
            Operator::Caret => "operator^",
            Operator::Pipe => "operator|",
            Operator::AmpAmp => "operator&&",
            Operator::PipePipe => "operator||",
            Operator::StarEqual => "operator*=",
            Operator::PlusEqual => "operator+=",
            Operator::MinusEqual => "operator-=",
            Operator::SlashEqual => "operator/=",
            Operator::PercentEqual => "operator%=",
            Operator::GreaterGreaterEqual => "operator>>=",
            Operator::LessLessEqual => "operator<<=",
            Operator::AmpEqual => "operator&=",
            Operator::PipeEqual => "operator|=",
            Operator::CaretEqual => "operator^=",

            Operator::VFTable => "`vftable'",
            Operator::VBTable => "`vbtable'",
            Operator::VCall => "`vcall'",
            Operator::Typeof => "`typeof'",
            Operator::LocalStaticGuard(scope) => {
                self.w.extend(b"`local static guard'");
                if let Some(scope) = scope {
                    self.w.push(b'{');
                    self.w.extend(itoa::Buffer::new().format(scope).as_bytes());
                    self.w.push(b'}');
                }
                return;
            }
            Operator::String => "`string'",
            Operator::VBaseDtor => "`vbase destructor'",
            Operator::VectorDeletingDtor => "`vector deleting destructor'",
            Operator::DefaultCtorClosure => "`default constructor closure'",
            Operator::ScalarDeletingDtor => "`scalar deleting destructor'",
            Operator::VectorCtorIterator => "`vector constructor iterator'",
            Operator::VectorDtorIterator => "`vector destructor iterator'",
            Operator::VectorVBaseCtorIterator => "`vector vbase constructor iterator'",
            Operator::VirtualDisplacementMap => "`virtual displacement map'",
            Operator::EHVectorCtorIterator => "`eh vector constructor iterator'",
            Operator::EHVectorDtorIterator => "`eh vector destructor iterator'",
            Operator::EHVectorVBaseCtorIterator => "`eh vector vbase constructor iterator'",
            Operator::CopyCtorClosure => "`copy constructor closure'",

            Operator::LocalVFTable => "`local vftable'",
            Operator::LocalVFTableCtorClosure => "`local vftable constructor closure'",
            Operator::ArrayNew => "operator new[]",
            Operator::ArrayDelete => "operator delete[]",
            Operator::PlacementDeleteClosure => "`placement delete closure'",
            Operator::PlacementArrayDeleteClosure => "`placement delete[] closure'",

            Operator::CoroutineAwait => " co_await",
            Operator::LiteralOperatorName => "operator \"\"",

            Operator::RTTITypeDescriptor(_, ref inner) => {
                self.write_pre(inner);
                // XXX(mitsuhiko): llvm uses a space here instead of `::`.  No
                // idea why, seems inconsistent
                self.w.extend(b"::`RTTI Type Descriptor'");
                return;
            }
            Operator::RTTIBaseClassDescriptor(nv_offset, vbptr_offset, vbtable_offset, flags) => {
                let sp = if self.flags.contains(DemangleFlags::SPACE_AFTER_COMMA) {
                    " "
                } else {
                    ""
                };
                self.w.extend(
                    format!(
                        "`RTTI Base Class Descriptor at ({},{}{},{}{},{}{})'",
                        nv_offset, sp, vbptr_offset, sp, vbtable_offset, sp, flags
                    )
                    .as_bytes(),
                );
                return;
            }
            Operator::RTTIBaseClassArray => "`RTTI Base Class Array'",
            Operator::RTTIClassHierarchyDescriptor => "`RTTI Class Hierarchy Descriptor'",
            Operator::RTTIClassCompleteObjectLocator => "`RTTI Complete Object Locator'",

            Operator::DynamicInitializer => "`dynamic initializer'",
            Operator::DynamicAtexitDtor => "`dynamic atexit destructor'",
            Operator::LocalStaticThreadGuard(scope) => {
                self.w.extend(b"`local static thread guard'");
                if let Some(scope) = scope {
                    self.w.push(b'{');
                    self.w.extend(itoa::Buffer::new().format(scope).as_bytes());
                    self.w.push(b'}');
                }
                return;
            }
        };
        self.w.extend(s.as_bytes());
    }

    fn write_one_name(&mut self, name: &Name) {
        if self.w.exceeded {
            // rdex: task H1, README.md
            return;
        }
        match *name {
            Name::Md5(name) => {
                self.w.extend(b"??@");
                self.w.extend(name);
                self.w.push(b'@');
            }
            Name::Operator(ref op) => {
                self.write_space();
                self.write_operator_name(op);
            }
            Name::NonTemplate(name) => {
                self.w.extend(name);
            }
            Name::AsInterface(name) => {
                self.w.push(b'[');
                self.w.extend(name);
                self.w.push(b']');
            }
            Name::Template(ref name, ref params) => {
                self.write_one_name(name);
                self.write_tmpl_params(params);
            }
            Name::Discriminator(val) => {
                self.w.push(b'`');
                self.w.extend(itoa::Buffer::new().format(val).as_bytes());
                self.w.push(b'\'');
            }
            Name::ParsedName(ref val) => {
                self.w.push(b'`');
                self.serialize(val);
                self.w.push(b'\'');
            }
            Name::AnonymousNamespace(_) => {
                self.w.extend(b"`anonymous namespace'");
            }
        }
    }

    fn write_scope(&mut self, names: &NameSequence) {
        if self.w.exceeded {
            // rdex: task H1, README.md
            return;
        }
        // Print out namespaces or outer class names.
        let mut i = names.names.iter().rev();
        if let Some(name) = i.next() {
            self.write_one_name(name);
        }
        for name in i {
            self.w.extend(b"::");
            self.write_one_name(name);
        }
    }

    // Write a name read by read_name().
    fn write_name(&mut self, names: &Symbol, ty: Option<&Type<'_>>) {
        if self.w.exceeded {
            // rdex: task H1, README.md
            return;
        }
        if !self.flags.contains(DemangleFlags::SPACE_BEFORE_POINTER) {
            self.write_space_pre();
        } else {
            self.write_space_ptr();
        }

        let mut was_literal_op = false;
        if let Name::Operator(Operator::LiteralOperatorName) = names.name {
            self.write_space();
            self.write_operator_name(&Operator::LiteralOperatorName);
            was_literal_op = true;
        }

        self.write_scope(&names.scope);

        if !names.scope.names.is_empty() && !was_literal_op {
            self.w.extend(b"::");
        }

        match names.name {
            Name::Md5(name) => {
                self.w.extend(b"??@");
                self.w.extend(name);
                self.w.push(b'@');
            }
            Name::Operator(ref op) => {
                match *op {
                    Operator::Ctor => {
                        if let Some(prev) = names.scope.names.first() {
                            self.write_one_name(prev);
                        } else {
                            self.w.extend(b"[invalid]");
                        }
                    }
                    Operator::Dtor => {
                        if let Some(prev) = names.scope.names.first() {
                            self.w.push(b'~');
                            self.write_one_name(prev);
                        } else {
                            self.w.extend(b"[invalid]");
                        }
                    }
                    Operator::VBTable => {
                        self.w.extend(b"`vbtable'{for `");
                        // The rest will be written by write_post of the
                        // symbol type.
                    }
                    Operator::Conversion => {
                        if let Some(Type::MemberFunction(_, _, _, _, ref rv)) = ty {
                            self.w.extend(b"operator ");
                            self.write_pre(rv);
                            self.write_post(rv);
                        } else {
                            self.write_space();
                            self.write_operator_name(op);
                        }
                    }
                    Operator::LiteralOperatorName => {}
                    _ => {
                        self.write_space();
                        // Print out an overloaded operator.
                        self.write_operator_name(op);
                    }
                }
            }
            Name::NonTemplate(name) => {
                self.w.extend(name);
            }
            Name::AsInterface(name) => {
                self.w.push(b'[');
                self.w.extend(name);
                self.w.push(b']');
            }
            Name::Template(ref name, ref params) => {
                self.write_one_name(name);
                self.write_tmpl_params(params);
            }
            Name::Discriminator(val) => {
                self.w.push(b'`');
                self.w.extend(itoa::Buffer::new().format(val).as_bytes());
                self.w.push(b'\'');
            }
            Name::ParsedName(ref val) => {
                self.serialize(val);
            }
            Name::AnonymousNamespace(_) => {
                // this should never happen as they are handled elsewhere
                debug_assert!(false, "not supposed to be here");
            }
        }
    }

    fn write_tmpl_params(&mut self, params: &Params<'_>) {
        if self.w.exceeded {
            // rdex: task H1, README.md
            return;
        }
        self.w.push(b'<');
        if !params.types.is_empty() {
            self.write_types(params.types.as_slice()); // rdex
            if let Some(&b'>') = self.w.last() {
                self.w.push(b' ');
            }
        }
        self.w.push(b'>');
    }
}

// grammar from MicrosoftMangle.cpp:

// <mangled-name> ::= ? <name> <type-encoding>
// <name> ::= <unscoped-name> {[<named-scope>]+ | [<nested-name>]}? @
// <unqualified-name> ::= <operator-name>
//                    ::= <ctor-dtor-name>
//                    ::= <source-name>
//                    ::= <template-name>
// <operator-name> ::= ???
//                 ::= ?B # cast, the target type is encoded as the return type.
// <source-name> ::= <identifier> @
//
// mangleNestedName: calls into mangle, which is responsible for <mangled-name>, and into mangleUnqualifiedName
// <postfix> ::= <unqualified-name> [<postfix>]
//           ::= <substitution> [<postfix>]
//
// <template-name> ::= <unscoped-template-name> <template-args>
//                 ::= <substitution>
// <unscoped-template-name> ::= ?$ <unqualified-name>
// <type-encoding> ::= <function-class> <function-type>
//                 ::= <storage-class> <variable-type>
// <function-class>  ::= <member-function> E? # E designates a 64-bit 'this'
//                                            # pointer. in 64-bit mode *all*
//                                            # 'this' pointers are 64-bit.
//                   ::= <global-function>
// <function-type> ::= <this-cvr-qualifiers> <calling-convention>
//                     <return-type> <argument-list> <throw-spec>
// <member-function> ::= A # private: near
//                   ::= B # private: far
//                   ::= C # private: static near
//                   ::= D # private: static far
//                   ::= E # private: near
//                   ::= F # private: far
//                   ::= I # near
//                   ::= J # far
//                   ::= K # static near
//                   ::= L # static far
//                   ::= M # near
//                   ::= N # far
//                   ::= Q # near
//                   ::= R # far
//                   ::= S # static near
//                   ::= T # static far
//                   ::= U # near
//                   ::= V # far
// <global-function> ::= Y # global near
//                   ::= Z # global far
// <storage-class> ::= 0  # private static member
//                 ::= 1  # protected static member
//                 ::= 2  # public static member
//                 ::= 3  # global
//                 ::= 4  # static local
