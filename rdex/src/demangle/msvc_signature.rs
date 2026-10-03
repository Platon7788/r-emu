//! The structure of a demangled MSVC name, as a typed value (task
//! DEMANGLE-SIG, VectRE's stage CS request of 2026-09-28).
//!
//! [`msvc_structured`](super::msvc_structured) answers the demangled text
//! beside a [`MsvcSymbol`]: for a function, its calling convention, its
//! parameter and return types, the class whose member it is, and its
//! function class (member or free, static or virtual, access, the
//! qualifiers of `this`, and a thunk's adjustment); for a variable, its type
//! and storage class. The types are a small tree ([`MsvcType`]), not
//! strings, so a key built from them does not move when a spelling does.
//!
//! # Where it comes from
//!
//! The same parse as the text. `rdex-undname` (`vendor/undname`) renders the
//! name and then hands over a read-only view of the tree it rendered from
//! (`undname::ast`); this module maps that view into types rdex owns, so a
//! consumer never names the fork's. Every node mapped is a step of the
//! call's own budget (`undname::ast::Parse::enter`: the work budget and the
//! output-walk stack limit), so building the structure adds no bound of its
//! own and no unbounded path.
//!
//! # Never a partial tree without saying so
//!
//! Where the text demangles but the tree does not model what the name
//! carries, [`MsvcStructured::structure`] is a [`StructureRefusal`] naming
//! the construct, and nothing is returned in its place. And every structure
//! rdex answers renders ([`fmt::Display`], each node on its own too) to
//! exactly the text [`msvc`](super::msvc) answers: that is checked on every
//! call, and a structure whose rendering differs is refused
//! ([`StructureRefusal::TextMismatch`]) rather than returned.

use std::fmt;

/// A demangled MSVC name: the text [`msvc`](super::msvc) answers, and its
/// structure, or why there is none.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct MsvcStructured {
    /// The demangled text, byte for byte what [`msvc`](super::msvc) answers.
    pub name: String,
    /// The structure `name` was rendered from, or why none is given.
    pub structure: Result<MsvcSymbol, StructureRefusal>,
    /// The input after the end of the mangled name (`_SEH` in
    /// `?f@@YAXXZ_SEH`), which neither `name` nor `structure` covers; empty
    /// when the name was read to its end. `name` is then the text of the
    /// name alone, as LLVM's demangler answers it; dbghelp's
    /// `UnDecorateSymbolName` refuses such an input (task R28).
    pub unconsumed: String,
}

/// What an MSVC symbol is: a function or a variable.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum MsvcSymbol {
    /// A function, a member function, or a thunk to one.
    Function(MsvcFunction),
    /// A variable: a global, a function's local static, a static member.
    Variable(MsvcVariable),
}

/// A function symbol.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct MsvcFunction {
    /// The whole name, `ns::Class::method`; the class of a member function
    /// is its scope ([`MsvcFunction::this_class`]).
    pub name: MsvcName,
    /// Member or free, static or virtual, access, `extern "C"`, thunk.
    pub class: FunctionClass,
    /// The calling convention, parameters, return type, and the qualifiers
    /// of `this`.
    pub signature: FunctionType,
}

impl MsvcFunction {
    /// The class a member function belongs to: `name` without its last
    /// component, for every member function (a static one too, which has no
    /// `this`); `None` for a free function, and for a member whose name has
    /// no scope.
    ///
    /// A method, not a field: as a field it would repeat the name's scope,
    /// and a scope inside a function (`` `f'::`2'::S ``) holds that
    /// function's structure, whose own class would repeat it again, once
    /// more per nesting (a 2.9 KB fuzz input built 1.8 MB that way, task
    /// DEMANGLE-SIG). This builds the one name asked for.
    #[must_use]
    pub fn this_class(&self) -> Option<MsvcName> {
        self.class.member?;
        match self.name.components.split_last() {
            Some((_, scope)) if !scope.is_empty() => Some(MsvcName {
                components: scope.to_vec(),
            }),
            _ => None,
        }
    }
}

/// What kind of function a [`MsvcFunction`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct FunctionClass {
    /// `Some` for a member function, with its access and kind; `None` for
    /// a free function.
    pub member: Option<Member>,
    /// `extern "C"` (`$$J0`).
    pub extern_c: bool,
    /// A far function (the odd function-class letters; 16-bit code only).
    pub far: bool,
    /// The `this` adjustment of a thunk (`[thunk]:`), `None` for a
    /// function that is not one.
    pub thunk: Option<Thunk>,
}

/// A member function's access and kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct Member {
    /// `public:`, `protected:`, `private:`.
    pub access: Access,
    /// Instance, static or virtual.
    pub kind: MemberKind,
}

/// A member's access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum Access {
    /// `public:`
    Public,
    /// `protected:`
    Protected,
    /// `private:`
    Private,
}

/// Whether a member function has a `this`, and whether it is virtual.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum MemberKind {
    /// An ordinary member function: it has a `this`.
    Instance,
    /// `static`: no `this`.
    Static,
    /// `virtual`: it has a `this` and a vtable slot.
    Virtual,
}

/// A thunk's `this` adjustment, as the mangling carries it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum Thunk {
    /// `` `adjustor{this_offset}' ``: `this` moves by a constant.
    #[non_exhaustive]
    Adjustor {
        /// The constant, 32 bits as the rendering prints it.
        this_offset: u32,
    },
    /// `` `vtordisp{vtordisp_offset,this_offset}' ``.
    #[non_exhaustive]
    Vtordisp {
        /// Where the `vtordisp` field is.
        vtordisp_offset: i32,
        /// The constant adjustment after it.
        this_offset: u32,
    },
    /// `` `vtordispex{vbptr_offset,vbase_offset,vtordisp_offset,this_offset}' ``.
    #[non_exhaustive]
    VtordispEx {
        /// Where the virtual base pointer is.
        vbptr_offset: i32,
        /// Where the virtual base's offset is in the virtual base table.
        vbase_offset: i32,
        /// Where the `vtordisp` field is.
        vtordisp_offset: i32,
        /// The constant adjustment after it.
        this_offset: u32,
    },
}

/// A function type: a function's signature, or the pointee of a function
/// pointer.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct FunctionType {
    /// The calling convention.
    pub calling_convention: CallingConvention,
    /// The return type; `None` for a constructor or a destructor, which
    /// declare none (`void` is [`Builtin::Void`]).
    pub return_type: Option<MsvcType>,
    /// The parameters, in order; empty for `(void)`, and for `(...)` when
    /// `variadic`.
    pub parameters: Vec<MsvcType>,
    /// `...` after the parameters.
    pub variadic: bool,
    /// `noexcept`.
    pub noexcept: bool,
    /// The qualifiers of `this` (`const`, `volatile`, `__restrict`,
    /// `__unaligned`, and whether `this` is a 64-bit pointer); all false
    /// for a function with no `this`.
    pub this_qualifiers: Qualifiers,
    /// The ref-qualifier of `this` (`&`, `&&`).
    pub ref_qualifier: Option<RefQualifier>,
}

/// A calling convention.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum CallingConvention {
    /// `__cdecl`.
    Cdecl,
    /// `__pascal`.
    Pascal,
    /// `__thiscall`.
    Thiscall,
    /// `__stdcall`.
    Stdcall,
    /// `__fastcall`.
    Fastcall,
    /// `__clrcall`.
    Clrcall,
    /// `__eabi`.
    Eabi,
    /// `__vectorcall`.
    Vectorcall,
    /// Clang's `swiftcall` (dbghelp: `__swift_1`).
    Swift,
    /// Clang's `swiftasynccall` (dbghelp: `__swift_3`).
    SwiftAsync,
}

/// A member function's ref-qualifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum RefQualifier {
    /// `&`.
    Lvalue,
    /// `&&`.
    Rvalue,
}

/// A variable symbol.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct MsvcVariable {
    /// The whole name.
    pub name: MsvcName,
    /// Global, local static, or static member.
    pub storage: StorageClass,
    /// Its type.
    pub ty: MsvcType,
}

/// A variable's storage class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum StorageClass {
    /// A global (`3`).
    Global,
    /// A function's local static (`4`).
    FunctionLocalStatic,
    /// A static data member, with its access (`0`, `1`, `2`).
    StaticMember(Access),
}

/// A type.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum MsvcType {
    /// A builtin type.
    #[non_exhaustive]
    Builtin {
        /// Which.
        kind: Builtin,
        /// Its cv-qualifiers.
        qualifiers: Qualifiers,
    },
    /// A class, struct or union, by name (a template's arguments are in
    /// the name's last component).
    #[non_exhaustive]
    Class {
        /// `class`, `struct` or `union`.
        kind: ClassKind,
        /// The name.
        name: MsvcName,
        /// Its cv-qualifiers.
        qualifiers: Qualifiers,
    },
    /// An enum, by name.
    #[non_exhaustive]
    Enum {
        /// The name.
        name: MsvcName,
        /// Its cv-qualifiers.
        qualifiers: Qualifiers,
    },
    /// A pointer, a reference, an rvalue reference, or a pointer to
    /// member; to a function, it is a function pointer.
    Pointer(Box<PointerType>),
    /// An array.
    Array(Box<ArrayType>),
    /// A function type (the pointee of a function pointer, or a template
    /// argument).
    Function(Box<FunctionType>),
}

/// A builtin type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum Builtin {
    /// `void`
    Void,
    /// `bool`
    Bool,
    /// `char`
    Char,
    /// `signed char`
    SignedChar,
    /// `unsigned char`
    UnsignedChar,
    /// `char8_t`
    Char8,
    /// `char16_t`
    Char16,
    /// `char32_t`
    Char32,
    /// `short`
    Short,
    /// `unsigned short`
    UnsignedShort,
    /// `int`
    Int,
    /// `unsigned int`
    UnsignedInt,
    /// `long`
    Long,
    /// `unsigned long`
    UnsignedLong,
    /// `__int64`
    Int64,
    /// `unsigned __int64`
    UnsignedInt64,
    /// `wchar_t`
    WcharT,
    /// `float`
    Float,
    /// `double`
    Double,
    /// `long double`
    LongDouble,
    /// `std::nullptr_t`
    Nullptr,
    /// `auto`
    Auto,
    /// `decltype(auto)`
    DecltypeAuto,
}

/// A class type's keyword.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum ClassKind {
    /// `class`
    Class,
    /// `struct`
    Struct,
    /// `union`
    Union,
}

/// Qualifiers: a value's cv, a pointer's own, or `this`'s.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct Qualifiers {
    /// `const`.
    pub is_const: bool,
    /// `volatile`.
    pub is_volatile: bool,
    /// `__restrict`.
    pub is_restrict: bool,
    /// `__unaligned`.
    pub is_unaligned: bool,
    /// A 64-bit pointer (the mangling's `E`, dbghelp's ` __ptr64`, which
    /// rdex's text leaves out): meaningful on a pointer and on `this`.
    pub is_pointer64: bool,
}

/// A pointer, reference or rvalue reference, to a member or not.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct PointerType {
    /// `*`, `&` or `&&`.
    pub kind: PointerKind,
    /// The pointer's own qualifiers (`* const`).
    pub qualifiers: Qualifiers,
    /// The class of a pointer to member (`int S::*`), `None` otherwise.
    pub member_of: Option<MsvcName>,
    /// What it points to.
    pub pointee: MsvcType,
}

/// `*`, `&` or `&&`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum PointerKind {
    /// `*`.
    Pointer,
    /// `&`.
    LvalueReference,
    /// `&&`.
    RvalueReference,
}

/// An array type.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct ArrayType {
    /// Each dimension's bound, outermost first (0 where the mangling says 0,
    /// as for an array of unknown bound).
    pub dimensions: Vec<u64>,
    /// The array's own qualifiers (`$$C`).
    pub qualifiers: Qualifiers,
    /// The element type.
    pub element: MsvcType,
}

/// A qualified name, `ns::Class<int>::member`, outermost component first.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct MsvcName {
    /// The components, outermost first.
    pub components: Vec<NameComponent>,
}

/// One component of a [`MsvcName`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum NameComponent {
    /// A name as the mangling spells it, a template's with its arguments.
    #[non_exhaustive]
    Identifier {
        /// The name.
        name: String,
        /// `Some` for a template instantiation (possibly `<>`), `None`
        /// otherwise.
        template_arguments: Option<Vec<TemplateArgument>>,
    },
    /// `` `anonymous namespace' ``, with the key the mangling carries
    /// (`?A0x1234abcd@`: `0x1234abcd`), which the text does not show.
    #[non_exhaustive]
    AnonymousNamespace {
        /// The namespace's key, unique per translation unit.
        key: String,
    },
    /// A scope inside a function: `` `<scope>'::`<index>' ``.
    #[non_exhaustive]
    LocalScope {
        /// The function (or other symbol) the scope is in.
        scope: Box<MsvcSymbol>,
        /// The scope's number in it.
        index: u64,
    },
    /// An operator or a compiler-generated special member.
    #[non_exhaustive]
    Operator {
        /// Which.
        operator: Operator,
        /// `Some` for a template instantiation.
        template_arguments: Option<Vec<TemplateArgument>>,
    },
    /// `operator "" <suffix>`.
    #[non_exhaustive]
    LiteralOperator {
        /// The suffix.
        suffix: String,
        /// `Some` for a template instantiation.
        template_arguments: Option<Vec<TemplateArgument>>,
    },
    /// A constructor of the class the component before it names.
    #[non_exhaustive]
    Constructor {
        /// `Some` for a constructor template's instantiation.
        template_arguments: Option<Vec<TemplateArgument>>,
    },
    /// A destructor of the class the component before it names.
    #[non_exhaustive]
    Destructor {
        /// `Some` for a template instantiation.
        template_arguments: Option<Vec<TemplateArgument>>,
    },
    /// `operator <type>`: the type is the function's return type, so a name
    /// printed on its own ([`MsvcName`]'s `Display`) shows `operator ` with no
    /// type after it; the whole symbol prints it.
    #[non_exhaustive]
    Conversion {
        /// `Some` for a conversion template's instantiation.
        template_arguments: Option<Vec<TemplateArgument>>,
    },
}

/// A template argument.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum TemplateArgument {
    /// A type.
    Type(MsvcType),
    /// An integral value.
    #[non_exhaustive]
    Integer {
        /// Its magnitude.
        value: u64,
        /// Negative (the mangling can also say `-0`).
        negative: bool,
    },
    /// A template alias's name (`$$Y`).
    Alias(MsvcName),
    /// A symbol's address or the symbol itself (`&x`, `x`), or a pointer to
    /// member (`{&S::f,8}`, `{0,4}`).
    #[non_exhaustive]
    Symbol {
        /// How the symbol is taken.
        kind: SymbolArgumentKind,
        /// The symbol; `None` for a data member pointer, which carries only
        /// offsets.
        symbol: Option<Box<MsvcSymbol>>,
        /// A member pointer's offsets, in mangled order (empty for `&x`
        /// and `x`).
        offsets: Vec<i64>,
    },
}

/// How a [`TemplateArgument::Symbol`] takes its symbol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum SymbolArgumentKind {
    /// Its address, or a member function pointer (`$1`, `$H`, `$I`, `$J`).
    Address,
    /// The symbol itself, a reference argument (`$E`).
    Reference,
    /// A data member pointer: offsets only (`$F`, `$G`).
    DataMember,
}

/// An operator, or a special member function the compiler generates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
#[allow(missing_docs)] // each variant's doc is its spelling, in `Operator::spelling`
pub enum Operator {
    New,
    Delete,
    Assign,
    RightShift,
    LeftShift,
    LogicalNot,
    Equals,
    NotEquals,
    ArraySubscript,
    Arrow,
    Dereference,
    Increment,
    Decrement,
    Minus,
    Plus,
    BitwiseAnd,
    ArrowStar,
    Divide,
    Modulus,
    LessThan,
    LessThanEqual,
    GreaterThan,
    GreaterThanEqual,
    Comma,
    Call,
    BitwiseNot,
    BitwiseXor,
    BitwiseOr,
    LogicalAnd,
    LogicalOr,
    TimesEqual,
    PlusEqual,
    MinusEqual,
    DivideEqual,
    ModulusEqual,
    RightShiftEqual,
    LeftShiftEqual,
    BitwiseAndEqual,
    BitwiseOrEqual,
    BitwiseXorEqual,
    VbaseDestructor,
    VectorDeletingDestructor,
    DefaultConstructorClosure,
    ScalarDeletingDestructor,
    VectorConstructorIterator,
    VectorDestructorIterator,
    VectorVbaseConstructorIterator,
    VirtualDisplacementMap,
    EhVectorConstructorIterator,
    EhVectorDestructorIterator,
    EhVectorVbaseConstructorIterator,
    CopyConstructorClosure,
    LocalVftableConstructorClosure,
    ArrayNew,
    ArrayDelete,
    ManagedVectorConstructorIterator,
    ManagedVectorDestructorIterator,
    EhVectorCopyConstructorIterator,
    EhVectorVbaseCopyConstructorIterator,
    VectorCopyConstructorIterator,
    VectorVbaseCopyConstructorIterator,
    ManagedVectorCopyConstructorIterator,
    CoAwait,
    Spaceship,
}

impl MsvcSymbol {
    /// How many nodes the structure holds: symbols, names, name components,
    /// types and template arguments. Each cost at least one step of the
    /// demangler's work budget when it was built (the build charges one per
    /// node it maps, `undname::ast::Parse::enter`, and a back-referenced
    /// template name twice), so this is at most that budget (128
    /// per byte of the mangled name plus 16,384); measured over
    /// DEMANGLE-EVAL's corpus it is at most 0.56 per byte of the text
    /// (`tests/demangle_structure.rs` holds the gate's sample to one per
    /// byte). A consumer that walks the tree can size its own work by it.
    #[must_use]
    pub fn node_count(&self) -> usize {
        match self {
            MsvcSymbol::Function(f) => 1 + name_nodes(&f.name) + function_nodes(&f.signature),
            MsvcSymbol::Variable(v) => 1 + name_nodes(&v.name) + type_nodes(&v.ty),
        }
    }
}

fn name_nodes(name: &MsvcName) -> usize {
    1 + name
        .components
        .iter()
        .map(|c| {
            1 + match c {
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
                    template_arguments.as_deref().map_or(0, argument_nodes)
                }
                NameComponent::LocalScope { scope, .. } => scope.node_count(),
                NameComponent::AnonymousNamespace { .. } => 0,
            }
        })
        .sum::<usize>()
}

fn argument_nodes(args: &[TemplateArgument]) -> usize {
    // A type or an alias argument is its type or name node; a number and a
    // symbol reference are a node of their own.
    args.iter()
        .map(|a| match a {
            TemplateArgument::Type(t) => type_nodes(t),
            TemplateArgument::Alias(n) => name_nodes(n),
            TemplateArgument::Symbol { symbol, .. } => {
                1 + symbol.as_deref().map_or(0, MsvcSymbol::node_count)
            }
            TemplateArgument::Integer { .. } => 1,
        })
        .sum()
}

fn function_nodes(f: &FunctionType) -> usize {
    1 + f.parameters.iter().map(type_nodes).sum::<usize>()
        + f.return_type.as_ref().map_or(0, type_nodes)
}

fn type_nodes(t: &MsvcType) -> usize {
    1 + match t {
        MsvcType::Builtin { .. } => 0,
        MsvcType::Class { name, .. } | MsvcType::Enum { name, .. } => name_nodes(name),
        MsvcType::Pointer(p) => type_nodes(&p.pointee) + p.member_of.as_ref().map_or(0, name_nodes),
        MsvcType::Array(a) => type_nodes(&a.element),
        MsvcType::Function(f) => function_nodes(f),
    }
}

impl Operator {
    /// How the text spells it (dbghelp's words).
    #[must_use]
    pub fn spelling(self) -> &'static str {
        match self {
            Operator::New => "operator new",
            Operator::Delete => "operator delete",
            Operator::Assign => "operator=",
            Operator::RightShift => "operator>>",
            Operator::LeftShift => "operator<<",
            Operator::LogicalNot => "operator!",
            Operator::Equals => "operator==",
            Operator::NotEquals => "operator!=",
            Operator::ArraySubscript => "operator[]",
            Operator::Arrow => "operator->",
            Operator::Increment => "operator++",
            Operator::Decrement => "operator--",
            Operator::Minus => "operator-",
            Operator::Plus => "operator+",
            Operator::Dereference => "operator*",
            Operator::BitwiseAnd => "operator&",
            Operator::ArrowStar => "operator->*",
            Operator::Divide => "operator/",
            Operator::Modulus => "operator%",
            Operator::LessThan => "operator<",
            Operator::LessThanEqual => "operator<=",
            Operator::GreaterThan => "operator>",
            Operator::GreaterThanEqual => "operator>=",
            Operator::Comma => "operator,",
            Operator::Call => "operator()",
            Operator::BitwiseNot => "operator~",
            Operator::BitwiseXor => "operator^",
            Operator::BitwiseOr => "operator|",
            Operator::LogicalAnd => "operator&&",
            Operator::LogicalOr => "operator||",
            Operator::TimesEqual => "operator*=",
            Operator::PlusEqual => "operator+=",
            Operator::MinusEqual => "operator-=",
            Operator::DivideEqual => "operator/=",
            Operator::ModulusEqual => "operator%=",
            Operator::RightShiftEqual => "operator>>=",
            Operator::LeftShiftEqual => "operator<<=",
            Operator::BitwiseAndEqual => "operator&=",
            Operator::BitwiseOrEqual => "operator|=",
            Operator::BitwiseXorEqual => "operator^=",
            Operator::VbaseDestructor => "`vbase destructor'",
            Operator::VectorDeletingDestructor => "`vector deleting destructor'",
            Operator::DefaultConstructorClosure => "`default constructor closure'",
            Operator::ScalarDeletingDestructor => "`scalar deleting destructor'",
            Operator::VectorConstructorIterator => "`vector constructor iterator'",
            Operator::VectorDestructorIterator => "`vector destructor iterator'",
            Operator::VectorVbaseConstructorIterator => "`vector vbase constructor iterator'",
            Operator::VirtualDisplacementMap => "`virtual displacement map'",
            Operator::EhVectorConstructorIterator => "`eh vector constructor iterator'",
            Operator::EhVectorDestructorIterator => "`eh vector destructor iterator'",
            Operator::EhVectorVbaseConstructorIterator => "`eh vector vbase constructor iterator'",
            Operator::CopyConstructorClosure => "`copy constructor closure'",
            Operator::LocalVftableConstructorClosure => "`local vftable constructor closure'",
            Operator::ArrayNew => "operator new[]",
            Operator::ArrayDelete => "operator delete[]",
            Operator::ManagedVectorConstructorIterator => "`managed vector constructor iterator'",
            Operator::ManagedVectorDestructorIterator => "`managed vector destructor iterator'",
            Operator::EhVectorCopyConstructorIterator => "`eh vector copy constructor iterator'",
            Operator::EhVectorVbaseCopyConstructorIterator => {
                "`eh vector vbase copy constructor iterator'"
            }
            Operator::VectorCopyConstructorIterator => "`vector copy constructor iterator'",
            Operator::VectorVbaseCopyConstructorIterator => {
                "`vector vbase copy constructor iterator'"
            }
            Operator::ManagedVectorCopyConstructorIterator => {
                "`managed vector copy constructor iterator'"
            }
            Operator::CoAwait => "operator co_await",
            Operator::Spaceship => "operator<=>",
        }
    }
}

/// Why a name that demangles has no [`MsvcSymbol`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum StructureRefusal {
    /// The name is neither a function nor a variable.
    NotAFunctionOrVariable {
        /// What it is.
        kind: SymbolKind,
    },
    /// The name carries a construct the tree does not model.
    Unmodelled {
        /// Which.
        construct: Construct,
    },
    /// Building the structure passed one of the demangler's limits (the
    /// work budget or the output-walk stack), which the text did not.
    Limit {
        /// Which limit.
        limit: LimitKind,
        /// The demangler's reason, which names the limit and its value.
        reason: String,
    },
    /// The structure did not render to the text: a defect of this module,
    /// never returned as a structure.
    TextMismatch {
        /// What the structure rendered to (at most twice
        /// [`MAX_DEMANGLED_LEN`](crate::limits::MAX_DEMANGLED_LEN) bytes).
        rendered: String,
    },
}

/// Which of the demangler's limits a [`StructureRefusal::Limit`] passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum LimitKind {
    /// The work budget (`undname::Limits::work_per_byte`).
    Work,
    /// The output-walk stack (`undname::Limits::max_output_stack`), which
    /// the structure's walk is held to as the rendering is.
    OutputStack,
    /// A limit the demangler added since this module was written.
    Other,
}

impl fmt::Display for StructureRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StructureRefusal::NotAFunctionOrVariable { kind } => {
                write!(f, "the name is a {kind:?}, not a function or a variable")
            }
            StructureRefusal::Unmodelled { construct } => write!(
                f,
                "the name carries a construct the structure does not model: {construct:?}"
            ),
            StructureRefusal::Limit { reason, .. } => {
                write!(f, "building the structure passed a limit: {reason}")
            }
            StructureRefusal::TextMismatch { rendered } => write!(
                f,
                "the structure renders to `{rendered}`, not to the demangled text"
            ),
        }
    }
}

impl std::error::Error for StructureRefusal {}

/// A symbol that is not a function or a variable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum SymbolKind {
    /// A `.?A…` RTTI type descriptor name, or another `.`-prefixed type.
    TypeDescriptor,
    /// An RTTI descriptor symbol (`??_R0`–`??_R4`) or a bare `?$Name@…`
    /// type name.
    RttiOrTypeName,
    /// `??@<md5>@`.
    Md5,
    /// A vftable, vbtable, local vftable or complete object locator.
    SpecialTable,
    /// A local static guard.
    LocalStaticGuard,
    /// A string literal.
    StringLiteral,
    /// A dynamic initializer or atexit destructor (`??__E`, `??__F`).
    DynamicInitializer,
    /// A `vcall` thunk (`??_9`).
    VcallThunk,
    /// Something the demangler added since this module was written.
    Other,
}

/// A construct the structure does not model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum Construct {
    /// A local scope's symbol, or a template argument's, that is not a
    /// function or a variable (a string literal's address, a vftable).
    NestedSymbol,
    /// The type of an `auto` template argument, which the parser drops.
    AutoTemplateArgumentType,
    /// A custom type (`?<identifier>@`).
    CustomType,
    /// `__ptrauth`.
    PointerAuthentication,
    /// `__far` or `__huge` on a type.
    FarQualifier,
    /// A name component the parser makes for a special symbol
    /// (`` `vftable' ``, `` `RTTI …' ``, a local static guard, a vcall
    /// thunk, a dynamic initializer), inside a name.
    SpecialName,
    /// An operator code the grammar leaves unnamed.
    UnnamedOperator,
    /// A calling convention letter the grammar does not know.
    UnknownCallingConvention,
    /// A function whose mangling carries no signature (function class `9`).
    NoParameterList,
    /// An empty parameter list that is neither `(void)` nor `(...)` (`@` at
    /// once: `()`).
    EmptyParameterList,
    /// A constructor or destructor with no class before it.
    StructorWithoutClass,
    /// Something the parser's tree holds that this module does not read
    /// (a thunk signature where a type stands, a dimension that is not a
    /// number, a component that is not an identifier).
    UnexpectedNode,
}

// ── Building the structure out of the fork's view ───────────────────────────

use undname::ast;

/// Why a mapping step stopped: a refusal that belongs in the answer.
type Built<T> = Result<T, StructureRefusal>;

fn unmodelled<T>(construct: Construct) -> Built<T> {
    Err(StructureRefusal::Unmodelled { construct })
}

/// The walk: every node mapped is one step of the parse's own budget.
struct Mapper<'p, 'v, 'a> {
    parse: &'p ast::Parse<'v, 'a>,
}

impl<'v, 'a> Mapper<'_, 'v, 'a> {
    fn enter(&self) -> Built<()> {
        self.parse.enter().map_err(|error| StructureRefusal::Limit {
            limit: match error {
                undname::Error::WorkLimit { .. } => LimitKind::Work,
                undname::Error::OutputStackLimit { .. } => LimitKind::OutputStack,
                _ => LimitKind::Other,
            },
            reason: error.to_string(),
        })
    }

    fn symbol(&self, symbol: ast::Symbol<'v, 'a>) -> Built<MsvcSymbol> {
        self.enter()?;
        match symbol.kind() {
            ast::SymbolKind::Function(function) => {
                self.function(function).map(MsvcSymbol::Function)
            }
            ast::SymbolKind::Variable(variable) => {
                self.variable(variable).map(MsvcSymbol::Variable)
            }
            ast::SymbolKind::Other(other) => Err(StructureRefusal::NotAFunctionOrVariable {
                kind: match other {
                    ast::OtherSymbol::Md5 => SymbolKind::Md5,
                    ast::OtherSymbol::SpecialTable => SymbolKind::SpecialTable,
                    ast::OtherSymbol::LocalStaticGuard => SymbolKind::LocalStaticGuard,
                    ast::OtherSymbol::StringLiteral => SymbolKind::StringLiteral,
                    _ => SymbolKind::Other,
                },
            }),
            _ => Err(StructureRefusal::NotAFunctionOrVariable {
                kind: SymbolKind::Other,
            }),
        }
    }

    /// A symbol inside a name (a local scope's function, a template
    /// argument's symbol): one that is not a function or a variable is a
    /// construct the outer structure does not model.
    fn nested(&self, symbol: ast::Symbol<'v, 'a>) -> Built<MsvcSymbol> {
        self.symbol(symbol).map_err(|refusal| match refusal {
            StructureRefusal::NotAFunctionOrVariable { .. } => StructureRefusal::Unmodelled {
                construct: Construct::NestedSymbol,
            },
            other => other,
        })
    }

    fn variable(&self, variable: ast::Variable<'v, 'a>) -> Built<MsvcVariable> {
        let not_a_variable = Err(StructureRefusal::NotAFunctionOrVariable {
            kind: SymbolKind::RttiOrTypeName,
        });
        if variable.is_type_description() {
            return not_a_variable;
        }
        let (Some(name), Some(storage), Some(ty)) =
            (variable.name(), variable.storage_class(), variable.ty())
        else {
            return not_a_variable;
        };
        let storage = match storage {
            ast::StorageClass::Global => StorageClass::Global,
            ast::StorageClass::FunctionLocalStatic => StorageClass::FunctionLocalStatic,
            ast::StorageClass::PrivateStatic => StorageClass::StaticMember(Access::Private),
            ast::StorageClass::ProtectedStatic => StorageClass::StaticMember(Access::Protected),
            ast::StorageClass::PublicStatic => StorageClass::StaticMember(Access::Public),
            _ => return unmodelled(Construct::UnexpectedNode),
        };
        Ok(MsvcVariable {
            name: self.name(name)?,
            storage,
            ty: self.ty(ty)?,
        })
    }

    fn function(&self, function: ast::Function<'v, 'a>) -> Built<MsvcFunction> {
        let Some(name) = function.name() else {
            return unmodelled(Construct::UnexpectedNode);
        };
        // A special function's name says what it is; its kind is refused
        // before anything is built.
        if let Some(Some(last)) = name.components().last() {
            match last.kind() {
                ast::IdentifierKind::VcallThunk(_) => {
                    return Err(StructureRefusal::NotAFunctionOrVariable {
                        kind: SymbolKind::VcallThunk,
                    });
                }
                ast::IdentifierKind::DynamicStructor => {
                    return Err(StructureRefusal::NotAFunctionOrVariable {
                        kind: SymbolKind::DynamicInitializer,
                    });
                }
                _ => {}
            }
        }
        let signature = function.signature();
        if !signature.has_parameter_list() {
            return unmodelled(Construct::NoParameterList);
        }
        let thunk = match function.this_adjustment() {
            None => None,
            Some(adjust) => Some(match adjust.kind {
                ast::ThunkKind::Adjustor => Thunk::Adjustor {
                    this_offset: adjust.static_offset,
                },
                ast::ThunkKind::Vtordisp => Thunk::Vtordisp {
                    vtordisp_offset: adjust.vtordisp_offset,
                    this_offset: adjust.static_offset,
                },
                ast::ThunkKind::VtordispEx => Thunk::VtordispEx {
                    vbptr_offset: adjust.vbptr_offset,
                    vbase_offset: adjust.vboffset_offset,
                    vtordisp_offset: adjust.vtordisp_offset,
                    this_offset: adjust.static_offset,
                },
                _ => return unmodelled(Construct::UnexpectedNode),
            }),
        };
        let member = signature.access().map(|access| Member {
            access: match access {
                ast::Access::Public => Access::Public,
                ast::Access::Protected => Access::Protected,
                _ => Access::Private,
            },
            kind: if signature.is_virtual() {
                MemberKind::Virtual
            } else if signature.is_static() && !signature.is_global() {
                MemberKind::Static
            } else {
                MemberKind::Instance
            },
        });
        Ok(MsvcFunction {
            name: self.name(name)?,
            class: FunctionClass {
                member,
                extern_c: signature.is_extern_c(),
                far: signature.is_far(),
                thunk,
            },
            signature: self.signature(signature)?,
        })
    }

    fn signature(&self, signature: ast::Signature<'v, 'a>) -> Built<FunctionType> {
        self.enter()?;
        let calling_convention = match signature.calling_convention() {
            Some(ast::CallingConv::Cdecl) => CallingConvention::Cdecl,
            Some(ast::CallingConv::Pascal) => CallingConvention::Pascal,
            Some(ast::CallingConv::Thiscall) => CallingConvention::Thiscall,
            Some(ast::CallingConv::Stdcall) => CallingConvention::Stdcall,
            Some(ast::CallingConv::Fastcall) => CallingConvention::Fastcall,
            Some(ast::CallingConv::Clrcall) => CallingConvention::Clrcall,
            Some(ast::CallingConv::Eabi) => CallingConvention::Eabi,
            Some(ast::CallingConv::Vectorcall) => CallingConvention::Vectorcall,
            Some(ast::CallingConv::Swift) => CallingConvention::Swift,
            Some(ast::CallingConv::SwiftAsync) => CallingConvention::SwiftAsync,
            _ => return unmodelled(Construct::UnknownCallingConvention),
        };
        let return_type = signature.return_type().map(|t| self.ty(t)).transpose()?;
        let parameters = match signature.parameters() {
            None => Vec::new(),
            Some(list) if list.is_empty() && !signature.is_variadic() => {
                return unmodelled(Construct::EmptyParameterList);
            }
            Some(list) => {
                let mut parameters = Vec::new();
                for parameter in list.iter() {
                    let Some(parameter) = parameter else {
                        return unmodelled(Construct::UnexpectedNode);
                    };
                    parameters.push(self.ty(parameter)?);
                }
                parameters
            }
        };
        Ok(FunctionType {
            calling_convention,
            return_type,
            parameters,
            variadic: signature.is_variadic(),
            noexcept: signature.is_noexcept(),
            this_qualifiers: qualifiers(signature.this_qualifiers())?,
            ref_qualifier: match signature.ref_qualifier() {
                None => None,
                Some(ast::FunctionRefQualifier::Reference) => Some(RefQualifier::Lvalue),
                Some(_) => Some(RefQualifier::Rvalue),
            },
        })
    }

    // `ty` is the one recursion every nested type passes through, so it is
    // kept small: each kind is mapped in a function of its own, and the
    // frame that recurses holds only what that kind needs (a debug build's
    // frames are what the output-stack limit measures).
    fn ty(&self, ty: ast::Type<'v, 'a>) -> Built<MsvcType> {
        self.enter()?;
        let quals = qualifiers(ty.qualifiers())?;
        match ty.kind() {
            ast::TypeKind::Primitive(kind) => Ok(MsvcType::Builtin {
                kind: builtin(kind)?,
                qualifiers: quals,
            }),
            ast::TypeKind::Tag(tag, name) => self.tag(tag, name, quals),
            ast::TypeKind::Pointer(pointer) => self.pointer(pointer, quals),
            ast::TypeKind::Array(array) => self.array(array, quals),
            ast::TypeKind::Function(signature) => {
                Ok(MsvcType::Function(Box::new(self.signature(signature)?)))
            }
            ast::TypeKind::Custom => unmodelled(Construct::CustomType),
            _ => unmodelled(Construct::UnexpectedNode),
        }
    }

    fn tag(
        &self,
        tag: ast::TagKind,
        name: ast::QualifiedName<'v, 'a>,
        qualifiers: Qualifiers,
    ) -> Built<MsvcType> {
        let kind = match tag {
            ast::TagKind::Enum => {
                return Ok(MsvcType::Enum {
                    name: self.name(name)?,
                    qualifiers,
                });
            }
            ast::TagKind::Class => ClassKind::Class,
            ast::TagKind::Struct => ClassKind::Struct,
            ast::TagKind::Union => ClassKind::Union,
            _ => return unmodelled(Construct::UnexpectedNode),
        };
        Ok(MsvcType::Class {
            kind,
            name: self.name(name)?,
            qualifiers,
        })
    }

    fn pointer(&self, pointer: ast::Pointer<'v, 'a>, qualifiers: Qualifiers) -> Built<MsvcType> {
        if pointer.ptrauth().is_some() {
            return unmodelled(Construct::PointerAuthentication);
        }
        let kind = match pointer.affinity() {
            ast::PointerAffinity::Pointer => PointerKind::Pointer,
            ast::PointerAffinity::Reference => PointerKind::LvalueReference,
            _ => PointerKind::RvalueReference,
        };
        let member_of = match pointer.class_parent() {
            Some(name) => Some(self.name(name)?),
            None => None,
        };
        let pointee = self.ty(pointer.pointee())?;
        Ok(MsvcType::Pointer(Box::new(PointerType {
            kind,
            qualifiers,
            member_of,
            pointee,
        })))
    }

    fn array(&self, array: ast::Array<'v, 'a>, qualifiers: Qualifiers) -> Built<MsvcType> {
        let mut dimensions = Vec::new();
        for dimension in array.dimensions() {
            let Some(dimension) = dimension else {
                return unmodelled(Construct::UnexpectedNode);
            };
            dimensions.push(dimension);
        }
        let element = self.ty(array.element())?;
        Ok(MsvcType::Array(Box::new(ArrayType {
            dimensions,
            qualifiers,
            element,
        })))
    }

    fn name(&self, name: ast::QualifiedName<'v, 'a>) -> Built<MsvcName> {
        self.enter()?;
        let mut components = Vec::new();
        for component in name.components() {
            let Some(component) = component else {
                return unmodelled(Construct::UnexpectedNode);
            };
            components.push(self.component(component)?);
        }
        Ok(MsvcName { components })
    }

    fn component(&self, id: ast::Identifier<'v, 'a>) -> Built<NameComponent> {
        self.enter()?;
        let template_arguments = id
            .template_arguments()
            .map(|args| self.template_arguments(args))
            .transpose()?;
        Ok(match id.kind() {
            ast::IdentifierKind::Named { name, origin } => match origin {
                ast::NameOrigin::Mangled => NameComponent::Identifier {
                    name: name.to_string(),
                    template_arguments,
                },
                ast::NameOrigin::AnonymousNamespace { key } => NameComponent::AnonymousNamespace {
                    key: key.to_string(),
                },
                ast::NameOrigin::LocalScope { scope, index } => NameComponent::LocalScope {
                    scope: Box::new(self.nested(scope)?),
                    index,
                },
                // The remembered rendering of a template name: the name it
                // was rendered from, with its arguments.
                ast::NameOrigin::Rendered { from } => self.component(from)?,
                _ => return unmodelled(Construct::SpecialName),
            },
            ast::IdentifierKind::Intrinsic(Some(kind)) => NameComponent::Operator {
                operator: operator(kind)?,
                template_arguments,
            },
            ast::IdentifierKind::Intrinsic(None) => {
                return unmodelled(Construct::UnnamedOperator);
            }
            ast::IdentifierKind::LiteralOperator(suffix) => NameComponent::LiteralOperator {
                suffix: suffix.to_string(),
                template_arguments,
            },
            ast::IdentifierKind::Conversion => NameComponent::Conversion { template_arguments },
            ast::IdentifierKind::Structor {
                is_destructor,
                class,
            } => {
                if class.is_none() {
                    return unmodelled(Construct::StructorWithoutClass);
                }
                if is_destructor {
                    NameComponent::Destructor { template_arguments }
                } else {
                    NameComponent::Constructor { template_arguments }
                }
            }
            _ => return unmodelled(Construct::SpecialName),
        })
    }

    fn template_arguments(
        &self,
        args: ast::TemplateArguments<'v, 'a>,
    ) -> Built<Vec<TemplateArgument>> {
        let mut out = Vec::new();
        for arg in args.iter() {
            out.push(match arg {
                ast::TemplateArgument::Type(ty) => TemplateArgument::Type(self.ty(ty)?),
                ast::TemplateArgument::Integer { value, negative } => {
                    self.enter()?;
                    TemplateArgument::Integer { value, negative }
                }
                ast::TemplateArgument::Name(name) => TemplateArgument::Alias(self.name(name)?),
                ast::TemplateArgument::SymbolReference(reference) => {
                    self.enter()?;
                    let kind = match reference.affinity() {
                        Some(ast::PointerAffinity::Pointer) => SymbolArgumentKind::Address,
                        Some(ast::PointerAffinity::Reference) => SymbolArgumentKind::Reference,
                        None => SymbolArgumentKind::DataMember,
                        Some(_) => return unmodelled(Construct::UnexpectedNode),
                    };
                    let symbol = match reference.symbol() {
                        None => None,
                        Some(symbol) => Some(Box::new(self.nested(symbol)?)),
                    };
                    TemplateArgument::Symbol {
                        kind,
                        symbol,
                        offsets: reference.offsets().collect(),
                    }
                }
                _ => return unmodelled(Construct::UnexpectedNode),
            });
        }
        Ok(out)
    }
}

fn qualifiers(q: ast::Qualifiers) -> Built<Qualifiers> {
    if q.intersects(ast::Qualifiers::Q_Far | ast::Qualifiers::Q_Huge) {
        return unmodelled(Construct::FarQualifier);
    }
    Ok(Qualifiers {
        is_const: q.is_const(),
        is_volatile: q.is_volatile(),
        is_restrict: q.is_restrict(),
        is_unaligned: q.is_unaligned(),
        is_pointer64: q.is_pointer64(),
    })
}

fn builtin(kind: ast::PrimitiveKind) -> Built<Builtin> {
    use ast::PrimitiveKind as P;
    Ok(match kind {
        P::Void => Builtin::Void,
        P::Bool => Builtin::Bool,
        P::Char => Builtin::Char,
        P::Schar => Builtin::SignedChar,
        P::Uchar => Builtin::UnsignedChar,
        P::Char8 => Builtin::Char8,
        P::Char16 => Builtin::Char16,
        P::Char32 => Builtin::Char32,
        P::Short => Builtin::Short,
        P::Ushort => Builtin::UnsignedShort,
        P::Int => Builtin::Int,
        P::Uint => Builtin::UnsignedInt,
        P::Long => Builtin::Long,
        P::Ulong => Builtin::UnsignedLong,
        P::Int64 => Builtin::Int64,
        P::Uint64 => Builtin::UnsignedInt64,
        P::Wchar => Builtin::WcharT,
        P::Float => Builtin::Float,
        P::Double => Builtin::Double,
        P::Ldouble => Builtin::LongDouble,
        P::Nullptr => Builtin::Nullptr,
        P::Auto => Builtin::Auto,
        P::DecltypeAuto => Builtin::DecltypeAuto,
        _ => return unmodelled(Construct::UnexpectedNode),
    })
}

fn operator(kind: ast::IntrinsicFunctionKind) -> Built<Operator> {
    use ast::IntrinsicFunctionKind as K;
    Ok(match kind {
        K::New => Operator::New,
        K::Delete => Operator::Delete,
        K::Assign => Operator::Assign,
        K::RightShift => Operator::RightShift,
        K::LeftShift => Operator::LeftShift,
        K::LogicalNot => Operator::LogicalNot,
        K::Equals => Operator::Equals,
        K::NotEquals => Operator::NotEquals,
        K::ArraySubscript => Operator::ArraySubscript,
        K::Pointer => Operator::Arrow,
        K::Dereference => Operator::Dereference,
        K::Increment => Operator::Increment,
        K::Decrement => Operator::Decrement,
        K::Minus => Operator::Minus,
        K::Plus => Operator::Plus,
        K::BitwiseAnd => Operator::BitwiseAnd,
        K::MemberPointer => Operator::ArrowStar,
        K::Divide => Operator::Divide,
        K::Modulus => Operator::Modulus,
        K::LessThan => Operator::LessThan,
        K::LessThanEqual => Operator::LessThanEqual,
        K::GreaterThan => Operator::GreaterThan,
        K::GreaterThanEqual => Operator::GreaterThanEqual,
        K::Comma => Operator::Comma,
        K::Parens => Operator::Call,
        K::BitwiseNot => Operator::BitwiseNot,
        K::BitwiseXor => Operator::BitwiseXor,
        K::BitwiseOr => Operator::BitwiseOr,
        K::LogicalAnd => Operator::LogicalAnd,
        K::LogicalOr => Operator::LogicalOr,
        K::TimesEqual => Operator::TimesEqual,
        K::PlusEqual => Operator::PlusEqual,
        K::MinusEqual => Operator::MinusEqual,
        K::DivEqual => Operator::DivideEqual,
        K::ModEqual => Operator::ModulusEqual,
        K::RshEqual => Operator::RightShiftEqual,
        K::LshEqual => Operator::LeftShiftEqual,
        K::BitwiseAndEqual => Operator::BitwiseAndEqual,
        K::BitwiseOrEqual => Operator::BitwiseOrEqual,
        K::BitwiseXorEqual => Operator::BitwiseXorEqual,
        K::VbaseDtor => Operator::VbaseDestructor,
        K::VecDelDtor => Operator::VectorDeletingDestructor,
        K::DefaultCtorClosure => Operator::DefaultConstructorClosure,
        K::ScalarDelDtor => Operator::ScalarDeletingDestructor,
        K::VecCtorIter => Operator::VectorConstructorIterator,
        K::VecDtorIter => Operator::VectorDestructorIterator,
        K::VecVbaseCtorIter => Operator::VectorVbaseConstructorIterator,
        K::VdispMap => Operator::VirtualDisplacementMap,
        K::EHVecCtorIter => Operator::EhVectorConstructorIterator,
        K::EHVecDtorIter => Operator::EhVectorDestructorIterator,
        K::EHVecVbaseCtorIter => Operator::EhVectorVbaseConstructorIterator,
        K::CopyCtorClosure => Operator::CopyConstructorClosure,
        K::LocalVftableCtorClosure => Operator::LocalVftableConstructorClosure,
        K::ArrayNew => Operator::ArrayNew,
        K::ArrayDelete => Operator::ArrayDelete,
        K::ManVectorCtorIter => Operator::ManagedVectorConstructorIterator,
        K::ManVectorDtorIter => Operator::ManagedVectorDestructorIterator,
        K::EHVectorCopyCtorIter => Operator::EhVectorCopyConstructorIterator,
        K::EHVectorVbaseCopyCtorIter => Operator::EhVectorVbaseCopyConstructorIterator,
        K::VectorCopyCtorIter => Operator::VectorCopyConstructorIterator,
        K::VectorVbaseCopyCtorIter => Operator::VectorVbaseCopyConstructorIterator,
        K::ManVectorVbaseCopyCtorIter => Operator::ManagedVectorCopyConstructorIterator,
        K::CoAwait => Operator::CoAwait,
        K::Spaceship => Operator::Spaceship,
        _ => return unmodelled(Construct::UnexpectedNode),
    })
}

/// The structure of `parse`, or why there is none. Every node is one step
/// of the parse's budget.
pub(super) fn build(parse: &ast::Parse<'_, '_>) -> Built<MsvcSymbol> {
    if parse.dropped().is_some() {
        return unmodelled(Construct::AutoTemplateArgumentType);
    }
    Mapper { parse }.symbol(parse.root())
}

// ── Rendering: dbghelp's text, from the structure alone ─────────────────────
//
// The rules are the fork's `OutputStyle::Dbghelp` with no flags
// (`vendor/undname/src/nodes/derived.rs`), written again over this tree;
// `tests/demangle_structure.rs` holds the two to the same text over the
// gate's sample, and every call holds them to it at run time.

/// The text so far, with the one thing the rules read back: its last
/// character. Writes past `cap` bytes are dropped and remembered.
struct Out<'e> {
    text: String,
    cap: usize,
    over: bool,
    /// Verify mode: the text the rendering must be, and how much of it has
    /// been matched. Nothing is written; `last` reads the matched prefix.
    expect: Option<&'e str>,
    matched: usize,
    differs: bool,
}

impl<'e> Out<'e> {
    fn new(cap: usize) -> Self {
        Self {
            text: String::new(),
            cap,
            over: false,
            expect: None,
            matched: 0,
            differs: false,
        }
    }

    /// An `Out` that writes nothing and checks that the rendering is
    /// `expect`, byte for byte ([`Out::verified`]).
    fn verifying(expect: &'e str) -> Self {
        Self {
            expect: Some(expect),
            ..Self::new(0)
        }
    }

    /// Whether the rendering was exactly the expected text.
    fn verified(&self) -> bool {
        !self.differs && self.expect.is_some_and(|e| self.matched == e.len())
    }

    fn push(&mut self, s: &str) {
        if let Some(expect) = self.expect {
            if !self.differs {
                if expect.as_bytes()[self.matched..].starts_with(s.as_bytes()) {
                    self.matched += s.len();
                } else {
                    self.differs = true;
                }
            }
            return;
        }
        if self.text.len().saturating_add(s.len()) > self.cap {
            self.over = true;
            return;
        }
        self.text.push_str(s);
    }

    /// A number, without allocating.
    fn number(&mut self, value: impl fmt::Display) {
        let mut buffer = [0u8; 24];
        let mut cursor = std::io::Cursor::new(&mut buffer[..]);
        if std::io::Write::write_fmt(&mut cursor, format_args!("{value}")).is_ok() {
            let len = usize::try_from(cursor.position()).unwrap_or(0);
            if let Ok(s) = std::str::from_utf8(&buffer[..len]) {
                self.push(s);
                return;
            }
        }
        self.push(&value.to_string());
    }

    /// How much has been written (or, verifying, matched).
    fn len(&self) -> usize {
        if self.expect.is_some() {
            self.matched
        } else {
            self.text.len()
        }
    }

    fn last(&self) -> Option<char> {
        match self.expect {
            Some(expect) => expect.get(..self.matched)?.chars().next_back(),
            None => self.text.chars().next_back(),
        }
    }

    /// A blank unless the text is empty or ends in one.
    fn blank_unless_blank(&mut self) {
        if self.last().is_some_and(|c| c != ' ') {
            self.push(" ");
        }
    }

    /// A blank after a word, `>`, `*`, `&`, `$` or `_`.
    fn space_if_necessary(&mut self) {
        if self
            .last()
            .is_some_and(|c| c.is_alphanumeric() || matches!(c, '>' | '*' | '&' | '$' | '_'))
        {
            self.push(" ");
        }
    }
}

/// A value's cv: `int const `.
fn value_qualifiers(out: &mut Out<'_>, q: Qualifiers) {
    let before = out.len();
    for (on, word) in [
        (q.is_const, "const"),
        (q.is_volatile, "volatile"),
        (q.is_restrict, "__restrict"),
    ] {
        if on {
            out.push(" ");
            out.push(word);
        }
    }
    if out.len() > before {
        out.push(" ");
    }
}

/// A pointer's own: `* __restrict const`.
fn pointer_qualifiers(out: &mut Out<'_>, q: Qualifiers) {
    for (on, word) in [
        (q.is_restrict, "__restrict"),
        (q.is_const, "const"),
        (q.is_volatile, "volatile"),
    ] {
        if on {
            out.push(" ");
            out.push(word);
        }
    }
}

/// A function pointer's own, against its `*`: `(__cdecl*const)`.
fn function_pointer_qualifiers(out: &mut Out<'_>, q: Qualifiers) {
    let mut blank = false;
    for (on, word) in [
        (q.is_const, "const"),
        (q.is_volatile, "volatile"),
        (q.is_restrict, "__restrict"),
    ] {
        if on {
            if blank {
                out.push(" ");
            }
            out.push(word);
            blank = true;
        }
    }
}

fn calling_convention(out: &mut Out<'_>, cc: CallingConvention) {
    if !matches!(out.last(), Some(' ' | '(' | '*' | '`') | None) {
        out.push(" ");
    }
    out.push(match cc {
        CallingConvention::Cdecl => "__cdecl",
        CallingConvention::Pascal => "__pascal",
        CallingConvention::Thiscall => "__thiscall",
        CallingConvention::Stdcall => "__stdcall",
        CallingConvention::Fastcall => "__fastcall",
        CallingConvention::Clrcall => "__clrcall",
        CallingConvention::Eabi => "__eabi",
        CallingConvention::Vectorcall => "__vectorcall",
        CallingConvention::Swift => "__swift_1",
        CallingConvention::SwiftAsync => "__swift_3",
    });
}

fn builtin_name(kind: Builtin) -> &'static str {
    match kind {
        Builtin::Void => "void",
        Builtin::Bool => "bool",
        Builtin::Char => "char",
        Builtin::SignedChar => "signed char",
        Builtin::UnsignedChar => "unsigned char",
        Builtin::Char8 => "char8_t",
        Builtin::Char16 => "char16_t",
        Builtin::Char32 => "char32_t",
        Builtin::Short => "short",
        Builtin::UnsignedShort => "unsigned short",
        Builtin::Int => "int",
        Builtin::UnsignedInt => "unsigned int",
        Builtin::Long => "long",
        Builtin::UnsignedLong => "unsigned long",
        Builtin::Int64 => "__int64",
        Builtin::UnsignedInt64 => "unsigned __int64",
        Builtin::WcharT => "wchar_t",
        Builtin::Float => "float",
        Builtin::Double => "double",
        Builtin::LongDouble => "long double",
        Builtin::Nullptr => "std::nullptr_t",
        Builtin::Auto => "auto",
        Builtin::DecltypeAuto => "decltype(auto)",
    }
}

/// Whether `ty`, through pointers and array elements, is a function (the
/// fork looks 64 levels deep, and so does this).
fn points_to_a_function(ty: &MsvcType) -> bool {
    let mut ty = ty;
    for _ in 0..64 {
        match ty {
            MsvcType::Function(_) => return true,
            MsvcType::Pointer(p) => ty = &p.pointee,
            MsvcType::Array(a) => ty = &a.element,
            _ => return false,
        }
    }
    false
}

fn type_pre(out: &mut Out<'_>, ty: &MsvcType) {
    match ty {
        MsvcType::Builtin { kind, qualifiers } => {
            out.push(builtin_name(*kind));
            value_qualifiers(out, *qualifiers);
        }
        MsvcType::Class {
            kind,
            name,
            qualifiers,
        } => {
            out.push(match kind {
                ClassKind::Class => "class ",
                ClassKind::Struct => "struct ",
                ClassKind::Union => "union ",
            });
            name_text(out, name, None);
            value_qualifiers(out, *qualifiers);
        }
        MsvcType::Enum { name, qualifiers } => {
            out.push("enum ");
            name_text(out, name, None);
            value_qualifiers(out, *qualifiers);
        }
        MsvcType::Array(array) => {
            type_pre(out, &array.element);
            value_qualifiers(out, array.qualifiers);
        }
        MsvcType::Pointer(pointer) => pointer_pre(out, pointer),
        MsvcType::Function(function) => function_pre(out, function, None, false, false),
    }
}

fn type_post(out: &mut Out<'_>, ty: &MsvcType) {
    match ty {
        MsvcType::Builtin { .. } | MsvcType::Class { .. } | MsvcType::Enum { .. } => {}
        MsvcType::Array(array) => {
            if !matches!(out.last(), Some(')' | ' ') | None) {
                out.push(" ");
            }
            out.push("[");
            for (i, dimension) in array.dimensions.iter().enumerate() {
                if i > 0 {
                    out.push("][");
                }
                out.number(dimension);
            }
            out.push("]");
            type_post(out, &array.element);
        }
        MsvcType::Pointer(pointer) => pointer_post(out, pointer),
        MsvcType::Function(function) => function_post(out, function, false),
    }
}

fn type_text(out: &mut Out<'_>, ty: &MsvcType) {
    type_pre(out, ty);
    type_post(out, ty);
}

fn pointer_pre(out: &mut Out<'_>, pointer: &PointerType) {
    let pointee = &pointer.pointee;
    if let MsvcType::Function(function) = pointee {
        function_pre(out, function, None, true, false);
    } else {
        type_pre(out, pointee);
    }
    if !(matches!(out.last(), Some('*' | '&')) && points_to_a_function(pointee)) {
        out.blank_unless_blank();
    }
    if pointer.qualifiers.is_unaligned {
        out.push("__unaligned ");
    }
    match pointee {
        MsvcType::Array(_) => out.push("("),
        MsvcType::Function(function) => {
            out.push("(");
            calling_convention(out, function.calling_convention);
        }
        _ => {}
    }
    if let Some(class) = &pointer.member_of {
        if matches!(pointee, MsvcType::Function(_)) {
            out.blank_unless_blank();
        }
        name_text(out, class, None);
        out.push("::");
    }
    out.push(match pointer.kind {
        PointerKind::Pointer => "*",
        PointerKind::LvalueReference => "&",
        PointerKind::RvalueReference => "&&",
    });
    if matches!(pointee, MsvcType::Function(_)) {
        function_pointer_qualifiers(out, pointer.qualifiers);
    } else {
        pointer_qualifiers(out, pointer.qualifiers);
    }
}

fn pointer_post(out: &mut Out<'_>, pointer: &PointerType) {
    let pointee = &pointer.pointee;
    if matches!(pointee, MsvcType::Array(_) | MsvcType::Function(_)) {
        out.push(")");
    }
    if let MsvcType::Function(function) = pointee {
        function_post(out, function, false);
    } else {
        type_post(out, pointee);
    }
}

/// Everything before the name: the class words, the return type, and the
/// calling convention (inside the parentheses instead for a pointer).
fn function_pre(
    out: &mut Out<'_>,
    function: &FunctionType,
    class: Option<&FunctionClass>,
    is_pointer: bool,
    no_return_type: bool,
) {
    if let Some(class) = class {
        if let Some(member) = class.member {
            out.push(match member.access {
                Access::Public => "public: ",
                Access::Protected => "protected: ",
                Access::Private => "private: ",
            });
            match member.kind {
                MemberKind::Static => out.push("static "),
                MemberKind::Virtual => out.push("virtual "),
                MemberKind::Instance => {}
            }
        }
        if class.extern_c {
            out.push("extern \"C\" ");
        }
    }
    if !no_return_type && let Some(ret) = &function.return_type {
        type_pre(out, ret);
        if !(matches!(out.last(), Some('*' | '&')) && points_to_a_function(ret)) {
            out.blank_unless_blank();
        }
    }
    if !is_pointer {
        calling_convention(out, function.calling_convention);
    }
}

/// Everything after the name: the parameters, `this`'s qualifiers,
/// `noexcept`, and the rest of the return type.
fn function_post(out: &mut Out<'_>, function: &FunctionType, no_return_type: bool) {
    out.push("(");
    if function.parameters.is_empty() && !function.variadic {
        out.push("void");
    }
    for (i, parameter) in function.parameters.iter().enumerate() {
        if i > 0 {
            out.push(",");
        }
        type_text(out, parameter);
    }
    if function.variadic {
        if out.last().is_some_and(|c| c != '(') {
            out.push(",");
        }
        out.push("...");
    }
    out.push(")");
    this_qualifiers(out, function.this_qualifiers, function.ref_qualifier);
    if function.noexcept {
        out.push(" noexcept");
    }
    if !no_return_type && let Some(ret) = &function.return_type {
        type_post(out, ret);
    }
}

/// `this`'s qualifiers against the `)`: `(void)const` on a 64-bit `this`,
/// `(void)const ` on a 32-bit one, `(void)const __restrict`, `(void)& `.
fn this_qualifiers(out: &mut Out<'_>, q: Qualifiers, ref_qualifier: Option<RefQualifier>) {
    let cv = match (q.is_const, q.is_volatile) {
        (true, true) => "const volatile",
        (true, false) => "const",
        (false, true) => "volatile",
        (false, false) => "",
    };
    out.push(cv);
    if q.is_unaligned {
        if !cv.is_empty() {
            out.push(" ");
        }
        out.push("__unaligned");
    }
    if (!cv.is_empty() || q.is_unaligned) && !q.is_pointer64 {
        out.push(" ");
    }
    if q.is_restrict {
        if out.last() != Some(' ') {
            out.push(" ");
        }
        out.push("__restrict");
    }
    match ref_qualifier {
        Some(RefQualifier::Lvalue) => out.push("& "),
        Some(RefQualifier::Rvalue) => out.push("&& "),
        None => {}
    }
}

fn template_arguments_text(out: &mut Out<'_>, args: Option<&[TemplateArgument]>) {
    let Some(args) = args else {
        return;
    };
    out.push("<");
    for (i, arg) in args.iter().enumerate() {
        if i > 0 {
            out.push(",");
        }
        match arg {
            TemplateArgument::Type(ty) => type_text(out, ty),
            TemplateArgument::Integer { value, negative } => {
                if *negative {
                    out.push("-");
                }
                out.number(value);
            }
            TemplateArgument::Alias(name) => name_text(out, name, None),
            TemplateArgument::Symbol {
                kind,
                symbol,
                offsets,
            } => {
                if !offsets.is_empty() {
                    out.push("{");
                } else if *kind == SymbolArgumentKind::Address {
                    out.push("&");
                }
                if let Some(symbol) = symbol {
                    symbol_text(out, symbol);
                    if !offsets.is_empty() {
                        out.push(",");
                    }
                }
                if !offsets.is_empty() {
                    for (j, offset) in offsets.iter().enumerate() {
                        if j > 0 {
                            out.push(",");
                        }
                        out.number(offset);
                    }
                    out.push("}");
                }
            }
        }
    }
    if out.last() == Some('>') {
        out.push(" ");
    }
    out.push(">");
}

/// A name; `conversion` is the type a conversion operator's component
/// converts to (its function's return type).
fn name_text(out: &mut Out<'_>, name: &MsvcName, conversion: Option<&MsvcType>) {
    for (i, component) in name.components.iter().enumerate() {
        if i > 0 {
            out.push("::");
        }
        let before = i.checked_sub(1).and_then(|j| name.components.get(j));
        component_text(out, component, before, conversion);
    }
}

fn component_text(
    out: &mut Out<'_>,
    component: &NameComponent,
    before: Option<&NameComponent>,
    conversion: Option<&MsvcType>,
) {
    match component {
        NameComponent::Identifier {
            name,
            template_arguments,
        } => {
            out.push(name);
            template_arguments_text(out, template_arguments.as_deref());
        }
        NameComponent::AnonymousNamespace { .. } => out.push("`anonymous namespace'"),
        NameComponent::LocalScope { scope, index } => {
            out.push("`");
            symbol_text(out, scope);
            out.push("'::`");
            out.number(index);
            out.push("'");
        }
        NameComponent::Operator {
            operator,
            template_arguments,
        } => {
            out.push(operator.spelling());
            template_arguments_text(out, template_arguments.as_deref());
        }
        NameComponent::LiteralOperator {
            suffix,
            template_arguments,
        } => {
            out.push("operator \"\" ");
            out.push(suffix);
            template_arguments_text(out, template_arguments.as_deref());
        }
        NameComponent::Constructor { template_arguments }
        | NameComponent::Destructor { template_arguments } => {
            if matches!(component, NameComponent::Destructor { .. }) {
                out.push("~");
            }
            if let Some(class) = before {
                component_text(out, class, None, None);
            }
            template_arguments_text(out, template_arguments.as_deref());
        }
        NameComponent::Conversion { template_arguments } => {
            out.push("operator");
            template_arguments_text(out, template_arguments.as_deref());
            out.push(" ");
            if let Some(target) = conversion {
                type_text(out, target);
            }
        }
    }
}

fn symbol_text(out: &mut Out<'_>, symbol: &MsvcSymbol) {
    match symbol {
        MsvcSymbol::Function(function) => function_text(out, function),
        MsvcSymbol::Variable(variable) => {
            if let StorageClass::StaticMember(access) = variable.storage {
                out.push(match access {
                    Access::Public => "public: static ",
                    Access::Protected => "protected: static ",
                    Access::Private => "private: static ",
                });
            }
            type_pre(out, &variable.ty);
            out.space_if_necessary();
            name_text(out, &variable.name, None);
            type_post(out, &variable.ty);
        }
    }
}

fn function_text(out: &mut Out<'_>, function: &MsvcFunction) {
    let signature = &function.signature;
    let conversion = matches!(
        function.name.components.last(),
        Some(NameComponent::Conversion { .. })
    );
    if function.class.thunk.is_some() {
        out.push("[thunk]:");
    }
    function_pre(out, signature, Some(&function.class), false, conversion);
    out.space_if_necessary();
    name_text(out, &function.name, signature.return_type.as_ref());
    match function.class.thunk {
        Some(Thunk::Adjustor { this_offset }) => {
            out.push(&format!("`adjustor{{{this_offset}}}' "));
        }
        Some(Thunk::Vtordisp {
            vtordisp_offset,
            this_offset,
        }) => {
            #[allow(clippy::cast_sign_loss)]
            let vtordisp = vtordisp_offset as u32;
            out.push(&format!("`vtordisp{{{vtordisp},{this_offset}}}' "));
        }
        Some(Thunk::VtordispEx {
            vbptr_offset,
            vbase_offset,
            vtordisp_offset,
            this_offset,
        }) => {
            #[allow(clippy::cast_sign_loss)]
            let (vbptr, vbase, vtordisp) = (
                vbptr_offset as u32,
                vbase_offset as u32,
                vtordisp_offset as u32,
            );
            out.push(&format!(
                "`vtordispex{{{vbptr},{vbase},{vtordisp},{this_offset}}}' "
            ));
        }
        None => {}
    }
    function_post(out, signature, conversion);
}

/// The most a rendering of a structure is allowed to write: twice the text
/// ceiling, so a structure that renders longer than its text is caught as
/// a mismatch rather than written out.
const RENDER_CAP: usize = 2 * crate::limits::MAX_DEMANGLED_LEN;

/// `symbol` rendered, at most [`RENDER_CAP`] bytes; the flag says whether
/// the rendering was cut there.
pub(super) fn render(symbol: &MsvcSymbol) -> (String, bool) {
    let mut out = Out::new(RENDER_CAP);
    symbol_text(&mut out, symbol);
    (out.text, out.over)
}

/// Whether `symbol` renders to exactly `text`: checked as it would be
/// written, without writing it, and given up at the first byte that
/// differs.
pub(super) fn renders_to(symbol: &MsvcSymbol, text: &str) -> bool {
    let mut out = Out::verifying(text);
    symbol_text(&mut out, symbol);
    out.verified()
}

macro_rules! display_through {
    ($t:ty, $body:expr) => {
        impl fmt::Display for $t {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let mut out = Out::new(RENDER_CAP);
                #[allow(clippy::redundant_closure_call)]
                ($body)(&mut out, self);
                f.write_str(&out.text)
            }
        }
    };
}

// Each node renders its own text in dbghelp's style: a symbol as the whole
// demangled name, a type as a parameter or template argument prints it, a
// name as it prints inside a symbol.
display_through!(MsvcSymbol, symbol_text);
display_through!(MsvcType, type_text);
display_through!(MsvcName, |out: &mut Out<'_>, name: &MsvcName| name_text(
    out, name, None
));
display_through!(
    FunctionType,
    |out: &mut Out<'_>, function: &FunctionType| {
        function_pre(out, function, None, false, false);
        function_post(out, function, false);
    }
);

// ── The canonical key ─────────────────────────────────────────────────────────

/// The version of [`MsvcFunction::key_bytes`]'s encoding. It moves when the
/// bytes of any key would change: a field joining the key, a code changing.
/// A stored key is comparable only with keys of the same version.
/// `tests/demangle_structure.rs` pins the bytes of fixed names at this
/// version (`GOLDEN_KEYS`), and pins the shape of every type here next to
/// it (`KEY_SHAPE`), so a field added to the value is decided for the key
/// before the tests are green again.
pub const KEY_VERSION: u32 = 1;

impl MsvcFunction {
    /// The function's signature as canonical bytes, for keying: equal bytes
    /// are the same signature, whatever the spelling of the text, and the
    /// bytes change only with [`KEY_VERSION`].
    ///
    /// # What is in the key
    ///
    /// The calling convention, the parameter and return types, whether the
    /// function is variadic, the class of a member function
    /// ([`MsvcFunction::this_class`]), its member kind (free, instance,
    /// static, virtual), and the cv-qualifiers and ref-qualifier of `this`.
    ///
    /// # Left out
    ///
    /// The function's own name (key on it beside these bytes if you want
    /// it), access, `extern "C"`, a thunk's adjustment (a thunk has its
    /// target's key), `noexcept`, and the three fields the run-time text
    /// check cannot see, so no key rests on a value nothing checked:
    /// [`Qualifiers::is_pointer64`] (a 32-bit and a 64-bit build of one
    /// signature have one key), [`FunctionClass::far`], and an anonymous
    /// namespace's key (every anonymous namespace is one component, `n`).
    /// [`MsvcStructured::unconsumed`] is input after the name, not part of
    /// the function.
    ///
    /// # The encoding, byte for byte (version 1)
    ///
    /// Integers are little-endian. A one-byte code is its ASCII character;
    /// where the mangling has a letter for the thing, the code is that
    /// letter.
    ///
    /// ```text
    /// key        = "RSIG" version:u32 function
    /// function   = cc member this-class this-quals ref variadic return params
    /// cc         = A cdecl | C pascal | E thiscall | G stdcall | I fastcall
    ///            | M clrcall | O eabi | Q vectorcall | S swift | W swiftasync
    /// member     = F free | I instance | S static | V virtual
    /// this-class = '-' | 'C' name
    /// this-quals = quals
    /// quals      = one byte of bits: 1 const, 2 volatile, 4 __restrict,
    ///              8 __unaligned
    /// ref        = '-' none | 'G' & | 'H' &&
    /// variadic   = 0x00 | 0x01
    /// return     = '-' (a constructor or destructor) | type
    /// params     = count:u32 type*               ((void) is count 0)
    /// type       = 'b' str(builtin code) quals
    ///            | 'c' tag name quals             (tag: T union, U struct, V class)
    ///            | 'e' name quals
    ///            | 'p' kind quals member-of type  (kind: P *, A &, Q &&)
    ///            | 'a' count:u32 dimension:u64* quals type
    ///            | 'f' cc this-quals ref variadic return params
    /// member-of  = '-' | 'M' name
    /// name       = count:u32 component*           (outermost first)
    /// component  = 'i' str targs                  (an identifier)
    ///            | 'n'                            (an anonymous namespace)
    ///            | 'l' index:u64 symbol           (a scope inside a function)
    ///            | 'o' str(operator code) targs   (e.g. "?H" operator+, "?_E")
    ///            | 'q' str(suffix) targs          (operator "")
    ///            | '0' targs | '1' targs | 'B' targs
    ///                                (constructor, destructor, conversion)
    /// targs      = '-' | '<' count:u32 arg*
    /// arg        = 't' type
    ///            | 'z' negative:u8 value:u64
    ///            | 'y' name                       (a template alias)
    ///            | 's' how ('-' | symbol) count:u32 offset:i64*
    ///                                (how: 1 address, E reference, F data member)
    /// symbol     = 'F' name function | 'D' name storage type
    /// storage    = 3 global | 4 local static | 0 private | 1 protected
    ///            | 2 public static member
    /// str        = length:u32 UTF-8 bytes
    /// ```
    ///
    /// Builtin codes are the mangling's: `X` void, `_N` bool, `D` char, `C`
    /// signed char, `E` unsigned char, `_Q` char8_t, `_S` char16_t, `_U`
    /// char32_t, `F` short, `G` unsigned short, `H` int, `I` unsigned int,
    /// `J` long, `K` unsigned long, `_J` __int64, `_K` unsigned __int64, `_W`
    /// wchar_t, `M` float, `N` double, `O` long double, `$$T`
    /// std::nullptr_t, `_P` auto, `_T` decltype(auto). Operator codes are
    /// the mangling's too ([`Operator::code`]).
    ///
    /// The key is linear in the structure: one pass, a few bytes per node.
    #[must_use]
    pub fn key_bytes(&self) -> Vec<u8> {
        let mut key = Vec::new();
        key.extend_from_slice(b"RSIG");
        key.extend_from_slice(&KEY_VERSION.to_le_bytes());
        key_function(&mut key, self);
        key
    }
}

impl Operator {
    /// The operator's code in the mangling (`?H` for `operator+`, `?_E` for
    /// the vector deleting destructor): what [`MsvcFunction::key_bytes`]
    /// encodes it as.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Operator::New => "?2",
            Operator::Delete => "?3",
            Operator::Assign => "?4",
            Operator::RightShift => "?5",
            Operator::LeftShift => "?6",
            Operator::LogicalNot => "?7",
            Operator::Equals => "?8",
            Operator::NotEquals => "?9",
            Operator::ArraySubscript => "?A",
            Operator::Arrow => "?C",
            Operator::Dereference => "?D",
            Operator::Increment => "?E",
            Operator::Decrement => "?F",
            Operator::Minus => "?G",
            Operator::Plus => "?H",
            Operator::BitwiseAnd => "?I",
            Operator::ArrowStar => "?J",
            Operator::Divide => "?K",
            Operator::Modulus => "?L",
            Operator::LessThan => "?M",
            Operator::LessThanEqual => "?N",
            Operator::GreaterThan => "?O",
            Operator::GreaterThanEqual => "?P",
            Operator::Comma => "?Q",
            Operator::Call => "?R",
            Operator::BitwiseNot => "?S",
            Operator::BitwiseXor => "?T",
            Operator::BitwiseOr => "?U",
            Operator::LogicalAnd => "?V",
            Operator::LogicalOr => "?W",
            Operator::TimesEqual => "?X",
            Operator::PlusEqual => "?Y",
            Operator::MinusEqual => "?Z",
            Operator::DivideEqual => "?_0",
            Operator::ModulusEqual => "?_1",
            Operator::RightShiftEqual => "?_2",
            Operator::LeftShiftEqual => "?_3",
            Operator::BitwiseAndEqual => "?_4",
            Operator::BitwiseOrEqual => "?_5",
            Operator::BitwiseXorEqual => "?_6",
            Operator::VbaseDestructor => "?_D",
            Operator::VectorDeletingDestructor => "?_E",
            Operator::DefaultConstructorClosure => "?_F",
            Operator::ScalarDeletingDestructor => "?_G",
            Operator::VectorConstructorIterator => "?_H",
            Operator::VectorDestructorIterator => "?_I",
            Operator::VectorVbaseConstructorIterator => "?_J",
            Operator::VirtualDisplacementMap => "?_K",
            Operator::EhVectorConstructorIterator => "?_L",
            Operator::EhVectorDestructorIterator => "?_M",
            Operator::EhVectorVbaseConstructorIterator => "?_N",
            Operator::CopyConstructorClosure => "?_O",
            Operator::LocalVftableConstructorClosure => "?_T",
            Operator::ArrayNew => "?_U",
            Operator::ArrayDelete => "?_V",
            Operator::ManagedVectorConstructorIterator => "?__A",
            Operator::ManagedVectorDestructorIterator => "?__B",
            Operator::EhVectorCopyConstructorIterator => "?__C",
            Operator::EhVectorVbaseCopyConstructorIterator => "?__D",
            Operator::VectorCopyConstructorIterator => "?__G",
            Operator::VectorVbaseCopyConstructorIterator => "?__H",
            Operator::ManagedVectorCopyConstructorIterator => "?__I",
            Operator::CoAwait => "?__L",
            Operator::Spaceship => "?__M",
        }
    }
}

// Every encoder below destructures its type with every field named, so a
// field added to one of them does not compile here until it is placed in
// the key or named as left out (`field: _`).

fn key_u32(key: &mut Vec<u8>, n: usize) {
    key.extend_from_slice(&u32::try_from(n).unwrap_or(u32::MAX).to_le_bytes());
}

fn key_str(key: &mut Vec<u8>, s: &str) {
    key_u32(key, s.len());
    key.extend_from_slice(s.as_bytes());
}

fn key_function(key: &mut Vec<u8>, f: &MsvcFunction) {
    let MsvcFunction {
        name: _,
        class:
            FunctionClass {
                member,
                extern_c: _,
                far: _,
                thunk: _,
            },
        signature,
    } = f;
    let FunctionType {
        calling_convention,
        return_type,
        parameters,
        variadic,
        noexcept: _,
        this_qualifiers,
        ref_qualifier,
    } = signature;
    key.push(key_cc(*calling_convention));
    key.push(match member {
        None => b'F',
        Some(Member { access: _, kind }) => match kind {
            MemberKind::Instance => b'I',
            MemberKind::Static => b'S',
            MemberKind::Virtual => b'V',
        },
    });
    match f.this_class() {
        None => key.push(b'-'),
        Some(class) => {
            key.push(b'C');
            key_name(key, &class);
        }
    }
    key_rest_of_function(
        key,
        *this_qualifiers,
        *ref_qualifier,
        *variadic,
        return_type.as_ref(),
        parameters,
    );
}

fn key_rest_of_function(
    key: &mut Vec<u8>,
    this_qualifiers: Qualifiers,
    ref_qualifier: Option<RefQualifier>,
    variadic: bool,
    return_type: Option<&MsvcType>,
    parameters: &[MsvcType],
) {
    key_quals(key, this_qualifiers);
    key.push(match ref_qualifier {
        None => b'-',
        Some(RefQualifier::Lvalue) => b'G',
        Some(RefQualifier::Rvalue) => b'H',
    });
    key.push(u8::from(variadic));
    match return_type {
        None => key.push(b'-'),
        Some(t) => key_type(key, t),
    }
    key_u32(key, parameters.len());
    for p in parameters {
        key_type(key, p);
    }
}

fn key_cc(cc: CallingConvention) -> u8 {
    match cc {
        CallingConvention::Cdecl => b'A',
        CallingConvention::Pascal => b'C',
        CallingConvention::Thiscall => b'E',
        CallingConvention::Stdcall => b'G',
        CallingConvention::Fastcall => b'I',
        CallingConvention::Clrcall => b'M',
        CallingConvention::Eabi => b'O',
        CallingConvention::Vectorcall => b'Q',
        CallingConvention::Swift => b'S',
        CallingConvention::SwiftAsync => b'W',
    }
}

fn key_quals(key: &mut Vec<u8>, q: Qualifiers) {
    let Qualifiers {
        is_const,
        is_volatile,
        is_restrict,
        is_unaligned,
        is_pointer64: _,
    } = q;
    key.push(
        u8::from(is_const)
            | u8::from(is_volatile) << 1
            | u8::from(is_restrict) << 2
            | u8::from(is_unaligned) << 3,
    );
}

fn builtin_code(kind: Builtin) -> &'static str {
    match kind {
        Builtin::Void => "X",
        Builtin::Bool => "_N",
        Builtin::Char => "D",
        Builtin::SignedChar => "C",
        Builtin::UnsignedChar => "E",
        Builtin::Char8 => "_Q",
        Builtin::Char16 => "_S",
        Builtin::Char32 => "_U",
        Builtin::Short => "F",
        Builtin::UnsignedShort => "G",
        Builtin::Int => "H",
        Builtin::UnsignedInt => "I",
        Builtin::Long => "J",
        Builtin::UnsignedLong => "K",
        Builtin::Int64 => "_J",
        Builtin::UnsignedInt64 => "_K",
        Builtin::WcharT => "_W",
        Builtin::Float => "M",
        Builtin::Double => "N",
        Builtin::LongDouble => "O",
        Builtin::Nullptr => "$$T",
        Builtin::Auto => "_P",
        Builtin::DecltypeAuto => "_T",
    }
}

fn key_type(key: &mut Vec<u8>, t: &MsvcType) {
    match t {
        MsvcType::Builtin { kind, qualifiers } => {
            key.push(b'b');
            key_str(key, builtin_code(*kind));
            key_quals(key, *qualifiers);
        }
        MsvcType::Class {
            kind,
            name,
            qualifiers,
        } => {
            key.push(b'c');
            key.push(match kind {
                ClassKind::Union => b'T',
                ClassKind::Struct => b'U',
                ClassKind::Class => b'V',
            });
            key_name(key, name);
            key_quals(key, *qualifiers);
        }
        MsvcType::Enum { name, qualifiers } => {
            key.push(b'e');
            key_name(key, name);
            key_quals(key, *qualifiers);
        }
        MsvcType::Pointer(p) => {
            let PointerType {
                kind,
                qualifiers,
                member_of,
                pointee,
            } = &**p;
            key.push(b'p');
            key.push(match kind {
                PointerKind::Pointer => b'P',
                PointerKind::LvalueReference => b'A',
                PointerKind::RvalueReference => b'Q',
            });
            key_quals(key, *qualifiers);
            match member_of {
                None => key.push(b'-'),
                Some(class) => {
                    key.push(b'M');
                    key_name(key, class);
                }
            }
            key_type(key, pointee);
        }
        MsvcType::Array(a) => {
            let ArrayType {
                dimensions,
                qualifiers,
                element,
            } = &**a;
            key.push(b'a');
            key_u32(key, dimensions.len());
            for d in dimensions {
                key.extend_from_slice(&d.to_le_bytes());
            }
            key_quals(key, *qualifiers);
            key_type(key, element);
        }
        MsvcType::Function(f) => {
            let FunctionType {
                calling_convention,
                return_type,
                parameters,
                variadic,
                noexcept: _,
                this_qualifiers,
                ref_qualifier,
            } = &**f;
            key.push(b'f');
            key.push(key_cc(*calling_convention));
            key_rest_of_function(
                key,
                *this_qualifiers,
                *ref_qualifier,
                *variadic,
                return_type.as_ref(),
                parameters,
            );
        }
    }
}

fn key_name(key: &mut Vec<u8>, name: &MsvcName) {
    let MsvcName { components } = name;
    key_u32(key, components.len());
    for c in components {
        match c {
            NameComponent::Identifier {
                name,
                template_arguments,
            } => {
                key.push(b'i');
                key_str(key, name);
                key_targs(key, template_arguments.as_deref());
            }
            NameComponent::AnonymousNamespace { key: _ } => key.push(b'n'),
            NameComponent::LocalScope { scope, index } => {
                key.push(b'l');
                key.extend_from_slice(&index.to_le_bytes());
                key_symbol(key, scope);
            }
            NameComponent::Operator {
                operator,
                template_arguments,
            } => {
                key.push(b'o');
                key_str(key, operator.code());
                key_targs(key, template_arguments.as_deref());
            }
            NameComponent::LiteralOperator {
                suffix,
                template_arguments,
            } => {
                key.push(b'q');
                key_str(key, suffix);
                key_targs(key, template_arguments.as_deref());
            }
            NameComponent::Constructor { template_arguments } => {
                key.push(b'0');
                key_targs(key, template_arguments.as_deref());
            }
            NameComponent::Destructor { template_arguments } => {
                key.push(b'1');
                key_targs(key, template_arguments.as_deref());
            }
            NameComponent::Conversion { template_arguments } => {
                key.push(b'B');
                key_targs(key, template_arguments.as_deref());
            }
        }
    }
}

fn key_targs(key: &mut Vec<u8>, args: Option<&[TemplateArgument]>) {
    let Some(args) = args else {
        key.push(b'-');
        return;
    };
    key.push(b'<');
    key_u32(key, args.len());
    for arg in args {
        match arg {
            TemplateArgument::Type(t) => {
                key.push(b't');
                key_type(key, t);
            }
            TemplateArgument::Integer { value, negative } => {
                key.push(b'z');
                key.push(u8::from(*negative));
                key.extend_from_slice(&value.to_le_bytes());
            }
            TemplateArgument::Alias(name) => {
                key.push(b'y');
                key_name(key, name);
            }
            TemplateArgument::Symbol {
                kind,
                symbol,
                offsets,
            } => {
                key.push(b's');
                key.push(match kind {
                    SymbolArgumentKind::Address => b'1',
                    SymbolArgumentKind::Reference => b'E',
                    SymbolArgumentKind::DataMember => b'F',
                });
                match symbol {
                    None => key.push(b'-'),
                    Some(s) => key_symbol(key, s),
                }
                key_u32(key, offsets.len());
                for o in offsets {
                    key.extend_from_slice(&o.to_le_bytes());
                }
            }
        }
    }
}

fn key_symbol(key: &mut Vec<u8>, symbol: &MsvcSymbol) {
    match symbol {
        MsvcSymbol::Function(f) => {
            key.push(b'F');
            key_name(key, &f.name);
            key_function(key, f);
        }
        MsvcSymbol::Variable(v) => {
            let MsvcVariable { name, storage, ty } = v;
            key.push(b'D');
            key_name(key, name);
            key.push(match storage {
                StorageClass::Global => b'3',
                StorageClass::FunctionLocalStatic => b'4',
                StorageClass::StaticMember(Access::Private) => b'0',
                StorageClass::StaticMember(Access::Protected) => b'1',
                StorageClass::StaticMember(Access::Public) => b'2',
            });
            key_type(key, ty);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The text alone and the text with its structure, under `limits`: the
    /// work each took, and the structure.
    fn both(
        name: &str,
        limits: &undname::Limits,
    ) -> (usize, Result<(usize, Built<MsvcSymbol>), undname::Error>) {
        let mut text = String::new();
        let (_, alone) =
            undname::demangle_into_measured(name, undname::Flags::empty(), limits, &mut text);
        let (answer, usage) =
            undname::demangle_with_ast(name, undname::Flags::empty(), limits, |_, p| build(p));
        (alone.work, answer.map(|(_, s)| (usage.work, s)))
    }

    const NAMES: &[&str] = &[
        "?f@S@@QEBAHH@Z",
        "?t@@YAXV?$vector@HV?$allocator@H@std@@@std@@@Z",
        "?x@?1??f@@YAXXZ@4HA",
        "?f@?$A@$1?x@@3HA@@QEAAXXZ",
        "?fp@@YAXP6AHH@Z@Z",
        "??$?0AEAY0BE@$$CBDAEAY0CJ@$$CBD$0A@@?$pair@$$CBV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@V12@@std@@QEAA@AEAY0BE@$$CBDAEAY0CJ@$$CBD@Z",
    ];

    /// Requirement 3: every node the build maps is a step of the call's own
    /// work budget, charged after the text's.
    #[test]
    fn every_node_is_a_step_of_the_budget() {
        let limits = super::super::msvc_limits();
        for name in NAMES {
            let (text_work, answer) = both(name, &limits);
            let (work, symbol) = answer.unwrap_or_else(|e| panic!("`{name}`: {e}"));
            let symbol = symbol.unwrap_or_else(|e| panic!("`{name}`: {e}"));
            assert!(
                work >= text_work + symbol.node_count(),
                "`{name}`: the text took {text_work} steps, text and structure {work}, and the structure has {} nodes",
                symbol.node_count()
            );
        }
    }

    /// And so a budget the text fits in and the structure does not is a
    /// named refusal of the structure, the text unchanged.
    #[test]
    fn a_budget_the_structure_passes_is_a_named_refusal() {
        for name in NAMES {
            let (text_work, _) = both(name, &super::super::msvc_limits());
            let mut limits = super::super::msvc_limits();
            limits.work_per_byte = 0;
            limits.work_base = text_work;
            let (_, answer) = both(name, &limits);
            let (_, structure) = answer.unwrap_or_else(|e| panic!("`{name}`: the text: {e}"));
            match structure {
                Err(StructureRefusal::Limit { limit, reason }) => {
                    assert_eq!(limit, LimitKind::Work, "`{name}`: {reason}");
                    assert!(reason.contains("work"), "`{name}`: {reason}");
                }
                other => panic!("`{name}`: {other:?}"),
            }
        }
    }

    /// The deepest structure a name can have (a pointer chain at the
    /// parser's depth limit) renders and drops on a small stack, and its
    /// depth is what the parser allowed.
    #[test]
    fn the_deepest_structure_renders_and_drops_on_a_small_stack() {
        let mut deepest = None;
        for levels in 1.. {
            let name = format!("?x@@3{}HEA", "PEA".repeat(levels));
            match super::super::msvc_structured(&name) {
                Ok(answer) => match answer.structure {
                    Ok(symbol) => deepest = Some((levels, answer.name, symbol)),
                    Err(e) => panic!("{levels} levels: {e}"),
                },
                Err(_) => break,
            }
        }
        let (levels, text, symbol) = deepest.expect("a pointer chain that demangles");
        assert!(levels >= 100, "only {levels} levels demangle");
        let small = std::thread::Builder::new()
            .stack_size(256 << 10)
            .spawn(move || {
                let shown = symbol.to_string();
                drop(symbol);
                shown
            })
            .expect("a thread")
            .join()
            .expect("rendered and dropped");
        assert_eq!(small, text);
    }

    /// Mutation survivors (task DEMANGLE-SIG's sweep): the run-time check
    /// refuses a text the structure does not render to, whole or in part,
    /// and the writing renderer and its cap answer what they are asked.
    #[test]
    fn the_text_check_refuses_what_the_structure_does_not_render() {
        let (answer, _) = undname::demangle_with_ast(
            "?f@S@@QEBAHH@Z",
            undname::Flags::empty(),
            &super::super::msvc_limits(),
            |_, parse| build(parse),
        );
        let (text, symbol) = answer.unwrap();
        let symbol = symbol.unwrap();
        assert!(renders_to(&symbol, &text));
        assert!(!renders_to(&symbol, &format!("{text}x")), "a longer text");
        assert!(!renders_to(&symbol, &text[..text.len() - 1]), "a prefix");
        assert!(
            !renders_to(&symbol, &text.replace("int", "INT")),
            "a different text"
        );
        assert_eq!(render(&symbol), (text.clone(), false));

        let mut out = Out::new(3);
        out.push("abc");
        assert_eq!((out.text.as_str(), out.over), ("abc", false));
        out.push("d");
        assert_eq!((out.text.as_str(), out.over), ("abc", true));
    }

    /// The `?` names the measurements below run over: the gate's sample,
    /// or, with `RDEX_SIG_BENCH_CORPUS=<dir>`, DEMANGLE-EVAL's corpus.
    fn measured_names() -> Vec<String> {
        let mut names: Vec<String> = Vec::new();
        if let Some(dir) = std::env::var_os("RDEX_SIG_BENCH_CORPUS") {
            let mut set = std::collections::BTreeSet::new();
            for entry in std::fs::read_dir(dir).expect("corpus dir").flatten() {
                let path = entry.path();
                if path.extension().is_some_and(|e| e == "names") {
                    let text = std::fs::read_to_string(&path).unwrap_or_default();
                    set.extend(
                        text.lines()
                            .filter(|l| l.starts_with('?'))
                            .map(str::to_string),
                    );
                }
            }
            names.extend(set);
        } else {
            names.extend(
                include_str!("../../tests/demangle_oracle/sample.names")
                    .lines()
                    .filter(|l| l.starts_with('?'))
                    .map(str::to_string),
            );
        }
        names
    }

    /// Requirement 3's headroom: the most arena, work and structure nodes
    /// per byte of the name any measured name needs, text alone and with
    /// its structure, against the budgets (arena 256 per byte, work 128 per
    /// byte, plus their bases). Off-line: `cargo test -p rdex --lib
    /// --release -- --ignored --nocapture structure_budget_headroom`.
    #[test]
    #[ignore = "a measurement over a corpus, not a check"]
    fn structure_budget_headroom() {
        let names = measured_names();
        let limits = super::super::msvc_limits();
        let flags = undname::Flags::empty();
        let (mut arena, mut text_work, mut both_work, mut nodes) = (0.0f64, 0.0f64, 0.0f64, 0.0f64);
        let (mut limit_refusals, mut text_limit_refusals) = (0usize, 0usize);
        let mut over_128n = f64::MIN;
        for name in &names {
            let n = name.len() as f64;
            let mut text = String::new();
            let (text_answer, alone) =
                undname::demangle_into_measured(name, flags, &limits, &mut text);
            if text_answer.as_ref().is_err_and(undname::Error::is_limit) {
                text_limit_refusals += 1;
            }
            if text_answer.is_err() {
                continue;
            }
            arena = arena.max(alone.arena_bytes as f64 / n);
            over_128n = over_128n.max(alone.arena_bytes as f64 - 128.0 * n);
            text_work = text_work.max(alone.work as f64 / n);
            let (answer, usage) =
                undname::demangle_with_ast(name, flags, &limits, |_, parse| build(parse));
            both_work = both_work.max(usage.work as f64 / n);
            match answer.map(|(_, s)| s) {
                Ok(Ok(symbol)) => nodes = nodes.max(symbol.node_count() as f64 / n),
                Ok(Err(StructureRefusal::Limit { .. })) => limit_refusals += 1,
                _ => {}
            }
        }
        eprintln!(
            "{} `?` names: most per byte of the name: arena {arena:.1} (text), work {text_work:.1} (text) and {both_work:.1} (text and structure), structure nodes {nodes:.2}; arena past 128 per byte by at most {over_128n:.0} bytes; refused by a limit: {text_limit_refusals} texts, {limit_refusals} structures",
            names.len()
        );
    }

    /// The cost of the structure, by part, against the text alone: one
    /// build, interleaved rounds, on this thread (no helper-stack hop).
    /// Off-line: `cargo test -p rdex --lib --release -- --ignored
    /// --nocapture structure_cost`.
    #[test]
    #[ignore = "a measurement, not a check; run it on an idle host"]
    fn structure_cost() {
        let names = measured_names();
        let limits = super::super::msvc_limits();
        let flags = undname::Flags::empty();
        let text_only =
            |name: &str| undname::demangle_with_limits(name, flags, &limits).map_or(0, |t| t.len());
        let parse_view = |name: &str| {
            undname::demangle_with_ast(name, flags, &limits, |_, _| ())
                .0
                .map_or(0, |(t, ())| t.len())
        };
        let build_only = |name: &str| {
            undname::demangle_with_ast(name, flags, &limits, |_, parse| build(parse))
                .0
                .map_or(0, |(t, s)| t.len() + usize::from(s.is_ok()))
        };
        let build_verify = |name: &str| {
            undname::demangle_with_ast(name, flags, &limits, |_, parse| build(parse))
                .0
                .map_or(0, |(t, s)| {
                    let ok = s.is_ok_and(|s| renders_to(&s, &t));
                    t.len() + usize::from(ok)
                })
        };
        type Variant<'f> = (&'static str, &'f dyn Fn(&str) -> usize);
        let variants: [Variant<'_>; 4] = [
            ("text only (demangle_with_limits)", &text_only),
            ("text + view, nothing built", &parse_view),
            ("text + structure built", &build_only),
            ("text + structure built + verified", &build_verify),
        ];
        let mut times = vec![Vec::new(); variants.len()];
        for round in 0..9 {
            for k in 0..variants.len() {
                let v = (k + round) % variants.len();
                let start = std::time::Instant::now();
                let mut sink = 0usize;
                for name in &names {
                    sink = sink.wrapping_add((variants[v].1)(name));
                }
                std::hint::black_box(sink);
                times[v].push(start.elapsed().as_secs_f64());
            }
        }
        let base = {
            let mut t = times[0].clone();
            t.sort_by(f64::total_cmp);
            t[t.len() / 2]
        };
        eprintln!(
            "{} `?` names, 9 rounds, rotating order; medians:",
            names.len()
        );
        for (k, (label, _)) in variants.iter().enumerate() {
            let mut t = times[k].clone();
            t.sort_by(f64::total_cmp);
            let median = t[t.len() / 2];
            eprintln!(
                "  {label:<40} {median:.3} s  x{:.3}  (min {:.3}, max {:.3})",
                median / base,
                t[0],
                t[t.len() - 1]
            );
        }
    }
}
