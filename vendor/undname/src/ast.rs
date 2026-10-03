// Copyright 2026 rdex contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! rdex (task DEMANGLE-SIG): a read-only view of one parse, the tree the
//! rendering was written from.
//!
//! [`demangle_with_ast`](crate::demangle_with_ast) parses a name, renders it
//! exactly as [`demangle`](crate::demangle) does, and then hands the caller
//! the rendering and a [`Parse`]: the root [`Symbol`] and the call's budget.
//! Every view is a borrowed, `Copy` handle into the parse's arena: nothing is
//! copied, and nothing outlives the call. A caller that builds its own tree
//! out of the view charges each node it builds to the call's work budget and
//! output-stack limit with [`Parse::enter`], so a structure built from the
//! view is held to the same [`Limits`](crate::Limits) as the rendering.
//!
//! The view is the parser's tree, not a second grammar: a back-referenced
//! template name is the rendering the parser remembered, a local scope is
//! the symbol it names, and each is said so ([`NameOrigin`]). Where the
//! parser keeps less than the mangling carried, the parse says what it
//! dropped ([`Parse::dropped`]).

use crate::{
    Result,
    cache::{NodeArray, NodeCache, NodeHandle, QualifiedName as QualifiedNameHandle},
    limits::Meter,
    nodes::{
        FuncClass, FunctionSignatureNode, IdentifierNode, Node, NodeArrayNode, SignatureNode,
        SymbolNode, TypeNode, VariableSymbolName,
    },
};

pub use crate::nodes::{
    CallingConv, FunctionRefQualifier, IntrinsicFunctionKind, PointerAffinity, PrimitiveKind,
    Qualifiers, StorageClass, TagKind,
};

/// What the parser read from the mangling and did not keep in the tree, so
/// a structure built from the view would be missing it.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Dropped {
    /// The type of an `auto` non-type template argument (`$M<type><value>`):
    /// the parser reads it and keeps only the value, as LLVM does, because
    /// the rendering does not print it.
    AutoTemplateArgumentType,
}

/// One parse, after its rendering: the root symbol and the call's budget.
pub struct Parse<'v, 'a> {
    pub(crate) cache: &'v NodeCache<'a>,
    pub(crate) root: SymbolNodeRef<'v, 'a>,
    pub(crate) meter: &'v Meter,
    pub(crate) dropped: Option<Dropped>,
    pub(crate) unconsumed: &'a str,
}

pub(crate) type SymbolNodeRef<'v, 'a> =
    <crate::nodes::ISymbolNode as crate::nodes::IntermediateNode<'v, 'a>>::Const;

impl<'v, 'a> Parse<'v, 'a> {
    /// The symbol the whole name is.
    #[must_use]
    pub fn root(&self) -> Symbol<'v, 'a> {
        Symbol {
            cache: self.cache,
            node: self.root,
        }
    }

    /// One node of the caller's own walk over this view: a step of the call's
    /// work budget ([`Limits::work_per_byte`](crate::Limits::work_per_byte)),
    /// and the stack used since the view was handed over checked against
    /// [`Limits::max_output_stack`](crate::Limits::max_output_stack). Past
    /// either, the same refusal the rendering would get.
    pub fn enter(&self) -> Result<()> {
        self.meter.enter()
    }

    /// What the parser read and did not keep, if anything.
    #[must_use]
    pub fn dropped(&self) -> Option<Dropped> {
        self.dropped
    }

    /// rdex (task R28): the input after the end of the name, which the
    /// parse did not read and neither the rendering nor the view shows;
    /// empty when the name was read to its end. A mangled name can be
    /// complete before the input ends (`?f@@YAXXZ` in `?f@@YAXXZ_SEH`); the
    /// rendering is then that name's, as LLVM's `microsoftDemangle` answers
    /// it, reporting the count it read (`NMangled`, which
    /// `llvm-undname --warn-trailing` prints). dbghelp's
    /// `UnDecorateSymbolName` refuses such an input instead (10.0.28000 and
    /// 10.0.26100 answer it unchanged). Always a suffix of the input, so the
    /// input's length minus this one's is the count of bytes read.
    #[must_use]
    pub fn unconsumed(&self) -> &'a str {
        self.unconsumed
    }
}

/// A symbol: what a whole mangled name, or a local scope, is.
#[derive(Clone, Copy)]
pub struct Symbol<'v, 'a> {
    cache: &'v NodeCache<'a>,
    node: SymbolNodeRef<'v, 'a>,
}

/// What kind of symbol a [`Symbol`] is.
#[non_exhaustive]
#[derive(Clone, Copy)]
pub enum SymbolKind<'v, 'a> {
    /// A function, a thunk, or a special member such as a dynamic
    /// initializer (its name says which).
    Function(Function<'v, 'a>),
    /// A variable, an RTTI descriptor, or a bare type name (see
    /// [`Variable`]).
    Variable(Variable<'v, 'a>),
    /// Anything else: its kind, and nothing more.
    Other(OtherSymbol),
}

/// A symbol that is neither a function nor a variable.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OtherSymbol {
    /// `??@<md5>@`: the name is a hash.
    Md5,
    /// A virtual function table, a virtual base table, a local vftable or a
    /// complete object locator.
    SpecialTable,
    /// A local static guard variable.
    LocalStaticGuard,
    /// A string literal (`??_C@_`).
    StringLiteral,
}

impl<'v, 'a> Symbol<'v, 'a> {
    /// What kind of symbol this is.
    #[must_use]
    pub fn kind(self) -> SymbolKind<'v, 'a> {
        let cache = self.cache;
        match self.node {
            SymbolNode::Md5Symbol(_) => SymbolKind::Other(OtherSymbol::Md5),
            SymbolNode::SpecialTableSymbol(_) => SymbolKind::Other(OtherSymbol::SpecialTable),
            SymbolNode::LocalStaticGuardVariable(_) => {
                SymbolKind::Other(OtherSymbol::LocalStaticGuard)
            }
            SymbolNode::EncodedStringLiteral(_) => SymbolKind::Other(OtherSymbol::StringLiteral),
            SymbolNode::VariableSymbol(node) => SymbolKind::Variable(Variable { cache, node }),
            SymbolNode::FunctionSymbol(node) => SymbolKind::Function(Function {
                cache,
                name: node.name,
                signature: node.signature.resolve(cache),
            }),
        }
    }
}

/// A variable symbol.
#[derive(Clone, Copy)]
pub struct Variable<'v, 'a> {
    cache: &'v NodeCache<'a>,
    node: &'v crate::nodes::VariableSymbolNode,
}

impl<'v, 'a> Variable<'v, 'a> {
    /// Its name; `None` for a `.?A` type descriptor name, which names a type
    /// and no variable.
    #[must_use]
    pub fn name(self) -> Option<QualifiedName<'v, 'a>> {
        match self.node.name {
            Some(VariableSymbolName::Qualified(name)) => Some(QualifiedName::new(self.cache, name)),
            Some(VariableSymbolName::TypeDescriptor) | None => None,
        }
    }

    /// Its storage class; `None` for the variables the parser makes itself
    /// (RTTI descriptors, a bare type name).
    #[must_use]
    pub fn storage_class(self) -> Option<StorageClass> {
        self.node.sc
    }

    /// Its type; `None` for an RTTI base class array, class hierarchy or
    /// base class descriptor, and a bare template name, which carry none.
    #[must_use]
    pub fn ty(self) -> Option<Type<'v, 'a>> {
        self.node
            .r#type
            .map(|t| Type::new(self.cache, t.resolve(self.cache)))
    }

    /// Whether the name describes its type rather than naming a variable:
    /// an RTTI type descriptor (`??_R0`, `.?A`).
    #[must_use]
    pub fn is_type_description(self) -> bool {
        self.node.is_type_description
            || matches!(self.node.name, Some(VariableSymbolName::TypeDescriptor))
    }
}

/// A function symbol: its name and its signature.
#[derive(Clone, Copy)]
pub struct Function<'v, 'a> {
    cache: &'v NodeCache<'a>,
    name: Option<NodeHandle<QualifiedNameHandle>>,
    signature: <crate::nodes::ISignatureNode as crate::nodes::IntermediateNode<'v, 'a>>::Const,
}

impl<'v, 'a> Function<'v, 'a> {
    /// Its name.
    #[must_use]
    pub fn name(self) -> Option<QualifiedName<'v, 'a>> {
        self.name.map(|name| QualifiedName::new(self.cache, name))
    }

    /// Its signature, with its function class.
    #[must_use]
    pub fn signature(self) -> Signature<'v, 'a> {
        let node: &'v FunctionSignatureNode = match self.signature {
            SignatureNode::FunctionSignature(node) => node,
            SignatureNode::ThunkSignature(node) => &node.function_node,
        };
        Signature {
            cache: self.cache,
            node,
        }
    }

    /// The `this` adjustment of a thunk (`[thunk]:`), or `None` for a
    /// function that adjusts nothing.
    #[must_use]
    pub fn this_adjustment(self) -> Option<ThisAdjustment> {
        let SignatureNode::ThunkSignature(thunk) = self.signature else {
            return None;
        };
        let class = thunk.function_node.function_class;
        let kind = if class.has_static_this_adjust() {
            ThunkKind::Adjustor
        } else if class.has_virtual_this_adjust_ex() {
            ThunkKind::VtordispEx
        } else if class.has_virtual_this_adjust() {
            ThunkKind::Vtordisp
        } else {
            ThunkKind::None
        };
        let adjust = thunk.this_adjust;
        Some(ThisAdjustment {
            kind,
            static_offset: adjust.static_offset,
            vbptr_offset: adjust.vbptr_offset,
            vboffset_offset: adjust.vboffset_offset,
            vtordisp_offset: adjust.vtor_disp_offset,
        })
    }
}

/// The kind of a thunk's `this` adjustment.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ThunkKind {
    /// A thunk with no adjustment of its own: a `vcall` thunk, whose name
    /// carries its vtable offset.
    None,
    /// `` `adjustor{static}' ``: function classes `G`, `H`, `O`, `P`, `W`, `X`.
    Adjustor,
    /// `` `vtordisp{vtordisp,static}' ``: function class `$0`–`$5`.
    Vtordisp,
    /// `` `vtordispex{vbptr,vboffset,vtordisp,static}' ``: `$R0`–`$R5`.
    VtordispEx,
}

/// A thunk's `this` adjustment: which kind, and every offset the mangling
/// carries (the ones its kind does not use are 0).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ThisAdjustment {
    /// Which adjustment.
    pub kind: ThunkKind,
    /// The static `this` offset, as the rendering prints it (32 bits,
    /// unsigned).
    pub static_offset: u32,
    /// The virtual base pointer's offset (`vtordispex` only).
    pub vbptr_offset: i32,
    /// The offset in the virtual base table (`vtordispex` only).
    pub vboffset_offset: i32,
    /// The `vtordisp` field's offset.
    pub vtordisp_offset: i32,
}

/// A member function's access.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Access {
    /// `public:`
    Public,
    /// `protected:`
    Protected,
    /// `private:`
    Private,
}

/// A function type: a symbol's signature, or a type that is a function (the
/// pointee of a function pointer, a function type template argument).
#[derive(Clone, Copy)]
pub struct Signature<'v, 'a> {
    cache: &'v NodeCache<'a>,
    node: &'v FunctionSignatureNode,
}

impl<'v, 'a> Signature<'v, 'a> {
    fn class(self) -> FuncClass {
        self.node.function_class
    }

    /// A member function's access; `None` for a free function and for a
    /// function type.
    #[must_use]
    pub fn access(self) -> Option<Access> {
        let class = self.class();
        if class.is_public() {
            Some(Access::Public)
        } else if class.is_protected() {
            Some(Access::Protected)
        } else if class.is_private() {
            Some(Access::Private)
        } else {
            None
        }
    }

    /// Function class `Y`/`Z`: a free function (and every function type).
    #[must_use]
    pub fn is_global(self) -> bool {
        self.class().is_global()
    }

    /// A static member function.
    #[must_use]
    pub fn is_static(self) -> bool {
        self.class().is_static()
    }

    /// A virtual member function.
    #[must_use]
    pub fn is_virtual(self) -> bool {
        self.class().is_virtual()
    }

    /// `extern "C"` (`$$J0`, or function class `9`).
    #[must_use]
    pub fn is_extern_c(self) -> bool {
        self.class().is_extern_c()
    }

    /// A far function (the odd function class letters of 16-bit code).
    #[must_use]
    pub fn is_far(self) -> bool {
        self.class().contains(FuncClass::FC_Far)
    }

    /// Whether the mangling carries the signature at all: function class `9`
    /// (a function whose local static this is, `extern "C"`) and a `vcall`
    /// thunk carry none, and then only the calling convention, if any, is
    /// known.
    #[must_use]
    pub fn has_parameter_list(self) -> bool {
        !self.class().no_parameter_list()
    }

    /// The calling convention; `None` when the mangling carries none, or a
    /// letter the grammar does not know.
    #[must_use]
    pub fn calling_convention(self) -> Option<CallingConv> {
        self.node.call_convention
    }

    /// The return type; `None` for a constructor, a destructor and a
    /// function with no parameter list, which declare none.
    #[must_use]
    pub fn return_type(self) -> Option<Type<'v, 'a>> {
        self.node
            .return_type
            .map(|t| Type::new(self.cache, t.resolve(self.cache)))
    }

    /// The parameters, in order; `None` for `(void)` (`X`).
    #[must_use]
    pub fn parameters(self) -> Option<Types<'v, 'a>> {
        self.node
            .params
            .map(|params| Types::new(self.cache, params.resolve(self.cache)))
    }

    /// `...` after the parameters.
    #[must_use]
    pub fn is_variadic(self) -> bool {
        self.node.is_variadic
    }

    /// `noexcept` (`_E`).
    #[must_use]
    pub fn is_noexcept(self) -> bool {
        self.node.is_noexcept
    }

    /// The qualifiers of `this` (`const`, `volatile`, `__restrict`,
    /// `__unaligned`, and whether `this` is a 64-bit pointer).
    #[must_use]
    pub fn this_qualifiers(self) -> Qualifiers {
        self.node.quals
    }

    /// The ref-qualifier of `this` (`&`, `&&`).
    #[must_use]
    pub fn ref_qualifier(self) -> Option<FunctionRefQualifier> {
        self.node.ref_qualifier
    }
}

/// A list of types: a function's parameters.
#[derive(Clone, Copy)]
pub struct Types<'v, 'a> {
    cache: &'v NodeCache<'a>,
    nodes: &'v NodeArrayNode<'a>,
}

impl<'v, 'a> Types<'v, 'a> {
    fn new(cache: &'v NodeCache<'a>, nodes: &'v NodeArrayNode<'a>) -> Self {
        Self { cache, nodes }
    }

    /// How many.
    #[must_use]
    pub fn len(self) -> usize {
        self.nodes.nodes.len()
    }

    /// Whether there are none.
    #[must_use]
    pub fn is_empty(self) -> bool {
        self.nodes.nodes.is_empty()
    }

    /// Each in order; a parameter that is not a type (the parser never makes
    /// one) is `None`.
    pub fn iter(self) -> impl Iterator<Item = Option<Type<'v, 'a>>> + 'v {
        let cache = self.cache;
        self.nodes
            .nodes
            .iter()
            .map(move |&handle| match handle.resolve(cache) {
                Node::Type(node) => Some(Type::new(cache, node)),
                _ => None,
            })
    }
}

type TypeNodeRef<'v, 'a> =
    <crate::nodes::ITypeNode as crate::nodes::IntermediateNode<'v, 'a>>::Const;

/// A type.
#[derive(Clone, Copy)]
pub struct Type<'v, 'a> {
    cache: &'v NodeCache<'a>,
    node: TypeNodeRef<'v, 'a>,
}

/// What a [`Type`] is.
#[non_exhaustive]
#[derive(Clone, Copy)]
pub enum TypeKind<'v, 'a> {
    /// A builtin type.
    Primitive(PrimitiveKind),
    /// A class, struct, union or enum, by name.
    Tag(TagKind, QualifiedName<'v, 'a>),
    /// A pointer, a reference or an rvalue reference, to a member or not.
    Pointer(Pointer<'v, 'a>),
    /// An array.
    Array(Array<'v, 'a>),
    /// A function type.
    Function(Signature<'v, 'a>),
    /// A thunk's signature where a type stands (the grammar never makes one).
    Thunk,
    /// A custom type (`?<identifier>@`).
    Custom,
}

impl<'v, 'a> Type<'v, 'a> {
    fn new(cache: &'v NodeCache<'a>, node: TypeNodeRef<'v, 'a>) -> Self {
        Self { cache, node }
    }

    /// Its qualifiers: a value's cv (`int const`), a pointer's own
    /// (`* const`), a function type's `this`.
    #[must_use]
    pub fn qualifiers(self) -> Qualifiers {
        match self.node {
            TypeNode::PrimitiveType(x) => x.quals,
            TypeNode::Signature(x) => x.as_node().quals,
            TypeNode::PointerType(x) => x.quals,
            TypeNode::TagType(x) => x.quals,
            TypeNode::ArrayType(x) => x.quals,
            TypeNode::CustomType(x) => x.quals,
        }
    }

    /// What it is.
    #[must_use]
    pub fn kind(self) -> TypeKind<'v, 'a> {
        let cache = self.cache;
        match self.node {
            TypeNode::PrimitiveType(x) => TypeKind::Primitive(x.prim_kind),
            TypeNode::Signature(SignatureNode::FunctionSignature(node)) => {
                TypeKind::Function(Signature { cache, node })
            }
            TypeNode::Signature(SignatureNode::ThunkSignature(_)) => TypeKind::Thunk,
            TypeNode::PointerType(node) => TypeKind::Pointer(Pointer { cache, node }),
            TypeNode::TagType(x) => {
                TypeKind::Tag(x.tag, QualifiedName::new(cache, x.qualified_name))
            }
            TypeNode::ArrayType(node) => TypeKind::Array(Array { cache, node }),
            TypeNode::CustomType(_) => TypeKind::Custom,
        }
    }
}

/// A pointer, a reference or an rvalue reference.
#[derive(Clone, Copy)]
pub struct Pointer<'v, 'a> {
    cache: &'v NodeCache<'a>,
    node: &'v crate::nodes::PointerTypeNode,
}

impl<'v, 'a> Pointer<'v, 'a> {
    /// Pointer, reference or rvalue reference.
    #[must_use]
    pub fn affinity(self) -> PointerAffinity {
        // The parser sets it on every pointer it makes.
        self.node.affinity.unwrap_or(PointerAffinity::Pointer)
    }

    /// The class of a pointer to member.
    #[must_use]
    pub fn class_parent(self) -> Option<QualifiedName<'v, 'a>> {
        self.node
            .class_parent
            .map(|name| QualifiedName::new(self.cache, name))
    }

    /// What it points to.
    #[must_use]
    pub fn pointee(self) -> Type<'v, 'a> {
        Type::new(self.cache, self.node.pointee.resolve(self.cache))
    }

    /// `__ptrauth(key, address, extra)`, if any.
    #[must_use]
    pub fn ptrauth(self) -> Option<[u64; 3]> {
        self.node.ptrauth
    }
}

/// An array type.
#[derive(Clone, Copy)]
pub struct Array<'v, 'a> {
    cache: &'v NodeCache<'a>,
    node: &'v crate::nodes::ArrayTypeNode,
}

impl<'v, 'a> Array<'v, 'a> {
    /// Each dimension's bound, outermost first; `None` for a dimension that
    /// is not a number (the parser never makes one).
    pub fn dimensions(self) -> impl Iterator<Item = Option<u64>> + 'v {
        let cache = self.cache;
        self.node
            .dimensions
            .resolve(cache)
            .nodes
            .iter()
            .map(move |&handle| match handle.resolve(cache) {
                Node::IntegerLiteral(x) if !x.is_negative => Some(x.value),
                _ => None,
            })
    }

    /// The element type.
    #[must_use]
    pub fn element(self) -> Type<'v, 'a> {
        Type::new(self.cache, self.node.element_type.resolve(self.cache))
    }
}

/// A qualified name, `A::B::C`.
#[derive(Clone, Copy)]
pub struct QualifiedName<'v, 'a> {
    cache: &'v NodeCache<'a>,
    components: &'v NodeArrayNode<'a>,
}

impl<'v, 'a> QualifiedName<'v, 'a> {
    fn new(cache: &'v NodeCache<'a>, name: NodeHandle<QualifiedNameHandle>) -> Self {
        Self {
            cache,
            components: name.resolve(cache).components.resolve(cache),
        }
    }

    /// How many components.
    #[must_use]
    pub fn len(self) -> usize {
        self.components.nodes.len()
    }

    /// Whether it has none (the parser never makes one).
    #[must_use]
    pub fn is_empty(self) -> bool {
        self.components.nodes.is_empty()
    }

    /// Each component, outermost first; one that is not an identifier (the
    /// parser never makes one) is `None`.
    pub fn components(self) -> impl Iterator<Item = Option<Identifier<'v, 'a>>> + 'v {
        let cache = self.cache;
        self.components
            .nodes
            .iter()
            .map(move |&handle| match handle.resolve(cache) {
                Node::Identifier(node) => Some(Identifier { cache, node }),
                _ => None,
            })
    }
}

type IdentifierNodeRef<'v, 'a> =
    <crate::nodes::IIdentifierNode as crate::nodes::IntermediateNode<'v, 'a>>::Const;

/// One component of a qualified name.
#[derive(Clone, Copy)]
pub struct Identifier<'v, 'a> {
    cache: &'v NodeCache<'a>,
    node: IdentifierNodeRef<'v, 'a>,
}

/// Where a [`IdentifierKind::Named`] identifier's text came from.
#[non_exhaustive]
#[derive(Clone, Copy)]
pub enum NameOrigin<'v, 'a> {
    /// Read from the mangled name as it is spelled there.
    Mangled,
    /// A name the parser supplies for a special symbol (`` `vftable' ``,
    /// `` `RTTI Type Descriptor' ``, an MD5 name).
    Intrinsic,
    /// `` `anonymous namespace' ``, which the text prints for every such
    /// namespace.
    AnonymousNamespace {
        /// The key the mangling carries (`?A0x1234abcd@`: `0x1234abcd`),
        /// unique per translation unit.
        key: &'a str,
    },
    /// `` `<symbol>'::`<index>' ``: a scope inside a function, the text
    /// being that symbol's rendering.
    LocalScope {
        /// The symbol whose scope this is.
        scope: Symbol<'v, 'a>,
        /// The scope's number.
        index: u64,
    },
    /// A back-reference to a template name: the text is the rendering of
    /// `from` the parser remembered when it first read it.
    Rendered {
        /// The identifier it was rendered from.
        from: Identifier<'v, 'a>,
    },
}

/// What an [`Identifier`] is.
#[non_exhaustive]
#[derive(Clone, Copy)]
pub enum IdentifierKind<'v, 'a> {
    /// A name, and where its text came from.
    Named {
        /// The text.
        name: &'a str,
        /// Where it came from.
        origin: NameOrigin<'v, 'a>,
    },
    /// An operator or a special member function (`operator+`,
    /// `` `scalar deleting destructor' ``); `None` for a code the grammar
    /// leaves unnamed.
    Intrinsic(Option<IntrinsicFunctionKind>),
    /// `operator ""<suffix>`.
    LiteralOperator(&'a str),
    /// `operator <type>`: the type is the function's return type.
    Conversion,
    /// A constructor or a destructor of `class`, the component before it.
    Structor {
        /// A destructor (`?1`), not a constructor (`?0`).
        is_destructor: bool,
        /// The class it constructs or destroys.
        class: Option<Identifier<'v, 'a>>,
    },
    /// `` `vcall'{offset,{flat}}' ``.
    VcallThunk(u64),
    /// `` `dynamic initializer for '…'' `` and `` `dynamic atexit destructor
    /// for '…'' ``.
    DynamicStructor,
    /// `` `local static guard' ``.
    LocalStaticGuard,
    /// `` `RTTI Base Class Descriptor at (…)' ``.
    RttiBaseClassDescriptor,
}

impl<'v, 'a> Identifier<'v, 'a> {
    /// What it is.
    #[must_use]
    pub fn kind(self) -> IdentifierKind<'v, 'a> {
        let cache = self.cache;
        match self.node {
            IdentifierNode::NamedIdentifier(x) => IdentifierKind::Named {
                name: x.name,
                origin: match x.origin.copied() {
                    None => NameOrigin::Mangled,
                    Some(crate::nodes::NameOrigin::Intrinsic) => NameOrigin::Intrinsic,
                    Some(crate::nodes::NameOrigin::AnonymousNamespace { key }) => {
                        NameOrigin::AnonymousNamespace { key }
                    }
                    Some(crate::nodes::NameOrigin::LocalScope { scope, index }) => {
                        NameOrigin::LocalScope {
                            scope: Symbol {
                                cache,
                                node: scope.resolve(cache),
                            },
                            index,
                        }
                    }
                    Some(crate::nodes::NameOrigin::Rendered { from }) => NameOrigin::Rendered {
                        from: Identifier {
                            cache,
                            node: from.resolve(cache),
                        },
                    },
                },
            },
            IdentifierNode::IntrinsicFunctionIdentifier(x) => IdentifierKind::Intrinsic(x.operator),
            IdentifierNode::LiteralOperatorIdentifier(x) => IdentifierKind::LiteralOperator(x.name),
            IdentifierNode::ConversionOperatorIdentifier(_) => IdentifierKind::Conversion,
            IdentifierNode::StructorIdentifier(x) => IdentifierKind::Structor {
                is_destructor: x.is_destructor,
                class: x.class.map(|class| Identifier {
                    cache,
                    node: class.resolve(cache),
                }),
            },
            IdentifierNode::VcallThunkIdentifier(x) => {
                IdentifierKind::VcallThunk(x.offset_in_vtable)
            }
            IdentifierNode::DynamicStructorIdentifier(_) => IdentifierKind::DynamicStructor,
            IdentifierNode::LocalStaticGuardIdentifier(_) => IdentifierKind::LocalStaticGuard,
            IdentifierNode::RttiBaseClassDescriptor(_) => IdentifierKind::RttiBaseClassDescriptor,
        }
    }

    /// Its template arguments: `None` when it is not a template
    /// instantiation, `Some` (possibly empty, `<>`) when it is.
    #[must_use]
    pub fn template_arguments(self) -> Option<TemplateArguments<'v, 'a>> {
        let params = match self.node {
            IdentifierNode::VcallThunkIdentifier(x) => x.template_params,
            IdentifierNode::DynamicStructorIdentifier(x) => x.template_params,
            IdentifierNode::NamedIdentifier(x) => x.template_params,
            IdentifierNode::IntrinsicFunctionIdentifier(x) => x.template_params,
            IdentifierNode::LiteralOperatorIdentifier(x) => x.template_params,
            IdentifierNode::LocalStaticGuardIdentifier(x) => x.template_params,
            IdentifierNode::ConversionOperatorIdentifier(x) => x.template_params,
            IdentifierNode::StructorIdentifier(x) => x.template_params,
            IdentifierNode::RttiBaseClassDescriptor(x) => x.template_params,
        };
        params
            .0
            .map(|list: NodeHandle<NodeArray>| TemplateArguments {
                cache: self.cache,
                nodes: list.resolve(self.cache),
            })
    }
}

/// A template argument list.
#[derive(Clone, Copy)]
pub struct TemplateArguments<'v, 'a> {
    cache: &'v NodeCache<'a>,
    nodes: &'v NodeArrayNode<'a>,
}

/// One template argument.
#[non_exhaustive]
#[derive(Clone, Copy)]
pub enum TemplateArgument<'v, 'a> {
    /// A type.
    Type(Type<'v, 'a>),
    /// An integral value.
    Integer {
        /// Its magnitude.
        value: u64,
        /// Whether it is negative.
        negative: bool,
    },
    /// A template alias's name (`$$Y`).
    Name(QualifiedName<'v, 'a>),
    /// A reference to a symbol, or a pointer to member (`$1`, `$E`, `$F`,
    /// `$H`, …).
    SymbolReference(SymbolReference<'v, 'a>),
    /// Something else (the parser never makes one).
    Other,
}

/// A template argument that refers to a symbol, or is a pointer to member.
#[derive(Clone, Copy)]
pub struct SymbolReference<'v, 'a> {
    cache: &'v NodeCache<'a>,
    node: &'v crate::nodes::TemplateParameterReferenceNode,
}

impl<'v, 'a> SymbolReference<'v, 'a> {
    /// The symbol referred to; `None` for a data member pointer (`$F`,
    /// `$G`), which carries only offsets.
    #[must_use]
    pub fn symbol(self) -> Option<Symbol<'v, 'a>> {
        self.node.symbol.map(|symbol| Symbol {
            cache: self.cache,
            node: symbol.resolve(self.cache),
        })
    }

    /// `Pointer` for `$1`, `$H`, `$I`, `$J` (`&x`, a member function
    /// pointer); `Reference` for `$E` (`x`); `None` for `$F`, `$G`.
    #[must_use]
    pub fn affinity(self) -> Option<PointerAffinity> {
        self.node.affinity
    }

    /// The member pointer's offsets, in mangled order (none for `$1` and
    /// `$E`).
    pub fn offsets(self) -> impl Iterator<Item = i64> + 'v {
        self.node.thunk_offsets.iter()
    }
}

impl<'v, 'a> TemplateArguments<'v, 'a> {
    /// How many.
    #[must_use]
    pub fn len(self) -> usize {
        self.nodes.nodes.len()
    }

    /// Whether there are none (`<>`).
    #[must_use]
    pub fn is_empty(self) -> bool {
        self.nodes.nodes.is_empty()
    }

    /// Each in order.
    pub fn iter(self) -> impl Iterator<Item = TemplateArgument<'v, 'a>> + 'v {
        let cache = self.cache;
        self.nodes
            .nodes
            .iter()
            .map(move |&handle| match handle.resolve(cache) {
                Node::Type(node) => TemplateArgument::Type(Type::new(cache, node)),
                Node::IntegerLiteral(x) => TemplateArgument::Integer {
                    value: x.value,
                    negative: x.is_negative,
                },
                Node::QualifiedName(x) => TemplateArgument::Name(QualifiedName {
                    cache,
                    components: x.components.resolve(cache),
                }),
                Node::TemplateParameterReference(node) => {
                    TemplateArgument::SymbolReference(SymbolReference { cache, node })
                }
                _ => TemplateArgument::Other,
            })
    }
}
