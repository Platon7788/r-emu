// Copyright 2024 Ryan McKenzie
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

//! A demangler for Microsoft (MSVC) C++ symbol names: rdex's hard fork of
//! `undname` 2.1.2, which is a Rust port of LLVM's `MicrosoftDemangle`.
//! `README.md` says where it came from and where its fixes come from now.
//!
//! ```rust
//! use undname::Flags;
//! let result = undname::demangle("?world@@YA?AUhello@@XZ", Flags::default()).unwrap();
//! assert_eq!(result, "struct hello __cdecl world(void)");
//! ```

#![warn(clippy::pedantic)]
// The lints rdex's own library crates carry (task DEPS): every public item
// documented, and a declared dependency the library never uses is an error.
// `not(test)`: the unit-test build also receives every dev-dependency.
#![warn(missing_docs)]
#![cfg_attr(not(test), deny(unused_crate_dependencies))]
// rdex (A6): no `unsafe` is left in the crate. `forbid` rather than `deny`, the
// remu64 convention for a crate that contains none: the first block it ever
// needs turns this into `deny` plus a per-block `#[expect]`, in a reviewed diff.
#![forbid(unsafe_code)]
#![allow(
    clippy::missing_errors_doc,
    clippy::similar_names,
    clippy::struct_field_names,
    clippy::too_many_lines
)]

mod alloc;
pub mod ast;
mod cache;
mod demangler;
mod extensions;
mod fixed;
mod limits;
mod mangled_string;
mod nodes;

#[cfg(test)]
mod tests;

pub use crate::limits::{Limits, Usage};

use crate::demangler::Demangler;
use crate::limits::Meter;
use bumpalo::Bump;
use std::{str::Utf8Error, string::FromUtf8Error};

type OutputFlags = Flags;

// rdex (review R1): the writers' own interface. `write!` calls `write_fmt`,
// which returns this crate's `Error`, so no conversion from `io::Error` or
// `fmt::Error` is needed, public or not.
trait Writer {
    fn write_fmt(&mut self, args: std::fmt::Arguments<'_>) -> Result<()>;
    fn last_char(&self) -> Option<char>;
    fn len_bytes(&self) -> usize;
}

/// Why a name was not demangled.
#[non_exhaustive]
#[derive(thiserror::Error, Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// Refused: failed to demangle anonymous namespace name.
    #[error("failed to demangle anonymous namespace name")]
    InvalidAnonymousNamespaceName,

    /// Refused: failed to demangle array type.
    #[error("failed to demangle array type")]
    InvalidArrayType,

    /// Refused: tried to access a backref that does not exist.
    #[error("tried to access a backref that does not exist")]
    InvalidBackRef,

    /// Refused: failed to demangle calling convention.
    #[error("failed to demangle calling convention")]
    InvalidCallingConvention,

    /// Refused: failed to demangle char literal.
    #[error("failed to demangle char literal")]
    InvalidCharLiteral,

    /// Refused: failed to demangle class type.
    #[error("failed to demangle class type")]
    InvalidClassType,

    /// Refused: failed to demangle custom type.
    #[error("failed to demangle custom type")]
    InvalidCustomType,

    /// Refused: failed to demangle declarator.
    #[error("failed to demangle declarator")]
    InvalidDeclarator,

    /// Refused: failed to demangle encoded symbol.
    #[error("failed to demangle encoded symbol")]
    InvalidEncodedSymbol,

    /// Refused: failed to demangle fully qualified symbol name.
    #[error("failed to demangle fully qualified symbol name")]
    InvalidFullyQualifiedSymbolName,

    /// Refused: failed to demangle function class.
    #[error("failed to demangle function class")]
    InvalidFunctionClass,

    /// Refused: failed to demangle function encoding.
    #[error("failed to demangle function encoding")]
    InvalidFunctionEncoding,

    /// Refused: failed to demangle function identifier code.
    #[error("failed to demangle function identifier code")]
    InvalidFunctionIdentifierCode,

    /// Refused: failed to demangle function parameter list.
    #[error("failed to demangle function parameter list")]
    InvalidFunctionParameterList,

    /// Refused: failed to demangle function type.
    #[error("failed to demangle function type")]
    InvalidFunctionType,

    /// Refused: failed to demangle init fini stub.
    #[error("failed to demangle init fini stub")]
    InvalidInitFiniStub,

    /// Refused: failed to demangle intrinsic function code.
    #[error("failed to demangle intrinsic function code")]
    InvalidIntrinsicFunctionCode,

    /// Refused: failed to demangle locally scoped name piece.
    #[error("failed to demangle locally scoped name piece")]
    InvalidLocallyScopedNamePiece,

    /// Refused: failed to demangle local static guard.
    #[error("failed to demangle local static guard")]
    InvalidLocalStaticGuard,

    /// Refused: failed to demangle md5 name.
    #[error("failed to demangle md5 name")]
    InvalidMd5Name,

    /// Refused: failed to demangle member pointer type.
    #[error("failed to demangle member pointer type")]
    InvalidMemberPointerType,

    /// Refused: failed to demangle name scope chain.
    #[error("failed to demangle name scope chain")]
    InvalidNameScopeChain,

    /// Refused: failed to demangle number.
    #[error("failed to demangle number")]
    InvalidNumber,

    /// Refused: failed to demangle pointer cv qualifiers.
    #[error("failed to demangle pointer cv qualifiers")]
    InvalidPointerCVQualifiers,

    /// Refused: failed to demangle pointer type.
    #[error("failed to demangle pointer type")]
    InvalidPointerType,

    /// Refused: failed to demangle primitive type.
    #[error("failed to demangle primitive type")]
    InvalidPrimitiveType,

    /// Refused: failed to demangle qualifiers.
    #[error("failed to demangle qualifiers")]
    InvalidQualifiers,

    /// Refused: failed to demangle rtti base class descriptor node.
    #[error("failed to demangle rtti base class descriptor node")]
    InvalidRttiBaseClassDescriptorNode,

    /// Refused: failed to demangle signed number.
    #[error("failed to demangle signed number")]
    InvalidSigned,

    /// Refused: failed to demangle simple string.
    #[error("failed to demangle simple string")]
    InvalidSimpleString,

    /// Refused: failed to demangle special intrinsic.
    #[error("failed to demangle special intrinsic")]
    InvalidSpecialIntrinsic,

    /// Refused: failed to demangle special table symbol node.
    #[error("failed to demangle special table symbol node")]
    InvalidSpecialTableSymbolNode,

    /// Refused: failed to demangle string literal.
    #[error("failed to demangle string literal")]
    InvalidStringLiteral,

    /// Refused: failed to demangle tag unique name.
    #[error("failed to demangle tag unique name")]
    InvalidTagUniqueName,

    /// Refused: failed to demangle template instantiation name.
    #[error("failed to demangle template instantiation name")]
    InvalidTemplateInstantiationName,

    /// Refused: failed to demangle template parameter list.
    #[error("failed to demangle template parameter list")]
    InvalidTemplateParameterList,

    /// Refused: failed to demangle throw specification.
    #[error("failed to demangle throw specification")]
    InvalidThrowSpecification,

    /// Refused: failed to demangle type.
    #[error("failed to demangle type")]
    InvalidType,

    /// Refused: failed to demangle typinfo name.
    #[error("failed to demangle typinfo name")]
    InvalidTypeinfoName,

    /// Refused: failed to demangle unsigned number.
    #[error("failed to demangle unsigned number")]
    InvalidUnsigned,

    /// Refused: failed to demangle untyped variable.
    #[error("failed to demangle untyped variable")]
    InvalidUntypedVariable,

    /// Refused: failed to demangle variable storage class.
    #[error("failed to demangle variable storage class")]
    InvalidVariableStorageClass,

    /// Refused: failed to demangle vcall thunk node.
    #[error("failed to demangle vcall thunk node")]
    InvalidVcallThunkNode,

    /// Refused (rdex): a part of the name could not be formatted. Not raised
    /// by any value this crate writes (strings, integers, characters); it is
    /// the name for a formatting failure that is not one of the bounds.
    #[error("a part of the name could not be formatted")]
    Unformattable,

    /// Refused: string demangled to an invalid utf-8 sequence.
    #[error("string demangled to an invalid utf-8 sequence")]
    Utf8Error,

    /// Refused (rdex): the name would need more AST nodes than its limit
    /// ([`Limits::nodes_per_byte`]). Upstream'"'"'s fixed cap of 2,048 nodes,
    /// refused as `MaliciousInput`, made linear and named.
    #[error("the name has more nodes than its limit ({limit})")]
    NodeLimit {
        /// The limit that was reached, in nodes.
        limit: usize,
    },

    /// Refused (rdex): the name nests deeper than the parser's depth limit
    /// ([`Limits::max_depth`]).
    #[error("the name nests deeper than the depth limit ({limit})")]
    DepthLimit {
        /// The limit that was reached.
        limit: usize,
    },

    /// Refused (rdex): the demangled name, or a name the parser renders to
    /// remember, would be longer than the output limit
    /// ([`Limits::max_output`]). The writer refuses the write that would
    /// pass it, so nothing past the limit is ever rendered.
    #[error("the demangled name would be longer than the output limit ({limit} bytes)")]
    OutputLimit {
        /// The limit that was reached.
        limit: usize,
    },

    /// Refused (rdex): printing the name would use more stack than the output
    /// walk may ([`Limits::max_output_stack`]).
    #[error("printing the name would use more stack than its limit ({limit} bytes)")]
    OutputStackLimit {
        /// The limit that was reached, in bytes.
        limit: usize,
    },

    /// Refused (rdex): the arena would pass its budget ([`Limits::memory_per_byte`]).
    /// Refused before the arena grows past it.
    #[error("the name needs more memory than its budget ({limit} bytes)")]
    MemoryLimit {
        /// The budget that was reached, in bytes.
        limit: usize,
    },

    /// Refused (rdex): the call would take more steps than its budget
    /// ([`Limits::work_per_byte`]).
    #[error("the name needs more work than its budget ({limit} steps)")]
    WorkLimit {
        /// The budget that was reached, in steps.
        limit: usize,
    },
}

impl Error {
    /// rdex: a refusal by one of the call's [`Limits`], not by the grammar.
    #[must_use]
    pub fn is_limit(&self) -> bool {
        matches!(
            self,
            Self::DepthLimit { .. }
                | Self::NodeLimit { .. }
                | Self::OutputStackLimit { .. }
                | Self::OutputLimit { .. }
                | Self::MemoryLimit { .. }
                | Self::WorkLimit { .. }
        )
    }
}

impl From<Utf8Error> for Error {
    fn from(_: Utf8Error) -> Self {
        Self::Utf8Error
    }
}

impl From<FromUtf8Error> for Error {
    fn from(_: FromUtf8Error) -> Self {
        Self::Utf8Error
    }
}

/// The result of a demangling call.
pub type Result<T> = std::result::Result<T, Error>;

bitflags::bitflags! {
    /// `Flags` control how types are printed during demangling. See each flag for more info on what exactly they do.
    #[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
    pub struct Flags: u16 {
        /// Suppress calling conventions (`__cdecl`/`__fastcall`/`__thiscall`) from being included in the output.
        /// ```rust
        /// use undname::Flags;
        /// let input = "?func@MyClass@@UEAAHHH@Z";
        /// let without_flag = undname::demangle(input, Flags::default()).unwrap();
        /// let with_flag = undname::demangle(input, Flags::NO_CALLING_CONVENTION).unwrap();
        /// assert_eq!(without_flag, "public: virtual int __cdecl MyClass::func(int,int)");
        /// assert_eq!(with_flag,    "public: virtual int MyClass::func(int,int)");
        /// ```
        const NO_CALLING_CONVENTION = 1 << 0;

        /// See also [`NO_CALLING_CONVENTION`](Self::NO_CALLING_CONVENTION).
        const NO_ALLOCATION_LANGUAGE = Self::NO_CALLING_CONVENTION.bits();

        /// Suppress tag specifiers (`class`/`struct`/`union`) from being included in the output.
        /// ```rust
        /// use undname::Flags;
        /// let input = "?x@@3PEAVty@@EA";
        /// let without_flag = undname::demangle(input, Flags::default()).unwrap();
        /// let with_flag = undname::demangle(input, Flags::NO_TAG_SPECIFIER).unwrap();
        /// assert_eq!(without_flag, "class ty * x");
        /// assert_eq!(with_flag,    "ty * x");
        /// ```
        const NO_TAG_SPECIFIER = 1 << 1;

        /// See also [`NO_TAG_SPECIFIER`](Self::NO_TAG_SPECIFIER).
        const NO_ECSU = Self::NO_TAG_SPECIFIER.bits();

        /// Suppress access specifiers (`private`/`public`/`protected`) from being included in the output.
        /// ```rust
        /// use undname::Flags;
        /// let input = "?func@MyClass@@UEAAHHH@Z";
        /// let without_flag = undname::demangle(input, Flags::default()).unwrap();
        /// let with_flag = undname::demangle(input, Flags::NO_ACCESS_SPECIFIER).unwrap();
        /// assert_eq!(without_flag, "public: virtual int __cdecl MyClass::func(int,int)");
        /// assert_eq!(with_flag,    "virtual int __cdecl MyClass::func(int,int)");
        /// ```
        const NO_ACCESS_SPECIFIER = 1 << 2;

        /// See also [`NO_ACCESS_SPECIFIER`](Self::NO_ACCESS_SPECIFIER).
        const NO_ACCESS_SPECIFIERS = Self::NO_ACCESS_SPECIFIER.bits();

        /// Suppress member types (`static`/`virtual`/`extern "C"`) from being included in the output.
        /// ```rust
        /// use undname::Flags;
        /// let input = "?func@MyClass@@UEAAHHH@Z";
        /// let without_flag = undname::demangle(input, Flags::default()).unwrap();
        /// let with_flag = undname::demangle(input, Flags::NO_MEMBER_TYPE).unwrap();
        /// assert_eq!(without_flag, "public: virtual int __cdecl MyClass::func(int,int)");
        /// assert_eq!(with_flag,    "public: int __cdecl MyClass::func(int,int)");
        /// ```
        const NO_MEMBER_TYPE = 1 << 3;

        /// Suppress return types from being included in the output.
        /// ```rust
        /// use undname::Flags;
        /// let input = "?func@MyClass@@UEAAHHH@Z";
        /// let without_flag = undname::demangle(input, Flags::default()).unwrap();
        /// let with_flag = undname::demangle(input, Flags::NO_RETURN_TYPE).unwrap();
        /// assert_eq!(without_flag, "public: virtual int __cdecl MyClass::func(int,int)");
        /// assert_eq!(with_flag,    "public: virtual __cdecl MyClass::func(int,int)");
        /// ```
        const NO_RETURN_TYPE = 1 << 4;

        /// See also [`NO_RETURN_TYPE`](Self::NO_RETURN_TYPE).
        const NO_FUNCTION_RETURNS = Self::NO_RETURN_TYPE.bits();

        /// Suppress variable types from being included in the output.
        /// ```rust
        /// use undname::Flags;
        /// let input = "?x@@3PEAEEA";
        /// let without_flag = undname::demangle(input, Flags::default()).unwrap();
        /// let with_flag = undname::demangle(input, Flags::NO_VARIABLE_TYPE).unwrap();
        /// assert_eq!(without_flag, "unsigned char * x");
        /// assert_eq!(with_flag,    "x");
        /// ```
        const NO_VARIABLE_TYPE = 1 << 5;

        /// Suppress modifiers on the `this` type (`const`/`volatile`/`__restrict`) from being included in the output.
        /// ```rust
        /// use undname::Flags;
        /// let input = "?world@hello@@QEDAXXZ";
        /// let without_flag = undname::demangle(input, Flags::default()).unwrap();
        /// let with_flag = undname::demangle(input, Flags::NO_THISTYPE).unwrap();
        /// assert_eq!(without_flag, "public: void __cdecl hello::world(void)const volatile");
        /// assert_eq!(with_flag,    "public: void __cdecl hello::world(void)");
        /// ```
        const NO_THISTYPE = 1 << 6;

        /// Suppress leading underscores on Microsoft extended keywords (`__restrict`/`__cdecl`/`__fastcall`) from being included in the output.
        /// ```rust
        /// use undname::Flags;
        /// let input = "?foo_piad@@YAXPIAD@Z";
        /// let without_flag = undname::demangle(input, Flags::default()).unwrap();
        /// let with_flag = undname::demangle(input, Flags::NO_LEADING_UNDERSCORES).unwrap();
        /// assert_eq!(without_flag, "void __cdecl foo_piad(char * __restrict)");
        /// assert_eq!(with_flag,    "void cdecl foo_piad(char * restrict)");
        /// ```
        const NO_LEADING_UNDERSCORES = 1 << 7;

        /// Suppress Microsoft keywords (`__restrict`/`__unaligned`/`__cdecl`) from being included in the output.
        /// ```rust
        /// use undname::Flags;
        /// let input = "?f@@YAXPEIFAH@Z";
        /// let without_flag = undname::demangle(input, Flags::default()).unwrap();
        /// let with_flag = undname::demangle(input, Flags::NO_MS_KEYWORDS).unwrap();
        /// assert_eq!(without_flag, "void __cdecl f(int __unaligned * __restrict)");
        /// assert_eq!(with_flag,    "void f(int *)");
        /// ```
        const NO_MS_KEYWORDS = 1 << 8;

        /// Output only the name for the primary declaration.
        /// ```rust
        /// use undname::Flags;
        /// let input = "?world@hello@@QEDAXXZ";
        /// let without_flag = undname::demangle(input, Flags::default()).unwrap();
        /// let with_flag = undname::demangle(input, Flags::NAME_ONLY).unwrap();
        /// assert_eq!(without_flag, "public: void __cdecl hello::world(void)const volatile");
        /// assert_eq!(with_flag,    "hello::world");
        /// ```
        const NAME_ONLY = 1 << 9;

        /// rdex (LLVM c0ddc3c5ce0e): write `()` rather than `(void)` for a function
        /// that takes no parameters.
        /// ```rust
        /// use undname::Flags;
        /// let with_flag = undname::demangle("?foo@@YAXXZ", Flags::NO_VOID_PARAMETER).unwrap();
        /// assert_eq!(with_flag, "void __cdecl foo()");
        /// ```
        const NO_VOID_PARAMETER = 1 << 10;

        /// rdex (LLVM c0ddc3c5ce0e): print an RTTI type descriptor (`.?A...`, and the
        /// `??_R0...@8` symbol) as its type alone, without `` `RTTI Type Descriptor Name' ``
        /// or `` `RTTI Type Descriptor' ``.
        /// ```rust
        /// use undname::Flags;
        /// let flags = Flags::NO_DECORATIVE_RTTI_TYPE_DESCRIPTOR;
        /// assert_eq!(undname::demangle(".?AUStruct@@", flags).unwrap(), "struct Struct");
        /// ```
        const NO_DECORATIVE_RTTI_TYPE_DESCRIPTOR = 1 << 11;

        /// rdex (phase C): render in LLVM's spelling ([`OutputStyle::Llvm`]),
        /// `llvm-undname`'s text byte for byte, instead of the default
        /// [`OutputStyle::Dbghelp`]. The parse is the same; only the output
        /// code reads this. Set it with [`Flags::with_style`].
        /// ```rust
        /// use undname::{Flags, OutputStyle};
        /// let name = "?f@@YAXPEAHH@Z";
        /// assert_eq!(undname::demangle(name, Flags::empty()).unwrap(), "void __cdecl f(int *,int)");
        /// let llvm = Flags::empty().with_style(OutputStyle::Llvm);
        /// assert_eq!(undname::demangle(name, llvm).unwrap(), "void __cdecl f(int *, int)");
        /// ```
        const LLVM_STYLE = 1 << 12;
    }
}

/// rdex (phase C): the spelling a rendering uses. The parse, the limits and
/// the meaning are the same in both; the style changes only how the output
/// code spells what it writes.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum OutputStyle {
    /// `UnDecorateSymbolName(UNDNAME_COMPLETE)`'s spelling (dbghelp, `WinDbg`,
    /// dumpbin), without the ` __ptr64` it writes after each 64-bit pointer:
    /// `,` between arguments, `> >`, `int * x`, `` `scalar deleting
    /// destructor' ``, `` `string' `` for a string literal. The default.
    #[default]
    Dbghelp,
    /// `llvm-undname`'s spelling, as undname 2.1.2 and LLVM's own tests
    /// write it: `, `, `>>`, `int *x`, `` `scalar deleting dtor' ``, a string
    /// literal's contents.
    Llvm,
}

impl Flags {
    /// The [`OutputStyle`] these flags render in.
    #[must_use]
    pub fn style(self) -> OutputStyle {
        if self.contains(Self::LLVM_STYLE) {
            OutputStyle::Llvm
        } else {
            OutputStyle::Dbghelp
        }
    }

    /// These flags, rendering in `style`.
    #[must_use]
    pub fn with_style(self, style: OutputStyle) -> Self {
        match style {
            OutputStyle::Dbghelp => self - Self::LLVM_STYLE,
            OutputStyle::Llvm => self | Self::LLVM_STYLE,
        }
    }

    /// Whether the output is in [`OutputStyle::Dbghelp`].
    #[must_use]
    pub(crate) fn dbghelp(self) -> bool {
        !self.contains(Self::LLVM_STYLE)
    }
    #[must_use]
    fn no_calling_convention(self) -> bool {
        self.contains(Self::NO_CALLING_CONVENTION)
    }

    #[must_use]
    fn no_tag_specifier(self) -> bool {
        self.contains(Self::NO_TAG_SPECIFIER)
    }

    #[must_use]
    fn no_access_specifier(self) -> bool {
        self.contains(Self::NO_ACCESS_SPECIFIER)
    }

    #[must_use]
    fn no_member_type(self) -> bool {
        self.contains(Self::NO_MEMBER_TYPE)
    }

    #[must_use]
    fn no_return_type(self) -> bool {
        self.contains(Self::NO_RETURN_TYPE)
    }

    #[must_use]
    fn no_variable_type(self) -> bool {
        self.contains(Self::NO_VARIABLE_TYPE)
    }

    #[must_use]
    fn no_this_type(self) -> bool {
        self.contains(Self::NO_THISTYPE)
    }

    #[must_use]
    fn no_leading_underscores(self) -> bool {
        self.contains(Self::NO_LEADING_UNDERSCORES)
    }

    #[must_use]
    fn no_ms_keywords(self) -> bool {
        self.contains(Self::NO_MS_KEYWORDS)
    }

    #[must_use]
    fn name_only(self) -> bool {
        self.contains(Self::NAME_ONLY)
    }

    #[must_use]
    fn no_void_parameter(self) -> bool {
        self.contains(Self::NO_VOID_PARAMETER)
    }

    #[must_use]
    fn no_decorative_rtti_type_descriptor(self) -> bool {
        self.contains(Self::NO_DECORATIVE_RTTI_TYPE_DESCRIPTOR)
    }
}

/// Demangles a Microsoft symbol stored in `mangled_name`.
/// ```rust
/// use undname::Flags;
/// let result = undname::demangle("?world@@YA?AUhello@@XZ", Flags::default()).unwrap();
/// assert_eq!(result, "struct hello __cdecl world(void)");
/// ```
pub fn demangle(mangled_name: &str, flags: Flags) -> Result<String> {
    let mut result = String::default();
    demangle_into(mangled_name, flags, &mut result)?;
    Ok(result)
}

/// See [`demangle`] for more info.
pub fn demangle_into(mangled_name: &str, flags: Flags, result: &mut String) -> Result<()> {
    run(mangled_name, flags, &Limits::DEFAULT, result, false).0
}

/// rdex: [`demangle`] under other [`Limits`] than the default.
pub fn demangle_with_limits(mangled_name: &str, flags: Flags, limits: &Limits) -> Result<String> {
    let mut result = String::default();
    run(mangled_name, flags, limits, &mut result, false).0?;
    Ok(result)
}

/// rdex: [`demangle_into`] under `limits`, and what the call used of them.
/// The [`Usage`] is there whether the call succeeded or not; it is how the
/// defaults were measured.
pub fn demangle_into_measured(
    mangled_name: &str,
    flags: Flags,
    limits: &Limits,
    result: &mut String,
) -> (Result<()>, Usage) {
    run(mangled_name, flags, limits, result, true)
}

fn run(
    mangled_name: &str,
    flags: Flags,
    limits: &Limits,
    result: &mut String,
    measure: bool,
) -> (Result<()>, Usage) {
    let len = mangled_name.len();
    let alloc = Bump::default();
    alloc.set_allocation_limit(Some(limits.memory_budget(len)));
    let meter = Meter::new(*limits, len, measure);
    let d = Demangler::new(mangled_name, flags, &alloc, &meter);
    result.clear();
    let outcome = d.parse_into(result);
    meter.record_arena(alloc.allocated_bytes());
    (outcome, meter.usage())
}

/// rdex (task DEMANGLE-SIG): [`demangle_with_limits`], and then `visit` with
/// the rendering and a view of the tree it was written from
/// ([`ast::Parse`]). The rendering, handed back beside `visit`'s answer, is
/// byte for byte what [`demangle_with_limits`] answers, under the same
/// limits; `visit` runs only when it succeeded, and a walk it makes over the
/// view is held to the same limits through [`ast::Parse::enter`]. The
/// [`Usage`] counts the walk too.
///
/// ```rust
/// use undname::{Flags, Limits, ast};
/// let (answer, _) = undname::demangle_with_ast(
///     "?f@@YAHH@Z",
///     Flags::default(),
///     &Limits::DEFAULT,
///     |_text, parse| {
///         let ast::SymbolKind::Function(f) = parse.root().kind() else {
///             return None;
///         };
///         Some(f.signature().parameters().map_or(0, |p| p.len()))
///     },
/// );
/// assert_eq!(answer, Ok(("int __cdecl f(int)".to_string(), Some(1))));
/// ```
pub fn demangle_with_ast<R>(
    mangled_name: &str,
    flags: Flags,
    limits: &Limits,
    visit: impl FnOnce(&str, &ast::Parse<'_, '_>) -> R,
) -> (Result<(String, R)>, Usage) {
    let len = mangled_name.len();
    let alloc = Bump::default();
    alloc.set_allocation_limit(Some(limits.memory_budget(len)));
    let meter = Meter::new(*limits, len, false);
    let d = Demangler::new(mangled_name, flags, &alloc, &meter);
    let mut text = String::new();
    let outcome = d.parse_into_then(&mut text, visit).map(|r| (text, r));
    meter.record_arena(alloc.allocated_bytes());
    (outcome, meter.usage())
}
