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

use crate::{OutputFlags, Writer, nodes::Result};

bitflags::bitflags! {
    /// The qualifiers of a type, of a pointer, or of a member function's
    /// `this`. rdex (task DEMANGLE-SIG): public through [`crate::ast`].
    #[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
    pub struct Qualifiers: u8 {
        /// None.
        const Q_None = 0;
        /// `const`.
        const Q_Const = 1 << 0;
        /// `volatile`.
        const Q_Volatile = 1 << 1;
        /// `__far` (the parser never sets it).
        const Q_Far = 1 << 2;
        /// `__huge` (the parser never sets it).
        const Q_Huge = 1 << 3;
        /// `__unaligned` (`F`).
        const Q_Unaligned = 1 << 4;
        /// `__restrict` (`I`).
        const Q_Restrict = 1 << 5;
        /// A 64-bit pointer (`E`), which dbghelp spells ` __ptr64`.
        const Q_Pointer64 = 1 << 6;
    }
}

impl From<SingleQualifier> for Qualifiers {
    fn from(value: SingleQualifier) -> Self {
        match value {
            SingleQualifier::Const => Self::Q_Const,
            SingleQualifier::Volatile => Self::Q_Volatile,
            SingleQualifier::Restrict => Self::Q_Restrict,
        }
    }
}

#[derive(Clone, Copy)]
enum SingleQualifier {
    Const,
    Volatile,
    Restrict,
}

impl SingleQualifier {
    fn output_single_qualifier(self, ob: &mut dyn Writer, flags: OutputFlags) -> Result<()> {
        let qualifier = match self {
            Self::Const => "const",
            Self::Volatile => "volatile",
            Self::Restrict => {
                if flags.no_ms_keywords() {
                    return Ok(());
                }
                if flags.no_leading_underscores() {
                    "restrict"
                } else {
                    "__restrict"
                }
            }
        };
        write!(ob, "{qualifier}")?;
        Ok(())
    }
}

impl Qualifiers {
    /// `const`.
    #[must_use]
    pub fn is_const(self) -> bool {
        self.contains(Self::Q_Const)
    }

    /// `volatile`.
    #[must_use]
    pub fn is_volatile(self) -> bool {
        self.contains(Self::Q_Volatile)
    }

    /// `__unaligned`.
    #[must_use]
    pub fn is_unaligned(self) -> bool {
        self.contains(Self::Q_Unaligned)
    }

    /// `__restrict`.
    #[must_use]
    pub fn is_restrict(self) -> bool {
        self.contains(Self::Q_Restrict)
    }

    /// rdex (task DEMANGLE-SIG): a 64-bit pointer (`E`).
    #[must_use]
    pub fn is_pointer64(self) -> bool {
        self.contains(Self::Q_Pointer64)
    }

    pub(super) fn output(
        self,
        ob: &mut dyn Writer,
        flags: OutputFlags,
        space_before: bool,
        space_after: bool,
    ) -> Result<()> {
        if self != Self::Q_None {
            // rdex (phase C): dbghelp writes a pointer's own qualifiers with a
            // blank before (`int * const`), and a value's with a blank after
            // as well (`int const *`, `<int const >`, `f(int const )`).
            let dbghelp_value = flags.dbghelp() && space_before && !space_after;
            let space_before = space_before || (flags.dbghelp() && !space_after);
            let len_before = ob.len_bytes();
            // rdex (phase C): on a pointer, dbghelp writes `__restrict` first
            // (`char * __restrict const`).
            let dbghelp_pointer = flags.dbghelp() && !dbghelp_value && !space_after;
            let space_before = if dbghelp_pointer {
                self.output_if_present(ob, flags, SingleQualifier::Restrict, space_before)?
            } else {
                space_before
            };
            let space_before =
                self.output_if_present(ob, flags, SingleQualifier::Const, space_before)?;
            let space_before =
                self.output_if_present(ob, flags, SingleQualifier::Volatile, space_before)?;
            if !dbghelp_pointer {
                self.output_if_present(ob, flags, SingleQualifier::Restrict, space_before)?;
            }
            let len_after = ob.len_bytes();
            if (space_after || dbghelp_value) && len_after > len_before {
                write!(ob, " ")?;
            }
        }

        Ok(())
    }

    fn output_if_present(
        self,
        ob: &mut dyn Writer,
        flags: OutputFlags,
        mask: SingleQualifier,
        needs_space: bool,
    ) -> Result<bool> {
        // rdex (phase C): in the dbghelp style a qualifier that prints nothing
        // takes no blank; the LLVM style keeps LLVM's blank (review I-B).
        if !self.contains(mask.into())
            || (flags.dbghelp()
                && matches!(mask, SingleQualifier::Restrict)
                && flags.no_ms_keywords())
        {
            return Ok(needs_space);
        }

        if needs_space {
            write!(ob, " ")?;
        }

        mask.output_single_qualifier(ob, flags)?;
        Ok(true)
    }
}

/// A variable's storage class. rdex (task DEMANGLE-SIG): public through
/// [`crate::ast`].
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum StorageClass {
    /// `private: static` (`0`).
    PrivateStatic,
    /// `protected: static` (`1`).
    ProtectedStatic,
    /// `public: static` (`2`).
    PublicStatic,
    /// A global (`3`).
    Global,
    /// A function's local static (`4`).
    FunctionLocalStatic,
}

/// A pointer, a reference or an rvalue reference. rdex (task DEMANGLE-SIG):
/// public through [`crate::ast`].
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum PointerAffinity {
    /// `*`.
    Pointer,
    /// `&`.
    Reference,
    /// `&&`.
    RValueReference,
}

/// A member function's ref-qualifier. rdex (task DEMANGLE-SIG): public
/// through [`crate::ast`].
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum FunctionRefQualifier {
    /// `&` (`G`).
    Reference,
    /// `&&` (`H`).
    RValueReference,
}

/// A calling convention. rdex (task DEMANGLE-SIG): public through
/// [`crate::ast`].
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum CallingConv {
    /// `__cdecl` (`A`, `B`).
    Cdecl,
    /// `__pascal` (`C`, `D`).
    Pascal,
    /// `__thiscall` (`E`, `F`).
    Thiscall,
    /// `__stdcall` (`G`, `H`).
    Stdcall,
    /// `__fastcall` (`I`, `J`).
    Fastcall,
    /// `__clrcall` (`M`, `N`).
    Clrcall,
    /// `__eabi` (`O`, `P`).
    Eabi,
    /// `__vectorcall` (`Q`).
    Vectorcall,
    /// Clang's `swiftcall` (`S`).
    Swift,
    /// Clang's `swiftasynccall` (`W`).
    SwiftAsync,
}

impl CallingConv {
    pub(super) fn output(self, ob: &mut dyn Writer, flags: OutputFlags) -> Result<()> {
        if flags.dbghelp() {
            // rdex (phase C): `[thunk]: __cdecl`, a blank after anything but
            // a blank or `(`.
            if !matches!(ob.last_char(), Some(' ' | '(' | '*' | '`') | None) {
                write!(ob, " ")?;
            }
        } else {
            super::output_space_if_necessary(ob, flags)?;
        }
        let cc = if flags.no_leading_underscores() {
            match self {
                CallingConv::Cdecl => "cdecl",
                CallingConv::Fastcall => "fastcall",
                CallingConv::Pascal => "pascal",
                CallingConv::Stdcall => "stdcall",
                CallingConv::Thiscall => "thiscall",
                CallingConv::Eabi => "eabi",
                CallingConv::Vectorcall => "vectorcall",
                CallingConv::Clrcall => "clrcall",
                CallingConv::Swift if flags.dbghelp() => "swift_1",
                CallingConv::SwiftAsync if flags.dbghelp() => "swift_3",
                CallingConv::Swift => "__attribute__((__swiftcall__)) ",
                CallingConv::SwiftAsync => "__attribute__((__swiftasynccall__)) ",
            }
        } else {
            match self {
                CallingConv::Cdecl => "__cdecl",
                CallingConv::Fastcall => "__fastcall",
                CallingConv::Pascal => "__pascal",
                CallingConv::Stdcall => "__stdcall",
                CallingConv::Thiscall => "__thiscall",
                CallingConv::Eabi => "__eabi",
                CallingConv::Vectorcall => "__vectorcall",
                CallingConv::Clrcall => "__clrcall",
                // rdex (phase C): dbghelp's names for Swift's conventions.
                CallingConv::Swift if flags.dbghelp() => "__swift_1",
                CallingConv::SwiftAsync if flags.dbghelp() => "__swift_3",
                CallingConv::Swift => "__attribute__((__swiftcall__)) ",
                CallingConv::SwiftAsync => "__attribute__((__swiftasynccall__)) ",
            }
        };
        write!(ob, "{cc}")?;
        Ok(())
    }
}

/// A builtin type. rdex (task DEMANGLE-SIG): public through [`crate::ast`].
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum PrimitiveKind {
    /// `void` (`X`).
    Void,
    /// `bool` (`_N`).
    Bool,
    /// `char` (`D`).
    Char,
    /// `signed char` (`C`).
    Schar,
    /// `unsigned char` (`E`).
    Uchar,
    /// `char8_t` (`_Q`).
    Char8,
    /// `char16_t` (`_S`).
    Char16,
    /// `char32_t` (`_U`).
    Char32,
    /// `short` (`F`).
    Short,
    /// `unsigned short` (`G`).
    Ushort,
    /// `int` (`H`).
    Int,
    /// `unsigned int` (`I`).
    Uint,
    /// `long` (`J`).
    Long,
    /// `unsigned long` (`K`).
    Ulong,
    /// `__int64` (`_J`).
    Int64,
    /// `unsigned __int64` (`_K`).
    Uint64,
    /// `wchar_t` (`_W`).
    Wchar,
    /// `float` (`M`).
    Float,
    /// `double` (`N`).
    Double,
    /// `long double` (`O`).
    Ldouble,
    /// `std::nullptr_t` (`$$T`).
    Nullptr,
    /// `auto` (`_P`).
    Auto,
    /// `decltype(auto)` (`_T`).
    DecltypeAuto,
}

#[derive(Clone, Copy)]
pub(crate) enum CharKind {
    Char,
    Char16,
    Char32,
    Wchar,
}

/// An operator or a special member function, by its code. rdex (task
/// DEMANGLE-SIG): public through [`crate::ast`].
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum IntrinsicFunctionKind {
    /// `?2 # operator new`
    New,
    /// `?3 # operator delete`
    Delete,
    /// `?4 # operator=`
    Assign,
    /// `?5 # operator>>`
    RightShift,
    /// `?6 # operator<<`
    LeftShift,
    /// `?7 # operator!`
    LogicalNot,
    /// `?8 # operator==`
    Equals,
    /// `?9 # operator!=`
    NotEquals,
    /// `?A # operator[]`
    ArraySubscript,
    /// `?C # operator->`
    Pointer,
    /// `?D # operator*`
    Dereference,
    /// `?E # operator++`
    Increment,
    /// `?F # operator--`
    Decrement,
    /// `?G # operator-`
    Minus,
    /// `?H # operator+`
    Plus,
    /// `?I # operator&`
    BitwiseAnd,
    /// `?J # operator->*`
    MemberPointer,
    /// `?K # operator/`
    Divide,
    /// `?L # operator%`
    Modulus,
    /// `?M operator<`
    LessThan,
    /// `?N operator<=`
    LessThanEqual,
    /// `?O operator>`
    GreaterThan,
    /// `?P operator>=`
    GreaterThanEqual,
    /// `?Q operator,`
    Comma,
    /// `?R operator()`
    Parens,
    /// `?S operator~`
    BitwiseNot,
    /// `?T operator^`
    BitwiseXor,
    /// `?U operator|`
    BitwiseOr,
    /// `?V operator&&`
    LogicalAnd,
    /// `?W operator||`
    LogicalOr,
    /// `?X operator*=`
    TimesEqual,
    /// `?Y operator+=`
    PlusEqual,
    /// `?Z operator-=`
    MinusEqual,
    /// `?_0 operator/=`
    DivEqual,
    /// `?_1 operator%=`
    ModEqual,
    /// `?_2 operator>>=`
    RshEqual,
    /// `?_3 operator<<=`
    LshEqual,
    /// `?_4 operator&=`
    BitwiseAndEqual,
    /// `?_5 operator|=`
    BitwiseOrEqual,
    /// `?_6 operator^=`
    BitwiseXorEqual,
    /// `?_D # vbase destructor`
    VbaseDtor,
    /// `?_E # vector deleting destructor`
    VecDelDtor,
    /// `?_F # default constructor closure`
    DefaultCtorClosure,
    /// `?_G # scalar deleting destructor`
    ScalarDelDtor,
    /// `?_H # vector constructor iterator`
    VecCtorIter,
    /// `?_I # vector destructor iterator`
    VecDtorIter,
    /// `?_J # vector vbase constructor iterator`
    VecVbaseCtorIter,
    /// `?_K # virtual displacement map`
    VdispMap,
    /// `?_L # eh vector constructor iterator`
    EHVecCtorIter,
    /// `?_M # eh vector destructor iterator`
    EHVecDtorIter,
    /// `?_N # eh vector vbase constructor iterator`
    EHVecVbaseCtorIter,
    /// `?_O # copy constructor closure`
    CopyCtorClosure,
    /// `?_T # local vftable constructor closure`
    LocalVftableCtorClosure,
    /// `?_U operator new[]`
    ArrayNew,
    /// `?_V operator delete[]`
    ArrayDelete,
    /// `?__A managed vector ctor iterator`
    ManVectorCtorIter,
    /// `?__B managed vector dtor iterator`
    ManVectorDtorIter,
    /// `?__C EH vector copy ctor iterator`
    EHVectorCopyCtorIter,
    /// `?__D EH vector vbase copy ctor iterator`
    EHVectorVbaseCopyCtorIter,
    /// `?__G vector copy constructor iterator`
    VectorCopyCtorIter,
    /// `?__H vector vbase copy constructor iterator`
    VectorVbaseCopyCtorIter,
    /// `?__I managed vector copy constructor iterator (rdex: not vbase, dbghelp; the name is LLVM's)`
    ManVectorVbaseCopyCtorIter,
    /// `?__L operator co_await`
    CoAwait,
    /// `?__M operator<=>`
    Spaceship,
}

#[derive(Clone, Copy)]
pub(crate) enum SpecialIntrinsicKind {
    Vftable,
    Vbtable,
    Typeof,
    VcallThunk,
    LocalStaticGuard,
    StringLiteralSymbol,
    UdtReturning,
    DynamicInitializer,
    DynamicAtexitDestructor,
    RttiTypeDescriptor,
    RttiBaseClassDescriptor,
    RttiBaseClassArray,
    RttiClassHierarchyDescriptor,
    RttiCompleteObjLocator,
    LocalVftable,
    LocalStaticThreadGuard,
}

bitflags::bitflags! {
    // Function classes
    #[derive(Clone, Copy, Default)]
    pub(crate) struct FuncClass: u16  {
        const FC_None = 0;
        const FC_Public = 1 << 0;
        const FC_Protected = 1 << 1;
        const FC_Private = 1 << 2;
        const FC_Global = 1 << 3;
        const FC_Static = 1 << 4;
        const FC_Virtual = 1 << 5;
        const FC_Far = 1 << 6;
        const FC_ExternC = 1 << 7;
        const FC_NoParameterList = 1 << 8;
        const FC_VirtualThisAdjust = 1 << 9;
        const FC_VirtualThisAdjustEx = 1 << 10;
        const FC_StaticThisAdjust = 1 << 11;
    }
}

impl FuncClass {
    #[must_use]
    pub(crate) fn is_public(self) -> bool {
        self.contains(Self::FC_Public)
    }

    #[must_use]
    pub(crate) fn is_protected(self) -> bool {
        self.contains(Self::FC_Protected)
    }

    #[must_use]
    pub(crate) fn is_private(self) -> bool {
        self.contains(Self::FC_Private)
    }

    #[must_use]
    pub(crate) fn is_global(self) -> bool {
        self.contains(Self::FC_Global)
    }

    #[must_use]
    pub(crate) fn is_static(self) -> bool {
        self.contains(Self::FC_Static)
    }

    #[must_use]
    pub(crate) fn is_virtual(self) -> bool {
        self.contains(Self::FC_Virtual)
    }

    #[must_use]
    pub(crate) fn is_extern_c(self) -> bool {
        self.contains(Self::FC_ExternC)
    }

    #[must_use]
    pub(crate) fn no_parameter_list(self) -> bool {
        self.contains(Self::FC_NoParameterList)
    }

    #[must_use]
    pub(crate) fn has_virtual_this_adjust(self) -> bool {
        self.contains(Self::FC_VirtualThisAdjust)
    }

    #[must_use]
    pub(crate) fn has_virtual_this_adjust_ex(self) -> bool {
        self.contains(Self::FC_VirtualThisAdjustEx)
    }

    #[must_use]
    pub(crate) fn has_static_this_adjust(self) -> bool {
        self.contains(Self::FC_StaticThisAdjust)
    }
}

/// A class type's keyword. rdex (task DEMANGLE-SIG): public through
/// [`crate::ast`].
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum TagKind {
    /// `class` (`V`).
    Class,
    /// `struct` (`U`).
    Struct,
    /// `union` (`T`).
    Union,
    /// `enum` (`W4`).
    Enum,
}
