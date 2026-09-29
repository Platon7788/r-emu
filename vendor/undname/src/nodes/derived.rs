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

use crate::fixed::FixedList;
use crate::{
    OutputFlags, Writer, alloc,
    cache::{NodeArray, NodeCache, NodeHandle, QualifiedName, VariableSymbol},
    nodes::{
        CallingConv, CharKind, Downcast as _, FuncClass, FunctionRefQualifier, IIdentifierNode,
        INode, ISignatureNode, ISymbolNode, ITypeNode, IntrinsicFunctionKind, PointerAffinity,
        PrimitiveKind, Qualifiers, Result, SignatureNode, StorageClass, TagKind, TypeNode,
        WriteableNode, WriteableTypeNode,
    },
};
use bumpalo::Bump;
use std::ops::{Deref, DerefMut};

#[derive(Clone, Copy)]
pub(crate) struct PrimitiveTypeNode {
    pub(crate) quals: Qualifiers,
    pub(crate) prim_kind: PrimitiveKind,
}

impl PrimitiveTypeNode {
    #[must_use]
    pub(crate) fn new(prim_kind: PrimitiveKind) -> Self {
        Self {
            quals: Qualifiers::Q_None,
            prim_kind,
        }
    }
}

impl WriteableNode for PrimitiveTypeNode {
    fn output(&self, cache: &NodeCache, ob: &mut dyn Writer, flags: OutputFlags) -> Result<()> {
        self.output_pair(cache, ob, flags)
    }
}

impl WriteableTypeNode for PrimitiveTypeNode {
    fn output_pre(&self, _: &NodeCache, ob: &mut dyn Writer, flags: OutputFlags) -> Result<()> {
        let kind = match self.prim_kind {
            PrimitiveKind::Void => "void",
            PrimitiveKind::Bool => "bool",
            PrimitiveKind::Char => "char",
            PrimitiveKind::Schar => "signed char",
            PrimitiveKind::Uchar => "unsigned char",
            PrimitiveKind::Char8 => "char8_t",
            PrimitiveKind::Char16 => "char16_t",
            PrimitiveKind::Char32 => "char32_t",
            PrimitiveKind::Short => "short",
            PrimitiveKind::Ushort => "unsigned short",
            PrimitiveKind::Int => "int",
            PrimitiveKind::Uint => "unsigned int",
            PrimitiveKind::Long => "long",
            PrimitiveKind::Ulong => "unsigned long",
            PrimitiveKind::Int64 => "__int64",
            PrimitiveKind::Uint64 => "unsigned __int64",
            PrimitiveKind::Wchar => "wchar_t",
            PrimitiveKind::Float => "float",
            PrimitiveKind::Double => "double",
            PrimitiveKind::Ldouble => "long double",
            PrimitiveKind::Nullptr => "std::nullptr_t",
            PrimitiveKind::Auto => "auto",
            PrimitiveKind::DecltypeAuto => "decltype(auto)",
        };
        write!(ob, "{kind}")?;
        self.quals.output(ob, flags, true, false)
    }

    fn output_post(&self, _: &NodeCache, _: &mut dyn Writer, _: OutputFlags) -> Result<()> {
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(crate) struct FunctionSignatureNode {
    pub(crate) quals: Qualifiers,

    // Valid if this FunctionTypeNode is the Pointee of a PointerType or
    // MemberPointerType.
    #[allow(unused)]
    pub(crate) affinity: Option<PointerAffinity>,

    // The function's calling convention.
    pub(crate) call_convention: Option<CallingConv>,

    // Function flags (gloabl, public, etc)
    pub(crate) function_class: FuncClass,

    pub(crate) ref_qualifier: Option<FunctionRefQualifier>,

    // The return type of the function.
    pub(crate) return_type: Option<NodeHandle<ITypeNode>>,

    // True if this is a C-style ... varargs function.
    pub(crate) is_variadic: bool,

    // Function parameters
    pub(crate) params: Option<NodeHandle<NodeArray>>,

    // True if the function type is noexcept.
    pub(crate) is_noexcept: bool,
}

impl FunctionSignatureNode {
    fn do_output_pre(
        &self,
        cache: &NodeCache,
        ob: &mut dyn Writer,
        flags: OutputFlags,
        is_function_ptr: bool,
    ) -> Result<()> {
        if !flags.no_access_specifier() && !flags.name_only() {
            if self.function_class.is_public() {
                write!(ob, "public: ")?;
            }
            if self.function_class.is_protected() {
                write!(ob, "protected: ")?;
            }
            if self.function_class.is_private() {
                write!(ob, "private: ")?;
            }
        }

        if !flags.no_member_type() && !flags.name_only() {
            if !self.function_class.is_global() && self.function_class.is_static() {
                write!(ob, "static ")?;
            }
            if self.function_class.is_virtual() {
                write!(ob, "virtual ")?;
            }
            // rdex (phase C): dbghelp prints `extern "C"` for `$$J0`, but not
            // for function class `9` (a local static's function).
            if self.function_class.is_extern_c()
                && !(flags.dbghelp() && self.function_class.no_parameter_list())
            {
                write!(ob, "extern \"C\" ")?;
            }
        }

        if !flags.no_return_type()
            && (is_function_ptr || !flags.name_only())
            && let Some(return_type) = self.return_type.map(|x| x.resolve(cache))
        {
            return_type.output_pre(cache, ob, flags)?;
            if flags.dbghelp() {
                // rdex (phase C): a function returning a function pointer is
                // `long (__cdecl*__cdecl f(void))(int)` in dbghelp.
                if !(matches!(ob.last_char(), Some('*' | '&'))
                    && points_to_a_function(return_type, cache))
                {
                    super::output_blank_unless_blank(ob)?;
                }
            } else {
                write!(ob, " ")?;
            }
        }

        if !is_function_ptr
            && !flags.no_calling_convention()
            && !flags.no_ms_keywords()
            && !flags.name_only()
            && let Some(call_convention) = self.call_convention
        {
            call_convention.output(ob, flags)?;
        }

        Ok(())
    }

    fn do_output_post(
        &self,
        cache: &NodeCache,
        ob: &mut dyn Writer,
        flags: OutputFlags,
        is_function_ptr: bool,
    ) -> Result<()> {
        if (is_function_ptr || !flags.name_only()) && !self.function_class.no_parameter_list() {
            write!(ob, "(")?;
            if let Some(params) = self.params.map(|x| x.resolve(cache)) {
                params.output(cache, ob, flags)?;
            } else if !flags.no_void_parameter() {
                write!(ob, "void")?;
            }

            if self.is_variadic {
                if ob.last_char().is_some_and(|x| x != '(') {
                    write!(ob, "{}", dh(flags, ", ", ","))?;
                }
                write!(ob, "...")?;
            }
            write!(ob, ")")?;
        }

        if flags.dbghelp() {
            if !flags.no_this_type() && !flags.name_only() {
                self.output_this_quals_dbghelp(ob, flags)?;
            }
            if self.is_noexcept {
                write!(ob, " noexcept")?;
            }
        } else if !flags.no_this_type() && !flags.name_only() {
            if self.quals.is_const() {
                write!(ob, " const")?;
            }
            if self.quals.is_volatile() {
                write!(ob, " volatile")?;
            }
            if !flags.no_ms_keywords() {
                if self.quals.is_restrict() {
                    if flags.no_leading_underscores() {
                        write!(ob, " restrict")?;
                    } else {
                        write!(ob, " __restrict")?;
                    }
                }
                if self.quals.is_unaligned() {
                    if flags.no_leading_underscores() {
                        write!(ob, " unaligned")?;
                    } else {
                        write!(ob, " __unaligned")?;
                    }
                }
            }
        }

        if !flags.dbghelp() && self.is_noexcept {
            write!(ob, " noexcept")?;
        }

        if !flags.dbghelp() && !flags.no_this_type() && !flags.name_only() {
            match self.ref_qualifier {
                Some(FunctionRefQualifier::Reference) => write!(ob, " &")?,
                Some(FunctionRefQualifier::RValueReference) => write!(ob, " &&")?,
                _ => (),
            }
        }

        if !flags.no_return_type()
            && !flags.name_only()
            && let Some(return_type) = self.return_type.map(|x| x.resolve(cache))
        {
            return_type.output_post(cache, ob, flags)?;
        }

        Ok(())
    }
}

impl FunctionSignatureNode {
    /// rdex (phase C): the `this` qualifiers as dbghelp writes them, with its
    /// ` __ptr64` left out. dbghelp writes them against the `)`: the cv words,
    /// `__unaligned`, then a slot holding ` __ptr64` on a 64-bit `this` and
    /// a bare blank on a 32-bit one after cv or `__unaligned`, then
    /// `__restrict`, then `& `/`&& `: `(void)const ` (32-bit),
    /// `(void)const` (64-bit), `(void)const __restrict`, `(void)& `.
    fn output_this_quals_dbghelp(&self, ob: &mut dyn Writer, flags: OutputFlags) -> Result<()> {
        let quals = self.quals;
        let cv = match (quals.is_const(), quals.is_volatile()) {
            (true, true) => "const volatile",
            (true, false) => "const",
            (false, true) => "volatile",
            (false, false) => "",
        };
        write!(ob, "{cv}")?;
        let keywords = !flags.no_ms_keywords();
        let underscores = if flags.no_leading_underscores() {
            ""
        } else {
            "__"
        };
        let unaligned = keywords && quals.is_unaligned();
        if unaligned {
            let blank = if cv.is_empty() { "" } else { " " };
            write!(ob, "{blank}{underscores}unaligned")?;
        }
        let pointer64 = quals.contains(Qualifiers::Q_Pointer64);
        if (!cv.is_empty() || unaligned) && !pointer64 {
            write!(ob, " ")?;
        }
        if keywords && quals.is_restrict() {
            let blank = if ob.last_char() == Some(' ') { "" } else { " " };
            write!(ob, "{blank}{underscores}restrict")?;
        }
        match self.ref_qualifier {
            Some(FunctionRefQualifier::Reference) => write!(ob, "& ")?,
            Some(FunctionRefQualifier::RValueReference) => write!(ob, "&& ")?,
            _ => (),
        }
        Ok(())
    }
}

impl Default for FunctionSignatureNode {
    fn default() -> Self {
        Self {
            quals: Qualifiers::Q_None,
            affinity: None,
            call_convention: None,
            function_class: FuncClass::FC_Global,
            ref_qualifier: None,
            return_type: None,
            is_variadic: false,
            params: None,
            is_noexcept: false,
        }
    }
}

impl WriteableNode for FunctionSignatureNode {
    fn output(&self, cache: &NodeCache, ob: &mut dyn Writer, flags: OutputFlags) -> Result<()> {
        self.output_pair(cache, ob, flags)
    }
}

impl WriteableTypeNode for FunctionSignatureNode {
    fn output_pre(&self, cache: &NodeCache, ob: &mut dyn Writer, flags: OutputFlags) -> Result<()> {
        self.do_output_pre(cache, ob, flags, false)
    }

    fn output_post(
        &self,
        cache: &NodeCache,
        ob: &mut dyn Writer,
        flags: OutputFlags,
    ) -> Result<()> {
        self.do_output_post(cache, ob, flags, false)
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct ThisAdjustor {
    pub(crate) static_offset: u32,
    pub(crate) vbptr_offset: i32,
    pub(crate) vboffset_offset: i32,
    pub(crate) vtor_disp_offset: i32,
}

#[derive(Clone, Copy, Default)]
pub(crate) struct ThunkSignatureNode {
    pub(crate) function_node: FunctionSignatureNode,
    pub(crate) this_adjust: ThisAdjustor,
}

impl ThunkSignatureNode {
    fn do_output_pre(
        &self,
        cache: &NodeCache,
        ob: &mut dyn Writer,
        flags: OutputFlags,
        is_function_ptr: bool,
    ) -> Result<()> {
        if !flags.name_only() {
            write!(ob, "{}", dh(flags, "[thunk]: ", "[thunk]:"))?;
        }
        self.function_node
            .do_output_pre(cache, ob, flags, is_function_ptr)
    }

    fn do_output_post(
        &self,
        cache: &NodeCache,
        ob: &mut dyn Writer,
        flags: OutputFlags,
        is_function_ptr: bool,
    ) -> Result<()> {
        let ThisAdjustor {
            static_offset,
            vbptr_offset,
            vboffset_offset,
            vtor_disp_offset,
        } = self.this_adjust;

        if flags.dbghelp() {
            // rdex (phase C): dbghelp prints the offsets unsigned, 32 bits,
            // with no blank after the commas, and a blank before `(`.
            #[allow(clippy::cast_sign_loss)]
            let (vbptr, vboffset, vtor_disp) = (
                vbptr_offset as u32,
                vboffset_offset as u32,
                vtor_disp_offset as u32,
            );
            if self.function_class.has_static_this_adjust() {
                write!(ob, "`adjustor{{{static_offset}}}' ")?;
            } else if self.function_class.has_virtual_this_adjust() {
                if self.function_class.has_virtual_this_adjust_ex() {
                    write!(
                        ob,
                        "`vtordispex{{{vbptr},{vboffset},{vtor_disp},{static_offset}}}' "
                    )?;
                } else {
                    write!(ob, "`vtordisp{{{vtor_disp},{static_offset}}}' ")?;
                }
            }
        } else if self.function_class.has_static_this_adjust() {
            write!(ob, "`adjustor{{{static_offset}}}'")?;
        } else if self.function_class.has_virtual_this_adjust() {
            if self.function_class.has_virtual_this_adjust_ex() {
                write!(
                    ob,
                    "`vtordispex{{{vbptr_offset}, {vboffset_offset}, {vtor_disp_offset}, {static_offset}}}'"
                )?;
            } else {
                write!(ob, "`vtordisp{{{vtor_disp_offset}, {static_offset}}}'")?;
            }
        }

        self.function_node
            .do_output_post(cache, ob, flags, is_function_ptr)
    }
}

impl Deref for ThunkSignatureNode {
    type Target = FunctionSignatureNode;

    fn deref(&self) -> &Self::Target {
        &self.function_node
    }
}

impl DerefMut for ThunkSignatureNode {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.function_node
    }
}

impl WriteableNode for ThunkSignatureNode {
    fn output(&self, cache: &NodeCache, ob: &mut dyn Writer, flags: OutputFlags) -> Result<()> {
        self.output_pair(cache, ob, flags)
    }
}

impl WriteableTypeNode for ThunkSignatureNode {
    fn output_pre(&self, cache: &NodeCache, ob: &mut dyn Writer, flags: OutputFlags) -> Result<()> {
        self.do_output_pre(cache, ob, flags, false)
    }

    fn output_post(
        &self,
        cache: &NodeCache,
        ob: &mut dyn Writer,
        flags: OutputFlags,
    ) -> Result<()> {
        self.do_output_post(cache, ob, flags, false)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct PointerTypeNode {
    pub(crate) quals: Qualifiers,

    // Is this a pointer, reference, or rvalue-reference?
    pub(crate) affinity: Option<PointerAffinity>,

    // If this is a member pointer, this is the class that the member is in.
    pub(crate) class_parent: Option<NodeHandle<QualifiedName>>,

    // LLVM a3283a92aea1 (ported by rdex): `__ptrauth(key, address, extra)`.
    pub(crate) ptrauth: Option<[u64; 3]>,

    // Represents a type X in "a pointer to X", "a reference to X", or
    // "rvalue-reference to X"
    pub(crate) pointee: NodeHandle<ITypeNode>,
}

impl WriteableNode for PointerTypeNode {
    fn output(&self, cache: &NodeCache, ob: &mut dyn Writer, flags: OutputFlags) -> Result<()> {
        self.output_pair(cache, ob, flags)
    }
}

impl WriteableTypeNode for PointerTypeNode {
    fn output_pre(&self, cache: &NodeCache, ob: &mut dyn Writer, flags: OutputFlags) -> Result<()> {
        let pointee = self.pointee.resolve(cache);
        if let TypeNode::Signature(sig) = pointee {
            // If this is a pointer to a function, don't output the calling convention.
            // It needs to go inside the parentheses.
            match sig {
                SignatureNode::FunctionSignature(func) => {
                    func.do_output_pre(cache, ob, flags, true)?;
                }
                SignatureNode::ThunkSignature(thunk) => {
                    thunk.do_output_pre(cache, ob, flags, true)?;
                }
            }
        } else {
            pointee.output_pre(cache, ob, flags)?;
        }

        if flags.dbghelp() {
            // rdex (phase C): dbghelp puts a blank before every pointer
            // operator (`int * *`, `int * &`), but not inside the parentheses
            // of a function or array pointer (`(__cdecl*)`, `(*)[2]`), and not
            // between the operators stacked on a function pointer
            // (`(__cdecl**)`, `(__cdecl*&)`).
            if !(matches!(ob.last_char(), Some('*' | '&')) && points_to_a_function(pointee, cache))
            {
                super::output_blank_unless_blank(ob)?;
            }
        } else {
            super::output_space_if_necessary(ob, flags)?;
        }

        if !flags.no_ms_keywords() && self.quals.is_unaligned() {
            if flags.no_leading_underscores() {
                write!(ob, "unaligned ")?;
            } else {
                write!(ob, "__unaligned ")?;
            }
        }

        match pointee {
            TypeNode::ArrayType(_) => write!(ob, "(")?,
            TypeNode::Signature(sig) => {
                write!(ob, "(")?;
                if !flags.no_calling_convention()
                    && !flags.no_ms_keywords()
                    && let Some(call_convention) = sig.as_node().call_convention
                {
                    call_convention.output(ob, flags)?;
                    if !flags.dbghelp() {
                        write!(ob, " ")?;
                    }
                }
            }
            _ => (),
        }

        if let Some(class_parent) = self.class_parent.map(|x| x.resolve(cache)) {
            if flags.dbghelp() && matches!(pointee, TypeNode::Signature(_)) {
                // rdex (phase C): `(__thiscall S::*)`, the blank dbghelp keeps
                // between the convention and the class.
                super::output_blank_unless_blank(ob)?;
            }
            class_parent.output(cache, ob, flags)?;
            write!(ob, "::")?;
        }

        let affinity = self
            .affinity
            .expect("pointer should have an affinity by this point");
        match affinity {
            PointerAffinity::Pointer => write!(ob, "*")?,
            PointerAffinity::Reference => write!(ob, "&")?,
            PointerAffinity::RValueReference => write!(ob, "&&")?,
        }

        if flags.dbghelp() && matches!(pointee, TypeNode::Signature(_)) {
            // rdex (phase C): a function pointer's own qualifiers go against
            // the `*` (`(__cdecl*const)`), unlike every other pointer's.
            self.quals
                .output(ob, flags.with_style(crate::OutputStyle::Llvm), false, false)?;
        } else {
            self.quals.output(ob, flags, false, false)?;
        }
        if let Some([key, address, extra]) = self.ptrauth {
            write!(ob, "__ptrauth({key}, {address}, {extra})")?;
        }
        Ok(())
    }

    fn output_post(
        &self,
        cache: &NodeCache,
        ob: &mut dyn Writer,
        flags: OutputFlags,
    ) -> Result<()> {
        let pointee = self.pointee.resolve(cache);
        if matches!(pointee, TypeNode::ArrayType(_) | TypeNode::Signature(_)) {
            write!(ob, ")")?;
        }
        if let TypeNode::Signature(sig) = pointee {
            match sig {
                SignatureNode::FunctionSignature(func) => {
                    func.do_output_post(cache, ob, flags, true)
                }
                SignatureNode::ThunkSignature(thunk) => {
                    thunk.do_output_post(cache, ob, flags, true)
                }
            }
        } else {
            pointee.output_post(cache, ob, flags)
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct TagTypeNode {
    pub(crate) quals: Qualifiers,
    pub(crate) qualified_name: NodeHandle<QualifiedName>,
    pub(crate) tag: TagKind,
}

impl WriteableNode for TagTypeNode {
    fn output(&self, cache: &NodeCache, ob: &mut dyn Writer, flags: OutputFlags) -> Result<()> {
        self.output_pair(cache, ob, flags)
    }
}

impl WriteableTypeNode for TagTypeNode {
    fn output_pre(&self, cache: &NodeCache, ob: &mut dyn Writer, flags: OutputFlags) -> Result<()> {
        if !flags.no_tag_specifier() && !flags.name_only() {
            let tag = match self.tag {
                TagKind::Class => "class",
                TagKind::Struct => "struct",
                TagKind::Union => "union",
                TagKind::Enum => "enum",
            };
            write!(ob, "{tag} ")?;
        }

        self.qualified_name
            .resolve(cache)
            .output(cache, ob, flags)?;

        self.quals.output(ob, flags, true, false)
    }

    fn output_post(&self, _: &NodeCache, _: &mut dyn Writer, _: OutputFlags) -> Result<()> {
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(crate) struct ArrayTypeNode {
    pub(crate) quals: Qualifiers,

    // A list of array dimensions.  e.g. [3,4,5] in `int Foo[3][4][5]`
    pub(crate) dimensions: NodeHandle<NodeArray>,

    // The type of array element.
    pub(crate) element_type: NodeHandle<ITypeNode>,
}

impl ArrayTypeNode {
    fn output_one_dimension(
        cache: &NodeCache,
        ob: &mut dyn Writer,
        flags: OutputFlags,
        node: NodeHandle<INode>,
    ) -> Result<()> {
        let node = node.resolve(cache);
        let iln: &IntegerLiteralNode = node.downcast().expect(
            "the dimensions of an ArrayTypeNode should always be instances of IntegerLiteralNode",
        );

        if iln.value != 0 || flags.dbghelp() {
            iln.output(cache, ob, flags)
        } else {
            Ok(())
        }
    }

    fn output_dimensions_impl(
        &self,
        cache: &NodeCache,
        ob: &mut dyn Writer,
        flags: OutputFlags,
    ) -> Result<()> {
        let dimensions = self.dimensions.resolve(cache);
        if let Some((&first, rest)) = dimensions.nodes.split_first() {
            Self::output_one_dimension(cache, ob, flags, first)?;
            for &handle in rest {
                write!(ob, "][")?;
                Self::output_one_dimension(cache, ob, flags, handle)?;
            }
        }

        Ok(())
    }
}

impl WriteableNode for ArrayTypeNode {
    fn output(&self, cache: &NodeCache, ob: &mut dyn Writer, flags: OutputFlags) -> Result<()> {
        self.output_pair(cache, ob, flags)
    }
}

impl WriteableTypeNode for ArrayTypeNode {
    fn output_pre(&self, cache: &NodeCache, ob: &mut dyn Writer, flags: OutputFlags) -> Result<()> {
        self.element_type
            .resolve(cache)
            .output_pre(cache, ob, flags)?;
        self.quals.output(ob, flags, true, false)
    }

    fn output_post(
        &self,
        cache: &NodeCache,
        ob: &mut dyn Writer,
        flags: OutputFlags,
    ) -> Result<()> {
        if flags.dbghelp() && !matches!(ob.last_char(), Some(')' | ' ') | None) {
            // rdex (phase C): `unsigned char [0]`, but `int (*)[2]`.
            write!(ob, " ")?;
        }
        write!(ob, "[")?;
        self.output_dimensions_impl(cache, ob, flags)?;
        write!(ob, "]")?;
        self.element_type
            .resolve(cache)
            .output_post(cache, ob, flags)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct CustomTypeNode {
    pub(crate) quals: Qualifiers,
    pub(crate) identifier: NodeHandle<IIdentifierNode>,
}

impl WriteableNode for CustomTypeNode {
    fn output(&self, cache: &NodeCache, ob: &mut dyn Writer, flags: OutputFlags) -> Result<()> {
        self.output_pair(cache, ob, flags)
    }
}

impl WriteableTypeNode for CustomTypeNode {
    fn output_pre(&self, cache: &NodeCache, ob: &mut dyn Writer, flags: OutputFlags) -> Result<()> {
        self.identifier.resolve(cache).output(cache, ob, flags)
    }

    fn output_post(&self, _: &NodeCache, _: &mut dyn Writer, _: OutputFlags) -> Result<()> {
        Ok(())
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct TemplateParameters(pub(crate) Option<NodeHandle<NodeArray>>);

impl TemplateParameters {
    fn output(self, cache: &NodeCache, ob: &mut dyn Writer, flags: OutputFlags) -> Result<()> {
        if let Some(this) = self.map(|x| x.resolve(cache)) {
            write!(ob, "<")?;
            this.output(cache, ob, flags)?;
            // rdex (phase C): dbghelp keeps `> >` apart, as C++03 had to.
            if flags.dbghelp() && ob.last_char() == Some('>') {
                write!(ob, " ")?;
            }
            write!(ob, ">")?;
        }
        Ok(())
    }
}

impl Deref for TemplateParameters {
    type Target = Option<NodeHandle<NodeArray>>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for TemplateParameters {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct VcallThunkIdentifierNode {
    pub(crate) template_params: TemplateParameters,
    pub(crate) offset_in_vtable: u64,
}

impl WriteableNode for VcallThunkIdentifierNode {
    fn output(&self, _: &NodeCache, ob: &mut dyn Writer, flags: OutputFlags) -> Result<()> {
        if flags.name_only() {
            write!(ob, "`vcall'{{{}}}", self.offset_in_vtable)?;
        } else if flags.dbghelp() {
            // rdex (phase C): dbghelp's `' }'` tail, as it prints it.
            write!(ob, "`vcall'{{{},{{flat}}}}' }}'", self.offset_in_vtable)?;
        } else {
            write!(ob, "`vcall'{{{}, {{flat}}}}", self.offset_in_vtable)?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(crate) enum DynamicStructorIdentifier {
    Variable(NodeHandle<VariableSymbol>),
    Name(NodeHandle<QualifiedName>),
}

impl From<NodeHandle<VariableSymbol>> for DynamicStructorIdentifier {
    fn from(value: NodeHandle<VariableSymbol>) -> Self {
        Self::Variable(value)
    }
}

impl From<NodeHandle<QualifiedName>> for DynamicStructorIdentifier {
    fn from(value: NodeHandle<QualifiedName>) -> Self {
        Self::Name(value)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct DynamicStructorIdentifierNode {
    pub(crate) template_params: TemplateParameters,
    pub(crate) identifier: DynamicStructorIdentifier,
    pub(crate) is_destructor: bool,
}

impl DynamicStructorIdentifierNode {
    /// rdex (phase C): dbghelp quotes a variable with `'`, not `` ` ``, and
    /// keeps a local static's scope outside the quotes:
    /// `` `f'::`2'::`dynamic atexit destructor for 'x'' ``.
    fn output_dbghelp(
        &self,
        cache: &NodeCache,
        ob: &mut dyn Writer,
        flags: OutputFlags,
    ) -> Result<()> {
        let what = if self.is_destructor {
            "`dynamic atexit destructor for '"
        } else {
            "`dynamic initializer for '"
        };
        match self.identifier {
            DynamicStructorIdentifier::Variable(variable) => {
                write!(ob, "{what}")?;
                variable.resolve(cache).output(cache, ob, flags)?;
            }
            DynamicStructorIdentifier::Name(name) => {
                let components = name.resolve(cache).components.resolve(cache);
                if let Some((&last, scope)) = components.nodes.split_last() {
                    for &piece in scope {
                        piece.resolve(cache).output(cache, ob, flags)?;
                        write!(ob, "::")?;
                    }
                    write!(ob, "{what}")?;
                    last.resolve(cache).output(cache, ob, flags)?;
                } else {
                    write!(ob, "{what}")?;
                }
            }
        }
        write!(ob, "''")?;
        Ok(())
    }
}

impl WriteableNode for DynamicStructorIdentifierNode {
    fn output(&self, cache: &NodeCache, ob: &mut dyn Writer, flags: OutputFlags) -> Result<()> {
        if flags.dbghelp() {
            return self.output_dbghelp(cache, ob, flags);
        }
        if self.is_destructor {
            write!(ob, "`dynamic atexit destructor for ")?;
        } else {
            write!(ob, "`dynamic initializer for ")?;
        }

        match self.identifier {
            DynamicStructorIdentifier::Variable(variable) => {
                write!(ob, "`")?;
                variable.resolve(cache).output(cache, ob, flags)?;
                write!(ob, "''")?;
            }
            DynamicStructorIdentifier::Name(name) => {
                write!(ob, "'")?;
                name.resolve(cache).output(cache, ob, flags)?;
                write!(ob, "''")?;
            }
        }

        Ok(())
    }
}

#[derive(Clone, Default)]
pub(crate) struct NamedIdentifierNode<'alloc> {
    pub(crate) template_params: TemplateParameters,
    pub(crate) name: &'alloc str,
    // rdex (task DEMANGLE-SIG): where `name` came from, for `crate::ast`;
    // `None` is the mangled name itself, which most are. One word, so a
    // named identifier grows by eight bytes, not by the origin's own size
    // (the arena is budgeted per byte of the name). The output code never
    // reads it.
    pub(crate) origin: Option<&'alloc NameOrigin<'alloc>>,
}

/// rdex (task DEMANGLE-SIG): where a [`NamedIdentifierNode`]'s text came
/// from, when it is not the mangled name itself. `crate::ast` shows it;
/// nothing that renders reads it.
#[derive(Clone, Copy)]
pub(crate) enum NameOrigin<'alloc> {
    /// A fixed name the parser supplies for a special symbol.
    Intrinsic,
    /// `` `anonymous namespace' ``.
    AnonymousNamespace { key: &'alloc str },
    /// `` `<scope>'::`<index>' ``, rendered from `scope`.
    LocalScope {
        scope: NodeHandle<ISymbolNode>,
        index: u64,
    },
    /// The remembered rendering of a template name, `from`.
    Rendered { from: NodeHandle<IIdentifierNode> },
}

impl WriteableNode for NamedIdentifierNode<'_> {
    fn output(&self, cache: &NodeCache, ob: &mut dyn Writer, flags: OutputFlags) -> Result<()> {
        write!(ob, "{}", self.name)?;
        self.template_params.output(cache, ob, flags)
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct IntrinsicFunctionIdentifierNode {
    pub(crate) template_params: TemplateParameters,
    pub(crate) operator: Option<IntrinsicFunctionKind>,
}

impl IntrinsicFunctionIdentifierNode {
    #[must_use]
    pub(crate) fn new(operator: Option<IntrinsicFunctionKind>) -> Self {
        Self {
            operator,
            ..Default::default()
        }
    }
}

impl WriteableNode for IntrinsicFunctionIdentifierNode {
    fn output(&self, cache: &NodeCache, ob: &mut dyn Writer, flags: OutputFlags) -> Result<()> {
        if let Some(operator) = self.operator {
            let op = match operator {
                IntrinsicFunctionKind::New => "operator new",
                IntrinsicFunctionKind::Delete => "operator delete",
                IntrinsicFunctionKind::Assign => "operator=",
                IntrinsicFunctionKind::RightShift => "operator>>",
                IntrinsicFunctionKind::LeftShift => "operator<<",
                IntrinsicFunctionKind::LogicalNot => "operator!",
                IntrinsicFunctionKind::Equals => "operator==",
                IntrinsicFunctionKind::NotEquals => "operator!=",
                IntrinsicFunctionKind::ArraySubscript => "operator[]",
                IntrinsicFunctionKind::Pointer => "operator->",
                IntrinsicFunctionKind::Increment => "operator++",
                IntrinsicFunctionKind::Decrement => "operator--",
                IntrinsicFunctionKind::Minus => "operator-",
                IntrinsicFunctionKind::Plus => "operator+",
                IntrinsicFunctionKind::Dereference => "operator*",
                IntrinsicFunctionKind::BitwiseAnd => "operator&",
                IntrinsicFunctionKind::MemberPointer => "operator->*",
                IntrinsicFunctionKind::Divide => "operator/",
                IntrinsicFunctionKind::Modulus => "operator%",
                IntrinsicFunctionKind::LessThan => "operator<",
                IntrinsicFunctionKind::LessThanEqual => "operator<=",
                IntrinsicFunctionKind::GreaterThan => "operator>",
                IntrinsicFunctionKind::GreaterThanEqual => "operator>=",
                IntrinsicFunctionKind::Comma => "operator,",
                IntrinsicFunctionKind::Parens => "operator()",
                IntrinsicFunctionKind::BitwiseNot => "operator~",
                IntrinsicFunctionKind::BitwiseXor => "operator^",
                IntrinsicFunctionKind::BitwiseOr => "operator|",
                IntrinsicFunctionKind::LogicalAnd => "operator&&",
                IntrinsicFunctionKind::LogicalOr => "operator||",
                IntrinsicFunctionKind::TimesEqual => "operator*=",
                IntrinsicFunctionKind::PlusEqual => "operator+=",
                IntrinsicFunctionKind::MinusEqual => "operator-=",
                IntrinsicFunctionKind::DivEqual => "operator/=",
                IntrinsicFunctionKind::ModEqual => "operator%=",
                IntrinsicFunctionKind::RshEqual => "operator>>=",
                IntrinsicFunctionKind::LshEqual => "operator<<=",
                IntrinsicFunctionKind::BitwiseAndEqual => "operator&=",
                IntrinsicFunctionKind::BitwiseOrEqual => "operator|=",
                IntrinsicFunctionKind::BitwiseXorEqual => "operator^=",
                IntrinsicFunctionKind::VbaseDtor => dh(flags, "`vbase dtor'", "`vbase destructor'"),
                IntrinsicFunctionKind::VecDelDtor => dh(
                    flags,
                    "`vector deleting dtor'",
                    "`vector deleting destructor'",
                ),
                IntrinsicFunctionKind::DefaultCtorClosure => "`default constructor closure'",
                IntrinsicFunctionKind::ScalarDelDtor => dh(
                    flags,
                    "`scalar deleting dtor'",
                    "`scalar deleting destructor'",
                ),
                IntrinsicFunctionKind::VecCtorIter => dh(
                    flags,
                    "`vector ctor iterator'",
                    "`vector constructor iterator'",
                ),
                IntrinsicFunctionKind::VecDtorIter => dh(
                    flags,
                    "`vector dtor iterator'",
                    "`vector destructor iterator'",
                ),
                IntrinsicFunctionKind::VecVbaseCtorIter => dh(
                    flags,
                    "`vector vbase ctor iterator'",
                    "`vector vbase constructor iterator'",
                ),
                IntrinsicFunctionKind::VdispMap => "`virtual displacement map'",
                IntrinsicFunctionKind::EHVecCtorIter => dh(
                    flags,
                    "`eh vector ctor iterator'",
                    "`eh vector constructor iterator'",
                ),
                IntrinsicFunctionKind::EHVecDtorIter => dh(
                    flags,
                    "`eh vector dtor iterator'",
                    "`eh vector destructor iterator'",
                ),
                IntrinsicFunctionKind::EHVecVbaseCtorIter => dh(
                    flags,
                    "`eh vector vbase ctor iterator'",
                    "`eh vector vbase constructor iterator'",
                ),
                IntrinsicFunctionKind::CopyCtorClosure => {
                    dh(flags, "`copy ctor closure'", "`copy constructor closure'")
                }
                IntrinsicFunctionKind::LocalVftableCtorClosure => dh(
                    flags,
                    "`local vftable ctor closure'",
                    "`local vftable constructor closure'",
                ),
                IntrinsicFunctionKind::ArrayNew => "operator new[]",
                IntrinsicFunctionKind::ArrayDelete => "operator delete[]",
                IntrinsicFunctionKind::ManVectorCtorIter => dh(
                    flags,
                    "`managed vector ctor iterator'",
                    "`managed vector constructor iterator'",
                ),
                IntrinsicFunctionKind::ManVectorDtorIter => dh(
                    flags,
                    "`managed vector dtor iterator'",
                    "`managed vector destructor iterator'",
                ),
                IntrinsicFunctionKind::EHVectorCopyCtorIter => dh(
                    flags,
                    "`EH vector copy ctor iterator'",
                    "`eh vector copy constructor iterator'",
                ),
                IntrinsicFunctionKind::EHVectorVbaseCopyCtorIter => dh(
                    flags,
                    "`EH vector vbase copy ctor iterator'",
                    "`eh vector vbase copy constructor iterator'",
                ),
                IntrinsicFunctionKind::VectorCopyCtorIter => dh(
                    flags,
                    "`vector copy ctor iterator'",
                    "`vector copy constructor iterator'",
                ),
                IntrinsicFunctionKind::VectorVbaseCopyCtorIter => {
                    "`vector vbase copy constructor iterator'"
                }
                // rdex (phase B): `?__I` is the managed vector copy constructor
                // iterator (dbghelp; `?__H` is the vbase one). LLVM's table and
                // the variant's name say `vbase`; the variant keeps its name.
                IntrinsicFunctionKind::ManVectorVbaseCopyCtorIter => {
                    "`managed vector copy constructor iterator'"
                }
                IntrinsicFunctionKind::CoAwait => "operator co_await",
                IntrinsicFunctionKind::Spaceship => "operator<=>",
            };
            write!(ob, "{op}")?;
        }
        self.template_params.output(cache, ob, flags)
    }
}

#[derive(Clone, Default)]
pub(crate) struct LiteralOperatorIdentifierNode<'alloc> {
    pub(crate) template_params: TemplateParameters,
    pub(crate) name: &'alloc str,
}

impl WriteableNode for LiteralOperatorIdentifierNode<'_> {
    fn output(&self, cache: &NodeCache, ob: &mut dyn Writer, flags: OutputFlags) -> Result<()> {
        write!(ob, "operator \"\"{}{}", dh(flags, "", " "), self.name)?;
        self.template_params.output(cache, ob, flags)
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct LocalStaticGuardIdentifierNode {
    pub(crate) template_params: TemplateParameters,
    pub(crate) is_thread: bool,
    pub(crate) scope_index: u32,
}

impl WriteableNode for LocalStaticGuardIdentifierNode {
    fn output(&self, _: &NodeCache, ob: &mut dyn Writer, flags: OutputFlags) -> Result<()> {
        if self.is_thread {
            write!(ob, "`local static thread guard'")?;
        } else {
            write!(ob, "`local static guard'")?;
        }

        if self.scope_index > 0 {
            // rdex (phase C): dbghelp closes the index with a quote.
            write!(ob, "{{{}}}{}", self.scope_index, dh(flags, "", "'"))?;
        }

        Ok(())
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct ConversionOperatorIdentifierNode {
    pub(crate) template_params: TemplateParameters,
    pub(crate) target_type: Option<NodeHandle<ITypeNode>>,
}

impl WriteableNode for ConversionOperatorIdentifierNode {
    fn output(&self, cache: &NodeCache, ob: &mut dyn Writer, flags: OutputFlags) -> Result<()> {
        write!(ob, "operator")?;
        self.template_params.output(cache, ob, flags)?;
        write!(ob, " ")?;

        if let Some(target_type) = self.target_type.map(|x| x.resolve(cache)) {
            target_type.output(cache, ob, flags)?;
        }

        Ok(())
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct StructorIdentifierNode {
    pub(crate) template_params: TemplateParameters,
    pub(crate) class: Option<NodeHandle<IIdentifierNode>>,
    pub(crate) is_destructor: bool,
}

impl WriteableNode for StructorIdentifierNode {
    fn output(&self, cache: &NodeCache, ob: &mut dyn Writer, flags: OutputFlags) -> Result<()> {
        if self.is_destructor {
            write!(ob, "~")?;
        }
        if let Some(class) = self.class {
            class.resolve(cache).output(cache, ob, flags)?;
        }
        self.template_params.output(cache, ob, flags)
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct RttiBaseClassDescriptorNode {
    pub(crate) template_params: TemplateParameters,
    pub(crate) nv_offset: u32,
    pub(crate) vbptr_offset: i32,
    pub(crate) vbtable_offset: u32,
    pub(crate) flags: u32,
}

impl WriteableNode for RttiBaseClassDescriptorNode {
    fn output(&self, _: &NodeCache, ob: &mut dyn Writer, flags: OutputFlags) -> Result<()> {
        let sep = dh(flags, ", ", ",");
        write!(
            ob,
            "`RTTI Base Class Descriptor at ({}{sep}{}{sep}{}{sep}{})'",
            self.nv_offset, self.vbptr_offset, self.vbtable_offset, self.flags
        )?;
        Ok(())
    }
}

#[derive(Clone, Default)]
pub(crate) struct NodeArrayNode<'alloc> {
    pub(crate) nodes: &'alloc [NodeHandle<INode>],
}

impl NodeArrayNode<'_> {
    pub(crate) fn do_output(
        &self,
        cache: &NodeCache,
        ob: &mut dyn Writer,
        flags: OutputFlags,
        separator: &str,
    ) -> Result<()> {
        if let Some((&first, rest)) = self.nodes.split_first() {
            first.resolve(cache).output(cache, ob, flags)?;
            for &node in rest {
                write!(ob, "{separator}")?;
                node.resolve(cache).output(cache, ob, flags)?;
            }
        }
        Ok(())
    }
}

impl WriteableNode for NodeArrayNode<'_> {
    fn output(&self, cache: &NodeCache, ob: &mut dyn Writer, flags: OutputFlags) -> Result<()> {
        // rdex (phase C): dbghelp writes no blank after the comma.
        self.do_output(cache, ob, flags, dh(flags, ", ", ","))
    }
}

#[derive(Clone, Copy)]
pub(crate) struct QualifiedNameNode {
    pub(crate) components: NodeHandle<NodeArray>,
}

impl QualifiedNameNode {
    #[must_use]
    pub(crate) fn get_unqualified_identifier(
        self,
        cache: &NodeCache<'_>,
    ) -> Option<NodeHandle<IIdentifierNode>> {
        let components = self.components.resolve(cache);
        if let Some(&node) = components.nodes.last() {
            node.downcast(cache)
        } else {
            None
        }
    }

    pub(crate) fn synthesize_from_id<'alloc>(
        allocator: &'alloc Bump,
        cache: &mut NodeCache<'alloc>,
        identifier: NodeHandle<IIdentifierNode>,
    ) -> Result<Self> {
        let components = cache.intern(NodeArrayNode {
            nodes: alloc::allocate_slice(allocator, &[identifier.into()])?,
        })?;
        Ok(Self { components })
    }

    pub(crate) fn synthesize_from_name<'alloc, 'string: 'alloc>(
        allocator: &'alloc Bump,
        cache: &mut NodeCache<'alloc>,
        name: &'string str,
    ) -> Result<Self> {
        let id = cache.intern(NamedIdentifierNode {
            name,
            origin: Some(&NameOrigin::Intrinsic),
            ..Default::default()
        })?;
        Self::synthesize_from_id(allocator, cache, id.into())
    }
}

impl WriteableNode for QualifiedNameNode {
    fn output(&self, cache: &NodeCache, ob: &mut dyn Writer, flags: OutputFlags) -> Result<()> {
        self.components
            .resolve(cache)
            .do_output(cache, ob, flags, "::")
    }
}

#[derive(Clone, Default)]
pub(crate) struct TemplateParameterReferenceNode {
    pub(crate) symbol: Option<NodeHandle<ISymbolNode>>,
    pub(crate) thunk_offsets: FixedList<i64, 3>,
    pub(crate) affinity: Option<PointerAffinity>,
    #[allow(unused)]
    pub(crate) is_member_pointer: bool,
}

impl WriteableNode for TemplateParameterReferenceNode {
    fn output(&self, cache: &NodeCache, ob: &mut dyn Writer, flags: OutputFlags) -> Result<()> {
        if !self.thunk_offsets.is_empty() {
            write!(ob, "{{")?;
        } else if self.affinity.is_some_and(|x| x == PointerAffinity::Pointer) {
            write!(ob, "&")?;
        }

        if let Some(symbol) = self.symbol.map(|x| x.resolve(cache)) {
            symbol.output(cache, ob, flags)?;
            if !self.thunk_offsets.is_empty() {
                write!(ob, "{}", dh(flags, ", ", ","))?;
            }
        }

        if !self.thunk_offsets.is_empty() {
            for (i, offset) in self.thunk_offsets.iter().enumerate() {
                let separator = if i == 0 { "" } else { dh(flags, ", ", ",") };
                write!(ob, "{separator}{offset}")?;
            }
            write!(ob, "}}")?;
        }

        Ok(())
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct IntegerLiteralNode {
    pub(crate) value: u64,
    pub(crate) is_negative: bool,
}

impl WriteableNode for IntegerLiteralNode {
    fn output(&self, _: &NodeCache, ob: &mut dyn Writer, _: OutputFlags) -> Result<()> {
        let sign = if self.is_negative { "-" } else { "" };
        write!(ob, "{sign}{}", self.value)?;
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Md5SymbolNode {
    pub(crate) name: NodeHandle<QualifiedName>,
}

impl WriteableNode for Md5SymbolNode {
    fn output(&self, cache: &NodeCache, ob: &mut dyn Writer, flags: OutputFlags) -> Result<()> {
        self.name.resolve(cache).output(cache, ob, flags)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct SpecialTableSymbolNode {
    pub(crate) name: NodeHandle<QualifiedName>,
    pub(crate) target_names: Option<NodeHandle<NodeArray>>,
    pub(crate) quals: Qualifiers,
}

impl WriteableNode for SpecialTableSymbolNode {
    fn output(&self, cache: &NodeCache, ob: &mut dyn Writer, flags: OutputFlags) -> Result<()> {
        if !flags.name_only() {
            self.quals.output(ob, flags, false, true)?;
        }
        self.name.resolve(cache).output(cache, ob, flags)?;
        if let Some(target_names) = self.target_names.map(|x| x.resolve(cache)) {
            write!(ob, "{{for `")?;
            target_names.do_output(cache, ob, flags, "'s `")?;
            write!(ob, "'}}")?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(crate) struct LocalStaticGuardVariableNode {
    pub(crate) name: NodeHandle<QualifiedName>,
    pub(crate) is_visible: bool,
}

impl WriteableNode for LocalStaticGuardVariableNode {
    fn output(&self, cache: &NodeCache, ob: &mut dyn Writer, flags: OutputFlags) -> Result<()> {
        // rdex (phase C): dbghelp prints a hidden guard's type (`4IA`).
        if flags.dbghelp() && !self.is_visible && !flags.name_only() && !flags.no_variable_type() {
            write!(ob, "unsigned int ")?;
        }
        self.name.resolve(cache).output(cache, ob, flags)
    }
}

#[derive(Clone)]
pub(crate) struct EncodedStringLiteralNode<'alloc> {
    pub(crate) name: Option<NodeHandle<QualifiedName>>,
    pub(crate) decoded_string: &'alloc str,
    pub(crate) is_truncated: bool,
    pub(crate) char: CharKind,
}

impl WriteableNode for EncodedStringLiteralNode<'_> {
    fn output(&self, _: &NodeCache, ob: &mut dyn Writer, flags: OutputFlags) -> Result<()> {
        if flags.dbghelp() {
            // rdex (phase C): dbghelp does not decode a string literal.
            write!(ob, "`string'")?;
            return Ok(());
        }
        let prefix = match self.char {
            CharKind::Wchar => "L\"",
            CharKind::Char => "\"",
            CharKind::Char16 => "u\"",
            CharKind::Char32 => "U\"",
        };
        let truncation = if self.is_truncated { "..." } else { "" };
        write!(ob, "{prefix}{}\"{truncation}", self.decoded_string)?;
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(crate) enum VariableSymbolName {
    Qualified(NodeHandle<QualifiedName>),
    TypeDescriptor,
}

impl From<NodeHandle<QualifiedName>> for VariableSymbolName {
    fn from(value: NodeHandle<QualifiedName>) -> Self {
        Self::Qualified(value)
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct VariableSymbolNode {
    pub(crate) name: Option<VariableSymbolName>,
    pub(crate) sc: Option<StorageClass>,
    pub(crate) r#type: Option<NodeHandle<ITypeNode>>,
    // rdex (LLVM c0ddc3c5ce0e, `TypeSymbolNode`): the name is a description of
    // the type (`` `RTTI Type Descriptor' ``), which
    // `NO_DECORATIVE_RTTI_TYPE_DESCRIPTOR` leaves out.
    pub(crate) is_type_description: bool,
}

impl VariableSymbolNode {
    pub(crate) fn synthesize<'alloc, 'string: 'alloc>(
        allocator: &'alloc Bump,
        cache: &mut NodeCache<'alloc>,
        r#type: NodeHandle<ITypeNode>,
        variable_name: &'string str,
    ) -> Result<Self> {
        let name = {
            let x = QualifiedNameNode::synthesize_from_name(allocator, cache, variable_name)?;
            cache.intern(x)?
        };

        Ok(Self {
            name: Some(name.into()),
            sc: None,
            r#type: Some(r#type),
            is_type_description: true,
        })
    }
}

impl WriteableNode for VariableSymbolNode {
    fn output(&self, cache: &NodeCache, ob: &mut dyn Writer, flags: OutputFlags) -> Result<()> {
        let (access_spec, is_static) = match self.sc {
            Some(StorageClass::PrivateStatic) => (Some("private"), true),
            Some(StorageClass::PublicStatic) => (Some("public"), true),
            Some(StorageClass::ProtectedStatic) => (Some("protected"), true),
            _ => (None, false),
        };

        if !flags.no_access_specifier()
            && !flags.name_only()
            && let Some(access_spec) = access_spec
        {
            write!(ob, "{access_spec}: ")?;
        }
        if !flags.no_member_type() && !flags.name_only() && is_static {
            write!(ob, "static ")?;
        }

        let name = self
            .name
            .expect("VariableSymbolNode should have a name by this point");
        match name {
            VariableSymbolName::Qualified(name) => {
                let r#type = (!flags.no_variable_type() && !flags.name_only())
                    .then(|| self.r#type.map(|x| x.resolve(cache)))
                    .flatten();
                let described =
                    self.is_type_description && flags.no_decorative_rtti_type_descriptor();
                if flags.dbghelp() && self.is_type_description && !described {
                    // rdex (phase C): dbghelp writes the descriptor after the
                    // whole type (`int [0] `RTTI Type Descriptor'`,
                    // `void (__cdecl*)(void) `RTTI Type Descriptor'`).
                    if let Some(r#type) = r#type {
                        r#type.output(cache, ob, flags)?;
                        super::output_blank_unless_blank(ob)?;
                    }
                    return name.resolve(cache).output(cache, ob, flags);
                }
                if let Some(r#type) = r#type {
                    r#type.output_pre(cache, ob, flags)?;
                    if !described {
                        super::output_space_if_necessary(ob, flags)?;
                    }
                }
                if !described {
                    name.resolve(cache).output(cache, ob, flags)?;
                }
                if let Some(r#type) = r#type {
                    r#type.output_post(cache, ob, flags)?;
                }
            }
            VariableSymbolName::TypeDescriptor => {
                if let Some(r#type) = self.r#type {
                    r#type.resolve(cache).output(cache, ob, flags)?;
                }
                if !flags.name_only() && !flags.no_decorative_rtti_type_descriptor() {
                    super::output_space_if_necessary(ob, flags)?;
                    write!(ob, "`RTTI Type Descriptor Name'")?;
                }
            }
        }

        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(crate) struct FunctionSymbolNode {
    pub(crate) name: Option<NodeHandle<QualifiedName>>,
    pub(crate) signature: NodeHandle<ISignatureNode>,
}

impl FunctionSymbolNode {
    fn is_conversion_operator(&self, cache: &NodeCache) -> bool {
        self.name
            .and_then(|name| name.resolve(cache).get_unqualified_identifier(cache))
            .is_some_and(|id| {
                matches!(
                    id.resolve(cache),
                    crate::nodes::IdentifierNode::ConversionOperatorIdentifier(_)
                )
            })
    }
}

impl WriteableNode for FunctionSymbolNode {
    fn output(&self, cache: &NodeCache, ob: &mut dyn Writer, flags: OutputFlags) -> Result<()> {
        // rdex (phase C): dbghelp writes no return type before a conversion
        // operator (`public: __cdecl S::operator bool(void)`): the name says it.
        let pre_flags = if flags.dbghelp() && self.is_conversion_operator(cache) {
            flags | OutputFlags::NO_RETURN_TYPE
        } else {
            flags
        };
        self.signature
            .resolve(cache)
            .output_pre(cache, ob, pre_flags)?;
        super::output_space_if_necessary(ob, flags)?;
        if let Some(name) = self.name {
            name.resolve(cache).output(cache, ob, flags)?;
        }
        self.signature
            .resolve(cache)
            .output_post(cache, ob, pre_flags)
    }
}

/// rdex (phase C): `llvm` in [`OutputStyle::Llvm`](crate::OutputStyle::Llvm),
/// `dbghelp` in the default style.
pub(super) fn dh(flags: OutputFlags, llvm: &'static str, dbghelp: &'static str) -> &'static str {
    if flags.dbghelp() { dbghelp } else { llvm }
}

/// rdex (phase C): whether `pointee`, through any pointers and array
/// elements, is a function.
fn points_to_a_function<'s, 'a: 's>(
    pointee: super::intermediate::TypeNodeConst<'s, 'a>,
    cache: &'s NodeCache<'a>,
) -> bool {
    let mut node = pointee;
    for _ in 0..64 {
        match node {
            TypeNode::Signature(_) => return true,
            TypeNode::PointerType(p) => node = p.pointee.resolve(cache),
            TypeNode::ArrayType(a) => node = a.element_type.resolve(cache),
            _ => return false,
        }
    }
    false
}
