//! rdex (task DEMANGLE-UNDNAME, phase C): the default style,
//! `OutputStyle::Dbghelp`, rule by rule.
//!
//! Each expected string is dbghelp's text exactly: `UnDecorateSymbolNameW`
//! (10.0.28000.2526, `UNDNAME_COMPLETE`, 2026-09-29) with its ` __ptr64`
//! tokens left out, which this crate never writes. A rule that changes
//! breaks the test that names it. `OutputStyle::Llvm` is pinned by
//! `llvm.rs`, `src/tests.rs` and `upstream_equivalence.rs`.

use undname::Flags;

fn check(pairs: &[(&str, &str)]) {
    for &(name, dbghelp) in pairs {
        let flags = if name.starts_with('.') {
            Flags::NO_DECORATIVE_RTTI_TYPE_DESCRIPTOR
        } else {
            Flags::empty()
        };
        assert_eq!(
            undname::demangle(name, flags).as_deref(),
            Ok(dbghelp),
            "{name}"
        );
    }
}

/// dbghelp writes `,` between arguments and template arguments, and before `...`.
#[test]
fn a_comma_has_no_blank_after_it() {
    check(&[
        (r#"?f@@YAXHH@Z"#, r#"void __cdecl f(int,int)"#),
        (r#"?f@@YAXHZZ"#, r#"void __cdecl f(int,...)"#),
    ]);
}

/// dbghelp writes `> >`, as C++03 had to.
#[test]
fn nested_template_closers_are_kept_apart() {
    check(&[(
        r#"??$f@V?$A@V?$B@H@@@@@@YAXXZ"#,
        r#"void __cdecl f<class A<class B<int> > >(void)"#,
    )]);
}

/// A blank before every `*` or `&`, and after it before a name: `int * *`, `int * &`, `int * x`.
#[test]
fn a_pointer_operator_has_a_blank_before_it() {
    check(&[
        (r#"?f@@YAXPAPAH@Z"#, r#"void __cdecl f(int * *)"#),
        (r#"?f@@YAXAAPAH@Z"#, r#"void __cdecl f(int * &)"#),
        (r#"?x@@3PAHA"#, r#"int * x"#),
    ]);
}

/// A value's `const` is `const ` (`<int const >`, `int const *`); a pointer's own is ` const` (`int * const`), with `__restrict` first.
#[test]
fn a_value_qualifier_is_followed_by_a_blank() {
    check(&[
        (
            r#"??$f@$$CBH@@YAXXZ"#,
            r#"void __cdecl f<int const >(void)"#,
        ),
        (r#"?f@@YAXPBH@Z"#, r#"void __cdecl f(int const *)"#),
        (r#"?f@@YAXQAH@Z"#, r#"void __cdecl f(int * const)"#),
        (
            r#"?foo_qiad@@YAXQEIAD@Z"#,
            r#"void __cdecl foo_qiad(char * __restrict const)"#,
        ),
    ]);
}

/// Inside a function pointer's parentheses: `(__cdecl*)`, `(__cdecl*const)`, `(__cdecl**)`, `(__cdecl*&)`, `(__thiscall S::*)`, and `(__cdecl*__cdecl f(void))` for a function returning one.
#[test]
fn a_function_pointer_keeps_its_operators_together() {
    check(&[
        (
            r#"?f@@YAXP6AXH@Z@Z"#,
            r#"void __cdecl f(void (__cdecl*)(int))"#,
        ),
        (
            r#"?f@@YAXQ6AXH@Z@Z"#,
            r#"void __cdecl f(void (__cdecl*const)(int))"#,
        ),
        (
            r#"?f@@YAXPAP6AXXZ@Z"#,
            r#"void __cdecl f(void (__cdecl**)(void))"#,
        ),
        (
            r#"?f@@YAXAAP6AXXZ@Z"#,
            r#"void __cdecl f(void (__cdecl*&)(void))"#,
        ),
        (
            r#"?f@@YAXP8S@@AEXXZ@Z"#,
            r#"void __cdecl f(void (__thiscall S::*)(void))"#,
        ),
        (
            r#"?f@@YAP6AXH@ZXZ"#,
            r#"void (__cdecl*__cdecl f(void))(int)"#,
        ),
    ]);
}

/// The `this` qualifiers follow `)` with no blank, and keep the blank dbghelp writes where its `__ptr64` would go on a 32-bit `this` (`(void)const `); a reference qualifier is `& `.
#[test]
fn this_qualifiers_go_against_the_parenthesis() {
    check(&[
        (
            r#"?f@S@@QBEXXZ"#,
            r#"public: void __thiscall S::f(void)const "#,
        ),
        (
            r#"?f@S@@QEBAXXZ"#,
            r#"public: void __cdecl S::f(void)const"#,
        ),
        (
            r#"?f@S@@QEIBAXXZ"#,
            r#"public: void __cdecl S::f(void)const __restrict"#,
        ),
        (
            r#"?f@S@@QIBEXXZ"#,
            r#"public: void __thiscall S::f(void)const __restrict"#,
        ),
        (
            r#"?f@S@@QEFAAXXZ"#,
            r#"public: void __cdecl S::f(void)__unaligned"#,
        ),
        (
            r#"?f@S@@QEGBAXXZ"#,
            r#"public: void __cdecl S::f(void)const& "#,
        ),
        (
            r#"?f@S@@QGBEXXZ"#,
            r#"public: void __thiscall S::f(void)const & "#,
        ),
    ]);
}

/// `destructor` and `constructor`, not `dtor` and `ctor`; `eh`, not `EH`.
#[test]
fn special_member_names_are_spelled_out() {
    check(&[
        (
            r#"??_GS@@UAEPAXI@Z"#,
            r#"public: virtual void * __thiscall S::`scalar deleting destructor'(unsigned int)"#,
        ),
        (
            r#"??_ES@@UAEPAXI@Z"#,
            r#"public: virtual void * __thiscall S::`vector deleting destructor'(unsigned int)"#,
        ),
        (
            r#"??_DS@@QAEXXZ"#,
            r#"public: void __thiscall S::`vbase destructor'(void)"#,
        ),
        (
            r#"??_FS@@QAEXXZ"#,
            r#"public: void __thiscall S::`default constructor closure'(void)"#,
        ),
        (
            r#"??_HS@@QAEXXZ"#,
            r#"public: void __thiscall S::`vector constructor iterator'(void)"#,
        ),
        (
            r#"??_OS@@QAEXXZ"#,
            r#"public: void __thiscall S::`copy constructor closure'(void)"#,
        ),
        (
            r#"??__CS@@QAEXXZ"#,
            r#"public: void __thiscall S::`eh vector copy constructor iterator'(void)"#,
        ),
    ]);
}

/// `[thunk]:` with no blank, a blank before the parameters, vtordisp offsets unsigned with no blank after the commas, and the vcall `' }'` tail.
#[test]
fn thunks_are_spelled_as_dbghelp_spells_them() {
    check(&[
        (
            r#"?f@A@@W7EAAHXZ"#,
            r#"[thunk]:public: virtual int __cdecl A::f`adjustor{8}' (void)"#,
        ),
        (
            r#"?f@A@@$4PPPPPPPM@A@AEXXZ"#,
            r#"[thunk]:public: virtual void __thiscall A::f`vtordisp{4294967292,0}' (void)"#,
        ),
        (
            r#"??_9A@@$BA@AA"#,
            r#"[thunk]: __cdecl A::`vcall'{0,{flat}}' }'"#,
        ),
    ]);
}

/// A base class descriptor's offsets have no blanks; a type descriptor follows the whole type; `$` ends a word.
#[test]
fn rtti_names() {
    check(&[
        (
            r#"??_R1A@?0A@EA@S@@8"#,
            r#"S::`RTTI Base Class Descriptor at (0,-1,0,64)'"#,
        ),
        (r#"??_R0$$BY0A@H@8"#, r#"int [0] `RTTI Type Descriptor'"#),
        (
            r#"??_R0P6AXXZ@8"#,
            r#"void (__cdecl*)(void) `RTTI Type Descriptor'"#,
        ),
        (
            r#"??_R0?AUHolder$@@@8"#,
            r#"struct Holder$ `RTTI Type Descriptor'"#,
        ),
    ]);
}

/// dbghelp prints `` `string' `` for every string literal.
#[test]
fn a_string_literal_is_not_decoded() {
    check(&[(r#"??_C@_05HLDDFPGE@hello?$AA@"#, r#"`string'"#)]);
}

/// `unsigned char [0]`: a blank before `[`, and a zero bound written.
#[test]
fn an_array_bound_of_zero_is_printed() {
    check(&[(
        r#".?AV?$unique_ptr@$$BY0A@E@std@@"#,
        r#"class std::unique_ptr<unsigned char [0]>"#,
    )]);
}

/// No `extern "C"` for function class `9`; no blank after a quote before a calling convention; a guard index closed with a quote; a hidden guard's type.
#[test]
fn local_names() {
    check(&[
        (
            r#"?$TSS0@?1??EncodeCommonRelativePath@@9@4HA"#,
            r#"int `EncodeCommonRelativePath'::`2'::$TSS0"#,
        ),
        (
            r#"?$TSS0@?4??f@@YA@XZ@4HA"#,
            r#"int `__cdecl f(void)'::`5'::$TSS0"#,
        ),
        (
            r#"??_B?1??f@@YAXXZ@51"#,
            r#"`void __cdecl f(void)'::`2'::`local static guard'{2}'"#,
        ),
        (
            r#"??_B?1??f@@YAXXZ@4IA"#,
            r#"unsigned int `void __cdecl f(void)'::`2'::`local static guard'"#,
        ),
    ]);
}

/// A variable in `'` quotes; a local static's scope outside them.
#[test]
fn dynamic_initializers_and_atexit_destructors() {
    check(&[
        (
            r#"??__E?x@S@@2HA@@YAXXZ"#,
            r#"void __cdecl `dynamic initializer for 'public: static int S::x''(void)"#,
        ),
        (
            r#"??__Fx@?1??f@@YAXXZ@YAXXZ"#,
            r#"void __cdecl `void __cdecl f(void)'::`2'::`dynamic atexit destructor for 'x''(void)"#,
        ),
    ]);
}

/// The target type is in the name.
#[test]
fn a_conversion_operator_has_no_return_type() {
    check(&[(
        r#"??BS@@QAEHXZ"#,
        r#"public: __thiscall S::operator int(void)"#,
    )]);
}

/// `operator "" _deg`, and Swift's conventions by dbghelp's names.
#[test]
fn operator_names() {
    check(&[
        (
            r#"??__K_deg@@YAHO@Z"#,
            r#"int __cdecl operator "" _deg(long double)"#,
        ),
        (r#"?f@@YSXXZ"#, r#"void __swift_1 f(void)"#),
    ]);
}

/// The corners the phase C mutation sweep found untested, each with
/// dbghelp's text: an rvalue-reference `this`, an array of function
/// pointers, a value's `__unaligned` alone, and Swift's async convention.
#[test]
fn corners_of_the_rules() {
    check(&[
        (
            r#"?f@S@@QEHBAXXZ"#,
            r#"public: void __cdecl S::f(void)const&& "#,
        ),
        (
            r#"?FunArr@@3PAY0BE@P6AHHH@ZA"#,
            r#"int (__cdecl*(* FunArr)[20])(int,int)"#,
        ),
        (r#"?f@@YAXPFAH@Z"#, r#"void __cdecl f(int __unaligned *)"#),
        (r#"?f@@YWXXZ"#, r#"void __swift_3 f(void)"#),
    ]);
}

/// Flags that change what dbghelp prints change it the same way here:
/// `UNDNAME_NO_LEADING_UNDERSCORES` (`swift_1`, `swift_3`) and
/// `UNDNAME_NO_FUNCTION_RETURNS` on a conversion operator (dbghelp 10.0.28000,
/// flags 0x1 and 0x4).
#[test]
fn flags_combine_with_the_style() {
    for (name, flags, dbghelp) in [
        (
            "?f@@YSXXZ",
            Flags::NO_LEADING_UNDERSCORES,
            "void swift_1 f(void)",
        ),
        (
            "?f@@YWXXZ",
            Flags::NO_LEADING_UNDERSCORES,
            "void swift_3 f(void)",
        ),
        (
            "??BS@@QAEHXZ",
            Flags::NO_RETURN_TYPE,
            "public: __thiscall S::operator int(void)",
        ),
    ] {
        assert_eq!(
            undname::demangle(name, flags).as_deref(),
            Ok(dbghelp),
            "{name}"
        );
    }
}

/// The style is a bit of the flags, set and read through its own methods.
#[test]
fn the_style_is_a_bit_of_the_flags() {
    use undname::OutputStyle;
    assert_eq!(Flags::empty().style(), OutputStyle::Dbghelp);
    assert_eq!(OutputStyle::default(), OutputStyle::Dbghelp);
    assert_eq!(Flags::LLVM_STYLE.style(), OutputStyle::Llvm);
    let llvm = Flags::NO_THISTYPE.with_style(OutputStyle::Llvm);
    assert_eq!(llvm, Flags::NO_THISTYPE | Flags::LLVM_STYLE);
    assert_eq!(llvm.with_style(OutputStyle::Llvm), llvm);
    assert_eq!(llvm.with_style(OutputStyle::Dbghelp), Flags::NO_THISTYPE);
    assert_eq!(
        Flags::NO_THISTYPE.with_style(OutputStyle::Dbghelp),
        Flags::NO_THISTYPE
    );
}

/// Review round 2, minor 1: a member pointer whose pointee is a function
/// pointer keeps the class against the `*` (`(__cdecl*B::*`), as dbghelp
/// writes it. dbghelp also drops the member pointer's own `volatile` (`R`),
/// which rdex keeps (the compiler-witnessed class, `compiler_witness.rs`),
/// so the text pinned is rdex's: dbghelp's spelling, the mangling's meaning.
#[test]
fn a_member_pointer_to_a_function_pointer_keeps_its_class_against_the_star() {
    check(&[(
        r#"?funmemptr3@@3REQB@@P6AHXZEQ1@"#,
        r#"int (__cdecl*B::* volatile funmemptr3)(void)"#,
    )]);
}
