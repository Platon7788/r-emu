//! rdex: LLVM c0ddc3c5ce0e's flags (A5), with the expectations of the unit
//! test that commit added, `llvm/unittests/Demangle/MicrosoftDemangleTest.cpp`
//! at llvmorg-23.1.2 (`MSDF_NoVoidParameter`,
//! `MSDF_NoDecorativeRTTITypeDescriptor`, and `MSDF_NoTagSpecifier`, which
//! this crate already had as `NO_TAG_SPECIFIER`).

use undname::Flags;

fn demangle(name: &str, flags: Flags) -> String {
    undname::demangle(name, flags | Flags::LLVM_STYLE).unwrap_or_else(|e| panic!("{name}: {e}"))
}

#[test]
fn no_void_parameter() {
    assert_eq!(
        demangle("?foo@@YAXXZ", Flags::NO_VOID_PARAMETER),
        "void __cdecl foo()"
    );
    assert_eq!(
        demangle(
            "?foo@@YAXXZ",
            Flags::NO_CALLING_CONVENTION | Flags::NO_RETURN_TYPE | Flags::NO_VOID_PARAMETER
        ),
        "foo()"
    );
    assert_eq!(
        demangle("?method@Struct@@QEAAXXZ", Flags::NO_VOID_PARAMETER),
        "public: void __cdecl Struct::method()"
    );
    assert_eq!(
        demangle("?constMethod@Struct@@QEBAXXZ", Flags::NO_VOID_PARAMETER),
        "public: void __cdecl Struct::constMethod() const"
    );
    assert_eq!(
        demangle("??0Animal@@QEAA@XZ", Flags::NO_VOID_PARAMETER),
        "public: __cdecl Animal::Animal()"
    );
    assert_eq!(
        demangle("?funcPtr@@3P6AHXZA", Flags::NO_VOID_PARAMETER),
        "int (__cdecl *funcPtr)()"
    );
    // Parameters are unaffected.
    assert_eq!(
        demangle("?foo@@YAXHH@Z", Flags::NO_VOID_PARAMETER),
        "void __cdecl foo(int, int)"
    );
}

#[test]
fn no_decorative_rtti_type_descriptor() {
    assert_eq!(
        demangle(".?AUStruct@@", Flags::empty()),
        "struct Struct `RTTI Type Descriptor Name'"
    );
    assert_eq!(
        demangle(".?AUStruct@@", Flags::NO_TAG_SPECIFIER),
        "Struct `RTTI Type Descriptor Name'"
    );
    assert_eq!(
        demangle(".?AUStruct@@", Flags::NO_DECORATIVE_RTTI_TYPE_DESCRIPTOR),
        "struct Struct"
    );
    assert_eq!(
        demangle(
            ".?AUStruct@@",
            Flags::NO_TAG_SPECIFIER | Flags::NO_DECORATIVE_RTTI_TYPE_DESCRIPTOR
        ),
        "Struct"
    );
    // The `??_R0` symbol of the same type is a type descriptor too.
    assert_eq!(
        demangle(
            "??_R0?AUStruct@@@8",
            Flags::NO_DECORATIVE_RTTI_TYPE_DESCRIPTOR
        ),
        "struct Struct"
    );
    // Variables are unaffected.
    assert_eq!(
        demangle("?globalVar@@3HA", Flags::NO_DECORATIVE_RTTI_TYPE_DESCRIPTOR),
        "int globalVar"
    );
}
