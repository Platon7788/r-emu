//! rdex: the corrections measured against dbghelp (task DEMANGLE-UNDNAME, A4).
//!
//! Each expected string is dbghelp's (`UnDecorateSymbolNameW`, 10.0.28000,
//! `UNDNAME_COMPLETE`) meaning, in this crate's spelling (`, ` between
//! arguments, `>>`, `*x`, `dtor`, no `__ptr64`). DEMANGLE-EVAL found each
//! class on real names; the counts are over its 1,221,711-name corpus.

use undname::Flags;

fn demangle(name: &str) -> String {
    undname::demangle(name, Flags::empty()).unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// 335 names. Function classes `G` and `H` are private adjustor thunks, which
/// only exist for virtual functions (clang's `MicrosoftMangle.cpp` emits `G`
/// for exactly that), as `O`/`P` (protected) and `W`/`X` (public) are.
#[test]
fn a_private_adjustor_thunk_is_virtual() {
    assert_eq!(
        demangle("??_EA@@G7EAAPEAXI@Z"),
        "[thunk]: private: virtual void * __cdecl A::`vector deleting dtor'`adjustor{8}'(unsigned int)"
    );
    assert_eq!(
        demangle("?f@A@@H7EAAHXZ"),
        "[thunk]: private: virtual int __cdecl A::f`adjustor{8}'(void)"
    );
    assert_eq!(
        demangle("?f@A@@O7EAAHXZ"),
        "[thunk]: protected: virtual int __cdecl A::f`adjustor{8}'(void)"
    );
}

/// 46 names: every class of a vftable's `{for ...}` path, not only the first.
/// (Also LLVM 3641e269b0fd, ported in A5.)
#[test]
fn a_vftable_keeps_its_whole_target_path() {
    assert_eq!(
        demangle("??_7A@@6BB@@C@@@"),
        "const A::`vftable'{for `B's `C'}"
    );
    assert_eq!(
        demangle("??_7CRemoteRenderTarget@@6BIRenderTarget@@CRenderTarget@@@"),
        "const CRemoteRenderTarget::`vftable'{for `IRenderTarget's `CRenderTarget'}"
    );
}

/// 3 names garbled and 36 refused: a bare template name from a PDB's type
/// stream, `?$Name@<arguments>` running to the end of the string, the list
/// not closed. dbghelp renders `Name<arguments>`.
#[test]
fn a_bare_template_name_renders_as_a_template() {
    assert_eq!(
        demangle("?$HasTypeIdentity@VClientCall@@"),
        "HasTypeIdentity<class ClientCall>"
    );
    assert_eq!(demangle("?$ReverseIterator@$01"), "ReverseIterator<2>");
    assert_eq!(
        demangle(
            "?$StronglyTypedEntryNode@$1?ComProxyStubRegistration@NodeSpec@RegistrationStore@@2U12@BUComProxyStubRegistrationEntryProperties@@W4ComProxyStubRegistrationEntryPropertyFlags@@"
        ),
        "StronglyTypedEntryNode<&public: static struct NodeSpec::ComProxyStubRegistration const RegistrationStore::NodeSpec::ComProxyStubRegistration, struct ComProxyStubRegistrationEntryProperties, enum ComProxyStubRegistrationEntryPropertyFlags>"
    );
}

/// An RTTI type descriptor of an array type carries the `$$B` array marker
/// that template arguments use: `??_R0$$BY0A@H@8`, which dbghelp renders
/// `int [0] `RTTI Type Descriptor'`, and its name string `.$$BY0A@H` (rdex's
/// RTTI reader finds these for thrown and caught types, wave 6 task 6).
/// LLVM's grammar accepts `$$B` only in a template argument list and refuses
/// both; no name in DEMANGLE-EVAL's corpus has one.
#[test]
fn an_array_type_descriptor_takes_the_array_marker() {
    // The name sits in the declarator, as it does for a variable of array
    // type (`int x[]`); dbghelp puts it after (DEMANGLE-EVAL's "`??_R0`
    // declarator" layout class).
    assert_eq!(demangle("??_R0$$BY0A@H@8"), "int `RTTI Type Descriptor'[]");
    assert_eq!(
        undname::demangle(".$$BY0A@H", Flags::NO_DECORATIVE_RTTI_TYPE_DESCRIPTOR),
        Ok("int[]".to_string())
    );
}
