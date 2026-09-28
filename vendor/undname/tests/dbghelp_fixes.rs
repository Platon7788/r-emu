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
