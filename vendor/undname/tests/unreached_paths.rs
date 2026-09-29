//! rdex (task DEMANGLE-UNDNAME, phase B): the grammar paths no real name
//! reaches.
//!
//! An llvm-cov run of this crate over DEMANGLE-EVAL's 1,220,460 real names
//! (PDB publics and globals, RTTI strings, type-stream names; the LLVM and
//! upstream test inputs left out) listed the lines no real name runs; this
//! crate's other tests run most of them. These are the grammar paths neither
//! reached, each pinned by a crafted name whose rendering was checked against
//! dbghelp's `UnDecorateSymbolNameW` (10.0.28000.2526, 2026-09-28): the
//! expected string is dbghelp's meaning in LLVM's spelling
//! (`OutputStyle::Llvm`; `dbghelp_style.rs` pins the default style's exact
//! text for the same names), and where
//! the two differ in more than spelling the test says which is kept and why.
//! The run and its line list are in `D:\wund\cov` (`gaps.tsv`).

use undname::Flags;

fn demangle(name: &str) -> String {
    undname::demangle(name, Flags::LLVM_STYLE).unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// Function classes `$1`, `$3` and `$5`: the far vtordisp thunks. dbghelp
/// prints the vtordisp offset unsigned (`{4294967292,0}`), LLVM signed; that
/// is DEMANGLE-EVAL's "signed vtordisp" spelling rule.
#[test]
fn a_far_vtordisp_thunk_names_its_access() {
    let tail = "::f`vtordisp{-4, 0}'(void)";
    for (class, access) in [
        ('0', "private"),
        ('1', "private"),
        ('2', "protected"),
        ('3', "protected"),
        ('4', "public"),
        ('5', "public"),
    ] {
        let name = format!("?f@A@@${class}PPPPPPPM@A@AEXXZ");
        assert_eq!(
            demangle(&name),
            format!("[thunk]: {access}: virtual void __thiscall A{tail}"),
            "{name}"
        );
    }
}

/// Calling conventions `M`/`N` (`__clrcall`) and `O`/`P` (`__eabi`), in
/// both spellings: dbghelp with `UNDNAME_NO_LEADING_UNDERSCORES` prints
/// `clrcall` and `eabi`, as this crate does with `NO_LEADING_UNDERSCORES`.
#[test]
fn the_clrcall_and_eabi_conventions_render() {
    for (name, cc) in [
        ("?f@@YMXXZ", "clrcall"),
        ("?f@@YNXXZ", "clrcall"),
        ("?f@@YOXXZ", "eabi"),
        ("?f@@YPXXZ", "eabi"),
    ] {
        assert_eq!(demangle(name), format!("void __{cc} f(void)"), "{name}");
        assert_eq!(
            undname::demangle(name, Flags::NO_LEADING_UNDERSCORES | Flags::LLVM_STYLE),
            Ok(format!("void {cc} f(void)")),
            "{name}"
        );
    }
}

/// Swift's conventions (`S`, `W`; LLVM's `ms-mangle.test` has the default
/// rendering) keep their attribute spelling under `NO_LEADING_UNDERSCORES`.
/// dbghelp names them its own way (`void __swift_1 f(void)`,
/// `void __swift_3 f(void)`): the same convention in another spelling, and
/// the flag's effect here is LLVM's rule.
#[test]
fn the_swift_conventions_keep_their_spelling_under_the_flag() {
    for (name, cc) in [
        ("?f@@YSXXZ", "__attribute__((__swiftcall__))"),
        ("?f@@YWXXZ", "__attribute__((__swiftasynccall__))"),
    ] {
        assert_eq!(
            undname::demangle(name, Flags::NO_LEADING_UNDERSCORES | Flags::LLVM_STYLE),
            Ok(format!("void {cc} f(void)")),
            "{name}"
        );
    }
}

/// `__restrict` and `__unaligned` on `this` under `NO_LEADING_UNDERSCORES`:
/// dbghelp with `UNDNAME_NO_LEADING_UNDERSCORES` prints `restrict` and
/// `unaligned` (and `ptr64`, which this crate never prints).
#[test]
fn this_qualifiers_lose_their_underscores_under_the_flag() {
    assert_eq!(
        undname::demangle(
            "?f@S@@QEIAAXXZ",
            Flags::NO_LEADING_UNDERSCORES | Flags::LLVM_STYLE
        ),
        Ok("public: void cdecl S::f(void) restrict".to_string())
    );
    assert_eq!(
        undname::demangle(
            "?f@S@@QEFAAXXZ",
            Flags::NO_LEADING_UNDERSCORES | Flags::LLVM_STYLE
        ),
        Ok("public: void cdecl S::f(void) unaligned".to_string())
    );
}

/// The `?__A`..`?__I` intrinsics no real name uses. dbghelp spells `ctor` as
/// `constructor` and `dtor` as `destructor` (a spelling rule). `?__I` is
/// dbghelp's `managed vector copy constructor iterator`: LLVM's table says
/// `vbase`, which names a different function (`?__H` is the vbase one); the
/// fork follows dbghelp.
#[test]
fn the_managed_and_vbase_iterators_are_named_as_dbghelp_names_them() {
    for (code, what) in [
        ('A', "`managed vector ctor iterator'"),
        ('B', "`managed vector dtor iterator'"),
        ('D', "`EH vector vbase copy ctor iterator'"),
        ('H', "`vector vbase copy constructor iterator'"),
        ('I', "`managed vector copy constructor iterator'"),
    ] {
        let name = format!("??__{code}S@@QAEXXZ");
        assert_eq!(
            demangle(&name),
            format!("public: void __thiscall S::{what}(void)"),
            "{name}"
        );
    }
}

/// A local static guard that is not visible (`4IA`). dbghelp also prints the
/// guard's type, `unsigned int`, before it; LLVM never prints a guard's type
/// (`ms-mangle.test` pins the visible form, `5`), and `OutputStyle::Llvm`
/// keeps LLVM's form; the default `OutputStyle::Dbghelp` prints the type, as
/// dbghelp does (`dbghelp_style.rs`). A visible guard with an index
/// agrees with dbghelp up to its closing quote.
#[test]
fn a_hidden_local_static_guard_renders_without_its_type() {
    assert_eq!(
        demangle("??_B?1??f@@YAXXZ@4IA"),
        "`void __cdecl f(void)'::`2'::`local static guard'"
    );
    assert_eq!(
        demangle("??_B?1??f@@YAXXZ@51"),
        "`void __cdecl f(void)'::`2'::`local static guard'{2}"
    );
}

/// String literals whose contents take the paths no real literal does: a
/// control byte (`\x01`), an empty string, a two-byte string of zeros, and a
/// wide literal. dbghelp prints `` `string' `` for all of them (the spelling
/// rule for string literals).
#[test]
fn string_literal_contents_on_the_edge_paths() {
    assert_eq!(demangle("??_C@_01CNACBAHC@?$AB?$AA@"), "\"\\x01\"");
    assert_eq!(demangle("??_C@_00CNPNBAHC@?$AA@"), "\"\"");
    assert_eq!(demangle("??_C@_02CNPNBAHC@?$AA?$AA@"), "\"\\0\\0\"...");
    assert_eq!(
        demangle("??_C@_1BA@KFOBIOMM@?$AAT?$AAE?$AAS?$AAT?$AA?$AA@"),
        "L\"TEST\\0\""
    );
}
