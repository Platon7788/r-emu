//! The Itanium RTTI and vtable **symbol shapes** (wave 6 task 6): how the
//! linker names what the reader finds, built from the `_ZTS` string a
//! typeinfo carries, and the one rendering `cpp_demangle` gets wrong on
//! this host done structurally instead.
//!
//! | object | symbol |
//! |---|---|
//! | typeinfo | `_ZTI<type>` |
//! | typeinfo name | `_ZTS<type>` |
//! | vtable group | `_ZTV<type>` — at the group's **first word** (ABI §2.5.2) |
//! | construction vtable | `_ZTC<derived><offset>_<base>` (ABI §5.1.4) |
//! | VTT | `_ZTT<type>` |
//!
//! `<type>` is the mangled type encoding the `_ZTS` string holds
//! (`N2fx4BaseE`, `7Diamond`, `i`, `PN2fx4BaseE`). No grammar is parsed
//! here: [`crate::demangle::itanium`] (`cpp_demangle`) renders the names,
//! and the construction-vtable text is composed from two already-rendered
//! class names because `cpp_demangle` 0.5.1 printed its operands swapped
//! (`Diamond-in-Left` for `Left-in-Diamond`). 0.6.0, vendored since
//! 2026-11-16, prints them in the ABI's order, and
//! `tests/demangle_host_oracle.rs` no longer lists the two instances; the
//! structural composition is kept, since it never depended on the crate.

/// `_ZTI<type>`.
pub fn typeinfo(type_encoding: &str) -> String {
    format!("_ZTI{type_encoding}")
}

/// `_ZTS<type>`.
pub fn type_name(type_encoding: &str) -> String {
    format!("_ZTS{type_encoding}")
}

/// `_ZTV<type>`.
pub fn vtable(type_encoding: &str) -> String {
    format!("_ZTV{type_encoding}")
}

/// `_ZTC<derived><offset>_<base>`: the construction vtable of `base` at
/// `offset` inside `derived` — with the Itanium **substitution** the second
/// name makes of the first's prefixes (ABI §5.1.9): both `N2fx7DiamondE`
/// and `N2fx4LeftE` begin with the namespace `2fx`, so the linker writes
/// `_ZTCN2fx7DiamondE0_NS_4LeftE`, not `…0_N2fx4LeftE` (measured on this
/// host's clang 22 through the PDB; wave 6 task 6). The prefix of `k`
/// plain-identifier components is candidate `k - 1` (`S_`, `S0_`, `S1_`,
/// …). A name with a template unit or any non-identifier component is
/// written verbatim — that needs the mangling grammar, and this module
/// writes none; both spellings demangle to the same text.
pub fn construction_vtable(derived: &str, offset: i64, base: &str) -> String {
    let base = substituted_against(derived, base).unwrap_or_else(|| base.to_string());
    format!("_ZTC{derived}{offset}_{base}")
}

/// The `<len><ident>` components of a plain nested name `N…E`, or `None`
/// when the encoding is anything else.
fn nested_components(encoding: &str) -> Option<Vec<&str>> {
    let body = encoding.strip_prefix('N')?.strip_suffix('E')?;
    let mut out = Vec::new();
    let mut rest = body;
    while !rest.is_empty() {
        let digits = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits == 0 {
            return None;
        }
        let len: usize = rest[..digits].parse().ok()?;
        let ident = rest.get(digits..digits + len)?;
        if ident.is_empty()
            || !ident
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return None;
        }
        out.push(&rest[..digits + len]);
        rest = &rest[digits + len..];
    }
    (!out.is_empty()).then_some(out)
}

/// `base` with the prefix it shares with `derived` written as the
/// substitution `derived` introduced, or `None` when there is nothing to
/// substitute or a name is not a plain nested name.
fn substituted_against(derived: &str, base: &str) -> Option<String> {
    let derived = nested_components(derived)?;
    let base = nested_components(base)?;
    // Every proper prefix of `derived` is a candidate; the whole of it too,
    // but a base is never the derived class itself.
    let shared = derived
        .iter()
        .zip(base.iter())
        .take_while(|(a, b)| a == b)
        .count()
        .min(derived.len())
        .min(base.len().saturating_sub(1));
    if shared == 0 {
        return None;
    }
    let index = shared - 1;
    let reference = if index == 0 {
        "S_".to_string()
    } else {
        format!("S{}_", seq_id(index - 1))
    };
    Some(format!("N{reference}{}E", base[shared..].concat()))
}

/// The `<seq-id>` of a substitution after `S_`: base 36, digits then
/// upper-case letters (ABI §5.1.9).
fn seq_id(mut n: usize) -> String {
    let digits = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let mut out = Vec::new();
    loop {
        out.push(digits[n % 36]);
        n /= 36;
        if n == 0 {
            break;
        }
    }
    out.reverse();
    String::from_utf8(out).expect("ascii")
}

/// `_ZTT<type>`.
pub fn vtt(type_encoding: &str) -> String {
    format!("_ZTT{type_encoding}")
}

/// The `<type>` encoding of a `_ZTS`/`_ZTI`/`_ZTV`/`_ZTT` symbol, or `None`
/// for any other shape.
pub fn type_encoding_of(symbol: &str) -> Option<&str> {
    for prefix in ["_ZTS", "_ZTI", "_ZTV", "_ZTT"] {
        if let Some(rest) = symbol.strip_prefix(prefix) {
            return Some(rest);
        }
    }
    None
}

/// The readable class name of a `_ZTS` symbol: `cpp_demangle`'s rendering
/// with its `typeinfo name for ` words removed (`fx::Base`, `int`,
/// `fx::Base*`). `None` when the demangler refused the name.
pub fn class_name(zts_symbol: &str) -> Option<String> {
    let rendered = crate::demangle::itanium(zts_symbol).ok()?;
    Some(
        rendered
            .strip_prefix("typeinfo name for ")
            .map(str::to_string)
            .unwrap_or(rendered),
    )
}

/// `construction vtable for <base>-in-<derived>` from two rendered class
/// names — libiberty's reading of `_ZTC`, composed here rather than
/// demangled (see the module doc).
pub fn construction_vtable_display(base_name: &str, derived_name: &str) -> String {
    format!("construction vtable for {base_name}-in-{derived_name}")
}

/// Whether a symbol is a thunk the slot walk should mark
/// [`crate::rtti::SlotKind::Thunk`]: `_ZTh` (non-virtual), `_ZTv`
/// (virtual), `_ZTc` (covariant).
pub fn is_thunk_symbol(symbol: &str) -> bool {
    symbol.starts_with("_ZTh") || symbol.starts_with("_ZTv") || symbol.starts_with("_ZTc")
}

/// The eight `__cxxabiv1` typeinfo vtables (ABI §2.9.5) and `std::type_info`'s
/// own, by their x64 import spelling, with the [`crate::rtti::TypeKind`]
/// a typeinfo whose `vptr` names one has. The i386 spelling carries one
/// more leading underscore ([`with_i386_underscore`]).
pub const CXXABI_VTABLES: &[(&str, CxxabiKind)] = &[
    ("_ZTVN10__cxxabiv117__class_type_infoE", CxxabiKind::Class),
    (
        "_ZTVN10__cxxabiv120__si_class_type_infoE",
        CxxabiKind::SiClass,
    ),
    (
        "_ZTVN10__cxxabiv121__vmi_class_type_infoE",
        CxxabiKind::VmiClass,
    ),
    (
        "_ZTVN10__cxxabiv123__fundamental_type_infoE",
        CxxabiKind::Fundamental,
    ),
    ("_ZTVN10__cxxabiv117__array_type_infoE", CxxabiKind::Array),
    (
        "_ZTVN10__cxxabiv120__function_type_infoE",
        CxxabiKind::Function,
    ),
    ("_ZTVN10__cxxabiv116__enum_type_infoE", CxxabiKind::Enum),
    ("_ZTVN10__cxxabiv117__pbase_type_infoE", CxxabiKind::Pbase),
    (
        "_ZTVN10__cxxabiv119__pointer_type_infoE",
        CxxabiKind::Pointer,
    ),
    (
        "_ZTVN10__cxxabiv129__pointer_to_member_type_infoE",
        CxxabiKind::PointerToMember,
    ),
    ("_ZTVSt9type_info", CxxabiKind::TypeInfo),
];

/// Which `__cxxabiv1` class a typeinfo is, by the vtable its `vptr` names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CxxabiKind {
    /// `std::type_info` itself (an abstract class; a typeinfo pointing at
    /// its vtable is a hand-crafted one).
    TypeInfo,
    /// `__class_type_info`: a class with no bases.
    Class,
    /// `__si_class_type_info`: one public non-virtual base at offset 0.
    SiClass,
    /// `__vmi_class_type_info`: everything else.
    VmiClass,
    /// `__fundamental_type_info`.
    Fundamental,
    /// `__array_type_info`.
    Array,
    /// `__function_type_info`.
    Function,
    /// `__enum_type_info`.
    Enum,
    /// `__pbase_type_info` (abstract; `__pointer_type_info` and
    /// `__pointer_to_member_type_info` derive from it).
    Pbase,
    /// `__pointer_type_info`.
    Pointer,
    /// `__pointer_to_member_type_info`.
    PointerToMember,
}

/// The i386 spelling of an x64 import name: one more leading underscore.
pub fn with_i386_underscore(name: &str) -> String {
    format!("_{name}")
}

/// The [`CxxabiKind`] of a `_ZTV…` symbol as either width spells it, or
/// `None` when it is not one of the runtime's typeinfo vtables.
pub fn cxxabi_kind_of(symbol: &str) -> Option<CxxabiKind> {
    let x64 = symbol
        .strip_prefix('_')
        .filter(|s| s.starts_with("_ZTV"))
        .unwrap_or(symbol);
    CXXABI_VTABLES
        .iter()
        .find(|(name, _)| *name == x64)
        .map(|(_, kind)| *kind)
}

/// The `_ZTS` string of a `__cxxabiv1` typeinfo class whose `_ZTV` symbol
/// is `symbol` — `_ZTVN10__cxxabiv117__class_type_infoE` →
/// `N10__cxxabiv117__class_type_infoE` — what a statically linked runtime's
/// typeinfo for that class points its `__type_name` at.
pub fn cxxabi_type_encoding(symbol: &str) -> Option<&str> {
    let x64 = symbol
        .strip_prefix('_')
        .filter(|s| s.starts_with("_ZTV"))
        .unwrap_or(symbol);
    x64.strip_prefix("_ZTV")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shapes_are_the_linkers() {
        assert_eq!(typeinfo("N2fx4BaseE"), "_ZTIN2fx4BaseE");
        assert_eq!(type_name("N2fx4BaseE"), "_ZTSN2fx4BaseE");
        assert_eq!(vtable("N2fx4BaseE"), "_ZTVN2fx4BaseE");
        assert_eq!(
            construction_vtable("N2fx7DiamondE", 16, "N2fx5RightE"),
            "_ZTCN2fx7DiamondE16_NS_5RightE"
        );
        assert_eq!(
            construction_vtable("N12rdex_fixture7DiamondE", 0, "N12rdex_fixture4LeftE"),
            "_ZTCN12rdex_fixture7DiamondE0_NS_4LeftE"
        );
        assert_eq!(
            construction_vtable("N2fx7DiamondE", 8, "N2fx7Diamond5InnerE"),
            "_ZTCN2fx7DiamondE8_NS0_5InnerE"
        );
        assert_eq!(
            construction_vtable("7Diamond", 0, "4Left"),
            "_ZTC7Diamond0_4Left"
        );
        assert_eq!(
            construction_vtable("N2fx7DiamondE", 0, "N2ns4LeftE"),
            "_ZTCN2fx7DiamondE0_N2ns4LeftE"
        );
        assert_eq!(seq_id(0), "0");
        assert_eq!(seq_id(35), "Z");
        assert_eq!(seq_id(36), "10");
        assert_eq!(vtt("N2fx7DiamondE"), "_ZTTN2fx7DiamondE");
        assert_eq!(type_encoding_of("_ZTIN2fx4BaseE"), Some("N2fx4BaseE"));
        assert_eq!(type_encoding_of("_ZN2fx4BaseD1Ev"), None);
        assert_eq!(class_name("_ZTSN2fx4BaseE").as_deref(), Some("fx::Base"));
        assert_eq!(class_name("_ZTSi").as_deref(), Some("int"));
        assert_eq!(class_name("_ZTSPN2fx4BaseE").as_deref(), Some("fx::Base*"));
        assert_eq!(
            construction_vtable_display("fx::Left", "fx::Diamond"),
            "construction vtable for fx::Left-in-fx::Diamond"
        );
        assert!(is_thunk_symbol("_ZThn16_N2fx5MultiD1Ev"));
        assert!(!is_thunk_symbol("_ZN2fx5MultiD1Ev"));
    }

    #[test]
    fn the_runtime_vtables_are_known_at_both_widths() {
        assert_eq!(
            cxxabi_kind_of("_ZTVN10__cxxabiv117__class_type_infoE"),
            Some(CxxabiKind::Class)
        );
        assert_eq!(
            cxxabi_kind_of("__ZTVN10__cxxabiv121__vmi_class_type_infoE"),
            Some(CxxabiKind::VmiClass)
        );
        assert_eq!(cxxabi_kind_of("_ZTVN2fx4BaseE"), None);
        assert_eq!(
            cxxabi_type_encoding("_ZTVN10__cxxabiv120__si_class_type_infoE"),
            Some("N10__cxxabiv120__si_class_type_infoE")
        );
        assert_eq!(
            with_i386_underscore("_ZTVSt9type_info"),
            "__ZTVSt9type_info"
        );
    }
}
