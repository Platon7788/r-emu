//! Demangling, through the canonical crates, with one error type.
//!
//! # Why wrappers and not demanglers
//!
//! Wave 6, audit decision D1. Writing three demanglers by hand is the wrong
//! place to spend correctness: [`rustc_demangle`] *is* rustc's demangler,
//! [`cpp_demangle`] (Mozilla) is tested against libiberty's full suite, and
//! [`msvc_demangler`] is what `symbolic` runs in production. So this module
//! is three thin functions and a fourth that guesses the flavour, and the
//! contribution rdex makes is the **oracle** beside them:
//! `rdex/tests/demangle_host_oracle.rs` holds every MSVC name it can find to
//! the host's own `UnDecorateSymbolName`, every Rust name in a test binary to
//! dbghelp's Rust support, and every Itanium name in a compiled fixture to the
//! source that fixture was compiled from. A crate/host disagreement is a
//! finding filed by name in `docs/VECTRE-REQUESTS-STATUS.md`; where rdex must
//! answer correctly today, a post-fix lands *here*, pinned by that name.
//!
//! # What "flavour" means
//!
//! Three manglings meet in a Windows process: MSVC's (`?name@@…`, and the
//! `.?AV…@@` type-descriptor strings RTTI carries), the Itanium ABI's
//! (`_Z…`, which MinGW, clang-gnu and every Rust *legacy* symbol use), and
//! Rust's v0 (`_R…`). A legacy Rust name is a valid Itanium name that
//! `cpp_demangle` will happily render with the hash as a trailing
//! `::h1234…` component; [`any`] tries Rust first for exactly that reason.
//!
//! No scanners live here yet — the `.?AV` sweep over a section belongs to the
//! RTTI reader (Task 6), which will call [`msvc`] on what it finds.

use std::fmt;

/// Which mangling a name was read as.
///
/// `Serialize`/`Deserialize` behind the `serde` feature (D6), like every
/// result type this wave adds, so a consumer can cache what it demangled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum Flavor {
    /// MSVC (`?…@@`, `.?AV…@@`), through `msvc-demangler`.
    Msvc,
    /// Itanium C++ ABI (`_Z…`), through `cpp_demangle`.
    Itanium,
    /// Rust, legacy (`_ZN…17h<hash>E`) or v0 (`_R…`), through
    /// `rustc-demangle`.
    Rust,
}

impl fmt::Display for Flavor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Flavor::Msvc => "MSVC",
            Flavor::Itanium => "Itanium",
            Flavor::Rust => "Rust",
        })
    }
}

/// A name that demangled, and which demangler did it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Demangled {
    /// The demangler that accepted the name.
    pub flavor: Flavor,
    /// The readable name.
    pub name: String,
}

/// Why a name did not demangle.
///
/// `#[non_exhaustive]`: a variant added later is not a breaking change for
/// the consumer (D6). Every variant carries the input, because the person
/// reading the message is looking at a symbol table and needs to find the
/// row.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum DemangleError {
    /// The input carries none of the three manglings' prefixes, so no
    /// demangler was tried.
    NotMangled {
        /// The input as given.
        input: String,
    },
    /// The flavour's demangler refused the name.
    Rejected {
        /// Which demangler.
        flavor: Flavor,
        /// The input as given.
        input: String,
        /// The demangler's own reason, verbatim.
        reason: String,
    },
}

impl fmt::Display for DemangleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DemangleError::NotMangled { input } => write!(
                f,
                "`{input}` is not a mangled name: it starts with none of `?`, `.?A`, `_Z` or `_R`"
            ),
            DemangleError::Rejected {
                flavor,
                input,
                reason,
            } => write!(f, "the {flavor} demangler rejected `{input}`: {reason}"),
        }
    }
}

impl std::error::Error for DemangleError {}

/// Demangle an MSVC name — a `?…` symbol or a `.?AV…@@`/`.?AU…@@`/`.?AW4…@@`
/// type-descriptor string — in `msvc-demangler`'s `COMPLETE` rendering,
/// which is `UnDecorateSymbolName`'s `UNDNAME_COMPLETE` **minus the
/// ` __ptr64` dbghelp writes after every 64-bit pointer and reference**.
/// The crate cannot produce that annotation on a pointer type (its
/// `WITH_PTR64` flag covers member-function `this` qualifiers only —
/// measured), LLVM's demangler omits it too, and a consumer printing names
/// is better off without it; `tests/demangle_host_oracle.rs` strips it from
/// the host's answer before comparing and says so.
///
/// A type-descriptor string is not a symbol and `msvc-demangler` refuses it
/// as given (`does not start with b'?'`), so it is demangled as the symbol
/// the linker gives its descriptor — `??_R0<string>@8`, the `RTTI Type
/// Descriptor` — and the descriptor's own suffix is stripped from the
/// answer. The output is then the `class `/`struct `/`enum ` keyword and the
/// qualified name (`class ns::Foo`), which is what the RTTI reader wants; a
/// caller that wants the bare name strips the keyword.
pub fn msvc(name: &str) -> Result<String, DemangleError> {
    let rejected = |error: msvc_demangler::Error| DemangleError::Rejected {
        flavor: Flavor::Msvc,
        input: name.to_string(),
        reason: error.to_string(),
    };
    if let Some(descriptor) = name.strip_prefix(".?A") {
        let symbol = format!("??_R0?A{descriptor}@8");
        let full = msvc_demangler::demangle(&symbol, MSVC_FLAGS).map_err(rejected)?;
        return Ok(full
            .strip_suffix(TYPE_DESCRIPTOR_SUFFIX)
            .map(str::to_string)
            .unwrap_or(full));
    }
    msvc_demangler::demangle(name, MSVC_FLAGS).map_err(rejected)
}

/// What `msvc-demangler` appends to the type a `??_R0…@8` symbol describes.
const TYPE_DESCRIPTOR_SUFFIX: &str = "::`RTTI Type Descriptor'";

/// The rendering [`msvc`] asks for: see its doc for why not `WITH_PTR64`.
const MSVC_FLAGS: msvc_demangler::DemangleFlags = msvc_demangler::DemangleFlags::COMPLETE;

/// Demangle an Itanium-ABI name (`_Z…`) through `cpp_demangle`, with its
/// default options (parameters and return types shown; `typeinfo name for
/// Foo` for a `_ZTS` symbol), **with two post-fixes pinned by the oracle**
/// to libiberty's spelling — what `c++filt`, `llvm-cxxfilt` and every tool
/// a person has read print, and what `tests/demangle_host_oracle.rs` holds
/// this function to with `llvm-cxxfilt` as the reference:
///
/// * `cpp_demangle` 0.5.1 renders a vtable symbol as `{vtable(Foo)}` and a
///   VTT as `{vtt(Foo)}`; libiberty prints `vtable for Foo` and `VTT for
///   Foo` (the crate already prints `typeinfo for` / `typeinfo name for` in
///   libiberty's words). Found on `_ZTVN12rdex_fixture4BaseE`.
/// * It renders a thunk as `{virtual override thunk({offset(-16)}, X)}`,
///   `{virtual override thunk({virtual offset(0, -24)}, X)}` or, covariant,
///   `{virtual override thunk({…}, {…}, X)}`; libiberty prints `non-virtual
///   thunk to X`, `virtual thunk to X` and `covariant return thunk to X`.
///   Found on the fixture's 17 thunks (`_ZThn16_N12rdex_fixture5MultiD1Ev`,
///   `_ZTv0_n24_N12rdex_fixture4LeftD1Ev`, …), where `llvm-cxxfilt`
///   disagreed with the crate on every one and on nothing else.
///
/// Both are filed in `docs/VECTRE-REQUESTS-STATUS.md`; the RTTI and
/// pointer-table readers name vtables and thunks, so they are corrected
/// here rather than carried.
pub fn itanium(name: &str) -> Result<String, DemangleError> {
    let symbol = cpp_demangle::Symbol::new(name).map_err(|error| DemangleError::Rejected {
        flavor: Flavor::Itanium,
        input: name.to_string(),
        reason: error.to_string(),
    })?;
    let rendered = symbol.demangle().map_err(|error| DemangleError::Rejected {
        flavor: Flavor::Itanium,
        input: name.to_string(),
        reason: error.to_string(),
    })?;
    Ok(libiberty_special_name(&rendered))
}

/// `{vtable(Foo)}` → `vtable for Foo`, `{vtt(Foo)}` → `VTT for Foo`, the
/// three thunk forms → `… thunk to X`; anything else unchanged. See
/// [`itanium`].
fn libiberty_special_name(rendered: &str) -> String {
    for (brace, words) in [("{vtable(", "vtable for "), ("{vtt(", "VTT for ")] {
        if let Some(inner) = rendered
            .strip_prefix(brace)
            .and_then(|rest| rest.strip_suffix(")}"))
        {
            return format!("{words}{inner}");
        }
    }
    if let Some(inner) = rendered
        .strip_prefix("{virtual override thunk(")
        .and_then(|rest| rest.strip_suffix(")}"))
        && let Some((adjustments, target)) = split_thunk_adjustments(inner)
    {
        let kind = match adjustments.as_slice() {
            [one] if one.starts_with("{virtual offset(") => "virtual thunk to ",
            [_] => "non-virtual thunk to ",
            [_, _] => "covariant return thunk to ",
            _ => return rendered.to_string(),
        };
        return format!("{kind}{target}");
    }
    rendered.to_string()
}

/// The leading `{…}` groups of a rendered thunk (`{offset(-16)}, X` →
/// `["{offset(-16)}"]`, `X`), or `None` when the text is not that shape.
fn split_thunk_adjustments(inner: &str) -> Option<(Vec<&str>, &str)> {
    let mut adjustments = Vec::new();
    let mut rest = inner;
    while rest.starts_with('{') {
        let mut depth = 0usize;
        let mut end = None;
        for (at, ch) in rest.char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(at + 1);
                        break;
                    }
                }
                _ => {}
            }
        }
        let end = end?;
        adjustments.push(&rest[..end]);
        rest = rest[end..].strip_prefix(", ")?;
    }
    if adjustments.is_empty() {
        return None;
    }
    Some((adjustments, rest))
}

/// Demangle a Rust name — legacy (`_ZN…17h<16 hex>E`) or v0 (`_R…`) —
/// through `rustc-demangle`, **without** the legacy hash suffix: the
/// alternate (`{:#}`) rendering, which is what a symbolizer prints and what
/// dbghelp prints for the same name.
pub fn rust(name: &str) -> Result<String, DemangleError> {
    let demangled =
        rustc_demangle::try_demangle(name).map_err(|error| DemangleError::Rejected {
            flavor: Flavor::Rust,
            input: name.to_string(),
            reason: format!("{error:?}"),
        })?;
    Ok(format!("{demangled:#}"))
}

/// Demangle a name of whichever flavour its prefix says, trying Rust before
/// Itanium for a `_Z` name because a legacy Rust name *is* an Itanium name.
///
/// `?` and `.?A` go to [`msvc`]; `_R` to [`rust`]; `_Z` to [`rust`] and,
/// when rustc-demangle refuses (no Rust hash), to [`itanium`]. Anything
/// else is [`DemangleError::NotMangled`].
pub fn any(name: &str) -> Result<Demangled, DemangleError> {
    if name.starts_with('?') || name.starts_with(".?A") {
        return msvc(name).map(|name| Demangled {
            flavor: Flavor::Msvc,
            name,
        });
    }
    if name.starts_with("_R") {
        return rust(name).map(|name| Demangled {
            flavor: Flavor::Rust,
            name,
        });
    }
    if name.starts_with("_Z") {
        if let Ok(name) = rust(name) {
            return Ok(Demangled {
                flavor: Flavor::Rust,
                name,
            });
        }
        return itanium(name).map(|name| Demangled {
            flavor: Flavor::Itanium,
            name,
        });
    }
    Err(DemangleError::NotMangled {
        input: name.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_flavour_demangles_its_own_prefix() {
        assert_eq!(msvc(".?AVFoo@ns@@").unwrap(), "class ns::Foo");
        assert_eq!(msvc(".?AW4Color@@").unwrap(), "enum Color");
        assert_eq!(msvc(".?AV?$Vec@H@ns@@").unwrap(), "class ns::Vec<int>");
        assert_eq!(
            msvc("??_R0?AVFoo@ns@@@8").unwrap(),
            "class ns::Foo::`RTTI Type Descriptor'"
        );
        assert_eq!(
            itanium("_ZTSN2ns3FooE").unwrap(),
            "typeinfo name for ns::Foo"
        );
        // The post-fix, pinned by the fixture name the oracle found it on.
        assert_eq!(
            itanium("_ZTVN12rdex_fixture4BaseE").unwrap(),
            "vtable for rdex_fixture::Base"
        );
        assert_eq!(
            itanium("_ZTTN12rdex_fixture7DiamondE").unwrap(),
            "VTT for rdex_fixture::Diamond"
        );
        assert_eq!(
            itanium("_ZTIN12rdex_fixture4BaseE").unwrap(),
            "typeinfo for rdex_fixture::Base"
        );
        // The thunk post-fix, pinned by the fixture names llvm-cxxfilt
        // disagreed on.
        assert_eq!(
            itanium("_ZThn16_N12rdex_fixture5MultiD1Ev").unwrap(),
            "non-virtual thunk to rdex_fixture::Multi::~Multi()"
        );
        assert_eq!(
            itanium("_ZTv0_n24_N12rdex_fixture4LeftD1Ev").unwrap(),
            "virtual thunk to rdex_fixture::Left::~Left()"
        );
        assert_eq!(
            itanium("_ZThn16_NK12rdex_fixture5Multi4sizeEv").unwrap(),
            "non-virtual thunk to rdex_fixture::Multi::size() const"
        );
        assert_eq!(
            itanium("_ZTch0_h16_N3Foo3barEv").unwrap(),
            "covariant return thunk to Foo::bar()"
        );
        assert_eq!(
            rust("_ZN4core3ptr13drop_in_place17h0123456789abcdefE").unwrap(),
            "core::ptr::drop_in_place"
        );
        assert_eq!(
            rust("_RNvNtCs1234_7mycrate3foo3bar").unwrap(),
            "mycrate::foo::bar"
        );
    }

    #[test]
    fn any_routes_by_prefix_and_prefers_rust_for_a_legacy_name() {
        assert_eq!(
            any("_ZN4core3ptr13drop_in_place17h0123456789abcdefE").unwrap(),
            Demangled {
                flavor: Flavor::Rust,
                name: "core::ptr::drop_in_place".into()
            }
        );
        assert_eq!(
            any("_ZN2ns3FooD1Ev").unwrap(),
            Demangled {
                flavor: Flavor::Itanium,
                name: "ns::Foo::~Foo()".into()
            }
        );
        assert_eq!(any("?foo@@YAXXZ").unwrap().flavor, Flavor::Msvc);
        assert_eq!(any(".?AUBar@@").unwrap().name, "struct Bar");
    }

    #[test]
    fn a_plain_name_is_refused_by_name_and_so_is_garbage() {
        let error = any("main").unwrap_err();
        assert!(matches!(error, DemangleError::NotMangled { .. }), "{error}");
        assert!(error.to_string().contains("`main`"), "{error}");
        let error = msvc("?").unwrap_err();
        assert!(
            matches!(
                error,
                DemangleError::Rejected {
                    flavor: Flavor::Msvc,
                    ..
                }
            ),
            "{error}"
        );
        assert!(
            error
                .to_string()
                .starts_with("the MSVC demangler rejected `?`"),
            "{error}"
        );
    }
}
