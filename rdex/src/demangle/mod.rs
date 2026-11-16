//! Demangling, through the canonical crates, with one error type.
//!
//! # Why wrappers and not demanglers
//!
//! Wave 6, audit decision D1. Writing three demanglers by hand is the wrong
//! place to spend correctness: [`rustc_demangle`] *is* rustc's demangler,
//! [`cpp_demangle`] (Mozilla) is tested against libiberty's full suite, and
//! [`undname`] is LLVM's MicrosoftDemangle, ported to Rust and forked by rdex
//! (`vendor/undname`, task DEMANGLE-UNDNAME). So this module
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
//! No scanners live here — the `.?AV` sweep over a section belongs to the
//! RTTI reader ([`crate::rtti`], Task 6), which calls [`msvc`] and
//! [`itanium`] on what it finds. What Task 6 adds *here* is three thin
//! adapters, one per ABI, that know the **symbol shapes** and nothing of
//! the grammar: [`msvc_symbols`] (`??_7`, `??_R0`–`??_R4`, `??_8`, the
//! number encoding), [`itanium_symbols`] (`_ZTV`/`_ZTI`/`_ZTS`/`_ZTC`/`_ZTT`,
//! the `__cxxabiv1` vtable names) and [`rust_symbols`] (the
//! `impl$<T, Trait>::vtable$` PDB name to `<T as Trait>`).

pub mod itanium_symbols;
pub mod msvc_signature;
pub mod msvc_symbols;
pub mod rust_symbols;

mod own_stack;

pub use rust_symbols::rust_trait_path;

use std::fmt;

use crate::limits::{MAX_DEMANGLED_LEN, MAX_MANGLED_LENGTH, MAX_MSVC_MANGLED_LENGTH};

/// Which mangling a name was read as.
///
/// `Serialize`/`Deserialize` behind the `serde` feature (D6), like every
/// result type this wave adds, so a consumer can cache what it demangled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum Flavor {
    /// MSVC (`?…@@`, `.?AV…@@`), through `rdex-undname` (library `undname`).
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
///
/// `#[non_exhaustive]` since task FACADE3 (a declared break): only the
/// demangler builds one, which is what makes `flavor` the demangler that
/// accepted `name`, and a field it knows can be added without a break.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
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
    /// The name is longer than the ceiling its flavour is demangled at
    /// ([`MAX_MSVC_MANGLED_LENGTH`] for MSVC, [`MAX_MANGLED_LENGTH`] for
    /// Itanium and Rust), so no demangler was run (task H1).
    TooLong {
        /// The flavour its prefix names.
        flavor: Flavor,
        /// The input as given.
        input: String,
        /// The ceiling.
        max: usize,
    },
    /// The rendering grew past [`MAX_DEMANGLED_LEN`] and was stopped there;
    /// no prefix of it is returned (task H1, G6-3).
    RenderingTooLong {
        /// Which demangler.
        flavor: Flavor,
        /// The input as given.
        input: String,
        /// The ceiling.
        max: usize,
    },
    /// The demangler could not be run on the stack rdex sizes for it — the
    /// helper thread could not be started — and it is never run on the
    /// caller's stack instead (task H1; see `demangle/own_stack.rs`).
    NoStack {
        /// Which demangler.
        flavor: Flavor,
        /// The input as given.
        input: String,
        /// Why.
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
            DemangleError::TooLong { flavor, input, max } => write!(
                f,
                "`{}…` is {} bytes, longer than {} ({max}), the longest name the {flavor} demangler is run on: no demangler was run",
                input.chars().take(64).collect::<String>(),
                input.len(),
                if *flavor == Flavor::Msvc {
                    "MAX_MSVC_MANGLED_LENGTH"
                } else {
                    "MAX_MANGLED_LENGTH"
                }
            ),
            DemangleError::RenderingTooLong { flavor, input, max } => write!(
                f,
                "the {flavor} rendering of `{input}` grew past MAX_DEMANGLED_LEN ({max} bytes) and was stopped; nothing of it is returned"
            ),
            DemangleError::NoStack {
                flavor,
                input,
                reason,
            } => write!(
                f,
                "the {flavor} demangler was not run on `{input}`: {reason}"
            ),
        }
    }
}

impl std::error::Error for DemangleError {}

/// Refuse `name` past `max`, then run `here` on it on [`own_stack`] — never
/// on the caller's stack (task H1). A panic inside the demangler comes back
/// as [`DemangleError::Rejected`] naming it.
fn on_own_stack<T: Send + 'static>(
    flavor: Flavor,
    name: &str,
    max: usize,
    here: fn(&str) -> Result<T, DemangleError>,
) -> Result<T, DemangleError> {
    if name.len() > max {
        return Err(DemangleError::TooLong {
            flavor,
            input: name.to_string(),
            max,
        });
    }
    let owned = name.to_string();
    match own_stack::run(move || here(&owned)) {
        Ok(Ok(answer)) => answer,
        Ok(Err(panic)) => Err(DemangleError::Rejected {
            flavor,
            input: name.to_string(),
            reason: format!("the demangler panicked: {panic}"),
        }),
        Err(own_stack::NoStack(reason)) => Err(DemangleError::NoStack {
            flavor,
            input: name.to_string(),
            reason,
        }),
    }
}

/// A `fmt::Write` that keeps at most [`MAX_DEMANGLED_LEN`] bytes and fails
/// the write that would pass it, so a demangler printing into it stops
/// there instead of allocating what it would have printed (task H1, G6-3).
#[derive(Default)]
struct Capped {
    text: String,
    exceeded: bool,
}

impl fmt::Write for Capped {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if self.text.len().saturating_add(s.len()) > MAX_DEMANGLED_LEN {
            self.exceeded = true;
            return Err(fmt::Error);
        }
        self.text.push_str(s);
        Ok(())
    }
}

impl Capped {
    /// The refusal for a write that failed: the ceiling when this writer
    /// stopped it, the demangler's own error otherwise.
    fn refusal(&self, flavor: Flavor, name: &str, error: fmt::Error) -> DemangleError {
        if self.exceeded {
            DemangleError::RenderingTooLong {
                flavor,
                input: name.to_string(),
                max: MAX_DEMANGLED_LEN,
            }
        } else {
            DemangleError::Rejected {
                flavor,
                input: name.to_string(),
                reason: error.to_string(),
            }
        }
    }
}

/// Demangle an MSVC name — a `?…` symbol or a `.?AV…@@`/`.?AU…@@`/`.?AW4…@@`
/// type-descriptor string — through `rdex-undname` (`vendor/undname`, rdex's
/// fork of undname 2.1.2, a port of LLVM's MicrosoftDemangle), in its default
/// style, `undname::OutputStyle::Dbghelp`: `UnDecorateSymbolName`'s
/// `UNDNAME_COMPLETE` text (`,` between arguments, `> >`, `int * x`,
/// `` `scalar deleting destructor' ``, `` `string' ``), **without the
/// ` __ptr64`** dbghelp writes after every 64-bit pointer and reference.
/// `tests/demangle_host_oracle.rs` holds it to the host exactly, token for
/// token once that ` __ptr64` is dropped, and names every remaining
/// disagreement with who is right (task DEMANGLE-UNDNAME, phase C).
///
/// A type-descriptor string is read as what it is, an RTTI type descriptor
/// name, with `Flags::NO_DECORATIVE_RTTI_TYPE_DESCRIPTOR` (LLVM c0ddc3c5ce0e):
/// the answer is the type alone — `class ns::Foo` for `.?AVFoo@ns@@`, `int`
/// for `.H`, `class ns::Foo *` for `.PEAVFoo@ns@@` — which is what the RTTI
/// reader wants; a caller that wants the bare name strips the keyword.
///
/// **Bounded** (task H1, G6-1; the crate's own bounds since task
/// DEMANGLE-UNDNAME): a name longer than [`MAX_MSVC_MANGLED_LENGTH`] is
/// refused ([`DemangleError::TooLong`]) and the demangler runs on the stack
/// rdex sizes for it, not the caller's — see `demangle/own_stack.rs`. Inside
/// the crate every call is held to `undname::Limits`: parse depth, output-walk
/// stack, output length, arena bytes, work steps and AST nodes, each linear in
/// the name or constant. A rendering longer than [`MAX_DEMANGLED_LEN`] is
/// refused by the crate's writer before it is written
/// ([`DemangleError::RenderingTooLong`]); any other bound is
/// [`DemangleError::Rejected`] with the crate's reason, which names the bound.
///
/// **Input after the end of the name** (task R28): a mangled name can be
/// complete before its input ends (`?f@@YAXXZ_SEH`, `…@Z_1`). The answer is
/// the text of the name alone, as LLVM's demangler gives it, so `…@Z` and
/// `…@Z_SEH` answer the same text here. dbghelp's `UnDecorateSymbolName`
/// refuses such an input (it answers it unchanged; 10.0.28000 and
/// 10.0.26100, measured 2026-10-03). [`msvc_structured`] says what was left
/// over (`MsvcStructured::unconsumed`), so a caller can show it or fall back
/// to the raw name.
pub fn msvc(name: &str) -> Result<String, DemangleError> {
    on_own_stack(Flavor::Msvc, name, MAX_MSVC_MANGLED_LENGTH, msvc_here)
}

/// [`msvc`] on the current stack: only ever called on [`own_stack`]'s.
fn msvc_here(name: &str) -> Result<String, DemangleError> {
    let flags = if name.starts_with('.') {
        undname::Flags::NO_DECORATIVE_RTTI_TYPE_DESCRIPTOR
    } else {
        undname::Flags::empty()
    };
    undname::demangle_with_limits(name, flags, &msvc_limits())
        .map_err(|error| msvc_refusal(name, error))
}

/// The crate's refusal of `name` as rdex answers it.
fn msvc_refusal(name: &str, error: undname::Error) -> DemangleError {
    match error {
        undname::Error::OutputLimit { .. } => DemangleError::RenderingTooLong {
            flavor: Flavor::Msvc,
            input: name.to_string(),
            max: MAX_DEMANGLED_LEN,
        },
        other => DemangleError::Rejected {
            flavor: Flavor::Msvc,
            input: name.to_string(),
            reason: other.to_string(),
        },
    }
}

/// The crate's default limits with the output cap set to rdex's ceiling. The
/// default is the same number; this is what makes rdex the one that sets it.
fn msvc_limits() -> undname::Limits {
    let mut limits = undname::Limits::DEFAULT;
    limits.max_output = MAX_DEMANGLED_LEN;
    limits
}

const _: () = assert!(undname::Limits::DEFAULT.max_output == MAX_DEMANGLED_LEN);

/// Demangle an MSVC name as [`msvc`] does, and give its structure beside
/// the text (task DEMANGLE-SIG): for a function, its calling convention,
/// parameter and return types, the class it is a member of, and its
/// function class; for a variable, its type and storage class. See
/// [`msvc_signature`] for the types.
///
/// The text is byte for byte what [`msvc`] answers, and the errors are
/// [`msvc`]'s. Input after the end of the mangled name, which the text does
/// not show, is
/// [`MsvcStructured::unconsumed`](msvc_signature::MsvcStructured::unconsumed)
/// (empty when the name was read to its end; see [`msvc`]). The structure comes from the same parse, under the same
/// bounds: every node of it is a step of the demangler's own work budget
/// and output-stack limit. A name that demangles but whose structure the
/// tree does not model answers its text with a
/// [`StructureRefusal`](msvc_signature::StructureRefusal) naming why, never
/// a partial structure; and a structure is returned only when it renders to
/// exactly the text (checked on every call).
///
/// **What that check cannot see.** Three fields are not in the text, so the
/// check does not hold them: an anonymous namespace's key
/// (`NameComponent::AnonymousNamespace::key`: the text prints
/// `` `anonymous namespace' `` for every one), [`FunctionClass::far`]
/// (never printed), and [`Qualifiers::is_pointer64`] (dbghelp's ` __ptr64`,
/// which rdex's text drops). They come from the same parse, and
/// `tests/demangle_structure.rs` holds `is_pointer64` over the gate's
/// sample on its own (a member's `this` and its data pointers agree on
/// width, and a `__thiscall` member is never 64-bit), but none of the three
/// is in [`MsvcFunction::key_bytes`](msvc_signature::MsvcFunction::key_bytes).
///
/// [`FunctionClass::far`]: msvc_signature::FunctionClass::far
/// [`Qualifiers::is_pointer64`]: msvc_signature::Qualifiers::is_pointer64
///
/// ```
/// use rdex::demangle::{msvc_structured, msvc_signature::MsvcSymbol};
/// let answer = msvc_structured("?f@S@@QEBAHH@Z").unwrap();
/// assert_eq!(answer.name, "public: int __cdecl S::f(int)const");
/// let Ok(MsvcSymbol::Function(f)) = &answer.structure else { panic!() };
/// assert_eq!(f.signature.parameters.len(), 1);
/// assert!(f.signature.this_qualifiers.is_const);
/// assert_eq!(f.this_class().unwrap().to_string(), "S");
/// ```
pub fn msvc_structured(name: &str) -> Result<msvc_signature::MsvcStructured, DemangleError> {
    on_own_stack(
        Flavor::Msvc,
        name,
        MAX_MSVC_MANGLED_LENGTH,
        msvc_structured_here,
    )
}

/// [`msvc_structured`] on the current stack: only ever called on
/// [`own_stack`]'s.
fn msvc_structured_here(name: &str) -> Result<msvc_signature::MsvcStructured, DemangleError> {
    use msvc_signature::{MsvcStructured, StructureRefusal, SymbolKind};
    if name.starts_with('.') {
        // A type descriptor names a type, not a symbol; its text is read
        // with the descriptor flag, as `msvc` reads it. Nothing is left
        // over: the grammar refuses a descriptor with input after its type,
        // as LLVM's does.
        return msvc_here(name).map(|text| MsvcStructured {
            name: text,
            structure: Err(StructureRefusal::NotAFunctionOrVariable {
                kind: SymbolKind::TypeDescriptor,
            }),
            unconsumed: String::new(),
        });
    }
    let (answer, _) =
        undname::demangle_with_ast(name, undname::Flags::empty(), &msvc_limits(), |_, parse| {
            (msvc_signature::build(parse), parse.unconsumed().to_string())
        });
    let (text, (structure, unconsumed)) = answer.map_err(|error| msvc_refusal(name, error))?;
    let structure = structure.and_then(|symbol| {
        if msvc_signature::renders_to(&symbol, &text) {
            Ok(symbol)
        } else {
            let (rendered, _) = msvc_signature::render(&symbol);
            Err(StructureRefusal::TextMismatch { rendered })
        }
    });
    Ok(MsvcStructured {
        name: text,
        structure,
        unconsumed,
    })
}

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
/// here rather than carried. `cpp_demangle` 0.6.0 (re-vendored 2026-11-16)
/// prints vtables, VTTs and thunks in libiberty's words itself (upstream
/// #321), so on the vendored crate both post-fixes now find nothing to
/// rewrite; they stay because removing them would let a regression in the
/// crate reach rdex's names unseen.
///
/// **Bounded** (task H1, G6-2, G6-3): a name longer than
/// [`MAX_MANGLED_LENGTH`] is refused ([`DemangleError::TooLong`]); the
/// crate's own recursion counters (parse 96, print 128) are kept; the parse
/// also has a step budget, `STEPS_PER_BYTE` per byte of the name plus
/// `STEPS_BASE` — the crate is vendored for it (`vendor/cpp_demangle`, task
/// FUZZ), because the depth limit alone let a 67-byte name cost seconds and
/// 12 MB — and a name past it is [`DemangleError::Rejected`]; the print
/// has a visit budget, `VISITS_PER_BYTE` per byte written and read plus
/// `VISITS_BASE` (fix round 1: a node may be visited and write nothing), and
/// a print past it is [`DemangleError::Rejected`] too; the
/// demangler runs on the stack rdex sizes for them in a debug build — see
/// `demangle/own_stack.rs`; the rendering is written through a writer that stops at
/// [`MAX_DEMANGLED_LEN`] ([`DemangleError::RenderingTooLong`]).
pub fn itanium(name: &str) -> Result<String, DemangleError> {
    on_own_stack(Flavor::Itanium, name, MAX_MANGLED_LENGTH, itanium_here)
}

/// [`itanium`] on the current stack: only ever called on [`own_stack`]'s.
fn itanium_here(name: &str) -> Result<String, DemangleError> {
    let symbol = cpp_demangle::Symbol::new(name).map_err(|error| DemangleError::Rejected {
        flavor: Flavor::Itanium,
        input: name.to_string(),
        reason: error.to_string(),
    })?;
    let mut rendered = Capped::default();
    if let Err(error) =
        symbol.structured_demangle(&mut rendered, &cpp_demangle::DemangleOptions::default())
    {
        return Err(rendered.refusal(Flavor::Itanium, name, error));
    }
    // The libiberty spelling is a byte or a few longer than the crate's
    // (`{vtable(X)}` is 10 bytes around X, `vtable for X` 11), so the
    // ceiling is held again on the string that is returned (H1 fix round 1).
    let rewritten = libiberty_special_name(&rendered.text);
    if rewritten.len() > MAX_DEMANGLED_LEN {
        return Err(DemangleError::RenderingTooLong {
            flavor: Flavor::Itanium,
            input: name.to_string(),
            max: MAX_DEMANGLED_LEN,
        });
    }
    Ok(rewritten)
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
///
/// **Bounded** (task H1, G6-3): a name longer than [`MAX_MANGLED_LENGTH`] is
/// refused ([`DemangleError::TooLong`]); the rendering is written through a
/// writer that stops at [`MAX_DEMANGLED_LEN`] — a v0 back-reference chain
/// expands exponentially, and `rustc-demangle` stops only at its own
/// 1,000,000 bytes, which rdex used to allocate before its own cap was
/// checked ([`DemangleError::RenderingTooLong`]). Runs on `demangle/own_stack.rs` like
/// the other two.
pub fn rust(name: &str) -> Result<String, DemangleError> {
    on_own_stack(Flavor::Rust, name, MAX_MANGLED_LENGTH, rust_here)
}

/// [`rust`] on the current stack: only ever called on [`own_stack`]'s.
fn rust_here(name: &str) -> Result<String, DemangleError> {
    let demangled =
        rustc_demangle::try_demangle(name).map_err(|error| DemangleError::Rejected {
            flavor: Flavor::Rust,
            input: name.to_string(),
            reason: format!("{error:?}"),
        })?;
    let mut rendered = Capped::default();
    if let Err(error) = fmt::write(&mut rendered, format_args!("{demangled:#}")) {
        return Err(rendered.refusal(Flavor::Rust, name, error));
    }
    Ok(rendered.text)
}

/// Demangle a name of whichever flavour its prefix says, trying Rust before
/// Itanium for a `_Z` name because a legacy Rust name *is* an Itanium name.
///
/// `?` and `.?A` go to [`msvc`]; `_R` to [`rust`]; `_Z` to [`rust`] and,
/// when rustc-demangle refuses (no Rust hash), to [`itanium`]. Anything
/// else is [`DemangleError::NotMangled`].
///
/// Bounded like the flavour it routes to — one hop to `demangle/own_stack.rs` for the
/// whole routing, the Rust-then-Itanium retry included.
pub fn any(name: &str) -> Result<Demangled, DemangleError> {
    let (flavor, max) = if name.starts_with('?') || name.starts_with(".?A") {
        (Flavor::Msvc, MAX_MSVC_MANGLED_LENGTH)
    } else if name.starts_with("_R") {
        (Flavor::Rust, MAX_MANGLED_LENGTH)
    } else if name.starts_with("_Z") {
        (Flavor::Itanium, MAX_MANGLED_LENGTH)
    } else {
        return Err(DemangleError::NotMangled {
            input: name.to_string(),
        });
    };
    on_own_stack(flavor, name, max, any_here)
}

/// [`any`] on the current stack: only ever called on [`own_stack`]'s.
fn any_here(name: &str) -> Result<Demangled, DemangleError> {
    if name.starts_with('?') || name.starts_with(".?A") {
        return msvc_here(name).map(|name| Demangled {
            flavor: Flavor::Msvc,
            name,
        });
    }
    if name.starts_with("_R") {
        return rust_here(name).map(|name| Demangled {
            flavor: Flavor::Rust,
            name,
        });
    }
    if name.starts_with("_Z") {
        if let Ok(name) = rust_here(name) {
            return Ok(Demangled {
                flavor: Flavor::Rust,
                name,
            });
        }
        return itanium_here(name).map(|name| Demangled {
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
        // Non-class descriptors (wave 6 task 6): thrown and caught types.
        assert_eq!(msvc(".H").unwrap(), "int");
        assert_eq!(msvc(".PEAVFoo@ns@@").unwrap(), "class ns::Foo *");
        // A zero bound prints as dbghelp prints it (LLVM's spelling: `[]`).
        assert_eq!(msvc(".$$BY0A@H").unwrap(), "int [0]");
        assert_eq!(
            msvc("??_R0?AVFoo@ns@@@8").unwrap(),
            "class ns::Foo `RTTI Type Descriptor'"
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

    /// A pointer chain that fills [`MAX_MSVC_MANGLED_LENGTH`], demangled on
    /// this thread. `msvc` and `any` normally run on the helper stack; this
    /// calls the functions those two wrap, so the depth counter is the only
    /// thing between the name and this thread's stack.
    #[test]
    fn msvc_entry_points_refuse_a_cap_length_name_on_the_caller_stack() {
        let mut name = String::from("?x@@3");
        while name.len() + 3 <= MAX_MSVC_MANGLED_LENGTH {
            name.push_str("PEA");
        }
        while name.len() < MAX_MSVC_MANGLED_LENGTH {
            name.push('M');
        }
        assert_eq!(name.len(), MAX_MSVC_MANGLED_LENGTH);
        for (which, error) in [
            ("msvc_here", msvc_here(&name).unwrap_err()),
            ("any_here", any_here(&name).unwrap_err()),
        ] {
            let DemangleError::Rejected { reason, flavor, .. } = error else {
                panic!("{which} was not a rejection");
            };
            assert_eq!(flavor, Flavor::Msvc);
            assert!(
                reason.contains("depth limit"),
                "{which} refusal does not name the depth limit: {reason}"
            );
        }
        let mut descriptor = String::from(".");
        while descriptor.len() + 3 <= MAX_MSVC_MANGLED_LENGTH {
            descriptor.push_str("PEA");
        }
        while descriptor.len() < MAX_MSVC_MANGLED_LENGTH {
            descriptor.push('M');
        }
        assert_eq!(descriptor.len(), MAX_MSVC_MANGLED_LENGTH);
        let error = msvc_here(&descriptor).unwrap_err();
        let DemangleError::Rejected { reason, .. } = error else {
            panic!("descriptor path was not a rejection: {error}");
        };
        assert!(reason.contains("depth limit"), "descriptor path: {reason}");
    }

    /// Deepest type descriptor in the demangle oracle's shipped DLLs.
    /// The crate reports the depth each name reached (`Usage::depth`); a
    /// name past `Limits::max_depth` is counted in `refused`.
    #[test]
    fn shipped_type_descriptors_nest_within_the_depth_limit() {
        const MODULES: &[&str] = &[
            "C:\\Windows\\System32\\uiautomationcore.dll",
            "C:\\Windows\\System32\\Windows.UI.Xaml.dll",
            "C:\\Windows\\System32\\InputHost.dll",
            "C:\\Windows\\System32\\dbgeng.dll",
            "C:\\Windows\\System32\\TextInputFramework.dll",
            "C:\\Windows\\System32\\dbghelp.dll",
            "C:\\Windows\\System32\\windows.storage.dll",
            "C:\\Windows\\System32\\propsys.dll",
            "C:\\Windows\\System32\\d3d11.dll",
            "C:\\Windows\\System32\\combase.dll",
            "C:\\Windows\\System32\\mfc140u.dll",
            "C:\\Windows\\SysWOW64\\mfc140u.dll",
        ];
        let finder = memchr::memmem::Finder::new(b".?A");
        let mut deepest = 0usize;
        let mut deepest_at = String::new();
        let mut measured = 0usize;
        let mut refused = 0usize;
        let mut present = 0usize;
        for path in MODULES {
            let Ok(bytes) = std::fs::read(path) else {
                continue;
            };
            present += 1;
            for start in finder.find_iter(&bytes) {
                let rest = &bytes[start..];
                let Some(end) = memchr::memchr(0, rest) else {
                    continue;
                };
                let candidate = &rest[..end];
                let kind_ok = candidate.starts_with(b".?AV")
                    || candidate.starts_with(b".?AU")
                    || candidate.starts_with(b".?AW4");
                if !kind_ok
                    || !candidate.ends_with(b"@@")
                    || candidate.len() > 4096
                    || !candidate.iter().all(|byte| byte.is_ascii_graphic())
                {
                    continue;
                }
                let Ok(descriptor) = std::str::from_utf8(candidate) else {
                    continue;
                };
                let mut out = String::new();
                let (result, usage) = undname::demangle_into_measured(
                    descriptor,
                    undname::Flags::NO_DECORATIVE_RTTI_TYPE_DESCRIPTOR,
                    &msvc_limits(),
                    &mut out,
                );
                match result {
                    Ok(()) => {
                        let depth = usage.depth;
                        measured += 1;
                        if depth > deepest {
                            deepest = depth;
                            deepest_at = descriptor.to_string();
                        }
                    }
                    Err(undname::Error::DepthLimit { .. }) => refused += 1,
                    Err(_) => {}
                }
            }
        }
        assert!(
            present > 0,
            "none of the oracle's shipped DLLs could be read"
        );
        eprintln!(
            "shipped descriptors present={present} measured={measured} deepest={deepest} refused={refused} at={deepest_at}"
        );
        assert_eq!(
            refused, 0,
            "a shipped descriptor nests past the depth limit"
        );
        assert!(measured > 100, "measured {measured} descriptors");
        assert!((1..=undname::Limits::DEFAULT.max_depth).contains(&deepest));
    }
}
