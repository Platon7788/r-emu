//! The spelling rules and cause recognisers that decide whether an MSVC
//! demangler and dbghelp's `UnDecorateSymbolName` say the same thing
//! (task DEMANGLE-UNDNAME, phase B). Taken from DEMANGLE-EVAL's harness
//! (`D:\wdem\eval\src\lib.rs`, 2026-09-28), which measured them over
//! 1,221,711 names; `docs/demangle-eval-2026-09.md` counts each rule.
//!
//! Shared by `tests/demangle_host_oracle.rs` (the gate's sample leg and the
//! RTTI legs) and `examples/demangle_eval.rs` (the full off-line run), so
//! the gate and the dated figures judge a pair by the same code.
//!
//! * [`verdict`]: exact, exact modulo ` __ptr64`, spelling-only (the
//!   cumulative [`SPELLING_RULES`]), wrong meaning, or one side refused.
//! * [`wrong_meaning_cause`]: which named cause a wrong-meaning pair is, the
//!   label saying which side is right where the grammar decides it.
//! * [`constructs`]: the constructs a name carries, for stratifying samples.

#![allow(dead_code)]

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Verdict {
    /// Byte-identical to the host.
    Exact,
    /// Identical once the host's ` __ptr64` is removed (rdex's declared contract).
    ExactModPtr64,
    /// Same meaning, different spelling: blanks, `class`/`struct`/`union`/`enum`
    /// keywords, `__ptr64`, calling-convention placement, `__int64`/`int64_t`.
    SpellingOnly,
    /// Different text after all spelling normalisation.
    WrongMeaning,
    /// The demangler refused and the host answered.
    Refused,
    /// The host refused and the demangler answered.
    HostRefused,
    /// Both refused.
    BothRefused,
}

impl Verdict {
    pub fn name(self) -> &'static str {
        match self {
            Verdict::Exact => "exact",
            Verdict::ExactModPtr64 => "exact-mod-ptr64",
            Verdict::SpellingOnly => "spelling-only",
            Verdict::WrongMeaning => "wrong-meaning",
            Verdict::Refused => "refused",
            Verdict::HostRefused => "host-refused",
            Verdict::BothRefused => "both-refused",
        }
    }
}

const CALLING_CONVENTIONS: &[&str] = &[
    "__cdecl",
    "__stdcall",
    "__thiscall",
    "__fastcall",
    "__vectorcall",
    "__clrcall",
    "__pascal",
    "__eabi",
    "__swift_1",
    "__swift_2",
    "__swift_3",
    "__swift_4",
    "__regcall",
];

/// The spelling rules, cumulative, in the order they are tried. A pair of
/// renderings is "spelling-only" at the first level whose key makes them
/// equal; every level also drops all blanks.
pub const SPELLING_RULES: &[&str] = &[
    "blanks+__ptr64",
    "class/struct/union/enum keywords",
    "calling-convention placement",
    "__int64 vs int64_t",
    "special-name wording (dtor/destructor, ctor/constructor, RTTI suffix, dbghelp's vcall ' }' tail)",
    "zero array bound [0] vs [], vtordisp offset signed vs unsigned",
    "redundant text: extern \"C\" in a local scope, a conversion operator's return type",
];

fn level_key(s: &str, level: usize) -> (String, Vec<&'static str>) {
    let mut t = s.replace("__ptr64", " ");
    if level >= 1 {
        for kw in [
            "class ",
            "struct ",
            "union ",
            "enum ",
            "coclass ",
            "cointerface ",
        ] {
            t = replace_word_prefix(&t, kw);
        }
    }
    let mut convs = Vec::new();
    if level >= 2 {
        // Review M4: the conventions in the order they appear, not as a
        // multiset, so two renderings that give the same conventions to
        // different functions do not agree here.
        let mut found: Vec<(usize, &'static str)> = Vec::new();
        for c in CALLING_CONVENTIONS {
            found.extend(t.match_indices(c).map(|(at, _)| (at, *c)));
        }
        found.sort_unstable();
        convs.extend(found.iter().map(|&(_, c)| c));
        for c in CALLING_CONVENTIONS {
            t = t.replace(c, " ");
        }
    }
    if level >= 3 {
        t = t
            .replace("uint64_t", "unsigned __int64")
            .replace("int64_t", "__int64");
    }
    if level >= 4 {
        t = t
            .replace(" dtor'", " destructor'")
            .replace(" dtor iterator'", " destructor iterator'")
            .replace(" ctor closure'", " constructor closure'")
            .replace(" ctor iterator'", " constructor iterator'")
            .replace("`vbase dtor'", "`vbase destructor'")
            .replace("::`RTTI Type Descriptor'", " `RTTI Type Descriptor'")
            .replace("{flat}}' }'", "{flat}}")
            .replace("`EH ", "`eh ");
    }
    if level >= 5 {
        t = t.replace("[0]", "[]");
        t = signed_vtordisp(&t);
    }
    if level >= 6 {
        t = t.replace("`extern \"C\" ", "`");
    }
    (t.chars().filter(|c| !c.is_whitespace()).collect(), convs)
}

/// `vtordisp{4294967292,` → `vtordisp{-4,`: dbghelp prints the 32-bit offset unsigned.
fn signed_vtordisp(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(at) = rest.find("vtordisp") {
        let (head, tail) = rest.split_at(at);
        out.push_str(head);
        let brace = tail.find('{').map(|b| b + 1).unwrap_or(tail.len());
        out.push_str(&tail[..brace]);
        let mut body = &tail[brace..];
        // up to two comma-separated numbers
        for _ in 0..3 {
            let digits = body
                .bytes()
                .take_while(|b| b.is_ascii_digit() || *b == b'-')
                .count();
            if digits > 0 {
                let num = &body[..digits];
                match num.parse::<u64>() {
                    Ok(v) if (1 << 31..1 << 32).contains(&v) => {
                        out.push_str(&((v as u32) as i32).to_string())
                    }
                    _ => out.push_str(num),
                }
                body = &body[digits..];
            }
            if let Some(stripped) = body.strip_prefix(',') {
                out.push(',');
                body = stripped.trim_start();
            } else {
                break;
            }
        }
        rest = body;
    }
    out.push_str(rest);
    out
}

/// The level of [`SPELLING_RULES`] at which `host` and `ours` agree, if any.
pub fn spelling_level(name: &str, host: &str, ours: &str) -> Option<usize> {
    for level in 0..SPELLING_RULES.len() {
        let (h, o) = (level_key(host, level), level_key(ours, level));
        if h == o {
            return Some(level);
        }
        if level == SPELLING_RULES.len() - 1 && h.1 == o.1 && name.contains("??B") {
            // A conversion operator: LLVM writes its return type, dbghelp does
            // not. Remove the operator's type from before `::operator` on the
            // side that has it, and compare.
            for (with, without) in [(ours, host), (host, ours)] {
                if let Some(stripped) = without_conversion_return_type(with)
                    && level_key(&stripped, level) == level_key(without, level)
                {
                    return Some(level);
                }
            }
        }
    }
    None
}

/// `with` less a conversion operator's return type, where LLVM writes it:
/// the operator's own type, a blank and a calling convention, before the
/// name (`public: int __cdecl S::operator int(void)`). Review M4: anchored
/// to that position; the type's first occurrence anywhere before
/// `::operator` (inside a template argument, say) is not removed.
fn without_conversion_return_type(with: &str) -> Option<String> {
    let at = with.rfind("::operator ")?;
    let after = &with[at + "::operator ".len()..];
    let ty = &after[..after.rfind('(')?];
    if ty.is_empty() {
        return None;
    }
    CALLING_CONVENTIONS.iter().find_map(|cc| {
        let pattern = format!("{ty} {cc} ");
        let pos = with[..at].find(&pattern)?;
        let mut stripped = with.to_string();
        stripped.replace_range(pos..pos + ty.len() + 1, "");
        Some(stripped)
    })
}

/// Why a wrong-meaning pair differs: an ordered list of recognisers over the
/// fully normalised keys. The first that fires names the pair's cause; the
/// labels say which side is right where the grammar decides it.
pub fn wrong_meaning_cause(name: &str, host: &str, ours: &str) -> &'static str {
    let (h, o) = (spelling_key(host).0, spelling_key(ours).0);
    let strip = |s: &str, words: &[&str]| -> String {
        let mut t = s.to_string();
        for w in words {
            t = t.replace(w, "");
        }
        t
    };
    if (name.starts_with("??_7") || name.starts_with("??_8"))
        && host.contains("'s `")
        && !ours.contains("'s `")
    {
        return "vftable/vbtable `{for `A's `B'}`: the path after the first class dropped";
    }
    if (host.contains("`adjustor{") && !ours.contains("adjustor{"))
        || (host.contains("`vtordisp") && !ours.contains("vtordisp"))
    {
        return "thunk: the `adjustor{n}`/`vtordisp{..}` offset dropped (two thunks print alike)";
    }
    if host.starts_with("[thunk]") && h.replacen("virtual", "", 1) == o {
        return "thunk: `virtual` dropped from an adjustor thunk's function class";
    }
    if o.contains("constconst") {
        return "`const const`: a const pointer's cv printed twice (the pointee's type lost its place)";
    }
    if (ours.contains("& const")
        || ours.contains("& volatile")
        || ours.contains("&const")
        || ours.contains("&volatile"))
        && (host.contains("__unaligned") || host.contains("__restrict"))
    {
        return "`__unaligned`/`__restrict` pointer rendered as a reference (`& const`/`& volatile`)";
    }
    if host.contains("__restrict") && !ours.contains("__restrict") {
        return "`__restrict` lost (the modifier read as a type code)";
    }
    if (ours.contains("::ctor<")
        || ours.contains("::dtor<")
        || ours.contains("::ctor(")
        || ours.contains("::~dtor"))
        && !host.contains("::ctor")
    {
        return "templated constructor/destructor printed as `ctor<…>`/`dtor<…>` instead of the class name";
    }
    let (ha, oa) = diff_signature(&h, &o, usize::MAX);
    if !ha.is_empty()
        && !oa.is_empty()
        && ha.bytes().all(|b| b.is_ascii_digit() || b == b'-')
        && oa.bytes().all(|b| b.is_ascii_digit() || b == b'-')
    {
        return "a number printed differently (64-bit template argument truncated)";
    }
    let numbers_masked = |s: &str| {
        let mut out = String::with_capacity(s.len());
        let mut in_num = false;
        for c in s.chars() {
            if c.is_ascii_digit() || (c == '-' && !in_num) {
                if !in_num {
                    out.push('#');
                    in_num = true;
                }
            } else {
                in_num = false;
                out.push(c);
            }
        }
        out
    };
    if numbers_masked(&h) == numbers_masked(&o) {
        return "a number printed differently (64-bit template argument truncated, or signed where dbghelp is unsigned)";
    }
    if ha.starts_with('&') && !oa.starts_with('&') {
        return "template argument `&symbol` (address of a function/variable) printed as a type";
    }
    let cv = ["const", "volatile", "__restrict", "__unaligned"];
    if strip(&h, &cv) == strip(&o, &cv) {
        let count = |s: &str| cv.iter().map(|w| s.matches(w).count()).sum::<usize>();
        return match count(&o).cmp(&count(&h)) {
            std::cmp::Ordering::Greater => {
                "cv-qualifier on a pointer/declarator: the demangler prints one dbghelp omits"
            }
            std::cmp::Ordering::Less => {
                "cv-qualifier on a pointer/declarator: dbghelp prints one the demangler omits"
            }
            std::cmp::Ordering::Equal => {
                "cv-qualifiers in a different order (`__restrict const` / `const __restrict`)"
            }
        };
    }
    if name.starts_with("??__") || name.contains("??__E") || name.contains("??__F") {
        let mut a: Vec<char> = h.chars().filter(|c| *c != '`' && *c != '\'').collect();
        let mut b: Vec<char> = o.chars().filter(|c| *c != '`' && *c != '\'').collect();
        a.sort_unstable();
        b.sort_unstable();
        if a == b {
            return "dynamic initializer/atexit of a local static: same parts, arranged differently";
        }
    }
    {
        let q = |s: &str| {
            s.chars()
                .filter(|c| *c != '`' && *c != '\'')
                .collect::<String>()
        };
        if q(&h) == q(&o) {
            return "quotes only (a stray ` or ' in one rendering)";
        }
    }
    if host.contains("<,") || host.contains(",>") || host.contains("<>") {
        return "empty pack `$$V`/`$$Z`: dbghelp prints an empty argument";
    }
    if name.starts_with("??_R0")
        && (ours.contains("`RTTI Type Descriptor')") || host.contains(") `RTTI"))
    {
        return "`??_R0` of a function type: where the special name sits in the declarator";
    }
    if name.contains("?B") && host.contains("::operator") {
        return "conversion operator: return type / declarator arrangement";
    }
    if host.contains("'[::") {
        return "local-scope number `?IJ@` (encoded) misread by dbghelp as a name (dbghelp wrong)";
    }
    if ours.contains("$1?") || ours.contains("::$") {
        return "a `$1?symbol` template argument in a template *name* garbled";
    }
    if host.contains("__preserve_none") && ours.contains("__pascal") {
        return "calling-convention code `C`: dbghelp 10.0.28000 prints `__preserve_none`, LLVM `__pascal`";
    }
    if ours.matches("extern \"C\"").count() > host.matches("extern \"C\"").count() {
        return "`extern \"C\"` printed for a local static of an extern \"C\" function";
    }
    if name.contains("?$TSS") && !ours.contains("$TSS") {
        return "thread-safe-static guard `$TSS<n>` garbled";
    }
    if (name.contains("P8") || name.contains("$$A6") || name.contains("P6")) && host.contains(")(")
    {
        return "back-reference inside a function / member-function-pointer type resolved to the wrong entry";
    }
    "other"
}

/// Back-compat: the fully normalised key.
pub fn spelling_key(s: &str) -> (String, Vec<&'static str>) {
    level_key(s, SPELLING_RULES.len() - 1)
}

fn replace_word_prefix(s: &str, kw: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(at) = rest.find(kw) {
        out.push_str(&rest[..at]);
        let prev = out.chars().last();
        let is_word = prev.is_none_or(|c| !(c.is_alphanumeric() || c == '_'));
        if !is_word {
            out.push_str(kw);
        }
        rest = &rest[at + kw.len()..];
    }
    out.push_str(rest);
    out
}

pub fn verdict(name: &str, host: Option<&str>, ours: &Result<String, String>) -> Verdict {
    // A string literal: dbghelp prints `string' and nothing else; LLVM's
    // renderer prints the literal's (possibly truncated) contents. Same
    // object, more text: spelling, not meaning.
    if name.starts_with("??_C@")
        && host == Some("`string'")
        && ours.as_ref().is_ok_and(|o| {
            let o = o.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '8');
            o.starts_with('"')
        })
    {
        return Verdict::SpellingOnly;
    }
    match (host, ours) {
        (None, Err(_)) => Verdict::BothRefused,
        (None, Ok(_)) => Verdict::HostRefused,
        (Some(_), Err(_)) => Verdict::Refused,
        (Some(h), Ok(o)) => {
            if h == o {
                Verdict::Exact
            } else if h.replace(" __ptr64", "") == *o {
                Verdict::ExactModPtr64
            } else if spelling_level(name, h, o).is_some() {
                Verdict::SpellingOnly
            } else {
                Verdict::WrongMeaning
            }
        }
    }
}

/// Constructs a name carries, from its mangling and the host's rendering.
/// The first one listed is the name's primary construct for grouping.
pub fn constructs(mangled: &str, host: Option<&str>) -> Vec<&'static str> {
    let h = host.unwrap_or("");
    let mut v = Vec::new();
    let m = mangled;
    if m.starts_with("??_C@") {
        v.push("string-literal");
    }
    if m.starts_with("??@") {
        v.push("md5");
    }
    if m.starts_with("??_9") || h.contains("vcall") {
        v.push("vcall-thunk");
    }
    if h.contains("vtordisp") || h.contains("adjustor") || h.contains("`vtordispex") {
        v.push("adjustor-thunk");
    }
    if m.starts_with(".?A") {
        v.push("rtti-type-descriptor");
    } else if m.starts_with("??_R") {
        v.push("rtti-symbol");
    }
    if m.starts_with("??_7") || m.starts_with("??_8") || m.starts_with("??_S") {
        v.push("vftable");
    }
    if m.starts_with("??__E")
        || m.starts_with("??__F")
        || m.starts_with("??__J")
        || h.contains("dynamic initializer")
        || h.contains("dynamic atexit")
    {
        v.push("init-fini");
    }
    if m.contains("?$TSS")
        || m.starts_with("??_B")
        || h.contains("local static guard")
        || h.contains("local static thread guard")
    {
        v.push("local-static-guard");
    }
    if m.contains("<lambda_") || h.contains("<lambda_") {
        v.push("lambda");
    }
    if m.contains("?A0x") || h.contains("`anonymous namespace'") {
        v.push("anonymous-namespace");
    }
    if m.contains("$$Q") || h.contains("&&") {
        v.push("rvalue-ref");
    }
    if h.contains("auto") || h.contains("decltype") || m.contains("$$T") || h.contains("nullptr") {
        v.push("cxx11-auto-decltype-nullptr");
    }
    if m.contains("_E") && h.contains("noexcept") {
        v.push("noexcept");
    }
    if h.contains("::*") {
        v.push("member-pointer");
    }
    if h.contains("__restrict") {
        v.push("restrict");
    }
    if h.contains("__unaligned") {
        v.push("unaligned");
    }
    if m.contains("$0")
        || m.contains("$1")
        || m.contains("$2")
        || m.contains("$E")
        || m.contains("$F")
        || m.contains("$G")
        || m.contains("$H")
        || m.contains("$I")
        || m.contains("$J")
        || m.contains("$M")
        || m.contains("$S")
    {
        v.push("non-type-template-arg");
    }
    if m.contains("$$A")
        || m.contains("$$B")
        || m.contains("$$C")
        || m.contains("$$Y")
        || m.contains("$$V")
        || m.contains("$$Z")
        || m.contains("$$$V")
    {
        v.push("$$-type-codes");
    }
    if h.contains("char8_t")
        || h.contains("char16_t")
        || h.contains("char32_t")
        || m.contains("_Q")
        || m.contains("_S")
        || m.contains("_U")
    {
        v.push("char-types");
    }
    if m.starts_with("??$") || m.starts_with("?$") || m.contains("?$") {
        v.push("template");
    }
    if m.starts_with("??") {
        v.push("operator-or-special");
    }
    if v.is_empty() {
        v.push("plain");
    }
    v
}

/// The region two renderings differ in, after the common prefix and suffix
/// are dropped: a coarse signature to group disagreements by.
pub fn diff_signature(host: &str, ours: &str, width: usize) -> (String, String) {
    let a: Vec<char> = host.chars().collect();
    let b: Vec<char> = ours.chars().collect();
    let mut p = 0;
    while p < a.len() && p < b.len() && a[p] == b[p] {
        p += 1;
    }
    let mut s = 0;
    while s < a.len() - p && s < b.len() - p && a[a.len() - 1 - s] == b[b.len() - 1 - s] {
        s += 1;
    }
    let cut = |v: &[char]| -> String {
        let mid: String = v.iter().collect();
        if mid.chars().count() > width {
            mid.chars().take(width).collect::<String>() + "…"
        } else {
            mid
        }
    };
    (cut(&a[p..a.len() - s]), cut(&b[p..b.len() - s]))
}

// ---------------------------------------------------------------------------
// Phase C: exact agreement in the default style (`OutputStyle::Dbghelp`)
// ---------------------------------------------------------------------------

/// dbghelp's text in the shape the default style promises to match: its
/// ` __ptr64` tokens dropped, nothing else touched.
pub fn exact_reference(host: &str) -> String {
    host.replace(" __ptr64", "")
}

/// Whether rdex's answer is dbghelp's text exactly (modulo ` __ptr64`).
pub fn is_exact(host: Option<&str>, ours: &Result<String, String>) -> bool {
    matches!((host, ours), (Some(h), Ok(o)) if exact_reference(h) == *o)
}

/// The kind of a row that is not exact.
pub fn residual_kind(host: Option<&str>, ours: &Result<String, String>) -> &'static str {
    match (host, ours) {
        (Some(_), Ok(_)) => "differs",
        (Some(_), Err(_)) => "rdex-refuses",
        (None, Ok(_)) => "dbghelp-refuses",
        (None, Err(_)) => "both-refuse",
    }
}

/// FNV-1a 64 of rdex's answer, as `known.tsv` pins it: the rendering, or
/// `error: ` and the refusal's reason. Any change to what rdex says about a
/// named name changes this (review M1).
pub fn rendering_digest(ours: &Result<String, String>) -> String {
    let text = match ours {
        Ok(s) => s.clone(),
        Err(e) => format!("error: {e}"),
    };
    let h = text.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
    });
    format!("{h:016x}")
}

/// Every label of a residual row starts with one of these: which side is
/// right, or that the pair has no verdict (review M3).
pub const LABEL_VERDICTS: &[&str] = &["rdex right: ", "dbghelp right: ", "no verdict: "];

/// Whether `name` is a variable: after a name, a storage-class digit `0`-`4`
/// followed by the variable's type (`@@3PEBGEB`, `@4QAY0L@`, `@3AEBU`), not
/// a back-reference digit (`@2@`).
fn is_variable(name: &str) -> bool {
    let b = name.as_bytes();
    b.windows(3).any(|w| {
        w[0] == b'@'
            && (b'0'..=b'4').contains(&w[1])
            && (w[2].is_ascii_uppercase() || w[2] == b'?' || w[2] == b'$')
    })
}

/// LLVM's own list of invalid manglings, the inputs of
/// `vendor/undname/tests/llvm/invalid-manglings.test`.
const LLVM_INVALID: &str =
    include_str!("../../../vendor/undname/tests/llvm/invalid-manglings.test");

fn llvm_holds_invalid(name: &str) -> bool {
    LLVM_INVALID
        .lines()
        .any(|l| !l.is_empty() && !l.starts_with(';') && l == name)
}

/// The named, who-is-right label of a row that is not exact (review M3).
pub fn residual_label(name: &str, host: Option<&str>, ours: &Result<String, String>) -> String {
    let host = host.map(exact_reference);
    match (host.as_deref(), ours) {
        (None, Err(_)) => "no verdict: both refuse".into(),
        (None, Ok(_)) => {
            "no verdict: dbghelp refuses; rdex's rendering is pinned by its digest".into()
        }
        (Some(h), Err(e)) => {
            if llvm_holds_invalid(name) {
                format!(
                    "rdex right: LLVM's invalid-manglings.test holds it invalid; rdex refuses: {e}"
                )
            } else if h.contains("??") {
                format!("rdex right: dbghelp guesses (its text has `??` holes); rdex refuses: {e}")
            } else {
                format!("dbghelp right: dbghelp renders it; rdex refuses: {e}")
            }
        }
        (Some(h), Ok(o)) => differs_label(name, h, o),
    }
}

fn differs_label(name: &str, h: &str, o: &str) -> String {
    let blanks = |s: &str| s.chars().filter(|c| !c.is_whitespace()).collect::<String>();
    if blanks(h) == blanks(o) {
        return "no verdict: blank placement only, where dbghelp's spacing follows a rule the style does not model".into();
    }
    let cv = ["const", "volatile", "__restrict", "__unaligned"];
    let strip = |s: &str| {
        let mut t = blanks(s);
        for w in cv {
            t = t.replace(w, "");
        }
        t
    };
    if strip(h) == strip(o) {
        let count = |s: &str| cv.iter().map(|w| s.matches(w).count()).sum::<usize>();
        if is_variable(name) {
            // Review round 2, I-A: cl.exe witnesses it (vendor/undname/tests/
            // compiler_witness.rs): `const int* p1` is `?p1@@3PEBHEB`,
            // `int* const p2` is `?p2@@3QEAHEA`.
            return "rdex right: dbghelp reads the trailing pointee cv as the variable's own"
                .into();
        }
        if count(o) > count(h) {
            return "rdex right: a pointer's cv is its letter (Q/R/S) as mangled, on a return value, an array element or a template argument; dbghelp drops it".into();
        }
        return "dbghelp right: a cv-qualifier the mangling carries, which rdex drops".into();
    }
    if h.contains("'[::") {
        return "rdex right: dbghelp misreads an encoded local-scope number (`?IJ@`) as a name"
            .into();
    }
    if h.contains("<,") || h.contains(",>") || h.contains("<>") {
        return "rdex right: an empty pack (`$$V`, `$$Z`) has no argument; dbghelp prints an empty one".into();
    }
    if h.contains("__preserve_none") && o.contains("__pascal") {
        return "rdex right: code `C` is `__pascal` in LLVM and clang's mangler; dbghelp 10.0.28000 reads it as `__preserve_none`".into();
    }
    if name.starts_with('.') && h.contains("()") {
        return "rdex right: the reference is built through a variable (`?rdex_rtti_type@@3...A`), whose name dbghelp puts in parentheses".into();
    }
    format!("UNLABELLED ({})", wrong_meaning_cause(name, h, o))
}

#[cfg(test)]
mod judge_tests {
    use super::*;

    /// Review M4: the same conventions on different functions are not a
    /// spelling difference.
    #[test]
    fn calling_conventions_are_compared_in_order() {
        let host = "void __cdecl f(void (__stdcall*)(int))";
        let ours = "void __stdcall f(void (__cdecl*)(int))";
        assert_eq!(spelling_level("?f@@YAXP6GXH@Z@Z", host, ours), None);
        let moved = "void __cdecl f(void (__stdcall *)(int))";
        assert_eq!(spelling_level("?f@@YAXP6GXH@Z@Z", host, moved), Some(0));
    }

    /// Review M4: a conversion operator's return type is removed only where
    /// LLVM writes it, before the calling convention, not wherever the type
    /// first occurs (here, inside a template argument).
    #[test]
    fn the_conversion_operator_strip_is_anchored() {
        let name = "??B?$S@H@@QEAAHXZ";
        let host = "public: __cdecl S<int>::operator int(void)";
        assert!(
            spelling_level(name, host, "public: int __cdecl S<int>::operator int(void)").is_some()
        );
        assert_eq!(
            spelling_level(name, host, "public: __cdecl S<>::operator int(void)"),
            None
        );
    }
}
