//! rdex: the standing equivalence test (task DEMANGLE-UNDNAME, phase B).
//!
//! This crate is a hard fork of undname 2.1.2, not the release plus a patch,
//! so what it owes the release is not "the same answers" but "the same
//! answers except where a named change says otherwise". Every name of
//! `tests/equivalence.names` goes through this crate and through the pristine
//! release (the dev-dependency `undname_upstream`, `=2.1.2`), and every pair
//! that differs must fall in one of the named classes below. The count of
//! each class is pinned, so a change that moves a class, or starts a new
//! one, is a reviewed change to this file.
//!
//! `equivalence.names` is 12,638 names of DEMANGLE-EVAL's 1,221,711-name
//! corpus: every name on which phase A measured a difference (423), and every
//! 100th of the rest in byte order. The full corpus runs off-line (phase A's
//! `equiv`, `D:\wund\eval`); this file is its standing subset.

use std::collections::BTreeMap;

const NAMES: &str = include_str!("equivalence.names");
const UNNAMED: &str = "UNNAMED";

/// The pinned classes and their counts over `equivalence.names`.
const EXPECTED: &[(&str, usize)] = &[
    ("A4: a private (G/H) adjustor thunk is virtual", 335),
    (
        "A4/A5: a vftable/vbtable keeps its whole {for A's B} path (LLVM 3641e269)",
        46,
    ),
    (
        "A4: a bare ?$Name@args template name, refused before, renders as Name<args>",
        36,
    ),
    (
        "A4: a bare ?$Name@args template name, garbled before, renders as Name<args>",
        3,
    ),
    (
        "A5: a wide string literal refused earlier, by its byte count (LLVM d4c16424)",
        2,
    ),
    (
        "M2: a symbol missing its `?` is InvalidEncodedSymbol, no longer an I/O error",
        1,
    ),
];

fn fork(name: &str) -> Result<String, String> {
    undname::demangle(name, undname::Flags::empty()).map_err(|e| e.to_string())
}

fn pristine(name: &str) -> Result<String, String> {
    undname_upstream::demangle(name, undname_upstream::Flags::empty()).map_err(|e| e.to_string())
}

/// The template name of a bare `?$Name@args` type-stream name.
fn bare_template_ident(name: &str) -> Option<&str> {
    let rest = name.strip_prefix("?$")?;
    let ident = &rest[..rest.find('@')?];
    (!ident.is_empty()
        && ident
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_'))
    .then_some(ident)
}

/// Whether `rendered` is exactly a `Name<args>` rendering of `name`.
fn is_bare_template_rendering(name: &str, rendered: &str) -> bool {
    let Some(ident) = bare_template_ident(name) else {
        return false;
    };
    let Some(args) = rendered
        .strip_prefix(ident)
        .and_then(|r| r.strip_prefix('<'))
    else {
        return false;
    };
    let mut depth = 1usize;
    for (i, c) in args.char_indices() {
        match c {
            '<' => depth += 1,
            '>' => {
                depth -= 1;
                if depth == 0 {
                    return i + 1 == args.len();
                }
            }
            _ => {}
        }
    }
    false
}

/// The named class of a differing pair; `UNNAMED` when none claims it.
fn classify(name: &str, p: &Result<String, String>, f: &Result<String, String>) -> &'static str {
    match (p, f) {
        (Err(p), Err(f))
            if p == "unexpected end of file" && f == "failed to demangle encoded symbol" =>
        {
            "M2: a symbol missing its `?` is InvalidEncodedSymbol, no longer an I/O error"
        }
        (Err(p), Err(f))
            if p.contains("likely malicious") && f.contains("more nodes than its limit") =>
        {
            "M2a: the node cap is a named limit (NodeLimit), no longer MaliciousInput"
        }
        (Err(_), Err(f)) if name.starts_with("??_C@_1") && f.contains("string literal") => {
            "A5: a wide string literal refused earlier, by its byte count (LLVM d4c16424)"
        }
        (Ok(_), Err(f)) if f.starts_with("the name nests deeper than the depth limit") => {
            "A3 depth: refused past the depth limit"
        }
        (Ok(_), Err(f))
            if f.starts_with("the demangled name would be longer than the output limit") =>
        {
            "A3 output: refused past the output limit"
        }
        (Ok(_), Err(f))
            if f.starts_with("printing the name would use more stack than its limit") =>
        {
            "A3 output stack: refused past the walk's stack limit"
        }
        (Ok(_), Err(f)) if f.starts_with("the name needs more memory than its budget") => {
            "A3 memory: refused past the arena budget"
        }
        (Ok(_), Err(f)) if f.starts_with("the name needs more work than its budget") => {
            "A3 work: refused past the work budget"
        }
        (Ok(_), Err(f)) if f.starts_with("the name has more nodes than its limit") => {
            "A3 nodes: refused past the node limit"
        }
        (Ok(_), Err(f)) if name.starts_with("??_C@_1") && f.contains("string literal") => {
            "A5: a wide string literal with an odd or overrun byte count is refused (LLVM d4c16424)"
        }
        (Err(_), Ok(f)) if is_bare_template_rendering(name, f) => {
            "A4: a bare ?$Name@args template name, refused before, renders as Name<args>"
        }
        (Ok(_), Ok(f)) if is_bare_template_rendering(name, f) => {
            "A4: a bare ?$Name@args template name, garbled before, renders as Name<args>"
        }
        (Ok(p), Ok(f))
            if p.ends_with("'}")
                && p.contains("{for `")
                && f.starts_with(&p[..p.len() - 2])
                && f[p.len() - 2..].starts_with("'s `") =>
        {
            "A4/A5: a vftable/vbtable keeps its whole {for A's B} path (LLVM 3641e269)"
        }
        (Ok(p), Ok(f))
            if p.starts_with("[thunk]: private: ")
                && p.replacen("[thunk]: private: ", "[thunk]: private: virtual ", 1) == *f =>
        {
            "A4: a private (G/H) adjustor thunk is virtual"
        }
        (Err(_), Ok(f))
            if (name.starts_with("??_R0$$B") || name.starts_with(".$$B")) && f.contains('[') =>
        {
            "B: an array type descriptor takes the `$$B` array marker"
        }
        _ => UNNAMED,
    }
}

#[test]
fn a_garbled_bare_template_rendering_is_unnamed() {
    let name = "?$StronglyTypedEntryNode@$1?ComProxyStubRegistration@NodeSpec@RegistrationStore@@2U12@BUComProxyStubRegistrationEntryProperties@@W4ComProxyStubRegistrationEntryPropertyFlags@@";
    let garbled = "public: static struct NodeSpec::$1?ComProxyStubRegistration const RegistrationStore::NodeSpec::$1?ComProxyStubRegistration::$StronglyTypedEntryNode".to_string();
    let good = "StronglyTypedEntryNode<&public: static struct NodeSpec::ComProxyStubRegistration const RegistrationStore::NodeSpec::ComProxyStubRegistration, struct ComProxyStubRegistrationEntryProperties, enum ComProxyStubRegistrationEntryPropertyFlags>".to_string();
    assert_eq!(
        classify(name, &Ok(garbled.clone()), &Ok(garbled.clone() + " ")),
        UNNAMED
    );
    assert_eq!(
        classify(name, &Ok(garbled.clone()), &Ok(good.clone() + "::x")),
        UNNAMED
    );
    assert_eq!(
        classify(name, &Ok(garbled.clone()), &Ok("Other<int>".into())),
        UNNAMED
    );
    assert_ne!(classify(name, &Ok(garbled), &Ok(good)), UNNAMED);
}

#[test]
fn every_difference_from_the_release_is_a_named_change() {
    let mut classes: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut unnamed = Vec::new();
    let mut names = 0usize;
    for name in NAMES.lines().filter(|l| !l.is_empty()) {
        names += 1;
        let (p, f) = (pristine(name), fork(name));
        if p == f {
            continue;
        }
        let class = classify(name, &p, &f);
        *classes.entry(class).or_default() += 1;
        if class == UNNAMED {
            unnamed.push(format!("  `{name}`\n    2.1.2: {p:?}\n    fork:  {f:?}"));
        }
    }
    assert!(names > 12_000, "only {names} names");
    assert!(
        unnamed.is_empty(),
        "{} differences from undname 2.1.2 fall in no named class:\n{}",
        unnamed.len(),
        unnamed.join("\n")
    );
    let expected: BTreeMap<&str, usize> = EXPECTED.iter().copied().collect();
    let got: BTreeMap<&str, usize> = classes.iter().map(|(k, v)| (*k, *v)).collect();
    assert_eq!(
        got, expected,
        "the classes moved: update EXPECTED in a reviewed commit, saying why"
    );
}
