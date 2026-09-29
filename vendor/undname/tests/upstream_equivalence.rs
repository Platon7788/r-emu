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
//!
//! `CRAFTED` is the second list (review I2, phase B fix round 1): the inputs
//! of `dbghelp_fixes.rs` and `unreached_paths.rs`. A change no corpus name
//! reaches, the `?__I` name and the `$$B` descriptor among them, is invisible
//! to the first list; this one sees it, and pins it by its own counts.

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

/// The inputs of `dbghelp_fixes.rs` and `unreached_paths.rs`.
const CRAFTED: &[&str] = &[
    // dbghelp_fixes.rs
    "??_EA@@G7EAAPEAXI@Z",
    "?f@A@@H7EAAHXZ",
    "?f@A@@O7EAAHXZ",
    "??_7A@@6BB@@C@@@",
    "??_7CRemoteRenderTarget@@6BIRenderTarget@@CRenderTarget@@@",
    "?$HasTypeIdentity@VClientCall@@",
    "?$ReverseIterator@$01",
    "?$StronglyTypedEntryNode@$1?ComProxyStubRegistration@NodeSpec@RegistrationStore@@2U12@BUComProxyStubRegistrationEntryProperties@@W4ComProxyStubRegistrationEntryPropertyFlags@@",
    "??_R0$$BY0A@H@8",
    ".$$BY0A@H",
    "?f@S@@AAEXXZ",
    "?f@S@@BAEXXZ",
    "?f@S@@CAXXZ",
    "?f@S@@DAXXZ",
    "?f@S@@EAEXXZ",
    "?f@S@@FAEXXZ",
    "?f@S@@G7AEXXZ",
    "?f@S@@H7AEXXZ",
    "?f@S@@IAEXXZ",
    "?f@S@@JAEXXZ",
    "?f@S@@KAXXZ",
    "?f@S@@LAXXZ",
    "?f@S@@MAEXXZ",
    "?f@S@@NAEXXZ",
    "?f@S@@O7AEXXZ",
    "?f@S@@P7AEXXZ",
    "?f@S@@QAEXXZ",
    "?f@S@@RAEXXZ",
    "?f@S@@SAXXZ",
    "?f@S@@TAXXZ",
    "?f@S@@UAEXXZ",
    "?f@S@@VAEXXZ",
    "?f@S@@W7AEXXZ",
    "?f@S@@X7AEXXZ",
    "?f@@YAXXZ",
    "?f@@ZAXXZ",
    // unreached_paths.rs
    "?f@A@@$0PPPPPPPM@A@AEXXZ",
    "?f@A@@$1PPPPPPPM@A@AEXXZ",
    "?f@A@@$2PPPPPPPM@A@AEXXZ",
    "?f@A@@$3PPPPPPPM@A@AEXXZ",
    "?f@A@@$4PPPPPPPM@A@AEXXZ",
    "?f@A@@$5PPPPPPPM@A@AEXXZ",
    "?f@@YMXXZ",
    "?f@@YNXXZ",
    "?f@@YOXXZ",
    "?f@@YPXXZ",
    "?f@@YSXXZ",
    "?f@@YWXXZ",
    "?f@S@@QEIAAXXZ",
    "?f@S@@QEFAAXXZ",
    "??__AS@@QAEXXZ",
    "??__BS@@QAEXXZ",
    "??__DS@@QAEXXZ",
    "??__HS@@QAEXXZ",
    "??__IS@@QAEXXZ",
    "??_B?1??f@@YAXXZ@4IA",
    "??_B?1??f@@YAXXZ@51",
    "??_C@_01CNACBAHC@?$AB?$AA@",
    "??_C@_00CNPNBAHC@?$AA@",
    "??_C@_02CNPNBAHC@?$AA?$AA@",
    "??_C@_1BA@KFOBIOMM@?$AAT?$AAE?$AAS?$AAT?$AA?$AA@",
];

/// The pinned classes and their counts over `CRAFTED`.
const EXPECTED_CRAFTED: &[(&str, usize)] = &[
    ("A4: a private (G/H) adjustor thunk is virtual", 4),
    (
        "A4/A5: a vftable/vbtable keeps its whole {for A's B} path (LLVM 3641e269)",
        2,
    ),
    (
        "A4: a bare ?$Name@args template name, refused before, renders as Name<args>",
        2,
    ),
    (
        "A4: a bare ?$Name@args template name, garbled before, renders as Name<args>",
        1,
    ),
    (
        "B: ?__I is the managed vector copy constructor iterator, not vbase (dbghelp)",
        1,
    ),
    (
        "B: an array type descriptor takes the `$$B` array marker",
        2,
    ),
];

fn fork(name: &str) -> Result<String, String> {
    undname::demangle(name, undname::Flags::LLVM_STYLE).map_err(|e| e.to_string())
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
        (Ok(p), Ok(f))
            if name.starts_with("??__I")
                && p.contains("`managed vector vbase copy constructor iterator'")
                && p.replace("managed vector vbase copy", "managed vector copy") == *f =>
        {
            "B: ?__I is the managed vector copy constructor iterator, not vbase (dbghelp)"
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

/// Every pair of `names` that differs, classified; red on an unnamed one
/// and on counts other than `expected`.
fn check(label: &str, names_in: &[&str], floor: usize, expected: &[(&str, usize)]) {
    let mut classes: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut unnamed = Vec::new();
    let mut names = 0usize;
    for &name in names_in {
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
    assert!(names >= floor, "{label}: only {names} names");
    assert!(
        unnamed.is_empty(),
        "{label}: {} differences from undname 2.1.2 fall in no named class:\n{}",
        unnamed.len(),
        unnamed.join("\n")
    );
    let expected: BTreeMap<&str, usize> = expected.iter().copied().collect();
    let got: BTreeMap<&str, usize> = classes.iter().map(|(k, v)| (*k, *v)).collect();
    assert_eq!(
        got, expected,
        "{label}: the classes moved: update the pinned counts in a reviewed commit, saying why"
    );
}

#[test]
fn every_difference_from_the_release_is_a_named_change() {
    let names: Vec<&str> = NAMES.lines().filter(|l| !l.is_empty()).collect();
    check("equivalence.names", &names, 12_000, EXPECTED);
}

/// Review I2: the departures no corpus name reaches (`?__I`, `$$B`) are seen
/// here, and each class's count is pinned non-zero.
#[test]
fn every_crafted_difference_from_the_release_is_a_named_change() {
    check("CRAFTED", CRAFTED, CRAFTED.len(), EXPECTED_CRAFTED);
    for class in [
        "B: ?__I is the managed vector copy constructor iterator, not vbase (dbghelp)",
        "B: an array type descriptor takes the `$$B` array marker",
    ] {
        assert!(
            EXPECTED_CRAFTED.iter().any(|&(c, n)| c == class && n > 0),
            "{class} must be pinned at a non-zero count"
        );
    }
}

const LLVM_INPUTS: &[&str] = &[
    include_str!("llvm/ms-arg-qualifiers.test"),
    include_str!("llvm/ms-back-references.test"),
    include_str!("llvm/ms-basic.test"),
    include_str!("llvm/ms-conversion-operators.test"),
    include_str!("llvm/ms-cxx11.test"),
    include_str!("llvm/ms-mangle.test"),
    include_str!("llvm/ms-nested-scopes.test"),
    include_str!("llvm/ms-operators.test"),
    include_str!("llvm/ms-return-qualifiers.test"),
    include_str!("llvm/ms-templates.test"),
    include_str!("llvm/ms-thunks.test"),
];

/// Review I-B (phase B fix round 2): `OutputStyle::Llvm` is the release's
/// output under every flag, not only with none. For each name on which the
/// fork and 2.1.2 agree unflagged (every named departure left out), they
/// must agree under each of the ten output flags alone and under every pair
/// of them. The names: `CRAFTED`, the inputs of LLVM's `ms-*.test` files, and a
/// stride of `equivalence.names` (every
/// 8th for single flags, every 40th for pairs), so the test stays a few
/// seconds.
#[test]
fn the_llvm_style_is_the_release_under_every_flag() {
    const BITS: u16 = 10;
    let all: Vec<&str> = NAMES.lines().filter(|l| !l.is_empty()).collect();
    let agreeing = |stride: usize| -> Vec<&str> {
        all.iter()
            .step_by(stride)
            .copied()
            .chain(CRAFTED.iter().copied())
            .filter(|n| pristine(n) == fork(n))
            .collect()
    };
    let singles = agreeing(8);
    let pairs = agreeing(40);
    // LLVM's own inputs, whose qualifier and flag forms the corpus rarely has.
    let llvm: Vec<&str> = LLVM_INPUTS
        .iter()
        .flat_map(|text| text.lines())
        .filter(|l| !l.is_empty() && !l.starts_with(';'))
        .filter(|n| pristine(n) == fork(n))
        .collect();
    let singles: Vec<&str> = singles.into_iter().chain(llvm.iter().copied()).collect();
    let pairs: Vec<&str> = pairs.into_iter().chain(llvm.iter().copied()).collect();
    let mut matrix: Vec<(u16, &[&str])> = Vec::new();
    for a in 0..BITS {
        matrix.push((1 << a, &singles));
        for b in a + 1..BITS {
            matrix.push(((1 << a) | (1 << b), &pairs));
        }
    }
    let mut differ = Vec::new();
    let mut checks = 0usize;
    for (bits, names) in matrix {
        let theirs = undname_upstream::Flags::from_bits(bits).expect("an upstream flag");
        let ours =
            undname::Flags::from_bits(bits).expect("a fork flag") | undname::Flags::LLVM_STYLE;
        for &name in names {
            checks += 1;
            let p = undname_upstream::demangle(name, theirs).map_err(|e| e.to_string());
            let f = undname::demangle(name, ours).map_err(|e| e.to_string());
            if p != f {
                differ.push(format!(
                    "  {bits:#06x} `{name}`\n    2.1.2: {p:?}\n    fork:  {f:?}"
                ));
            }
        }
    }
    assert!(checks > 20_000, "only {checks} checks");
    assert!(
        differ.is_empty(),
        "{} of {checks} flagged renderings differ from undname 2.1.2 in OutputStyle::Llvm:\n{}",
        differ.len(),
        differ
            .iter()
            .take(20)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}
