//! Task DEMANGLE-SIG: the structure `rdex::demangle::msvc_structured`
//! answers beside the text, held to the text over the gate's sample.
//!
//! `demangle_oracle/sample.names` is the 49,992-name sample of DEMANGLE-EVAL's
//! corpus the dbghelp leg pins (`demangle_host_oracle.rs`). Here no host is
//! needed: every name goes through `msvc` and `msvc_structured`, and
//!
//! * the text is the same, byte for byte;
//! * a structure is given, or a named refusal; no `TextMismatch` is allowed
//!   (the structure's own rendering is not the text: a defect here);
//! * every structure renders to the text through `Display`;
//! * each refusal reason's count is pinned (`REFUSALS`), so a construct that
//!   starts or stops being modelled is a reviewed change, not a drift;
//! * the structure costs at most one node per byte of text
//!   (`MsvcSymbol::node_count`), which is the linear bound the mapping keeps.

use std::collections::BTreeMap;

use rdex::demangle::msvc_signature::{
    MsvcSymbol, MsvcType, NameComponent, StructureRefusal, TemplateArgument,
};
use rdex::demangle::{msvc, msvc_structured};

const SAMPLE: &str = include_str!("demangle_oracle/sample.names");

fn refusal_key(refusal: &StructureRefusal) -> String {
    match refusal {
        StructureRefusal::NotAFunctionOrVariable { kind } => {
            format!("not a function or variable: {kind:?}")
        }
        StructureRefusal::Unmodelled { construct } => format!("unmodelled: {construct:?}"),
        StructureRefusal::Limit { reason } => format!("limit: {reason}"),
        StructureRefusal::TextMismatch { .. } => "TEXT MISMATCH".to_string(),
        other => format!("{other:?}"),
    }
}

#[test]
fn every_sample_structure_renders_to_its_text() {
    let mut refusals: BTreeMap<String, usize> = BTreeMap::new();
    let mut mismatches = Vec::new();
    let mut structures = 0usize;
    let mut texts = 0usize;
    let mut widest = (0.0f64, String::new());
    for name in SAMPLE.lines().filter(|l| !l.is_empty()) {
        let text = msvc(name);
        let structured = msvc_structured(name);
        match (&text, &structured) {
            (Err(a), Err(b)) => assert_eq!(a, b, "`{name}`: the two refuse differently"),
            (Ok(text), Ok(answer)) => {
                texts += 1;
                assert_eq!(&answer.name, text, "`{name}`: the text differs");
                match &answer.structure {
                    Ok(symbol) => {
                        structures += 1;
                        let shown = symbol.to_string();
                        if &shown != text {
                            mismatches
                                .push(format!("`{name}`\n  text: {text}\n  structure: {shown}"));
                        }
                        let per_byte = symbol.node_count() as f64 / text.len().max(1) as f64;
                        if per_byte > widest.0 {
                            widest = (per_byte, name.to_string());
                        }
                    }
                    Err(StructureRefusal::TextMismatch { rendered }) => {
                        mismatches
                            .push(format!("`{name}`\n  text: {text}\n  structure: {rendered}"));
                    }
                    Err(refusal) => *refusals.entry(refusal_key(refusal)).or_default() += 1,
                }
            }
            (a, b) => panic!("`{name}`: msvc {a:?}, msvc_structured {b:?}"),
        }
    }
    eprintln!(
        "sample: {texts} texts, {structures} structures, most nodes per text byte {:.3} at {}",
        widest.0, widest.1
    );
    for (reason, count) in &refusals {
        eprintln!("  {count:>6}  {reason}");
    }
    assert!(
        mismatches.is_empty(),
        "{} structures do not render to their text:\n{}",
        mismatches.len(),
        mismatches
            .iter()
            .take(40)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
    assert!(
        widest.0 <= 1.0,
        "a structure has more nodes than its text has bytes: {widest:?}"
    );
    assert_eq!(
        (texts, structures),
        (49_548, 36_048),
        "the sample's texts and structures moved"
    );
    let pinned: BTreeMap<String, usize> = REFUSALS
        .iter()
        .map(|&(reason, count)| (reason.to_string(), count))
        .collect();
    assert_eq!(
        refusals, pinned,
        "a refusal reason's count moved: a construct started or stopped being modelled; pin the new counts in REFUSALS in a reviewed diff"
    );
}

/// Every refusal reason over the sample, and how many names: a count that
/// moves is a construct that started or stopped being modelled.
const REFUSALS: &[(&str, usize)] = &[
    ("not a function or variable: DynamicInitializer", 58),
    ("not a function or variable: LocalStaticGuard", 7),
    ("not a function or variable: Md5", 282),
    ("not a function or variable: RttiOrTypeName", 892),
    ("not a function or variable: SpecialTable", 3077),
    ("not a function or variable: StringLiteral", 3614),
    ("not a function or variable: TypeDescriptor", 5070),
    ("not a function or variable: VcallThunk", 378),
    ("unmodelled: AutoTemplateArgumentType", 15),
    ("unmodelled: NestedSymbol", 105),
    ("unmodelled: NoParameterList", 2),
];

#[test]
fn the_pinned_refusals_are_a_named_list() {
    // Guard the guard: the list is sorted and has no duplicate, so the map
    // the sample test compares against is the list itself.
    for pair in REFUSALS.windows(2) {
        assert!(pair[0].0 < pair[1].0, "REFUSALS is not sorted at {pair:?}");
    }
}

use rdex::demangle::msvc_signature::{
    Access, Builtin, CallingConvention, ClassKind, Construct, MemberKind, MsvcFunction,
    MsvcVariable, Operator, PointerKind, StorageClass, SymbolArgumentKind, SymbolKind, Thunk,
};

fn function(name: &str) -> MsvcFunction {
    match msvc_structured(name).unwrap().structure {
        Ok(MsvcSymbol::Function(f)) => f,
        other => panic!("`{name}`: {other:?}"),
    }
}

fn variable(name: &str) -> MsvcVariable {
    match msvc_structured(name).unwrap().structure {
        Ok(MsvcSymbol::Variable(v)) => v,
        other => panic!("`{name}`: {other:?}"),
    }
}

fn refusal(name: &str) -> StructureRefusal {
    let answer = msvc_structured(name).unwrap();
    assert_eq!(Ok(answer.name.clone()), msvc(name), "`{name}`");
    answer.structure.expect_err(name)
}

fn int() -> MsvcType {
    match &function("?f@@YAHXZ").signature.return_type {
        Some(t) => t.clone(),
        None => unreachable!(),
    }
}

#[test]
fn a_member_function_has_its_class_access_kind_and_this() {
    let f = function("?f@S@@QEBAHH@Z");
    assert_eq!(
        f.this_class().as_ref().map(ToString::to_string).as_deref(),
        Some("S")
    );
    let member = f.class.member.expect("a member");
    assert_eq!(
        (member.access, member.kind),
        (Access::Public, MemberKind::Instance)
    );
    assert_eq!(f.signature.calling_convention, CallingConvention::Cdecl);
    assert_eq!(f.signature.parameters, vec![int()]);
    assert_eq!(f.signature.return_type, Some(int()));
    assert!(f.signature.this_qualifiers.is_const && !f.signature.this_qualifiers.is_volatile);
    assert!(f.signature.this_qualifiers.is_pointer64);
    assert_eq!(f.class.thunk, None);

    let g = function("?g@S@@SAXXZ");
    assert_eq!(g.class.member.map(|m| m.kind), Some(MemberKind::Static));
    assert_eq!(
        g.this_class().as_ref().map(ToString::to_string).as_deref(),
        Some("S")
    );
    assert!(!g.signature.this_qualifiers.is_const);

    let h = function("?h@S@@MEAAXXZ");
    assert_eq!(
        h.class.member.map(|m| (m.access, m.kind)),
        Some((Access::Protected, MemberKind::Virtual))
    );
    let p = function("?p@S@@AEAAXXZ");
    assert_eq!(p.class.member.map(|m| m.access), Some(Access::Private));
}

#[test]
fn a_free_function_has_no_class() {
    let f = function("?f@ns@@YGXH@Z");
    assert_eq!(f.class.member, None);
    assert_eq!(f.this_class(), None);
    assert_eq!(f.signature.calling_convention, CallingConvention::Stdcall);
    assert_eq!(f.name.to_string(), "ns::f");
    for (name, cc) in [
        ("?f@@YAXXZ", CallingConvention::Cdecl),
        ("?f@@YCXXZ", CallingConvention::Pascal),
        ("?f@S@@QAEXXZ", CallingConvention::Thiscall),
        ("?f@@YIXXZ", CallingConvention::Fastcall),
        ("?f@@YMXXZ", CallingConvention::Clrcall),
        ("?f@@YOXXZ", CallingConvention::Eabi),
        ("?f@@YQXXZ", CallingConvention::Vectorcall),
        ("?f@@YSXXZ", CallingConvention::Swift),
        ("?f@@YWXXZ", CallingConvention::SwiftAsync),
    ] {
        assert_eq!(function(name).signature.calling_convention, cc, "`{name}`");
    }
}

#[test]
fn void_variadic_and_noexcept_are_told_apart() {
    let void = function("?f@@YAXXZ");
    assert!(void.signature.parameters.is_empty() && !void.signature.variadic);
    let only_dots = function("?w@@YAXZZ");
    assert!(only_dots.signature.parameters.is_empty() && only_dots.signature.variadic);
    let int_dots = function("?v@@YAXHZZ");
    assert_eq!(
        (
            int_dots.signature.parameters.len(),
            int_dots.signature.variadic
        ),
        (1, true)
    );
    let noexcept = function("?n@@YAXX_E");
    assert!(noexcept.signature.noexcept && !void.signature.noexcept);
    // `@` at once: `()`, which is neither `(void)` nor `(...)`.
    assert_eq!(
        refusal("?e@@YAX@Z"),
        StructureRefusal::Unmodelled {
            construct: Construct::EmptyParameterList
        }
    );
}

#[test]
fn thunks_carry_their_adjustment() {
    assert_eq!(
        function("?f@D@@W7EAAXXZ").class.thunk,
        Some(Thunk::Adjustor { this_offset: 8 })
    );
    assert_eq!(
        function("?f@D@@$4PPPPPPPM@A@EAAXXZ").class.thunk,
        Some(Thunk::Vtordisp {
            vtordisp_offset: -4,
            this_offset: 0
        })
    );
    assert_eq!(
        function("?f@D@@$R4A@B@PPPPPPPM@7EAAXXZ").class.thunk,
        Some(Thunk::VtordispEx {
            vbptr_offset: 0,
            vbase_offset: 1,
            vtordisp_offset: -4,
            this_offset: 8
        })
    );
}

#[test]
fn types_are_a_tree() {
    let f = function("?fp@@YAXP6AHH@Z@Z");
    let MsvcType::Pointer(p) = &f.signature.parameters[0] else {
        panic!("{f:?}")
    };
    assert_eq!(p.kind, PointerKind::Pointer);
    let MsvcType::Function(pointee) = &p.pointee else {
        panic!("{p:?}")
    };
    assert_eq!(pointee.parameters, vec![int()]);
    assert_eq!(f.signature.parameters[0].to_string(), "int (__cdecl*)(int)");

    let mp = function("?mp@@YAXPEQS@@H@Z");
    let MsvcType::Pointer(p) = &mp.signature.parameters[0] else {
        panic!()
    };
    assert_eq!(
        p.member_of.as_ref().map(ToString::to_string).as_deref(),
        Some("S")
    );
    assert_eq!(mp.signature.parameters[0].to_string(), "int S::*");

    let op = function("??HS@@QEBA?AV0@AEBV0@@Z");
    let MsvcType::Pointer(r) = &op.signature.parameters[0] else {
        panic!()
    };
    assert_eq!(r.kind, PointerKind::LvalueReference);
    let MsvcType::Class {
        kind, qualifiers, ..
    } = &r.pointee
    else {
        panic!()
    };
    assert_eq!(*kind, ClassKind::Class);
    assert!(qualifiers.is_const);

    let t = function("?t@@YAXV?$vector@HV?$allocator@H@std@@@std@@@Z");
    assert_eq!(
        t.signature.parameters[0].to_string(),
        "class std::vector<int,class std::allocator<int> >"
    );
    let MsvcType::Class { name, .. } = &t.signature.parameters[0] else {
        panic!()
    };
    let Some(NameComponent::Identifier {
        template_arguments: Some(args),
        ..
    }) = name.components.last()
    else {
        panic!("{name:?}")
    };
    assert_eq!(args.len(), 2);
    assert_eq!(args[0], TemplateArgument::Type(int()));

    let a = variable("?a@@3PAY01HA");
    let MsvcType::Pointer(p) = &a.ty else {
        panic!()
    };
    let MsvcType::Array(array) = &p.pointee else {
        panic!()
    };
    assert_eq!(array.dimensions, vec![2]);
    assert!(matches!(
        array.element,
        MsvcType::Builtin {
            kind: Builtin::Int,
            ..
        }
    ));
}

#[test]
fn special_members_and_scopes_are_named_by_kind() {
    let ctor = function("??0S@@QEAA@XZ");
    assert_eq!(ctor.signature.return_type, None);
    assert!(matches!(
        ctor.name.components.last(),
        Some(NameComponent::Constructor { .. })
    ));
    assert!(matches!(
        function("??1S@@QEAA@XZ").name.components.last(),
        Some(NameComponent::Destructor { .. })
    ));
    let conversion = function("??BS@@QEBAHXZ");
    assert!(matches!(
        conversion.name.components.last(),
        Some(NameComponent::Conversion { .. })
    ));
    assert_eq!(conversion.signature.return_type, Some(int()));
    assert!(matches!(
        function("??HS@@QEBA?AV0@AEBV0@@Z").name.components.last(),
        Some(NameComponent::Operator {
            operator: Operator::Plus,
            ..
        })
    ));
    let anonymous = function("?f@?A0x1234abcd@@YAXXZ");
    assert_eq!(
        anonymous.name.components[0],
        NameComponent::AnonymousNamespace {
            key: "0x1234abcd".into()
        }
    );
    let local = variable("?x@?1??f@@YAXXZ@4HA");
    assert_eq!(local.storage, StorageClass::FunctionLocalStatic);
    let NameComponent::LocalScope { scope, index } = &local.name.components[0] else {
        panic!("{local:?}")
    };
    assert_eq!(*index, 2);
    assert_eq!(scope.to_string(), "void __cdecl f(void)");
    let with_symbol = function("?f@?$A@$1?x@@3HA@@QEAAXXZ");
    let Some(NameComponent::Identifier {
        template_arguments: Some(args),
        ..
    }) = with_symbol.name.components.first()
    else {
        panic!()
    };
    let TemplateArgument::Symbol {
        kind,
        symbol,
        offsets,
    } = &args[0]
    else {
        panic!("{args:?}")
    };
    assert_eq!(*kind, SymbolArgumentKind::Address);
    assert!(offsets.is_empty());
    assert_eq!(
        symbol.as_deref().map(ToString::to_string).as_deref(),
        Some("int x")
    );
}

#[test]
fn variables_have_their_storage_class_and_type() {
    let x = variable("?x@@3HA");
    assert_eq!((x.storage, x.ty.clone()), (StorageClass::Global, int()));
    assert_eq!(
        variable("?s@S@@2HA").storage,
        StorageClass::StaticMember(Access::Public)
    );
    assert_eq!(
        variable("?s@S@@0HA").storage,
        StorageClass::StaticMember(Access::Private)
    );
    // cl.exe's `const int* y`: the pointee is const, the pointer is not.
    let y = variable("?y@@3PEBHEB");
    let MsvcType::Pointer(p) = &y.ty else {
        panic!()
    };
    assert!(!p.qualifiers.is_const && p.qualifiers.is_pointer64);
    let MsvcType::Builtin { qualifiers, .. } = &p.pointee else {
        panic!()
    };
    assert!(qualifiers.is_const);
}

#[test]
fn what_is_not_modelled_is_refused_by_name() {
    let not = |kind| StructureRefusal::NotAFunctionOrVariable { kind };
    let unmodelled = |construct| StructureRefusal::Unmodelled { construct };
    for (name, expected) in [
        ("??_7S@@6B@", not(SymbolKind::SpecialTable)),
        ("??_C@_00CNPNBAHC@@", not(SymbolKind::StringLiteral)),
        (".?AVS@@", not(SymbolKind::TypeDescriptor)),
        ("??_R0?AVS@@@8", not(SymbolKind::RttiOrTypeName)),
        ("??_9S@@$BA@AA", not(SymbolKind::VcallThunk)),
        ("??__Ex@@YAXXZ", not(SymbolKind::DynamicInitializer)),
        ("??@0011bba40c7c1f91f059e5274d326b64@", not(SymbolKind::Md5)),
        ("?x@?1??f@@9@4HA", unmodelled(Construct::NoParameterList)),
        (
            "?f@?$A@$1??_7S@@6B@@@QEAAXXZ",
            unmodelled(Construct::NestedSymbol),
        ),
        ("?f@@YAX?AUx@@@Z", unmodelled(Construct::CustomType)),
    ] {
        match msvc(name) {
            Ok(_) => assert_eq!(refusal(name), expected, "`{name}`"),
            Err(e) => panic!("`{name}` does not demangle: {e}"),
        }
    }
}

#[test]
fn the_structure_is_a_key_that_ignores_spelling() {
    use std::collections::HashSet;
    // Two manglings of one signature (a back-referenced parameter, and the
    // same type spelled out) are one key.
    let a = function("?f@@YAXPEAUS@@0@Z");
    let b = function("?f@@YAXPEAUS@@PEAU1@@Z");
    assert_eq!(a.signature, b.signature);
    let keys: HashSet<_> = [a.signature, b.signature].into_iter().collect();
    assert_eq!(keys.len(), 1);
}

// ── The PDB oracle, recorded (requirement 4, first choice) ─────────────────

/// `pdb_truth.tsv`: 4,000 functions of five public PDBs that carry type
/// records (mfc140u x64 and x86, msvcp140, msxml6, Windows.UI.Xaml, from
/// Microsoft's symbol server), each a `?` public symbol whose address holds
/// exactly one public and one procedure (folded code is left out), with
/// what the procedure's `LF_PROCEDURE`/`LF_MFUNCTION` record says: calling
/// convention, parameter count (`...` counted), the class (`LF_MFUNCTION`'s
/// class by its `.?A` unique name) and whether it has a `this`. Written by
/// `examples/demangle_sig_eval.rs --write-sample`, which runs the same
/// comparison over all 88,392 joined functions off-line.
const PDB_TRUTH: &str = include_str!("demangle_oracle/pdb_truth.tsv");
/// FNV-1a 64 of `pdb_truth.tsv`, so a changed record is a reviewed change.
const PDB_TRUTH_FNV1A: u64 = 0xf2d9_7026_8155_8764;
/// `pdb_known.tsv`: `kind \t label \t name` for every row where the
/// structure and the PDB disagree; the label says who is right.
const PDB_KNOWN: &str = include_str!("demangle_oracle/pdb_known.tsv");
const PDB_VERDICTS: &[&str] = &["rdex right: ", "pdb right: ", "both right: "];

fn fnv1a(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

/// The structure in the record's terms, or why there is none.
fn structure_row(name: &str) -> Result<[String; 4], String> {
    use rdex::demangle::msvc_signature::{CallingConvention as C, MemberKind};
    let answer = msvc_structured(name).map_err(|e| e.to_string())?;
    let f = match answer.structure {
        Ok(MsvcSymbol::Function(f)) => f,
        Ok(_) => return Err("a variable".into()),
        Err(e) => return Err(format!("{e}")),
    };
    let convention = match f.signature.calling_convention {
        C::Cdecl => "cdecl",
        C::Stdcall => "stdcall",
        C::Thiscall => "thiscall",
        C::Fastcall => "fastcall",
        C::Vectorcall => "vectorcall",
        C::Clrcall => "clrcall",
        C::Pascal => "pascal",
        _ => "other",
    };
    Ok([
        convention.to_string(),
        (f.signature.parameters.len() + usize::from(f.signature.variadic)).to_string(),
        f.this_class()
            .map_or_else(|| "-".to_string(), |c| c.to_string()),
        if f.class.member.is_some_and(|m| m.kind != MemberKind::Static) {
            "this".to_string()
        } else {
            "-".to_string()
        },
    ])
}

#[test]
fn the_structure_agrees_with_the_pdbs_function_types() {
    assert_eq!(
        fnv1a(PDB_TRUTH.as_bytes()),
        PDB_TRUTH_FNV1A,
        "demangle_oracle/pdb_truth.tsv is not the pinned record: regenerate it with `examples/demangle_sig_eval.rs --write-sample` and update PDB_TRUTH_FNV1A in the same reviewed commit"
    );
    let mut problems = Vec::new();
    let mut known = BTreeMap::new();
    for (i, line) in PDB_KNOWN.lines().enumerate() {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.splitn(3, '\t').collect();
        let [kind, label, name] = fields[..] else {
            problems.push(format!(
                "pdb_known.tsv:{}: not `kind \\t label \\t name`",
                i + 1
            ));
            continue;
        };
        if !PDB_VERDICTS.iter().any(|v| label.starts_with(v)) {
            problems.push(format!(
                "pdb_known.tsv:{}: the label does not say who is right ({PDB_VERDICTS:?}): `{label}`",
                i + 1
            ));
        }
        if known.insert(name, kind).is_some() {
            problems.push(format!("pdb_known.tsv:{}: `{name}` is named twice", i + 1));
        }
    }
    let fields = ["convention", "parameters", "class", "this"];
    let mut agree = [0usize; 4];
    let (mut rows, mut matched) = (0usize, 0usize);
    let mut seen = std::collections::BTreeSet::new();
    for line in PDB_TRUTH
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let row: Vec<&str> = line.split('\t').collect();
        let [name, truth @ ..] = &row[..] else {
            problems.push(format!("pdb_truth.tsv: a short row: {line}"));
            continue;
        };
        rows += 1;
        seen.insert(*name);
        let kind = match structure_row(name) {
            Err(why) => format!("no structure: {why}"),
            Ok(ours) => {
                let mut differ = Vec::new();
                for (k, (a, b)) in ours.iter().zip(truth).enumerate() {
                    if a == b {
                        agree[k] += 1;
                    } else {
                        differ.push(fields[k]);
                    }
                }
                differ.join("+")
            }
        };
        match known.get(name) {
            None if kind.is_empty() => {}
            Some(k) if *k == kind => matched += 1,
            entry => problems.push(format!(
                "  `{name}`: `{kind}` (pdb_known.tsv: {entry:?})\n    pdb:  {truth:?}\n    rdex: {:?}",
                structure_row(name)
            )),
        }
    }
    for name in known.keys() {
        if !seen.contains(name) {
            problems.push(format!("pdb_known.tsv: `{name}` is not in pdb_truth.tsv"));
        }
    }
    eprintln!(
        "PDB oracle (recorded): {rows} functions; agreement: convention {}, parameter count {}, class {}, has-this {}; {matched} named",
        agree[0], agree[1], agree[2], agree[3]
    );
    assert!(rows >= 3_900, "only {rows} rows in pdb_truth.tsv");
    assert!(
        problems.is_empty(),
        "{} problems: a row where the structure and the PDB disagree without a matching pdb_known.tsv entry (or an entry that no longer disagrees), or a malformed entry. Each is a finding: fix it, or name it with who is right.\n{}",
        problems.len(),
        problems
            .iter()
            .take(100)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

// ── The compiler witness (requirement 4: meaning disputes) ─────────────────

/// `vendor/undname/tests/witness/cl.tsv`: declarations cl.exe compiled
/// (`cargo xtask demangle-witness`), each with its mangling and its meaning.
const WITNESS: &str = include_str!("../../vendor/undname/tests/witness/cl.tsv");

/// What the structure of each witnessed function must say, by the
/// declaration: (declared name, convention, parameter count counting `...`,
/// class, member kind, thunk offset).
type Expected = (
    &'static str,
    CallingConvention,
    usize,
    Option<&'static str>,
    Option<MemberKind>,
    Option<u32>,
);
const WITNESSED_FUNCTIONS: &[Expected] = &[
    ("f19", CallingConvention::Cdecl, 0, None, None, None),
    ("f20", CallingConvention::Cdecl, 0, None, None, None),
    (
        "m23",
        CallingConvention::Cdecl,
        2,
        Some("S23"),
        Some(MemberKind::Instance),
        None,
    ),
    (
        "s23",
        CallingConvention::Cdecl,
        0,
        Some("S23"),
        Some(MemberKind::Static),
        None,
    ),
    (
        "v23",
        CallingConvention::Cdecl,
        2,
        Some("S23"),
        Some(MemberKind::Virtual),
        None,
    ),
    ("f24", CallingConvention::Cdecl, 1, None, None, None),
    ("f25", CallingConvention::Cdecl, 1, None, None, None),
    ("f26", CallingConvention::Cdecl, 2, None, None, None),
    // `__stdcall` on x64 is `__cdecl`: cl.exe mangles it `A`.
    ("f27", CallingConvention::Cdecl, 1, None, None, None),
    ("f28", CallingConvention::Vectorcall, 1, None, None, None),
    (
        "h29",
        CallingConvention::Cdecl,
        0,
        Some("D29"),
        Some(MemberKind::Virtual),
        None,
    ),
    (
        "h29",
        CallingConvention::Cdecl,
        0,
        Some("D29"),
        Some(MemberKind::Virtual),
        Some(8),
    ),
];

#[test]
fn every_witnessed_declaration_has_the_structure_it_was_declared_with() {
    let mut functions = WITNESSED_FUNCTIONS.iter();
    let mut seen = 0usize;
    for line in WITNESS
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let mut fields = line.splitn(3, '\t');
        let (mangled, meaning) = (fields.next().unwrap(), fields.next().unwrap());
        let answer = msvc_structured(mangled).unwrap_or_else(|e| panic!("`{mangled}`: {e}"));
        let symbol = answer
            .structure
            .unwrap_or_else(|e| panic!("`{mangled}` has no structure: {e}"));
        assert_eq!(symbol.to_string(), meaning, "`{mangled}`");
        let MsvcSymbol::Function(f) = symbol else {
            continue;
        };
        let &(name, cc, parameters, class, kind, thunk) = functions.next().unwrap_or_else(|| {
            panic!("`{mangled}` is a witnessed function WITNESSED_FUNCTIONS does not list")
        });
        assert!(
            mangled.starts_with(&format!("?{name}@")),
            "`{mangled}` is not `{name}`"
        );
        assert_eq!(f.signature.calling_convention, cc, "`{mangled}`");
        assert_eq!(
            f.signature.parameters.len() + usize::from(f.signature.variadic),
            parameters,
            "`{mangled}`"
        );
        assert_eq!(
            f.this_class().map(|c| c.to_string()).as_deref(),
            class,
            "`{mangled}`"
        );
        assert_eq!(f.class.member.map(|m| m.kind), kind, "`{mangled}`");
        let offset = match f.class.thunk {
            Some(Thunk::Adjustor { this_offset }) => Some(this_offset),
            None => None,
            other => panic!("`{mangled}`: {other:?}"),
        };
        assert_eq!(offset, thunk, "`{mangled}`");
        seen += 1;
    }
    assert_eq!(
        seen,
        WITNESSED_FUNCTIONS.len(),
        "a listed function is not witnessed"
    );
}

/// Requirement 1: the value carries serde's derives in the publishable
/// shape, and a cached structure reads back as the same key.
#[cfg(feature = "serde")]
#[test]
fn a_structure_round_trips_through_serde() {
    for name in [
        "?f@S@@QEBAHH@Z",
        "?x@?1??f@@YAXXZ@4HA",
        "?f@?$A@$1?x@@3HA@@QEAAXXZ",
        "??_7S@@6B@",
    ] {
        let answer = msvc_structured(name).unwrap();
        let json = serde_json::to_vec(&answer).unwrap();
        let back: rdex::demangle::msvc_signature::MsvcStructured =
            serde_json::from_slice(&json).unwrap();
        assert_eq!(back, answer, "`{name}`");
    }
}

/// Mutation survivors (task DEMANGLE-SIG's sweep): the node count of two
/// small structures, and a member with no class before its name.
#[test]
fn small_structures_have_the_node_counts_they_are_made_of() {
    let count = |name: &str| {
        msvc_structured(name)
            .unwrap()
            .structure
            .unwrap()
            .node_count()
    };
    // symbol, name, one component, `int`
    assert_eq!(count("?x@@3HA"), 4);
    // symbol, name, two components, the function type, `int` twice
    assert_eq!(count("?f@S@@QEBAHH@Z"), 7);
    // a pointer to a class: symbol, name, component, pointer, class, its
    // name and component
    assert_eq!(count("?p@@3PEAVC@@EA"), 7);
    assert_eq!(function("?f@@QEAAXXZ").this_class(), None);
}

/// Mutation survivors of the fork's view (task DEMANGLE-SIG's sweep): the
/// flags and fields only a consumer reads.
#[test]
fn every_flag_of_the_view_reaches_the_structure() {
    let far = function("?f@@ZAXXZ");
    assert!(far.class.far && !far.class.extern_c);
    assert!(!function("?f@@YAXXZ").class.far);
    let extern_c = function("?f@@$$J0YAXXZ");
    assert!(extern_c.class.extern_c);
    let rvalue = function("?r@S@@QEHAAXXZ");
    assert_eq!(
        rvalue.signature.ref_qualifier,
        Some(rdex::demangle::msvc_signature::RefQualifier::Rvalue)
    );
    let lvalue = function("?r@S@@QEGAAXXZ");
    assert_eq!(
        lvalue.signature.ref_qualifier,
        Some(rdex::demangle::msvc_signature::RefQualifier::Lvalue)
    );
    assert_eq!(function("?r@S@@QEAAXXZ").signature.ref_qualifier, None);
    assert_eq!(
        refusal("?foo@@YAXPEAPE__ptrauth20OK@AH@Z"),
        StructureRefusal::Unmodelled {
            construct: Construct::PointerAuthentication
        }
    );
}

/// Mutation survivors (task DEMANGLE-SIG's sweep): template arguments'
/// nodes are counted, and an unnamed operator code and a literal operator
/// are told apart from a special name.
#[test]
fn template_arguments_count_and_operators_are_named() {
    let count = |name: &str| {
        msvc_structured(name)
            .unwrap()
            .structure
            .unwrap()
            .node_count()
    };
    // symbol; name and `t`; the function, `void`; the class, its name, `std`,
    // `vector` and its arguments: `int`, and the class `allocator<int>`
    // (the class, its name, `std`, `allocator`, `int`)
    assert_eq!(count("?t@@YAXV?$vector@HV?$allocator@H@std@@@std@@@Z"), 15);
    // `A<&int x>`: the argument, and the variable (symbol, name, `x`, `int`)
    assert_eq!(count("?f@?$A@$1?x@@3HA@@QEAAXXZ"), 11);
    assert_eq!(count("?f@?$A@$0CA@@@QEAAXXZ"), 7);
    assert_eq!(
        refusal("??_WS@@QEAAXXZ"),
        StructureRefusal::Unmodelled {
            construct: Construct::UnnamedOperator
        }
    );
    let literal = function("??__K_deg@@YAHO@Z");
    assert!(matches!(
        literal.name.components.last(),
        Some(NameComponent::LiteralOperator { suffix, .. }) if suffix == "_deg"
    ));
}

/// Mutation survivors (task DEMANGLE-SIG's sweep): every operator code the
/// grammar names maps to its own `Operator`, whose spelling is the text's.
#[test]
fn every_operator_code_is_its_own_operator() {
    use Operator as O;
    let codes = [
        ("?2", O::New),
        ("?3", O::Delete),
        ("?4", O::Assign),
        ("?5", O::RightShift),
        ("?6", O::LeftShift),
        ("?7", O::LogicalNot),
        ("?8", O::Equals),
        ("?9", O::NotEquals),
        ("?A", O::ArraySubscript),
        ("?C", O::Arrow),
        ("?D", O::Dereference),
        ("?E", O::Increment),
        ("?F", O::Decrement),
        ("?G", O::Minus),
        ("?H", O::Plus),
        ("?I", O::BitwiseAnd),
        ("?J", O::ArrowStar),
        ("?K", O::Divide),
        ("?L", O::Modulus),
        ("?M", O::LessThan),
        ("?N", O::LessThanEqual),
        ("?O", O::GreaterThan),
        ("?P", O::GreaterThanEqual),
        ("?Q", O::Comma),
        ("?R", O::Call),
        ("?S", O::BitwiseNot),
        ("?T", O::BitwiseXor),
        ("?U", O::BitwiseOr),
        ("?V", O::LogicalAnd),
        ("?W", O::LogicalOr),
        ("?X", O::TimesEqual),
        ("?Y", O::PlusEqual),
        ("?Z", O::MinusEqual),
        ("?_0", O::DivideEqual),
        ("?_1", O::ModulusEqual),
        ("?_2", O::RightShiftEqual),
        ("?_3", O::LeftShiftEqual),
        ("?_4", O::BitwiseAndEqual),
        ("?_5", O::BitwiseOrEqual),
        ("?_6", O::BitwiseXorEqual),
        ("?_D", O::VbaseDestructor),
        ("?_E", O::VectorDeletingDestructor),
        ("?_F", O::DefaultConstructorClosure),
        ("?_G", O::ScalarDeletingDestructor),
        ("?_H", O::VectorConstructorIterator),
        ("?_I", O::VectorDestructorIterator),
        ("?_J", O::VectorVbaseConstructorIterator),
        ("?_K", O::VirtualDisplacementMap),
        ("?_L", O::EhVectorConstructorIterator),
        ("?_M", O::EhVectorDestructorIterator),
        ("?_N", O::EhVectorVbaseConstructorIterator),
        ("?_O", O::CopyConstructorClosure),
        ("?_T", O::LocalVftableConstructorClosure),
        ("?_U", O::ArrayNew),
        ("?_V", O::ArrayDelete),
        ("?__A", O::ManagedVectorConstructorIterator),
        ("?__B", O::ManagedVectorDestructorIterator),
        ("?__C", O::EhVectorCopyConstructorIterator),
        ("?__D", O::EhVectorVbaseCopyConstructorIterator),
        ("?__G", O::VectorCopyConstructorIterator),
        ("?__H", O::VectorVbaseCopyConstructorIterator),
        ("?__I", O::ManagedVectorCopyConstructorIterator),
        ("?__L", O::CoAwait),
        ("?__M", O::Spaceship),
    ];
    for (code, operator) in codes {
        let name = format!("?{code}S@@QEAAXXZ");
        let f = function(&name);
        assert_eq!(
            f.name.components.last(),
            Some(&NameComponent::Operator {
                operator,
                template_arguments: None
            }),
            "`{name}`"
        );
        assert!(
            msvc(&name).unwrap().contains(operator.spelling()),
            "`{name}`"
        );
    }
    // `char8_t`, and a data member pointer's two offsets.
    assert!(matches!(
        function("?f@@YAX_Q@Z").signature.parameters[0],
        MsvcType::Builtin {
            kind: Builtin::Char8,
            ..
        }
    ));
    let pair = function("?f@?$A@$F01@@QEAAXXZ");
    let Some(NameComponent::Identifier {
        template_arguments: Some(args),
        ..
    }) = pair.name.components.first()
    else {
        panic!("{pair:?}")
    };
    assert_eq!(
        args[0],
        TemplateArgument::Symbol {
            kind: SymbolArgumentKind::DataMember,
            symbol: None,
            offsets: vec![1, 2]
        }
    );
}
