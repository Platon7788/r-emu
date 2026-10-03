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
        StructureRefusal::Limit { limit, reason, .. } => format!("limit: {limit:?}: {reason}"),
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
    assert!(matches!(
        function("?f@D@@W7EAAXXZ").class.thunk,
        Some(Thunk::Adjustor { this_offset: 8, .. })
    ));
    assert!(matches!(
        function("?f@D@@$4PPPPPPPM@A@EAAXXZ").class.thunk,
        Some(Thunk::Vtordisp {
            vtordisp_offset: -4,
            this_offset: 0,
            ..
        })
    ));
    assert!(matches!(
        function("?f@D@@$R4A@B@PPPPPPPM@7EAAXXZ").class.thunk,
        Some(Thunk::VtordispEx {
            vbptr_offset: 0,
            vbase_offset: 1,
            vtordisp_offset: -4,
            this_offset: 8,
            ..
        })
    ));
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
    assert!(matches!(
        &anonymous.name.components[0],
        NameComponent::AnonymousNamespace { key, .. } if key == "0x1234abcd"
    ));
    let local = variable("?x@?1??f@@YAXXZ@4HA");
    assert_eq!(local.storage, StorageClass::FunctionLocalStatic);
    let NameComponent::LocalScope { scope, index, .. } = &local.name.components[0] else {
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
        ..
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

/// Task R28 (VectRE): the letter after a pointer variable's type is the
/// pointee's cv again, not the pointer's own, which is its letter (`P` none,
/// `Q` const, `R` volatile, `S` both). cl.exe 14.52 (x86) mangles
/// `class FL2XMLNode { static const wchar_t* m_pLastAttrName; }` as
/// `?m_pLastAttrName@FL2XMLNode@@0PB_WB`, and `static const wchar_t* const`
/// as `…@@0QB_WB`; dbghelp, dumpbin and IDA print `* const` for both (the
/// misreading `known.tsv` names on `?PROP_CLOSEPENDING_NAME@@3PB_WB`), and
/// the 64-bit twins are in the compiler witness (`vendor/undname/tests/witness`).
#[test]
fn a_pointer_variables_trailing_cv_is_its_pointees() {
    let pointer = |name: &str, text: &str| {
        let answer = msvc_structured(name).unwrap();
        assert_eq!(answer.name, text, "`{name}`");
        assert_eq!(msvc(name).as_deref(), Ok(text), "`{name}`");
        let symbol = answer
            .structure
            .unwrap_or_else(|e| panic!("`{name}` has no structure: {e}"));
        assert_eq!(symbol.to_string(), text, "`{name}`");
        let MsvcSymbol::Variable(v) = symbol else {
            panic!("`{name}`: {symbol:?}")
        };
        assert_eq!(
            v.storage,
            StorageClass::StaticMember(Access::Private),
            "`{name}`"
        );
        let MsvcType::Pointer(p) = v.ty else {
            panic!("`{name}`: {:?}", v.ty)
        };
        let MsvcType::Builtin {
            kind, qualifiers, ..
        } = p.pointee
        else {
            panic!("`{name}`: {:?}", p.pointee)
        };
        assert_eq!(kind, Builtin::WcharT, "`{name}`");
        assert!(qualifiers.is_const && !qualifiers.is_volatile, "`{name}`");
        assert!(!p.qualifiers.is_volatile, "`{name}`");
        p.qualifiers.is_const
    };
    assert!(!pointer(
        "?m_pLastAttrName@FL2XMLNode@@0PB_WB",
        "private: static wchar_t const * FL2XMLNode::m_pLastAttrName"
    ));
    assert!(pointer(
        "?m_pConst@FL2XMLNode@@0QB_WB",
        "private: static wchar_t const * const FL2XMLNode::m_pConst"
    ));
}

/// Task R28 (VectRE): input after the end of the mangled name. The text is
/// the name's alone, the same with the suffix as without, and the suffix is
/// `unconsumed`. dbghelp refuses every one of these inputs (it answers each
/// unchanged; `demangle_host_oracle.rs` holds that on the host).
#[test]
fn input_after_the_end_of_the_name_is_said() {
    for (name, rest) in [
        ("?Tick@AController@@UAEHMW4ELevelTick@@@Z", "_SEH"),
        ("?Tick@AController@@UAEHMW4ELevelTick@@@Z", "_1"),
        ("?x@@3HA", "xyz"),
        ("??_7A@@6B@", "zz"),
    ] {
        let whole = msvc_structured(name).unwrap();
        assert_eq!(whole.unconsumed, "", "`{name}`");
        let input = format!("{name}{rest}");
        let answer = msvc_structured(&input).unwrap();
        assert_eq!(answer.unconsumed, rest, "`{input}`");
        assert_eq!(answer.name, whole.name, "`{input}`");
        assert_eq!(answer.structure, whole.structure, "`{input}`");
        assert_eq!(msvc(&input), Ok(whole.name), "`{input}`");
    }
    let tick = msvc_structured("?Tick@AController@@UAEHMW4ELevelTick@@@Z_SEH").unwrap();
    assert_eq!(
        tick.name,
        "public: virtual int __thiscall AController::Tick(float,enum ELevelTick)"
    );
    assert!(matches!(tick.structure, Ok(MsvcSymbol::Function(_))));
    // A type descriptor must end where its type does (LLVM's grammar):
    // input after it is a refusal, so a descriptor's `unconsumed` is empty.
    assert_eq!(msvc_structured(".?AVFoo@@").unwrap().unconsumed, "");
    assert!(msvc_structured(".?AVFoo@@x").is_err());
    assert!(msvc(".?AVFoo@@x").is_err());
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
            Some(Thunk::Adjustor { this_offset, .. }) => Some(this_offset),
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
        // The key encodes the operator by its mangling code.
        assert_eq!(operator.code(), code, "`{name}`");
        let f = function(&name);
        assert!(
            matches!(
                f.name.components.last(),
                Some(NameComponent::Operator {
                    operator: o,
                    template_arguments: None,
                    ..
                }) if *o == operator
            ),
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
    assert!(
        matches!(
            &args[0],
            TemplateArgument::Symbol {
                kind: SymbolArgumentKind::DataMember,
                symbol: None,
                offsets,
                ..
            } if *offsets == [1, 2]
        ),
        "{args:?}"
    );
}

// ── The canonical key (fix round 1, I1) ────────────────────────────────────

use rdex::demangle::msvc_signature::KEY_VERSION;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Each name's key, byte for byte, as `msvc_signature.rs`'s "The canonical
/// key" section documents it; written by hand from that grammar, not taken
/// from the code. A change to any of these is a change to every key VectRE
/// has stored: it needs a `KEY_VERSION` bump, and a new row set here.
const GOLDEN_KEYS: &[(u32, &str, &str)] = &[
    // public: int __cdecl S::f(int)const
    (
        1,
        "?f@S@@QEBAHH@Z",
        "52534947 01000000 41 49 43 01000000 69 01000000 53 2d 01 2d 00 62 01000000 48 00 01000000 62 01000000 48 00",
    ),
    // void __cdecl fp(int (__cdecl*)(int))
    (
        1,
        "?fp@@YAXP6AHH@Z@Z",
        "52534947 01000000 41 46 2d 00 2d 00 62 01000000 58 00 01000000 70 50 00 2d 66 41 00 2d 00 62 01000000 48 00 01000000 62 01000000 48 00",
    ),
    // void __cdecl t(class std::vector<int>)
    (
        1,
        "?t@@YAXV?$vector@H@std@@@Z",
        "52534947 01000000 41 46 2d 00 2d 00 62 01000000 58 00 01000000 63 56 02000000 69 03000000 737464 2d 69 06000000 766563746f72 3c 01000000 74 62 01000000 48 00 00",
    ),
    // public: void __cdecl S::r(int,...)&&
    (
        1,
        "?r@S@@QEHAAXHZZ",
        "52534947 01000000 41 49 43 01000000 69 01000000 53 2d 00 48 01 62 01000000 58 00 01000000 62 01000000 48 00",
    ),
    // public: void __cdecl S::f(void)const volatile __unaligned __restrict:
    // every bit of `this`'s qualifiers (the mutation sweep, fix round 1)
    (
        1,
        "?f@S@@QEIFDAXXZ",
        "52534947 01000000 41 49 43 01000000 69 01000000 53 2d 0f 2d 00 62 01000000 58 00 00000000",
    ),
    // void __cdecl f(class A<&int x>): a symbol template argument, its
    // variable's name, storage and type
    (
        1,
        "?f@@YAXV?$A@$1?x@@3HA@@@Z",
        "52534947 01000000 41 46 2d 00 2d 00 62 01000000 58 00 01000000 63 56 01000000 69 01000000 41 3c 01000000 73 31 44 01000000 69 01000000 78 2d 33 62 01000000 48 00 00000000 00",
    ),
];

#[test]
fn the_key_is_its_documented_bytes() {
    assert_eq!(
        KEY_VERSION, 1,
        "KEY_VERSION moved: every stored key moves with it; GOLDEN_KEYS must hold the new version's bytes"
    );
    for &(version, name, golden) in GOLDEN_KEYS {
        assert_eq!(
            version, KEY_VERSION,
            "`{name}`: a golden row of another version"
        );
        let golden: String = golden.chars().filter(|c| !c.is_whitespace()).collect();
        assert_eq!(hex(&function(name).key_bytes()), golden, "`{name}`");
    }
}

#[test]
fn the_key_holds_identity_and_nothing_else() {
    let key = |name: &str| function(name).key_bytes();
    // Not in the key: the function's own name, the pointer width, an
    // anonymous namespace's key, far, access, a thunk's adjustment and
    // noexcept.
    for (a, b, why) in [
        ("?f@@YAXH@Z", "?g@ns@@YAXH@Z", "the name"),
        ("?f@@YAXPEAH@Z", "?f@@YAXPAH@Z", "is_pointer64"),
        (
            "?f@@YAXVC@?A0x1@@@Z",
            "?f@@YAXVC@?A0x2@@@Z",
            "an anonymous namespace's key",
        ),
        ("?f@@YAXXZ", "?f@@ZAXXZ", "far"),
        ("?f@S@@QEAAXXZ", "?f@S@@AEAAXXZ", "access"),
        ("?f@D@@UEAAXXZ", "?f@D@@W7EAAXXZ", "a thunk's adjustment"),
        ("?f@@YAXXZ", "?f@@YAXX_E", "noexcept"),
    ] {
        assert_eq!(key(a), key(b), "{why}: `{a}` and `{b}`");
    }
    // In the key: each field the encoding lists.
    for (a, b, why) in [
        ("?f@@YAXXZ", "?f@@YGXXZ", "the calling convention"),
        ("?f@@YAXH@Z", "?f@@YAXI@Z", "a parameter type"),
        ("?f@@YAXH@Z", "?f@@YAXHH@Z", "the parameter count"),
        ("?f@@YAHXZ", "?f@@YAIXZ", "the return type"),
        ("?f@@YAXH@Z", "?f@@YAXHZZ", "variadic"),
        ("?f@S@@QEAAXXZ", "?f@T@@QEAAXXZ", "the class"),
        ("?f@S@@QEAAXXZ", "?f@S@@UEAAXXZ", "the member kind"),
        ("?f@S@@QEAAXXZ", "?f@S@@SAXXZ", "static"),
        ("?f@@YAXXZ", "?f@S@@SAXXZ", "free or member"),
        ("?f@S@@QEAAXXZ", "?f@S@@QEBAXXZ", "const this"),
        ("?f@S@@QEAAXXZ", "?f@S@@QEGAAXXZ", "the ref-qualifier"),
        ("?f@@YAXPEAH@Z", "?f@@YAXPEBH@Z", "a pointee's cv"),
        ("?f@@YAXPEAH@Z", "?f@@YAXAEAH@Z", "pointer or reference"),
        (
            "?f@@YAXVC@?A0x1@@@Z",
            "?f@@YAXVC@@@Z",
            "an anonymous namespace itself",
        ),
    ] {
        assert_ne!(key(a), key(b), "{why}: `{a}` and `{b}`");
    }
}

/// The shape of the value the key reads: every field and variant line of
/// `msvc_signature.rs`'s types. A field or a variant added changes it; the
/// test then asks whether it joins the key. If it does, it is encoded and
/// `KEY_VERSION` goes up (with `GOLDEN_KEYS`); if it does not, it is named
/// in the key's "Left out" list; either way the new shape is pinned here,
/// next to the version it was decided under. Task R28 added
/// `MsvcStructured::unconsumed`, left out (it is input after the name, not
/// part of a function's structure).
const KEY_SHAPE: (u32, u64) = (1, 0x6b98_023f_e63b_eaa4);

#[test]
fn a_new_field_is_decided_for_the_key() {
    let source = include_str!("../src/demangle/msvc_signature.rs").replace("\r\n", "\n");
    let types = &source[..source
        .find("// ── Building the structure")
        .expect("the section marker")];
    // Every line inside a `pub struct` or `pub enum` block, doc comments
    // and attributes aside: the fields and variants, and nothing of the
    // `impl` blocks between them (so a changed function body is not a
    // changed shape).
    let mut inside = false;
    let mut kept = Vec::new();
    for line in types.lines().map(str::trim_end) {
        if line.starts_with("pub struct ") || line.starts_with("pub enum ") {
            inside = line.ends_with('{');
            kept.push(line);
            continue;
        }
        if line == "}" {
            inside = false;
            continue;
        }
        let t = line.trim_start();
        if inside && !t.is_empty() && !t.starts_with("//") && !t.starts_with("#[") {
            kept.push(line);
        }
    }
    let shape = kept.join("\n");
    let digest = shape.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
    });
    assert_eq!(
        KEY_SHAPE,
        (KEY_VERSION, digest),
        "the structure's shape moved (a field or variant was added, removed or renamed). Decide whether it joins the key: if it does, encode it in `key_bytes`, bump KEY_VERSION and write the new GOLDEN_KEYS; if not, name it under the key's \"Left out\" list. Then pin the new shape here as (KEY_VERSION, {digest:#x}). The shape read:\n{shape}"
    );
}

// ── Fields the text check cannot see (fix round 1, M1) ─────────────────────

/// `is_pointer64` is not in the text (dbghelp's ` __ptr64` is dropped), so
/// the run-time text check cannot see it. Held here instead: over the
/// sample, a member function's `this` and every data pointer in its signature
/// agree on it (one binary's manglings are all 32-bit or all 64-bit), a
/// `__thiscall` member (x86 only) is never 64-bit, and both kinds occur.
#[test]
fn pointer_width_is_consistent_over_the_sample() {
    fn pointers(t: &MsvcType, out: &mut Vec<bool>) {
        match t {
            // A function pointer's mangling (`P6`, `P8`) carries no width
            // marker, so only data pointers are compared.
            MsvcType::Pointer(p) if matches!(p.pointee, MsvcType::Function(_)) => {}
            MsvcType::Pointer(p) => {
                out.push(p.qualifiers.is_pointer64);
                pointers(&p.pointee, out);
            }
            MsvcType::Array(a) => pointers(&a.element, out),
            _ => {}
        }
    }
    let (mut wide, mut narrow, mut mixed) = (0usize, 0usize, Vec::new());
    for name in SAMPLE.lines().filter(|l| l.starts_with('?')) {
        let Ok(answer) = msvc_structured(name) else {
            continue;
        };
        let Ok(MsvcSymbol::Function(f)) = answer.structure else {
            continue;
        };
        let Some(member) = f.class.member else {
            continue;
        };
        if member.kind == MemberKind::Static {
            continue;
        }
        let this64 = f.signature.this_qualifiers.is_pointer64;
        if f.signature.calling_convention == CallingConvention::Thiscall {
            assert!(
                !this64,
                "`{name}`: a __thiscall member with a 64-bit `this`"
            );
        }
        let mut widths = Vec::new();
        for t in f
            .signature
            .parameters
            .iter()
            .chain(&f.signature.return_type)
        {
            pointers(t, &mut widths);
        }
        if widths.iter().any(|&w| w != this64) {
            mixed.push(name.to_string());
        }
        if this64 {
            wide += 1;
        } else {
            narrow += 1;
        }
    }
    eprintln!(
        "members: {wide} with a 64-bit this, {narrow} 32-bit, {} mixed",
        mixed.len()
    );
    assert!(
        wide > 10_000 && narrow > 100,
        "{wide} 64-bit, {narrow} 32-bit"
    );
    assert!(
        mixed.is_empty(),
        "{} members whose pointers disagree with `this` on width:\n{}",
        mixed.len(),
        mixed
            .iter()
            .take(20)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

// ── The mutation lab's input is the file in the tree (fix round 1, M3) ─────

/// `vendor/undname/mutants.recorded` records the digest of the
/// `msvc_signature.rs` its rdex survivors were measured on; a changed file
/// is an unmeasured one until the sweep is re-run
/// (`rdex/tests/demangle_oracle/mutation_lab.sh`) and the digest moved.
#[test]
fn the_mutation_record_measured_this_file() {
    let record = include_str!("../../vendor/undname/mutants.recorded");
    let source = include_str!("../src/demangle/msvc_signature.rs").replace("\r\n", "\n");
    let digest = source.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
    });
    let recorded = record
        .lines()
        .find_map(|l| l.strip_prefix("measured: rdex/src/demangle/msvc_signature.rs fnv1a64 "))
        .expect("mutants.recorded names the msvc_signature.rs it measured");
    assert_eq!(
        recorded.trim(),
        format!("{digest:016x}"),
        "rdex/src/demangle/msvc_signature.rs is not the file the mutation sweep measured: re-run rdex/tests/demangle_oracle/mutation_lab.sh, record the survivors and this digest"
    );
}
