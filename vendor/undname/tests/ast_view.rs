//! rdex (task DEMANGLE-SIG): the read-only view of a parse, `undname::ast`,
//! and `demangle_with_ast`, which hands it over after the rendering.

use undname::ast::{
    Dropped, IdentifierKind, NameOrigin, OtherSymbol, SymbolKind, TemplateArgument, ThunkKind,
    TypeKind,
};
use undname::{Flags, Limits, ast};

/// `f` over the view of `name`'s parse, and the rendering.
fn with<R>(name: &str, f: impl FnOnce(&ast::Parse<'_, '_>) -> R) -> (String, R) {
    undname::demangle_with_ast(name, Flags::default(), &Limits::DEFAULT, |_, parse| {
        f(parse)
    })
    .0
    .unwrap_or_else(|e| panic!("`{name}`: {e}"))
}

/// The last component of a function's name.
fn leaf<'v, 'a>(parse: &ast::Parse<'v, 'a>) -> ast::Identifier<'v, 'a> {
    let SymbolKind::Function(f) = parse.root().kind() else {
        panic!("not a function")
    };
    f.name().unwrap().components().last().unwrap().unwrap()
}

#[test]
fn the_rendering_is_demangles_and_so_is_the_refusal() {
    for name in ["?f@S@@QEBAHH@Z", "?x@@3HA", "??_7S@@6B@", ".?AVS@@"] {
        let (text, ()) = with(name, |_| ());
        assert_eq!(
            Ok(text),
            undname::demangle(name, Flags::default()),
            "`{name}`"
        );
    }
    let (answer, _) =
        undname::demangle_with_ast("?", Flags::default(), &Limits::DEFAULT, |_, _| {
            panic!("the view of a refused name")
        });
    assert_eq!(
        answer,
        Err(undname::demangle("?", Flags::default()).unwrap_err())
    );
}

#[test]
fn a_function_shows_its_class_signature_and_thunk() {
    let (_, (access, virt, cc, params, this_const)) = with("?f@S@@UEBAHHD@Z", |p| {
        let SymbolKind::Function(f) = p.root().kind() else {
            panic!()
        };
        let s = f.signature();
        (
            s.access(),
            s.is_virtual(),
            s.calling_convention(),
            s.parameters().map(|p| p.len()),
            s.this_qualifiers().is_const(),
        )
    });
    assert_eq!(access, Some(ast::Access::Public));
    assert!(virt && this_const);
    assert_eq!(cc, Some(ast::CallingConv::Cdecl));
    assert_eq!(params, Some(2));

    let (_, adjust) = with("?f@D@@W7EAAXXZ", |p| {
        let SymbolKind::Function(f) = p.root().kind() else {
            panic!()
        };
        f.this_adjustment()
    });
    let adjust = adjust.expect("a thunk");
    assert_eq!(
        (adjust.kind, adjust.static_offset),
        (ThunkKind::Adjustor, 8)
    );
    let (_, adjust) = with("?f@D@@$R4A@B@PPPPPPPM@7EAAXXZ", |p| {
        let SymbolKind::Function(f) = p.root().kind() else {
            panic!()
        };
        f.this_adjustment()
    });
    let adjust = adjust.unwrap();
    assert_eq!(
        (
            adjust.kind,
            adjust.vbptr_offset,
            adjust.vboffset_offset,
            adjust.vtordisp_offset,
            adjust.static_offset
        ),
        (ThunkKind::VtordispEx, 0, 1, -4, 8)
    );
}

#[test]
fn a_name_says_where_its_text_came_from() {
    let (_, key) = with("?f@?A0x1234abcd@@YAXXZ", |p| {
        let SymbolKind::Function(f) = p.root().kind() else {
            panic!()
        };
        let first = f.name().unwrap().components().next().unwrap().unwrap();
        match first.kind() {
            IdentifierKind::Named {
                origin: NameOrigin::AnonymousNamespace { key },
                ..
            } => key.to_string(),
            _ => panic!("not an anonymous namespace"),
        }
    });
    assert_eq!(key, "0x1234abcd");

    let (_, (index, scope)) = with("?x@?1??f@@YAXXZ@4HA", |p| {
        let SymbolKind::Variable(v) = p.root().kind() else {
            panic!()
        };
        let first = v.name().unwrap().components().next().unwrap().unwrap();
        match first.kind() {
            IdentifierKind::Named {
                origin: NameOrigin::LocalScope { scope, index },
                ..
            } => (index, matches!(scope.kind(), SymbolKind::Function(_))),
            _ => panic!("not a local scope"),
        }
    });
    assert_eq!((index, scope), (2, true));

    // `V12@` is a back-reference to the template name `vector<int,...>`: its
    // text is the remembered rendering, and the view reaches the name with
    // its arguments.
    let (_, arguments) = with("?f@@YAXV?$vector@HV?$allocator@H@std@@@std@@V12@@Z", |p| {
        let SymbolKind::Function(f) = p.root().kind() else {
            panic!()
        };
        let second = f
            .signature()
            .parameters()
            .unwrap()
            .iter()
            .nth(1)
            .unwrap()
            .unwrap();
        let TypeKind::Tag(_, name) = second.kind() else {
            panic!()
        };
        let last = name.components().last().unwrap().unwrap();
        match last.kind() {
            IdentifierKind::Named {
                origin: NameOrigin::Rendered { from },
                ..
            } => from.template_arguments().map(|a| a.len()),
            _ => panic!("not a remembered rendering"),
        }
    });
    assert_eq!(arguments, Some(2));

    let (_, special) = with("??_7S@@6B@", |p| {
        matches!(
            p.root().kind(),
            SymbolKind::Other(OtherSymbol::SpecialTable)
        )
    });
    assert!(special);
    let (_, intrinsic) = with("??_R0?AVS@@@8", |p| {
        let SymbolKind::Variable(v) = p.root().kind() else {
            panic!()
        };
        v.is_type_description()
    });
    assert!(intrinsic);
}

#[test]
fn template_arguments_are_typed() {
    let (_, kinds) = with("?f@?$A@H$0CA@$1?x@@3HA@@QEAAXXZ", |p| {
        let SymbolKind::Function(f) = p.root().kind() else {
            panic!()
        };
        let first = f.name().unwrap().components().next().unwrap().unwrap();
        first
            .template_arguments()
            .unwrap()
            .iter()
            .map(|a| match a {
                TemplateArgument::Type(_) => "type".to_string(),
                TemplateArgument::Integer { value, negative } => format!("{negative} {value}"),
                TemplateArgument::SymbolReference(r) => {
                    format!("{:?} {}", r.affinity(), r.symbol().is_some())
                }
                _ => "other".to_string(),
            })
            .collect::<Vec<_>>()
    });
    assert_eq!(kinds, vec!["type", "false 32", "Some(Pointer) true"]);
    let (_, operator) = with("??HS@@QEBA?AV0@AEBV0@@Z", |p| {
        matches!(
            leaf(p).kind(),
            IdentifierKind::Intrinsic(Some(ast::IntrinsicFunctionKind::Plus))
        )
    });
    assert!(operator);
}

#[test]
fn what_the_parser_drops_is_said() {
    let (_, dropped) = with("??$f@$MH0A@@@YAXXZ", |p| p.dropped());
    assert_eq!(dropped, Some(Dropped::AutoTemplateArgumentType));
    let (_, dropped) = with("??$f@$0A@@@YAXXZ", |p| p.dropped());
    assert_eq!(dropped, None);
}

/// A walk over the view is charged to the call's work budget: with the
/// budget the rendering needed and not one step more, the first step of a
/// walk is refused, by name.
#[test]
fn a_walk_is_held_to_the_calls_budget() {
    let name = "?f@S@@QEBAHH@Z";
    let mut text = String::new();
    let (_, usage) =
        undname::demangle_into_measured(name, Flags::default(), &Limits::DEFAULT, &mut text);
    let mut limits = Limits::DEFAULT;
    limits.work_per_byte = 0;
    limits.work_base = usage.work;
    let (answer, _) = undname::demangle_with_ast(name, Flags::default(), &limits, |_, p| p.enter());
    let (_, step) = answer.expect("the rendering fits its own budget");
    assert!(
        matches!(step, Err(undname::Error::WorkLimit { .. })),
        "{step:?}"
    );
    let (answer, usage_with_walk) =
        undname::demangle_with_ast(name, Flags::default(), &Limits::DEFAULT, |_, p| {
            (0..10).try_for_each(|_| p.enter())
        });
    assert!(answer.unwrap().1.is_ok());
    assert_eq!(usage_with_walk.work, usage.work + 10);
}
