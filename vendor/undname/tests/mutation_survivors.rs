//! rdex (task DEMANGLE-UNDNAME, phase B): tests for the mutants that
//! survived this crate's suite and the gate's dbghelp sample on paths real
//! names reach (`mutants.recorded` lists every survivor and what answers it).
//! Each test names the mutation it is there for.

use undname::{Error, Flags, Limits, Usage};

fn measured(name: &str, limits: &Limits) -> (undname::Result<String>, Usage) {
    let mut out = String::new();
    let (result, usage) =
        undname::demangle_into_measured(name, Flags::LLVM_STYLE, limits, &mut out);
    (result.map(|()| out), usage)
}

/// Names with some depth, some nodes and some output-walk nesting.
const NAMES: &[&str] = &[
    "?f@@YAXPEAVA@@0@Z",
    "??$f@V?$vector@HV?$allocator@H@std@@@std@@@@YAXXZ",
    "?x@?1??f@@YAXXZ@4HA",
    "??_7CRemoteRenderTarget@@6BIRenderTarget@@CRenderTarget@@@",
    "?f@@YAP6AP6AP6AHXZXZXZXZ",
];

/// Every bound admits a name that needs exactly the bound and refuses it one
/// under (`Meter::node`, `Meter::work`, `Meter::descend`, `Meter::enter`
/// and the writer's output check, each `>` mutated to `>=` or `==`), and the
/// usage a call reports is what it used (`Meter::rendered` emptied, and
/// `Meter::enter`'s high-water mark with its comparison turned around).
#[test]
fn every_bound_admits_exactly_its_limit_and_refuses_one_under() {
    for &name in NAMES {
        let (result, usage) = measured(name, &Limits::DEFAULT);
        let rendered = result.unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(usage.output_bytes, rendered.len(), "{name}: output_bytes");
        assert!(
            usage.output_stack > 0,
            "{name}: the walk's stack high-water mark"
        );
        assert!(
            usage.depth > 0 && usage.nodes > 0 && usage.work > 0,
            "{name}: {usage:?}"
        );

        let exact = |set: &dyn Fn(&mut Limits)| {
            let mut limits = Limits::DEFAULT;
            set(&mut limits);
            measured(name, &limits).0
        };

        assert_eq!(
            exact(&|l| l.max_depth = usage.depth),
            Ok(rendered.clone()),
            "{name}: depth"
        );
        assert!(
            matches!(
                exact(&|l| l.max_depth = usage.depth - 1),
                Err(Error::DepthLimit { .. })
            ),
            "{name}: depth - 1"
        );

        let nodes = |n: usize| {
            move |l: &mut Limits| {
                l.nodes_per_byte = 0;
                l.nodes_base = n;
            }
        };
        assert_eq!(
            exact(&nodes(usage.nodes)),
            Ok(rendered.clone()),
            "{name}: nodes"
        );
        assert!(
            matches!(exact(&nodes(usage.nodes - 1)), Err(Error::NodeLimit { .. })),
            "{name}: nodes - 1"
        );

        let work = |n: usize| {
            move |l: &mut Limits| {
                l.work_per_byte = 0;
                l.work_base = n;
            }
        };
        assert_eq!(
            exact(&work(usage.work)),
            Ok(rendered.clone()),
            "{name}: work"
        );
        assert!(
            matches!(exact(&work(usage.work - 1)), Err(Error::WorkLimit { .. })),
            "{name}: work - 1"
        );

        assert_eq!(
            exact(&|l| l.max_output = rendered.len()),
            Ok(rendered.clone()),
            "{name}: output"
        );
        assert!(
            matches!(
                exact(&|l| l.max_output = rendered.len() - 1),
                Err(Error::OutputLimit { .. })
            ),
            "{name}: output - 1"
        );

        assert_eq!(
            exact(&|l| l.max_output_stack = usage.output_stack),
            Ok(rendered.clone()),
            "{name}: output stack"
        );
        assert!(
            matches!(
                exact(&|l| l.max_output_stack = usage.output_stack - 1),
                Err(Error::OutputStackLimit { .. })
            ),
            "{name}: output stack - 1"
        );
    }
}

/// A two-letter type (`_N`, bool) is remembered as a function-parameter
/// back-reference, a one-letter one (`H`) is not: `0` is the bool
/// (`MangledString::try_consume_char`'s character count, `-= 1` mutated to
/// `/= 1`). dbghelp: `void __cdecl f(bool,int *,bool)`.
#[test]
fn a_two_letter_parameter_type_is_a_back_reference() {
    assert_eq!(
        undname::demangle("?f@@YAX_NPAH0@Z", Flags::LLVM_STYLE),
        Ok("void __cdecl f(bool, int *, bool)".to_string())
    );
    assert_eq!(
        undname::demangle("?f@@YAX_NH_N0@Z", Flags::LLVM_STYLE),
        Ok("void __cdecl f(bool, int, bool, bool)".to_string())
    );
}

/// A string literal's byte count: at least one byte for a narrow literal,
/// two for a wide one, never negative (`demangle_string_literal`'s first
/// check, `<` mutated to `<=` or `==`, `||` to `&&`). dbghelp prints
/// `` `string' `` for all of these, so it has no opinion; the counts are
/// LLVM's rule.
#[test]
fn a_string_literal_byte_count_is_checked() {
    assert_eq!(
        undname::demangle("??_C@_00CNPNBAHC@?$AA@", Flags::LLVM_STYLE),
        Ok("\"\"".to_string())
    );
    for refused in [
        "??_C@_0A@CNPNBAHC@?$AA@",
        "??_C@_10CNPNBAHC@A@",
        "??_C@_0?0CNPNBAHC@?$AA@",
    ] {
        assert_eq!(
            undname::demangle(refused, Flags::LLVM_STYLE),
            Err(Error::InvalidStringLiteral),
            "{refused}"
        );
    }
}

/// A `?` escape in a string literal followed by a character that is neither
/// a digit, a letter nor `$` is refused (`demangle_char_literal`'s
/// uppercase guard mutated to `true`, which underflows on `!`).
#[test]
fn an_unknown_char_literal_escape_is_refused() {
    assert_eq!(
        undname::demangle("??_C@_01CNPNBAHC@?!@", Flags::LLVM_STYLE),
        Err(Error::InvalidCharLiteral)
    );
}

/// How a narrow literal's character width is guessed
/// (`guess_char_byte_size`: `%` mutated to `+`, `<` to `<=`, `/` to `%`).
#[test]
fn a_string_literal_character_width_is_guessed_as_llvm_guesses_it() {
    // 32 bytes (`CA`), the last two zero. 32 is not under 32, so the
    // embedded-null rule decides, not the trailing-null one: two nulls of 32
    // is a narrow string (the trailing-null rule would say char16_t).
    let thirty_two = format!("??_C@_0CA@CNPNBAHC@{}?$AA?$AA@", "a".repeat(30));
    let rendered = undname::demangle(&thirty_two, Flags::LLVM_STYLE).unwrap();
    assert!(
        !rendered.starts_with('u') && !rendered.starts_with('U') && !rendered.starts_with('L'),
        "{rendered}"
    );
    // 33 bytes (odd): a narrow string whatever its nulls.
    let odd = format!("??_C@_0CB@CNPNBAHC@{}@", "a?$AA".repeat(16));
    let rendered = undname::demangle(&odd, Flags::LLVM_STYLE).unwrap();
    assert!(rendered.starts_with('"'), "{rendered}");
    // 36 bytes, one null in the 32 encoded: narrow (one null is under a
    // third, let alone two thirds).
    let one_null = format!("??_C@_0CE@CNPNBAHC@{}?$AA@", "a".repeat(31));
    let rendered = undname::demangle(&one_null, Flags::LLVM_STYLE).unwrap();
    assert!(rendered.starts_with('"'), "{rendered}");
}

/// A local static guard with scope index 0 prints no `{0}`
/// (`LocalStaticGuardIdentifierNode::output`, `>` mutated to `>=`).
/// dbghelp prints `{ ?? }'` for it.
#[test]
fn a_local_static_guard_without_an_index_prints_none() {
    assert_eq!(
        undname::demangle("??_B?1??f@@YAXXZ@5", Flags::LLVM_STYLE),
        Ok("`void __cdecl f(void)'::`2'::`local static guard'".to_string())
    );
}

/// With all ten name back-reference slots taken, a template name is not
/// rendered to be remembered (A3; `FixedList::is_full` mutated to `false`
/// renders it anyway, which only the work count shows).
#[test]
fn a_full_back_reference_table_skips_remembering_template_names() {
    let name =
        "?f@@YAXPAVa@@PAVb@@PAVc@@PAVd@@PAVe@@PAVf@@PAVg@@PAVh@@PAVi@@PAVj@@PAV?$T@H@@PAV?$U@H@@@Z";
    let (result, usage) = measured(name, &Limits::DEFAULT);
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(usage.work, 403, "the pinned work count");
}

/// The defaults are the numbers README.md gives and says how it measured
/// (`limits.rs`'s `64 << 10` and `16 << 10` mutated to `>>`: no test name
/// is short enough to need the base, so only the numbers themselves can
/// notice).
#[test]
fn the_default_limits_are_the_documented_ones() {
    let d = Limits::DEFAULT;
    assert_eq!(Limits::default(), d);
    assert_eq!(d.max_depth, 128);
    assert_eq!(d.max_output_stack, 256 << 10);
    assert_eq!(d.max_output, 65_536);
    assert_eq!((d.memory_per_byte, d.memory_base), (256, 64 << 10));
    assert_eq!((d.work_per_byte, d.work_base), (128, 16 << 10));
    assert_eq!((d.nodes_per_byte, d.nodes_base), (2, 2048));
    assert_eq!(d.whole_call_bound(1_000), 304 * 1_000 + (224 << 10));
}
