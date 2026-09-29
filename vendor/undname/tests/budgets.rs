//! rdex: the arena budget and the work budget (A3), shown to count on
//! ordinary names. The names are every input line of LLVM's `ms-*.test`
//! files (`tests/llvm/`) that demangles under the defaults.
//!
//! * with the budgets set tiny, every one of them is refused, by name;
//! * with the defaults, none is;
//! * a refused call never holds more arena than its budget;
//! * the counters grow with the name: over names that differ only in how
//!   many scopes or pointers they have, steps and arena bytes never fall.
//!
//! The defaults themselves are measured over DEMANGLE-EVAL's 1,221,711 real
//! names (README.md); that is the eval harness's job, not this test's.

use undname::{Error, Flags, Limits, Usage};

const FILES: &[&str] = &[
    include_str!("llvm/ms-arg-qualifiers.test"),
    include_str!("llvm/ms-back-references.test"),
    include_str!("llvm/ms-basic.test"),
    include_str!("llvm/ms-cxx11.test"),
    include_str!("llvm/ms-mangle.test"),
    include_str!("llvm/ms-nested-scopes.test"),
    include_str!("llvm/ms-operators.test"),
    include_str!("llvm/ms-string-literals.test"),
    include_str!("llvm/ms-templates.test"),
    include_str!("llvm/ms-thunks.test"),
];

fn run(name: &str, limits: &Limits) -> (undname::Result<()>, Usage) {
    let mut out = String::new();
    undname::demangle_into_measured(name, Flags::LLVM_STYLE, limits, &mut out)
}

/// The LLVM inputs that demangle under the defaults.
fn names() -> Vec<&'static str> {
    let names: Vec<&str> = FILES
        .iter()
        .flat_map(|f| f.lines())
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with(';'))
        .filter(|l| run(l, &Limits::DEFAULT).0.is_ok())
        .collect();
    assert!(names.len() > 1000, "only {} names", names.len());
    names
}

#[test]
fn a_tiny_arena_budget_refuses_every_name_by_name() {
    let mut limits = Limits::DEFAULT;
    limits.memory_per_byte = 0;
    limits.memory_base = 16;
    for name in names() {
        let (result, usage) = run(name, &limits);
        assert!(
            matches!(result, Err(Error::MemoryLimit { limit: 16 })),
            "{name}: {result:?}"
        );
        assert!(
            usage.arena_bytes <= 16,
            "{name}: the arena grew to {} past its budget",
            usage.arena_bytes
        );
    }
}

#[test]
fn a_tiny_work_budget_refuses_every_name_by_name() {
    let mut limits = Limits::DEFAULT;
    limits.work_per_byte = 0;
    limits.work_base = 4;
    for name in names() {
        let (result, _) = run(name, &limits);
        assert!(
            matches!(result, Err(Error::WorkLimit { limit: 4 })),
            "{name}: {result:?}"
        );
    }
}

#[test]
fn the_default_budgets_refuse_none_and_hold_every_name_inside_them() {
    for name in names() {
        let (result, usage) = run(name, &Limits::DEFAULT);
        assert!(result.is_ok());
        assert!(
            usage.arena_bytes <= Limits::DEFAULT.memory_budget(name.len()),
            "{name}: {usage:?}"
        );
        assert!(
            usage.work <= Limits::DEFAULT.work_budget(name.len()),
            "{name}: {usage:?}"
        );
    }
}

#[test]
fn a_refused_call_never_holds_more_arena_than_its_budget() {
    for budget in [256, 1024, 4096] {
        let mut limits = Limits::DEFAULT;
        limits.memory_per_byte = 0;
        limits.memory_base = budget;
        for name in names() {
            let (_, usage) = run(name, &limits);
            assert!(
                usage.arena_bytes <= budget,
                "{name}: {} > {budget}",
                usage.arena_bytes
            );
        }
    }
}

/// Steps and arena bytes of `name(k)` for k = 1..=40, which must never fall
/// as k grows, and must grow overall.
fn assert_monotone(label: &str, name: impl Fn(usize) -> String) {
    let usages: Vec<(usize, Usage)> = (1..=40)
        .map(|k| {
            let name = name(k);
            let (result, usage) = run(&name, &Limits::DEFAULT);
            assert!(result.is_ok(), "{label} k={k}: {result:?}");
            (name.len(), usage)
        })
        .collect();
    for pair in usages.windows(2) {
        let ((n0, u0), (n1, u1)) = (pair[0], pair[1]);
        assert!(n1 > n0);
        assert!(
            u1.work >= u0.work,
            "{label}: steps fell from {} to {}",
            u0.work,
            u1.work
        );
        assert!(
            u1.arena_bytes >= u0.arena_bytes,
            "{label}: arena fell from {} to {}",
            u0.arena_bytes,
            u1.arena_bytes
        );
    }
    let (first, last) = (usages[0].1, usages[usages.len() - 1].1);
    assert!(
        last.work > first.work && last.arena_bytes > first.arena_bytes,
        "{label}: {first:?} .. {last:?}"
    );
}

#[test]
fn the_counters_grow_with_the_name() {
    assert_monotone("scopes", |k| {
        let scopes: String = (0..k).map(|i| format!("Scope{i}@")).collect();
        format!("?f@{scopes}@YAXXZ")
    });
    assert_monotone("parameters", |k| {
        let params: String = (0..k).map(|i| format!("PEAVClass{i}@@")).collect();
        format!("?f@@YAX{params}@Z")
    });
    assert_monotone("pointers", |k| format!("?x@@3{}HA", "PEA".repeat(k)));
}

#[test]
fn a_tiny_output_stack_limit_refuses_every_name_by_name() {
    let mut limits = Limits::DEFAULT;
    limits.max_output_stack = 0;
    for name in names() {
        let (result, _) = run(name, &limits);
        // Every rendering enters at least one node below where the walk
        // started, so a zero-byte limit refuses it.
        assert!(
            matches!(result, Err(Error::OutputStackLimit { limit: 0 })),
            "{name}: {result:?}"
        );
    }
}

/// Review I2: a bound reached inside the writer, while the bare-template
/// reading of a `?$` name renders a back-reference name, is that bound, and
/// the name is not retried as a symbol.
#[test]
fn a_limit_hit_inside_the_writer_is_that_limit_and_is_not_retried() {
    let mut limits = Limits::DEFAULT;
    limits.max_output = 6;
    for name in ["?$Name@V?$Foobar@H@@", "?x@@3V?$Foobar@H@@A"] {
        let (result, _) = run(name, &limits);
        assert!(
            matches!(result, Err(Error::OutputLimit { limit: 6 })),
            "{name}: {result:?}"
        );
        assert!(result.unwrap_err().is_limit());
    }
    let mut limits = Limits::DEFAULT;
    limits.memory_per_byte = 0;
    limits.memory_base = 700;
    let (result, _) = run("?$Name@V?$Foobar@H@@", &limits);
    assert!(
        result.as_ref().is_err_and(Error::is_limit),
        "a memory refusal in the bare-template reading: {result:?}"
    );
}

/// Review M1: every kind of step is counted. The exact counts of a few names
/// are pinned, so removing any tick (a production, a node, an output-walk
/// visit, a byte written, a byte compared) changes one of them. They were
/// read from this crate at the commit that added them; a change to what a
/// step is must update them in the same commit, and say why.
#[test]
fn the_step_counts_of_a_few_names_are_pinned() {
    let pinned: &[(&str, usize)] = &[
        ("?x@@3HA", 18),
        ("?f@@YAXPEAVA@@0@Z", 74),
        ("??$f@V?$vector@HV?$allocator@H@std@@@std@@@@YAXXZ", 261),
        ("?x@?1??f@@YAXXZ@4HA", 94),
    ];
    for &(name, want) in pinned {
        let (result, usage) = run(name, &Limits::DEFAULT);
        assert!(result.is_ok(), "{name}: {result:?}");
        assert_eq!(usage.work, want, "{name}");
    }
}

/// Review M1: the output walk checks the work budget as it goes. For every
/// budget below what the name needs, the refused call stops within one
/// write of its budget; without the walk's check it would finish the walk
/// (the name renders about 2,000 bytes) and only then be refused.
#[test]
fn a_refused_call_stops_within_one_write_of_its_work_budget() {
    let name = "?f@@YAXV?$A@V?$B@HHHHHHHH@@V?$B@HHHHHHHH@@@@0000000000@Z";
    let (result, usage) = run(name, &Limits::DEFAULT);
    assert!(result.is_ok(), "{result:?}");
    // A write is charged when made and checked at the next node, so a call
    // may pass its budget by one write: here at most 98 bytes (a remembered
    // template name), against 2,228 steps for the whole call.
    let slack = 128;
    for budget in (0..usage.work).step_by(7) {
        let mut limits = Limits::DEFAULT;
        limits.work_per_byte = 0;
        limits.work_base = budget;
        let (result, used) = run(name, &limits);
        assert!(
            matches!(result, Err(Error::WorkLimit { .. })),
            "budget {budget}: {result:?}"
        );
        assert!(
            used.work <= budget + slack,
            "budget {budget}: the call went on to {} steps",
            used.work
        );
    }
}

/// Review M2a: the node limit is a named bound:
/// with room for no node, every name is refused as NodeLimit; with the defaults, none is, and each
/// stays inside its limit.
#[test]
fn the_node_limit_refuses_by_name_and_the_default_refuses_none() {
    let mut limits = Limits::DEFAULT;
    limits.nodes_per_byte = 0;
    limits.nodes_base = 0;
    for name in names() {
        let (result, _) = run(name, &limits);
        assert!(
            matches!(result, Err(Error::NodeLimit { limit: 0 })),
            "{name}: {result:?}"
        );
        assert!(result.unwrap_err().is_limit());
        let (result, usage) = run(name, &Limits::DEFAULT);
        assert!(result.is_ok());
        assert!(
            usage.nodes <= Limits::DEFAULT.node_limit(name.len()),
            "{name}: {usage:?}"
        );
        assert!(usage.nodes > 0);
    }
}

/// Review round 2, minor 2: the same pins in the default style
/// (`OutputStyle::Dbghelp`), whose output walk writes other blanks and so
/// counts other steps: the work of a few names, and the output cap exact at
/// the rendering's length.
#[test]
fn the_default_style_is_metered_too() {
    let pinned: &[(&str, usize)] = &[
        ("?x@@3HA", 18),
        ("?f@@YAXPEAVA@@0@Z", 73),
        ("??$f@V?$vector@HV?$allocator@H@std@@@std@@@@YAXXZ", 262),
        ("?x@?1??f@@YAXXZ@4HA", 94),
    ];
    for &(name, want) in pinned {
        let mut out = String::new();
        let (result, usage) =
            undname::demangle_into_measured(name, Flags::empty(), &Limits::DEFAULT, &mut out);
        assert!(result.is_ok(), "{name}: {result:?}");
        assert_eq!(usage.work, want, "{name}: steps");
        assert_eq!(usage.output_bytes, out.len(), "{name}: output bytes");
        let mut at_cap = Limits::DEFAULT;
        at_cap.max_output = out.len();
        let mut again = String::new();
        assert_eq!(
            undname::demangle_into_measured(name, Flags::empty(), &at_cap, &mut again).0,
            Ok(()),
            "{name}: at the cap"
        );
        let mut under = Limits::DEFAULT;
        under.max_output = out.len() - 1;
        assert!(
            matches!(
                undname::demangle_into_measured(name, Flags::empty(), &under, &mut again).0,
                Err(Error::OutputLimit { .. })
            ),
            "{name}: one byte under the cap"
        );
    }
}
