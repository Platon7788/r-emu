//! rdex (task H1): Every back-reference replay stays linear in the name. The recipes are
//! built here; nothing is read from disk.
//!
//! The grammar has two replay stores, names and types, and digits `0`–`9`
//! are the only back-reference syntax. Template arguments are not a third
//! store: `read_template_name` saves the outer slots, and a digit inside
//! the argument list is a type back-reference in that saved context.

use msvc_demangler::{
    demangle_work, serialize, DemangleFlags, Name, NameSequence, ParseResult, Symbol, Type,
    MAX_OUTPUT,
};
use std::rc::Rc;

const NODES_PER_BYTE: usize = 20;

fn check(label: &str, name: &str) -> msvc_demangler::DemangleWork {
    let work = demangle_work(name, DemangleFlags::COMPLETE, MAX_OUTPUT)
        .unwrap_or_else(|error| panic!("{label}: {error}"));
    println!(
        "{label} len={} nodes={} compare={} visits={} exceeded={}",
        name.len(),
        work.nodes,
        work.compare_steps,
        work.visits,
        work.output_exceeded
    );
    assert!(
        work.nodes <= name.len() * NODES_PER_BYTE,
        "{label}: {} nodes for {} bytes",
        work.nodes,
        name.len()
    );
    work
}

/// Class `a` whose scope is `n` name back-references, then `k` type
/// back-references to that class. The controller's probe.
fn scope_replay(n: usize, k: usize) -> String {
    let mut s = String::from("?f@@YAXVa@");
    for _ in 0..n {
        s.push('0');
    }
    s.push('@');
    for _ in 0..k {
        s.push('0');
    }
    s.push_str("@Z");
    s
}

/// Same class, then `k` pointers to it (`PEA0` is a type-position replay,
/// not a parameter-list digit).
fn type_position(n: usize, k: usize) -> String {
    let mut s = String::from("?f@@YAXVa@");
    for _ in 0..n {
        s.push('0');
    }
    s.push('@');
    for _ in 0..k {
        s.push_str("PEA0");
    }
    s.push_str("@Z");
    s
}

/// The H1b/H1c parameter-list replay: `m` back-references, then `m` more
/// to that function type.
fn params_replay(m: usize) -> String {
    let mut name = String::from("?f@@YAXPEAHP6AX");
    for _ in 0..m {
        name.push('0');
    }
    name.push_str("@ZP6AX");
    for _ in 0..m {
        name.push('1');
    }
    name.push_str("@Z@Z");
    name
}

/// Template argument list: one scoped class, then `k` type back-references
/// to it, inside `g<...>`, which is itself a parameter.
fn template_arg(n: usize, k: usize) -> String {
    let mut s = String::from("?f@@YAXV?$g@Va@");
    for _ in 0..n {
        s.push('0');
    }
    s.push('@');
    for _ in 0..k {
        s.push('0');
    }
    s.push_str("@@@Z");
    s
}

/// Name back-references only: the scope is `n` replays and the class is
/// not itself replayed.
fn name_only(n: usize) -> String {
    scope_replay(n, 0)
}

fn sizes(overhead: usize) -> [(usize, usize); 3] {
    [1024usize, 2048, 4095].map(|target| {
        let half = (target - overhead) / 2;
        (half, half)
    })
}

#[test]
fn every_replay_kind_is_linear_in_the_name() {
    for (n, k) in sizes(13) {
        check("scope", &scope_replay(n, k));
        check("name", &name_only(n));
    }
    for target in [1024usize, 2048, 4095] {
        let m = (target - 25) / 2;
        check("params", &params_replay(m));
        let n = (target - 13) / 5;
        check("type-pos", &type_position(n, n));
        let half = (target - 19) / 2;
        check("template", &template_arg(half, half));
    }
}

/// Ten classes, same long scope spelled out each time and a different
/// final component, so each memorisation walks the earlier scopes. The
/// ten-slot rule stops the compares there.
#[test]
fn memorising_walks_each_candidate_against_at_most_ten_slots() {
    let scope = 40usize;
    let mut name = String::from("?f@@YAX");
    for slot in 0..10u8 {
        name.push('V');
        name.push('a');
        name.push('@');
        for _ in 0..scope {
            name.push('b');
            name.push('@');
        }
        name.push(char::from(b'c' + slot));
        name.push('@');
        name.push('@');
    }
    name.push_str("@Z");
    let work = check("compare", &name);
    assert!(
        work.compare_steps <= name.len() * 10,
        "compare took {} steps on {} bytes",
        work.compare_steps,
        name.len()
    );
}

#[test]
fn serialize_replaces_invalid_utf8_instead_of_dropping_the_name() {
    let bytes: &[u8] = b"\xff";
    let parsed = ParseResult {
        symbol: Symbol {
            name: Name::NonTemplate(bytes),
            scope: NameSequence {
                names: Rc::new(Vec::new()),
            },
        },
        symbol_type: Type::None,
    };
    let text = serialize(&parsed, DemangleFlags::COMPLETE);
    assert!(
        text.contains('\u{FFFD}'),
        "lossy replacement missing in {text:?}"
    );
    assert!(!text.is_empty());
}
