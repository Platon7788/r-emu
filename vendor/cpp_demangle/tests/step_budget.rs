//! rdex: the parse step budget (README.md, "The step budget"). Inputs are
//! built here; nothing is read from disk.

use cpp_demangle::error::Error;
use cpp_demangle::{BorrowedSymbol, ParseOptions, Symbol, STEPS_BASE, STEPS_PER_BYTE};

/// `_ZoooMMN4_tf` and `k` times `IIIL2`: nested template arguments whose
/// alternatives fail inside each other. Upstream's cost roughly triples with
/// each `k` (measured in a release build: 1.1 million steps at `k = 9`,
/// 5.2 million and 1.5 s at `k = 11`), until the depth limit refuses the
/// name early at `k = 12`.
fn nested(k: usize) -> String {
    format!("_ZoooMMN4_tf{}", "IIIL2".repeat(k))
}

fn parse(name: &str, options: &ParseOptions) -> Result<(), Error> {
    Symbol::new_with_options(name.as_bytes(), options).map(|_| ())
}

/// The least step limit under which `name` gets the answer it gets without
/// one.
fn steps_used(name: &str) -> u32 {
    let unbounded = parse(name, &ParseOptions::default().step_limit(u32::MAX));
    let (mut lo, mut hi) = (1u32, u32::MAX);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if parse(name, &ParseOptions::default().step_limit(mid)) == unbounded {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    lo
}

#[test]
fn a_name_that_backtracks_without_bound_is_refused_within_its_budget() {
    // Each is refused after at most its budget of steps — a few thousand,
    // where upstream took millions; no clock is read.
    for k in [9usize, 10, 11] {
        let name = nested(k);
        assert_eq!(
            Symbol::new(name.as_bytes()).map(|_| ()),
            Err(Error::TooMuchWork),
            "k = {k}"
        );
        assert_eq!(
            BorrowedSymbol::with_tail(name.as_bytes()).map(|_| ()),
            Err(Error::TooMuchWork),
            "k = {k}, with a tail"
        );
    }
}

#[test]
fn a_name_parses_at_exactly_its_steps_and_is_refused_one_below() {
    for name in [
        "_ZN5space3fooEibc",
        "_ZNSirsEPFRSiS_E",
        "_ZNSt6vectorIiSaIiEE9push_backERKi",
    ] {
        let used = steps_used(name);
        assert!(
            parse(name, &ParseOptions::default().step_limit(used)).is_ok(),
            "{} at {} steps",
            name,
            used
        );
        assert_eq!(
            parse(name, &ParseOptions::default().step_limit(used - 1)),
            Err(Error::TooMuchWork),
            "{name} at {} steps",
            used - 1
        );
        assert!(
            used <= STEPS_BASE,
            "{}: {} steps, past STEPS_BASE alone",
            name,
            used
        );
    }
}

#[test]
fn the_default_budget_is_what_the_constants_say() {
    // A name the budget refuses at k = 9 needs more than
    // STEPS_PER_BYTE * 57 + STEPS_BASE steps and fewer than an explicit
    // limit of u32::MAX: the default is the constants, not unbounded.
    let name = nested(9);
    let budget = STEPS_PER_BYTE * name.len() as u32 + STEPS_BASE;
    assert_eq!(
        parse(&name, &ParseOptions::default().step_limit(budget)),
        Err(Error::TooMuchWork)
    );
    assert_eq!(
        parse(&name, &ParseOptions::default()),
        Err(Error::TooMuchWork)
    );
    assert_eq!(
        parse(&name, &ParseOptions::default().step_limit(u32::MAX)),
        Err(Error::UnexpectedText),
        "without a budget the parse runs to upstream's answer"
    );
}
