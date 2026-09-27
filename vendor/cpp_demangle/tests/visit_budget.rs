//! rdex: the print's visit budget (README.md, "The visit budget"). Inputs
//! are built here; nothing is read from disk.

use cpp_demangle::{DemangleOptions, Symbol, VISITS_BASE};

fn print(name: &str, options: DemangleOptions) -> Result<String, std::fmt::Error> {
    Symbol::new(name.as_bytes())
        .expect("a name that parses")
        .demangle_with_options(&options)
}

/// No budget at all refuses the first node; a name prints at the least
/// budget it needs and is refused one below it — so the count is on the
/// print's path, not decoration.
#[test]
fn the_budget_is_counted_on_every_print() {
    let name = "_ZNSt6vectorIiSaIiEE9push_backERKi";
    let full = print(name, DemangleOptions::default()).expect("prints");
    assert_eq!(
        full,
        "std::vector<int, std::allocator<int> >::push_back(int const&)"
    );
    assert!(print(name, DemangleOptions::default().visit_budget(0, 0)).is_err());
    let (mut lo, mut hi) = (0u32, 1 << 20);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if print(name, DemangleOptions::default().visit_budget(0, mid)).as_deref() == Ok(&full) {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    assert!(lo > 0 && lo <= VISITS_BASE, "{} needs {} visits", name, lo);
    assert!(print(name, DemangleOptions::default().visit_budget(0, lo - 1)).is_err());
}

/// The default is what the constants say: a name whose print needs more
/// than `VISITS_BASE` visits with nothing written still prints, because
/// the per-byte term grows with its input and output. Every real name
/// measured (7,063 `_Z` exports) needed one visit per byte; the default is
/// four.
#[test]
fn the_default_budget_prints_a_long_name_whole() {
    let name = format!("_Z1fI{}Evv", "i".repeat(4000));
    let printed = print(&name, DemangleOptions::default()).expect("prints");
    assert!(printed.len() > 4000 * 3);
    assert!(
        print(
            &name,
            DemangleOptions::default().visit_budget(0, VISITS_BASE)
        )
        .is_err(),
        "the name needs more than the base: the per-byte term is what lets it print"
    );
}
