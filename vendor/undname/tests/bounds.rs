//! rdex: the hostile-input bounds (task DEMANGLE-UNDNAME, A3).
//!
//! rdex demangles names read from files it does not trust. Each bound here is
//! a property of the crate, not of rdex's wrapper around it:
//!
//! * **depth** — no nesting of any length overflows a 1 MiB stack;
//! * **output** — a back-reference blow-up is refused inside the writer by a
//!   named rule, never rendered first;
//! * **memory** — the 25 names DEMANGLE-EVAL's fuzz run found holding 2.1 to
//!   9.6 MB (`tests/hostile/`) stay under rdex's oracle bound, peak
//!   <= 256 * n + 1 MiB;
//! * **work** — the nesting shapes whose time grew with the square of their
//!   length grow linearly.
//!
//! The memory test counts allocations per thread, so the tests of this binary
//! can run in parallel without seeing each other's allocations.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::time::{Duration, Instant};
use undname::Flags;

struct Counting;

thread_local! {
    static CURRENT: Cell<isize> = const { Cell::new(0) };
    static PEAK: Cell<isize> = const { Cell::new(0) };
}

fn grew(by: isize) {
    CURRENT.with(|c| {
        let now = c.get() + by;
        c.set(now);
        PEAK.with(|p| p.set(p.get().max(now)));
    });
}

// SAFETY: every method forwards to `System` with the caller's arguments
// unchanged; the counters are const-initialised thread-locals of `Cell<isize>`,
// which neither allocate nor register a destructor.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        grew(layout.size().cast_signed());
        // SAFETY: the caller's contract for `alloc`, passed on.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        grew(-layout.size().cast_signed());
        // SAFETY: the caller's contract for `dealloc`, passed on.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        grew(new_size.cast_signed() - layout.size().cast_signed());
        // SAFETY: the caller's contract for `realloc`, passed on.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// rdex's shape around the crate: a `.?A` descriptor through its `??_R0`
/// symbol, any other descriptor through a variable of that type.
fn rdex_shape(name: &str) -> String {
    match name.strip_prefix('.') {
        Some(d) if d.starts_with("?A") => format!("??_R0{d}@8"),
        Some(d) => format!("?rdex_rtti_type@@3{d}A"),
        None => name.to_string(),
    }
}

/// Demangles `name` on a new thread with `stack` bytes of stack; the result,
/// and the most bytes that thread held at once above what it started with.
fn on_thread(name: String, stack: usize) -> (undname::Result<String>, usize) {
    std::thread::Builder::new()
        .stack_size(stack)
        .spawn(move || {
            let start = CURRENT.with(Cell::get);
            PEAK.with(|p| p.set(start));
            let result = undname::demangle(&name, Flags::empty());
            let peak = PEAK.with(Cell::get) - start;
            (result, peak.max(0).cast_unsigned())
        })
        .expect("spawn")
        .join()
        .expect("the demangler thread panicked")
}

const MIB: usize = 1 << 20;

/// The nesting families DEMANGLE-EVAL probed, `n` levels each.
fn family(name: &str, n: usize) -> String {
    match name {
        "ptr" => format!("?x@@3{}HA", "PEA".repeat(n)),
        "template" => format!("?x@@3{}H{}A", "V?$A@".repeat(n), "@@".repeat(n)),
        "funcptr" => format!("?x@@3{}H{}A", "P6A".repeat(n), "XZ".repeat(n)),
        "cv" => format!("?x@@3{}HA", "$$CB".repeat(n)),
        "local-scope" => {
            let mut s = String::from("?f@@YAXXZ");
            for _ in 0..n {
                s = format!("?x@?1?{s}@4HA");
            }
            s
        }
        "name-template" => format!("?x@{}@3HA", "?$A@H@".repeat(n)),
        "array" => format!("?x@@3PAY{}HA", "0PAY".repeat(n)),
        // A template name nested in a template name's name, in three places: a
        // type, a bare type-stream name, and a symbol's scope. Only
        // `demangle_template_instantiation_name`'s check sees this cycle.
        "template-name" => format!("?x@@3V{}A@", "?$".repeat(n)),
        "bare-template-name" => "?$".repeat(n),
        "scope-template-name" => format!("?x@{}@3HA", "?$".repeat(n)),
        _ => panic!("no family {name}"),
    }
}

/// Each family, and whether at 10,000 levels it must be refused by the depth
/// limit (it nests) or may be refused by any rule (its pieces are siblings, or
/// the grammar refuses it first).
const FAMILIES: &[(&str, bool)] = &[
    ("ptr", true),
    ("template", true),
    ("funcptr", true),
    ("cv", false),
    ("local-scope", true),
    ("name-template", false),
    ("array", false),
    ("template-name", true),
    ("bare-template-name", true),
    ("scope-template-name", true),
];

#[test]
fn depth_the_30_kb_pointer_chain_on_a_1_mib_stack() {
    let name = format!("?x@@3{}HA", "PEA".repeat(10_000));
    assert_eq!(name.len(), 30_007);
    let (result, _) = on_thread(name, MIB);
    let err = result.expect_err("a 10,000-level pointer chain is refused");
    assert!(
        err.to_string().contains("depth limit"),
        "refused, but not by the depth rule: {err}"
    );
}

fn depth_family_on_a_1_mib_stack(family_name: &str) {
    let nests = FAMILIES
        .iter()
        .find(|(f, _)| *f == family_name)
        .expect("a listed family")
        .1;
    {
        for n in [100, 1_000, 10_000] {
            let name = family(family_name, n);
            let len = name.len();
            let (result, _) = on_thread(name, MIB);
            if nests && n >= 1_000 {
                assert!(
                    matches!(result, Err(undname::Error::DepthLimit { .. })),
                    "{family_name} n={n} ({len} bytes): {result:?}, not DepthLimit"
                );
            }
        }
    }
}

// One test per family, so that a check whose removal overflows the stack
// is named by the family that reaches it (the overflow ends the process).
macro_rules! depth_tests {
    ($($test:ident => $family:literal),* $(,)?) => {
        $(#[test]
        fn $test() {
            depth_family_on_a_1_mib_stack($family);
        })*

        #[test]
        fn depth_every_family_has_a_test() {
            let tested = [$($family),*];
            for (family, _) in FAMILIES {
                assert!(tested.contains(family), "{family} has no depth test");
            }
        }
    };
}

depth_tests! {
    depth_family_ptr => "ptr",
    depth_family_template => "template",
    depth_family_funcptr => "funcptr",
    depth_family_cv => "cv",
    depth_family_local_scope => "local-scope",
    depth_family_name_template => "name-template",
    depth_family_array => "array",
    depth_family_template_name => "template-name",
    depth_family_bare_template_name => "bare-template-name",
    depth_family_scope_template_name => "scope-template-name",
}

fn hostile() -> Vec<(&'static str, &'static [u8])> {
    macro_rules! files {
        ($($name:literal),* $(,)?) => {
            vec![$(($name, &include_bytes!(concat!("hostile/", $name, ".bin"))[..])),*]
        };
    }
    files![
        "crash-01d5ab2a90ad85f0b768579c8ec9cebdbd2c10d1",
        "crash-0647a5618321611b5c723a1ebc0e947ae550696a",
        "crash-1254c3563826b4f10f15e5541ee8cf20cc777d88",
        "crash-1734e074fd1c8c5f2ee451abae2eeab94bb89714",
        "crash-1ea4923a06aa6ce95231a2cfb7e2df0f04276f9c",
        "crash-3f502243d8a1b1d7ac1f415e359b3ab0192d3c1f",
        "crash-48ade09c97ee8fc14f2dc458a7f7b467dee05238",
        "crash-4c4ceda67a0874076e1b6948ad58b293c3ffb6ab",
        "crash-66ff4052386fa81e71bc7a2a5c9ecd14a7e024fb",
        "crash-6a027a9de561f4efa8040059a15dfcc770f4cf7f",
        "crash-6ddc0250c64bfc54d7c5149011dbcadc333f187f",
        "crash-75982c0d759da7dd61ccd094e7b89ac634666798",
        "crash-75e0e4708f454d7122e7e77339f9966e9bf22d9b",
        "crash-843b6428b1f1b23fb9379dfa1457f0b6ba398724",
        "crash-85cc5a81a114327bdb611e53a889196e683a3a40",
        "crash-90a65118c489bb9e6498e8be94bb79527ddfb87b",
        "crash-9c41207fa17b6ada65493b2305c54cfbdbc308c7",
        "crash-9cca9176f00529ac93ab34e75429cbd1ce64fee1",
        "crash-9d7e2665b6c9928753417b2aea3971b55006c735",
        "crash-b0c80cd9f7559bb476fd6f5124b4403daf6c1a77",
        "crash-b1a0617925ca4307da909733806db5099ea4345c",
        "crash-c07f8385df5832d5f5f0ce6fb5a37fe1ee7133e3",
        "crash-e3273284022c61d2e9870ac55b40fb655f3c8ba9",
        "crash-f2614986e00a6cbf46c2436b7f9d6a9769ba3c5a",
        "crash-f5827de5e52edce36c97033160048770640b5cef",
    ]
}

/// rdex's `MAX_DEMANGLED_LEN`, the crate's default output limit.
const MAX_OUTPUT: usize = 65_536;

#[test]
fn output_the_404x_back_reference_blow_up_is_refused_in_the_writer() {
    let bytes = include_bytes!("hostile/crash-1254c3563826b4f10f15e5541ee8cf20cc777d88.bin");
    assert_eq!(bytes.len(), 2_567);
    let name = rdex_shape(&String::from_utf8_lossy(bytes));
    let (result, peak) = on_thread(name, 128 * MIB);
    match result {
        Ok(out) => panic!(
            "rendered {} bytes; the output limit is {MAX_OUTPUT}",
            out.len()
        ),
        Err(err) => assert!(
            err.to_string().contains("output limit"),
            "refused, but not by the output rule: {err}"
        ),
    }
    assert!(
        peak < 4 * MAX_OUTPUT,
        "the refusal came after {peak} bytes were held"
    );
}

#[test]
fn memory_the_25_fuzz_findings_stay_under_the_oracle_bound() {
    let mut over = Vec::new();
    for (file, bytes) in hostile() {
        let n = bytes.len();
        let name = rdex_shape(&String::from_utf8_lossy(bytes));
        let (_, peak) = on_thread(name, 128 * MIB);
        let whole = undname::Limits::DEFAULT.whole_call_bound(n);
        if peak > whole {
            over.push(format!(
                "{file}: {n} bytes held {peak}, over Limits::whole_call_bound {whole}"
            ));
        }
        let bound = 256 * n + MIB;
        if peak > bound {
            over.push(format!(
                "{file}: {n} bytes held {peak} at the peak, bound {bound}"
            ));
        }
    }
    assert!(
        over.is_empty(),
        "{} of 25 over the bound:\n{}",
        over.len(),
        over.join("\n")
    );
}

/// The median of five timings of one demangle.
fn time(name: &str) -> Duration {
    let mut times: Vec<Duration> = (0..5)
        .map(|_| {
            let start = Instant::now();
            let _ = std::hint::black_box(undname::demangle(name, Flags::empty()));
            start.elapsed()
        })
        .collect();
    times.sort();
    times[2]
}

#[test]
fn work_grows_linearly_with_nesting() {
    // Quadrupling a name's length may at most quadruple its time; twice that
    // is allowed for noise. A quadratic path grows sixteen-fold.
    let mut slow = Vec::new();
    for family_name in ["template", "local-scope", "name-template"] {
        let (small, large) = (family(family_name, 50), family(family_name, 200));
        let (ts, tl) = std::thread::Builder::new()
            .stack_size(128 * MIB)
            .spawn(move || (time(&small), time(&large)))
            .unwrap()
            .join()
            .unwrap();
        let ratio = tl.as_secs_f64() / ts.as_secs_f64().max(1e-7);
        if ratio > 8.0 {
            slow.push(format!(
                "{family_name}: {ts:?} at 50 levels, {tl:?} at 200 ({ratio:.1}x)"
            ));
        }
    }
    assert!(slow.is_empty(), "super-linear:\n{}", slow.join("\n"));
}
