//! rdex (task H1): The serializer stops at the output cap. Inputs are built here; nothing
//! is read from disk.

use msvc_demangler::{demangle, demangle_with_output_limit, DemangleFlags, MAX_OUTPUT};

fn shallow(ident: usize) -> String {
    format!(
        "?f@@YAXV?$L@{}@@{}V{}@@@Z",
        "H".repeat(500),
        "0".repeat(30),
        "z".repeat(ident)
    )
}

/// Largest `tune` in `0..hi` whose rendering is `Ok`. The identifier grows
/// the output one byte at a time.
fn largest_accepted(limit: usize, hi: usize) -> usize {
    let render =
        |tune: usize| demangle_with_output_limit(&shallow(tune), DemangleFlags::COMPLETE, limit);
    assert!(render(0).is_ok(), "the bracket starts too high");
    assert!(render(hi).is_err(), "the bracket ends too low");
    let (mut lo, mut hi) = (0usize, hi);
    while hi - lo > 1 {
        let mid = (lo + hi) / 2;
        if render(mid).is_ok() {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    lo
}

#[test]
fn a_rendering_of_exactly_the_cap_is_accepted_and_one_past_is_refused() {
    let at = largest_accepted(MAX_OUTPUT, 8_000);
    let accepted = demangle(&shallow(at), DemangleFlags::COMPLETE).unwrap();
    assert_eq!(accepted.len(), MAX_OUTPUT);
    let refused = demangle(&shallow(at + 1), DemangleFlags::COMPLETE).unwrap_err();
    assert!(refused.is_output_exceeded(), "{refused}");
    assert!(refused.to_string().contains("MAX_OUTPUT"));
    let written = refused.output_written().unwrap();
    let capacity = refused.output_capacity().unwrap();
    assert!(written <= MAX_OUTPUT, "wrote {written}");
    assert!(
        capacity <= MAX_OUTPUT + 64,
        "capacity {capacity} is more than the cap plus a constant"
    );
}

/// `?f@@YAX` + stored `int *`, then `m` back-references, then `m` more.
/// m = 40 renders 10,617 bytes (under the cap). A larger `m` passes it.
fn replay(m: usize) -> String {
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

#[test]
fn back_reference_replay_past_the_cap_is_refused_by_the_crate() {
    let under = demangle(&replay(40), DemangleFlags::COMPLETE).unwrap();
    assert!(under.len() < MAX_OUTPUT, "{}", under.len());
    let mut m = 80usize;
    let over = loop {
        let name = replay(m);
        match demangle_with_output_limit(&name, DemangleFlags::COMPLETE, usize::MAX) {
            Ok(text) if text.len() <= MAX_OUTPUT => {
                m += 40;
                assert!(m < 4_000, "never reached the cap");
            }
            Ok(text) => break text.len(),
            Err(error) => panic!("uncapped render refused at m={m}: {error}"),
        }
    };
    let name = replay(m);
    let refused = demangle(&name, DemangleFlags::COMPLETE).unwrap_err();
    assert!(
        refused.is_output_exceeded(),
        "m={m} would render {over} bytes and must be the crate's cap, not a later check: {refused}"
    );
    let written = refused.output_written().unwrap();
    let capacity = refused.output_capacity().unwrap();
    assert!(
        written <= MAX_OUTPUT,
        "wrote {written}, full rendering {over}"
    );
    assert!(
        capacity <= MAX_OUTPUT + 64,
        "capacity {capacity} passed the cap plus a constant; full rendering was {over}"
    );
}
