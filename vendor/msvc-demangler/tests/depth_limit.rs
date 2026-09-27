//! rdex (task H1): Boundary of `MAX_DEPTH` for each counted cycle, and one name at the
//! 4,096-byte cap demangled on this thread.
extern crate msvc_demangler;

use msvc_demangler::{demangle, max_depth, parse, DemangleFlags, MAX_DEPTH};

fn accepted(kind: &str, input: &str) {
    let depth = max_depth(input).unwrap_or_else(|error| panic!("{kind} depth: {error}"));
    assert_eq!(depth, MAX_DEPTH, "{kind} reaches {depth}, not {MAX_DEPTH}");
    demangle(input, DemangleFlags::COMPLETE)
        .unwrap_or_else(|error| panic!("{kind} demangle: {error}"));
    parse(input).unwrap_or_else(|error| panic!("{kind} parse: {error}"));
}

fn refused(kind: &str, input: &str) {
    let demangled = demangle(input, DemangleFlags::COMPLETE).expect_err(kind);
    assert!(
        demangled.is_depth_exceeded(),
        "{kind} demangle: {demangled}"
    );
    assert!(
        demangled.to_string().contains("MAX_DEPTH"),
        "{kind} text: {demangled}"
    );
    let parsed = parse(input).expect_err(kind);
    assert!(parsed.is_depth_exceeded(), "{kind} parse: {parsed}");
}

/// `?x@@3` + `n` times `PEA` + `M`. Depth is `n + 2` (measured).
fn pointers(n: usize) -> String {
    let mut name = String::from("?x@@3");
    for _ in 0..n {
        name.push_str("PEA");
    }
    name.push('M');
    name
}

/// Rank `rank`: depth is `rank + 4` (measured). Above 10 the rank is nibbles.
fn array_rank(rank: usize) -> String {
    let mut name = String::from("?x@@3Y");
    if rank <= 10 {
        name.push(char::from(b'0' + rank as u8 - 1));
    } else {
        name.push(char::from(b'A' + (rank / 16) as u8));
        name.push(char::from(b'A' + (rank % 16) as u8));
        name.push('@');
    }
    for _ in 0..rank {
        name.push('0');
    }
    name.push('M');
    name
}

/// `n` nested `?$` templates. Depth is `n + 2` (measured).
fn templates(n: usize) -> String {
    let mut inner = String::from("id@H@");
    for _ in 1..n {
        inner = format!("?${inner}H@");
    }
    format!("??${inner}@")
}

/// `levels` thread-safe static guards. Depth equals `levels` (measured).
fn tss(levels: usize) -> String {
    let mut body = String::from("x@@4HA");
    for i in 0..levels {
        if i == 0 {
            body = format!("?$TSS0@{body}");
        } else {
            body = format!("?$TSS0@?{body}@4HA");
        }
    }
    body
}

/// First parameter: `pea` pointers to `int`, memorised. Second: `extra`
/// pointers to back-reference 0. Depth is `pea + extra + 3` (measured).
fn backref(pea: usize, extra: usize) -> String {
    let mut name = String::from("?f@@YAX");
    for _ in 0..pea {
        name.push_str("PEA");
    }
    name.push('H');
    for _ in 0..extra {
        name.push_str("PEA");
    }
    name.push('0');
    name.push_str("@Z");
    name
}

#[test]
fn each_counted_cycle_accepts_the_limit_and_refuses_one_past_it() {
    accepted("pointer", &pointers(62));
    refused("pointer", &pointers(63));
    accepted("array", &array_rank(60));
    refused("array", &array_rank(61));
    accepted("template", &templates(62));
    refused("template", &templates(63));
    accepted("guard", &tss(64));
    refused("guard", &tss(65));
    accepted("back-reference", &backref(40, 21));
    refused("back-reference", &backref(40, 22));
}

/// The whole 4,096-byte cap, on this thread, not on rdex's helper stack.
#[test]
fn cap_length_pointer_chain_is_refused_on_the_calling_thread() {
    let mut name = String::from("?x@@3");
    while name.len() + 3 <= 4096 {
        name.push_str("PEA");
    }
    while name.len() < 4096 {
        name.push('M');
    }
    assert_eq!(name.len(), 4096);
    refused("cap", &name);
}

/// Two stored function types, each repeating the previous slot `m` times.
/// Prints the sizes; the assertion is only that the second step outgrows a
/// linear copy of the input. Not a fix.
#[test]
fn back_reference_copies_grow_faster_than_the_input() {
    // `?f@@YAX` + `PEAH` (slot 0) + `P6AX` + m times `0` + `@Z` (slot 1)
    // + `P6AX` + m times `1` + `@Z` + `@Z`.
    let grow = |m: usize| {
        let mut name = String::from("?f@@YAXPEAHP6AX");
        for _ in 0..m {
            name.push('0');
        }
        name.push_str("@ZP6AX");
        for _ in 0..m {
            name.push('1');
        }
        name.push_str("@Z@Z");
        let started = std::time::Instant::now();
        let text = demangle(&name, DemangleFlags::COMPLETE).unwrap_or_else(|error| {
            panic!("m={m} bytes={} {error}", name.len());
        });
        let elapsed = started.elapsed();
        eprintln!(
            "backref m={m} input={} output={} elapsed_us={}",
            name.len(),
            text.len(),
            elapsed.as_micros()
        );
        (name.len(), text.len())
    };
    let (in20, out20) = grow(20);
    let (in40, out40) = grow(40);
    assert!(out20 > in20 * 4, "m=20 output {out20} input {in20}");
    assert!(
        out40 / in40 > (out20 / in20) * 3 / 2,
        "m=40 ratio {} did not grow from m=20 ratio {}",
        out40 / in40,
        out20 / in20
    );
}
