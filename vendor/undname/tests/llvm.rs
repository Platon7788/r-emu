//! rdex: LLVM's own tests for its Microsoft demangler, run against this crate.
//!
//! `tests/llvm/*.test` are `llvm/test/Demangle/ms-*.test` and
//! `invalid-manglings.test` at the tag `llvmorg-23.1.2`, unchanged (same
//! licence as this crate: Apache-2.0 WITH LLVM-exception). Each file is a
//! `llvm-undname < %s | FileCheck %s` run. This harness reproduces both ends:
//!
//! * `llvm-undname`, as `llvm/tools/llvm-undname/llvm-undname.cpp` does it for
//!   redirected input: every line that is not blank and does not start with
//!   `;` or `#` is trimmed, echoed, demangled (or `error: Invalid mangled
//!   name`), and followed by an empty line. The RUN line's options map to
//!   this crate's flags.
//! * the subset of FileCheck the files use: `CHECK:`, `CHECK-NEXT:`,
//!   `CHECK-EMPTY:` and `CHECK-NOT:` under a `--check-prefix`, the `{{^}}`
//!   anchor, and FileCheck's default of treating any run of horizontal
//!   whitespace as one space.
//!
//! A check that fails is a test failure unless it is listed in
//! `KNOWN_FAILURES` with the reason; a listed check that passes is a failure
//! too, so the list can only shrink when the reason goes away.

use undname::Flags;

/// `(file, line of the directive, why)`: the LLVM checks this crate answers
/// differently, each with its reason. A change that makes one pass must
/// remove it; the test fails on a listed check that passes.
const KNOWN_FAILURES: &[(&str, usize, &str)] = &[
    (
        "ms-operators.test",
        183,
        "undname 2.1.2 prints `default constructor closure', as dbghelp does; LLVM prints `default ctor closure'. The fork keeps dbghelp's words",
    ),
    (
        "ms-operators.test",
        180,
        "a private adjustor thunk (class G) is virtual: dbghelp prints it, clang only emits G for virtual functions; LLVM's expectation lacks it (A4)",
    ),
];

const FILES: &[(&str, &str)] = &[
    (
        "invalid-manglings.test",
        include_str!("llvm/invalid-manglings.test"),
    ),
    (
        "ms-arg-qualifiers.test",
        include_str!("llvm/ms-arg-qualifiers.test"),
    ),
    (
        "ms-auto-templates.test",
        include_str!("llvm/ms-auto-templates.test"),
    ),
    (
        "ms-back-references.test",
        include_str!("llvm/ms-back-references.test"),
    ),
    ("ms-basic.test", include_str!("llvm/ms-basic.test")),
    (
        "ms-conversion-operators.test",
        include_str!("llvm/ms-conversion-operators.test"),
    ),
    ("ms-cxx11.test", include_str!("llvm/ms-cxx11.test")),
    ("ms-cxx14.test", include_str!("llvm/ms-cxx14.test")),
    (
        "ms-cxx17-noexcept.test",
        include_str!("llvm/ms-cxx17-noexcept.test"),
    ),
    ("ms-cxx20.test", include_str!("llvm/ms-cxx20.test")),
    ("ms-mangle.test", include_str!("llvm/ms-mangle.test")),
    ("ms-md5.test", include_str!("llvm/ms-md5.test")),
    (
        "ms-nested-scopes.test",
        include_str!("llvm/ms-nested-scopes.test"),
    ),
    ("ms-operators.test", include_str!("llvm/ms-operators.test")),
    ("ms-options.test", include_str!("llvm/ms-options.test")),
    (
        "ms-placeholder-return-type.test",
        include_str!("llvm/ms-placeholder-return-type.test"),
    ),
    ("ms-ptrauth.test", include_str!("llvm/ms-ptrauth.test")),
    (
        "ms-return-qualifiers.test",
        include_str!("llvm/ms-return-qualifiers.test"),
    ),
    (
        "ms-string-literals.test",
        include_str!("llvm/ms-string-literals.test"),
    ),
    (
        "ms-template-callback.test",
        include_str!("llvm/ms-template-callback.test"),
    ),
    (
        "ms-templates-memptrs-2.test",
        include_str!("llvm/ms-templates-memptrs-2.test"),
    ),
    (
        "ms-templates-memptrs.test",
        include_str!("llvm/ms-templates-memptrs.test"),
    ),
    ("ms-templates.test", include_str!("llvm/ms-templates.test")),
    ("ms-thunks.test", include_str!("llvm/ms-thunks.test")),
    ("ms-windows.test", include_str!("llvm/ms-windows.test")),
];

/// One `RUN:` line: the options it passes to `llvm-undname`, and the
/// FileCheck prefix it checks with.
struct Run {
    flags: Flags,
    prefix: String,
}

fn runs(text: &str) -> Vec<Run> {
    let mut runs = Vec::new();
    for line in text.lines() {
        let Some(run) = line.trim().strip_prefix("; RUN:") else {
            continue;
        };
        assert!(run.contains("llvm-undname"), "unexpected RUN line: {line}");
        // rdex (phase C): LLVM's CHECK lines are in LLVM's spelling.
        let mut flags = Flags::LLVM_STYLE;
        for (option, flag) in [
            ("--no-calling-convention", Flags::NO_CALLING_CONVENTION),
            ("--no-return-type", Flags::NO_RETURN_TYPE),
            ("--no-access-specifier", Flags::NO_ACCESS_SPECIFIER),
            ("--no-member-type", Flags::NO_MEMBER_TYPE),
            ("--no-variable-type", Flags::NO_VARIABLE_TYPE),
        ] {
            if run.contains(option) {
                flags |= flag;
            }
        }
        let prefix = run
            .split_once("--check-prefix=")
            .map_or("CHECK", |(_, p)| {
                p.split_whitespace().next().unwrap_or("CHECK")
            })
            .to_string();
        runs.push(Run { flags, prefix });
    }
    assert!(!runs.is_empty(), "a .test file with no RUN line");
    runs
}

/// What `llvm-undname < file 2>&1` prints, one entry per output line.
fn undname_output(text: &str, flags: Flags) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        out.push(line.to_string());
        match undname::demangle(line, flags) {
            Ok(demangled) => out.extend(demangled.split('\n').map(str::to_string)),
            Err(_) => out.push("error: Invalid mangled name".to_string()),
        }
        out.push(String::new());
    }
    out
}

/// FileCheck's default whitespace rule: a run of spaces and tabs is one space.
fn canonical(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut space = false;
    for c in s.chars() {
        if c == ' ' || c == '\t' {
            if !space {
                out.push(' ');
            }
            space = true;
        } else {
            out.push(c);
            space = false;
        }
    }
    out
}

enum Kind {
    Check,
    Next,
    Empty,
    Not,
}

struct Directive {
    line: usize,
    kind: Kind,
    pattern: String,
    anchored: bool,
}

fn directives(text: &str, prefix: &str) -> Vec<Directive> {
    let mut out = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let Some(rest) = line.trim_start().strip_prefix(';') else {
            continue;
        };
        let rest = rest.trim_start();
        let Some((name, pattern)) = rest.split_once(':') else {
            continue;
        };
        let kind = match name.strip_prefix(prefix) {
            Some("") => Kind::Check,
            Some("-NEXT") => Kind::Next,
            Some("-EMPTY") => Kind::Empty,
            Some("-NOT") => Kind::Not,
            _ => continue,
        };
        let pattern = canonical(pattern.trim());
        let (pattern, anchored) = match pattern.strip_prefix("{{^}}") {
            Some(p) => (p.to_string(), true),
            None => (pattern, false),
        };
        assert!(
            !pattern.contains("{{"),
            "unsupported FileCheck regex: {line}"
        );
        out.push(Directive {
            line: index + 1,
            kind,
            pattern,
            anchored,
        });
    }
    out
}

/// Where `pattern` matches in `line` at or after byte `from`.
fn find(line: &str, from: usize, pattern: &str, anchored: bool) -> Option<usize> {
    if anchored {
        return (from == 0 && line.starts_with(pattern)).then_some(pattern.len());
    }
    line.get(from..)?
        .find(pattern)
        .map(|at| from + at + pattern.len())
}

/// Runs one file's checks for one RUN line; returns the failing directives'
/// line numbers, each with a description.
#[expect(
    clippy::needless_range_loop,
    reason = "the loops walk output lines by index because a match records its line number"
)]
fn check(text: &str, run: &Run) -> Vec<(usize, String)> {
    let output: Vec<String> = undname_output(text, run.flags)
        .iter()
        .map(|l| canonical(l))
        .collect();
    let mut failures = Vec::new();
    // The position after the last match: (line, byte in line).
    let mut at = (0usize, 0usize);
    let mut matched_line: Option<usize> = None;
    let mut nots: Vec<&Directive> = Vec::new();
    let all = directives(text, &run.prefix);
    let not_found = |nots: &mut Vec<&Directive>,
                     from: (usize, usize),
                     to: (usize, usize),
                     failures: &mut Vec<(usize, String)>| {
        for not in nots.drain(..) {
            for l in from.0..=to.0.min(output.len().saturating_sub(1)) {
                let start = if l == from.0 { from.1 } else { 0 };
                let text = &output[l];
                let end = if l == to.0 {
                    to.1.min(text.len())
                } else {
                    text.len()
                };
                if start <= end && text[start..end].contains(&not.pattern) {
                    failures.push((
                        not.line,
                        format!("CHECK-NOT `{}` found in output line {}", not.pattern, l + 1),
                    ));
                    break;
                }
            }
        }
    };
    for d in &all {
        match d.kind {
            Kind::Not => nots.push(d),
            Kind::Check => {
                let mut found = None;
                for l in at.0..output.len() {
                    let from = if l == at.0 { at.1 } else { 0 };
                    if let Some(end) = find(&output[l], from, &d.pattern, d.anchored) {
                        found = Some((l, end));
                        break;
                    }
                }
                match found {
                    Some((l, end)) => {
                        let start = end - d.pattern.len();
                        not_found(&mut nots, at, (l, start), &mut failures);
                        at = (l, end);
                        matched_line = Some(l);
                    }
                    None => failures.push((d.line, format!("CHECK `{}` not found", d.pattern))),
                }
            }
            Kind::Next | Kind::Empty => {
                let want = matched_line.map_or(0, |l| l + 1);
                let ok = match (&d.kind, output.get(want)) {
                    (Kind::Empty, Some(line)) => line.is_empty(),
                    (_, Some(line)) => find(line, 0, &d.pattern, d.anchored).is_some(),
                    (_, None) => false,
                };
                if ok {
                    not_found(&mut nots, at, (want, 0), &mut failures);
                    let end = if matches!(d.kind, Kind::Empty) {
                        0
                    } else {
                        find(&output[want], 0, &d.pattern, d.anchored).unwrap_or(0)
                    };
                    at = (want, end);
                    matched_line = Some(want);
                } else {
                    let got = output.get(want).map_or("<end of output>", String::as_str);
                    failures.push((
                        d.line,
                        format!(
                            "{} `{}` does not match output line {}: `{got}`",
                            if matches!(d.kind, Kind::Empty) {
                                "CHECK-EMPTY"
                            } else {
                                "CHECK-NEXT"
                            },
                            d.pattern,
                            want + 1
                        ),
                    ));
                }
            }
        }
    }
    let end = (
        output.len().saturating_sub(1),
        output.last().map_or(0, String::len),
    );
    not_found(&mut nots, at, end, &mut failures);
    failures
}

#[test]
fn llvm_ms_tests() {
    let mut unexpected = Vec::new();
    let mut known_seen = vec![false; KNOWN_FAILURES.len()];
    let mut checks = 0;
    for (file, text) in FILES {
        for run in runs(text) {
            checks += directives(text, &run.prefix).len();
            for (line, why) in check(text, &run) {
                match KNOWN_FAILURES
                    .iter()
                    .position(|(f, l, _)| f == file && *l == line)
                {
                    Some(i) => known_seen[i] = true,
                    None => unexpected.push(format!("{file}:{line} [{}]: {why}", run.prefix)),
                }
            }
        }
    }
    for (i, (file, line, reason)) in KNOWN_FAILURES.iter().enumerate() {
        if !known_seen[i] {
            unexpected.push(format!("{file}:{line} is listed as a known failure ({reason}) but passes: remove it from KNOWN_FAILURES"));
        }
    }
    println!("{checks} LLVM directives over {} files", FILES.len());
    assert!(
        unexpected.is_empty(),
        "{} LLVM checks fail:\n{}",
        unexpected.len(),
        unexpected.join("\n")
    );
}
