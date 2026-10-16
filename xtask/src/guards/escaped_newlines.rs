//! No Rust source line carries a newline written as a PowerShell escape.
//!
//! A tool that writes a file through a PowerShell double-quoted string turns
//! the two characters backtick-`n` into a newline. Written through anything
//! else, they stay two characters, and three source lines become one: the
//! first line's `//` comment then swallows the code that followed it. Task
//! ARCH-AUDIT-2a1's `cross_capture_host_oracle.rs:394` was such a line: the
//! `.join(..)` that moved the cached 32-bit writer out of a swept prefix sat
//! inside a comment, compiled to nothing, and the run that was quoted as the
//! fix's evidence exercised the old path (review B, I1).
//!
//! The shape is precise: backtick, `n`, then the indentation of the line that
//! should have followed (two or more blanks), then more text; or, for a line
//! that had no indentation, at most one blank and then what such a line starts
//! with (`//`, `#`, `}`, an item keyword: [`LINE_STARTS`], review 2a1 fix 1 m9).
//! Prose that names a variable `n` in backticks has a closing backtick right
//! after the `n`, and a backticked word that begins with `n` continues with a
//! letter, so neither matches.

#![cfg(test)]

use super::string_literal_indentation::rust_sources_under_digested_roots;
use crate::gate::tree::workspace_relative;
use crate::util::workspace_root;

/// The blanks after the escape that make it a swallowed line's indentation.
const INDENT: usize = 2;

/// What a swallowed line with no indentation (or one blank) starts with: a
/// comment or doc line, an attribute, a closing brace, or an item keyword
/// and its space (review 2a1 fix 1 m9). A word in backticks that merely
/// begins with `n` (`new`, `next()`) starts with none of these after the
/// `n`.
const LINE_STARTS: &[&str] = &[
    "//", "#", "}", "fn ", "pub ", "use ", "mod ", "impl", "struct ", "enum ", "const ", "static ",
    "let ", "type ", "trait ",
];

/// Every `(line, column)` of a corrupted newline in `text`, 1-based.
fn escaped_newlines_in(text: &str) -> Vec<(usize, usize)> {
    let mut found = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let bytes = line.as_bytes();
        let mut at = 0;
        while at + 1 < bytes.len() {
            if bytes[at] == b'`' && bytes[at + 1] == b'n' {
                let rest = &bytes[at + 2..];
                let blanks = rest
                    .iter()
                    .take_while(|b| **b == b' ' || **b == b'\t')
                    .count();
                let after = &rest[blanks..];
                let indented = blanks >= INDENT && !after.is_empty();
                let unindented = blanks < INDENT
                    && LINE_STARTS
                        .iter()
                        .any(|start| after.starts_with(start.as_bytes()));
                if indented || unindented {
                    found.push((index + 1, at + 1));
                }
            }
            at += 1;
        }
    }
    found
}

/// No `.rs` file under the digested roots holds the shape.
#[test]
fn no_rust_line_carries_a_newline_written_as_a_powershell_escape() {
    let workspace = workspace_root();
    let sources = rust_sources_under_digested_roots(&workspace);
    assert!(
        sources.len() > 100,
        "the walk found only {} .rs files; a scan that found nothing to scan proves nothing",
        sources.len()
    );
    let mut offences = Vec::new();
    for path in &sources {
        let text = std::fs::read_to_string(path).expect("reading a source file");
        let rel = workspace_relative(&workspace, path);
        for (line, column) in escaped_newlines_in(&text) {
            offences.push(format!("{rel}:{line}:{column}"));
        }
    }
    assert!(
        offences.is_empty(),
        "{} source line(s) hold a backtick-n followed by indentation and more text: a newline written as a PowerShell escape, so the lines after it were folded into this one (a `//` comment then swallows the code). Split the line where each escape stands:\n{}",
        offences.len(),
        offences.join("\n")
    );
}

/// The fixtures are built at run time so that the scan of this file does not
/// find its own examples.
fn escape() -> String {
    ['`', 'n'].iter().collect()
}

#[test]
fn a_comment_that_swallowed_the_next_line_is_found() {
    let source = format!(
        "fn f() {{\n    // a comment{}    .join(\"x\")\n}}\n",
        escape()
    );
    assert_eq!(escaped_newlines_in(&source), vec![(2, 17)]);
}

/// Review 2a1 fix 1 m9: a swallowed line with no indentation (a top-level
/// item, a doc line, an attribute) is the same defect.
#[test]
fn a_swallowed_line_with_no_indentation_is_found() {
    let e = escape();
    for (source, column) in [
        (format!("// a comment{e}fn f() {{}}\n"), 13),
        (format!("//! a module doc{e}//! more\n"), 17),
        (format!("use a::b;{e}#[test]\n"), 10),
        (format!("}}{e} pub fn g() {{}}\n"), 2),
    ] {
        assert_eq!(
            escaped_newlines_in(&source),
            vec![(1, column)],
            "{source:?}"
        );
    }
}

/// Words in backticks that begin with `n` are not the shape.
#[test]
fn a_word_beginning_with_n_in_backticks_is_not_the_shape() {
    let source = "/// `new` makes one; `nonzero` and `n_items`, then `next()`.\n";
    assert_eq!(escaped_newlines_in(source), Vec::new());
}

#[test]
fn a_variable_named_n_in_backticks_is_not_the_shape() {
    let source = "/// Charge `n`  steps; `n` is at most PIECE.\n";
    assert_eq!(escaped_newlines_in(source), Vec::new());
}

#[test]
fn an_escape_at_the_end_of_a_line_is_not_a_swallowed_line() {
    let source = format!("let s = \"a{}\";\nlet t = 1;\n", escape());
    assert_eq!(escaped_newlines_in(&source), Vec::new());
}
