//! No string literal carries indentation baked into the middle of it.

#![cfg(test)]

use crate::gate::tree::{DIGESTED_ROOTS, collect_inputs, workspace_relative};
use crate::util::workspace_root;
use std::path::{Path, PathBuf};

// -----------------------------------------------------------------
// Spaces baked into the middle of a message
//
// A `\` at the end of a line inside a string literal is a *string
// continuation escape*: rustc drops the newline and the leading whitespace
// of the next line, so a message can be indented in the source and still
// read as one sentence. `rustfmt` is allowed to **rejoin** such a literal
// when it decides the pieces fit differently, and when it does, the
// indentation that used to be stripped becomes ordinary spaces inside the
// string. What a reader then sees is
//
//     RAX counts the iterations that          actually ran
//
// and a message with a ten-space hole in the middle of a clause has already
// started to mislead the person it was written for.
//
// The rule is checked against the *sources* rather than against a rendered
// message, because the defect is invisible at a glance in both, and because
// `cargo fmt` is what creates it: this has to hold *after* the formatter
// has had its say, not before.

/// How many spaces between two non-space characters make it the defect.
///
/// Two spaces after a full stop is a typographic choice someone may have
/// meant. Three or more in the middle of a clause is not a choice anyone
/// makes on purpose in prose.
const BAKED_RUN: usize = 3;

/// Literals whose runs of spaces are a **value** rather than prose, each
/// with the reason it is excused. Matched against the literal's own text,
/// so an entry excuses one literal and reaches nothing else.
///
/// Deliberately short, and it is meant to stay short: a list a reader
/// checks is worth more than a list a reader trusts, and the moment this
/// grows it stops being evidence and becomes a suppression file. The three
/// structural cases — indentation that follows a newline *in the message*,
/// a line of a laid-out block, and a label padded out to its `:` — are
/// handled by rule in [`RunTracker::close`] instead, because a rule can be
/// read once where a list has to be read every time.
const BAKED_RUN_EXEMPT: &[(&str, &str)] = &[
    (
        "AMD64 Emulator",
        "the CPUID brand string: forty-eight exact bytes the emulator reports \
         about itself across leaves 0x80000002..=0x80000004, padded to the \
         width the architecture fixes. A value, not a message — shortening \
         the run changes what remu64 claims to be, and \
         machine_identity_hook_test.rs exists to notice when it moves",
    ),
    (
        "usage: cargo xtask <task>",
        "the task listing is a two-column table — task name, then what the \
         task does — and its rows are indented by one space, which is below \
         the width at which an indent is read as a block. The runs are what \
         put the second column where a reader can scan it",
    ),
    (
        "? @@   YC@",
        "a mangled name the MSVC demangler must refuse, in vendor/undname's tests (from LLVM's invalid-manglings.test, kept since undname 2.1.2): the blanks are the input under test, not indentation, and closing them up would test a different name",
    ),
];

/// One baked run: where it is, how long, and enough of the text around it
/// to recognise without opening the file.
#[derive(Debug, PartialEq, Eq)]
struct BakedRun {
    line: usize,
    column: usize,
    spaces: usize,
    excerpt: String,
}

/// Every baked run in one Rust source file.
///
/// This **lexes** rather than searches, and the two things a scanner like
/// this gets wrong are both about knowing what it is inside of.
///
/// A plain per-line search for a run of spaces reported sixty-eight lines
/// across this tree, because text like
///
/// ```text
/// "in"),        // in eax, dx
/// ```
///
/// puts a run between a closing quote and a comment, where it is not in the
/// string at all. A scan that widens to whole literals but keeps no comment
/// state does worse — 306 hits — because one `"` inside a `//` comment
/// flips it into a literal it never leaves. So: comments (line, block and
/// doc) are skipped, block comments nest, char literals are told apart from
/// lifetimes, and a run is only ever reported from between a string
/// literal's own quotes.
///
/// Literals are tracked **across source lines**, which is the case a
/// per-line scan cannot see: a multi-line literal's interior lines are
/// fragments that begin with neither a quote nor a word, and a run sitting
/// on one of them is exactly as baked as a run on a rejoined single line.
///
/// Raw strings are lexed and their contents left alone. A raw string has no
/// escapes, so it can carry no continuation for `rustfmt` to rejoin and the
/// defect cannot be created in one; every run inside one was typed on
/// purpose, and this tree uses them for fixtures whose spacing is the
/// fixture.
fn baked_runs_in(source: &str) -> Vec<BakedRun> {
    let chars: Vec<char> = source.chars().collect();
    let mut found = Vec::new();
    let mut index = 0usize;
    let mut line = 1usize;
    while index < chars.len() {
        let here = chars[index];
        if here == '\n' {
            line += 1;
            index += 1;
        } else if here == '/' && chars.get(index + 1) == Some(&'/') {
            while index < chars.len() && chars[index] != '\n' {
                index += 1;
            }
        } else if here == '/' && chars.get(index + 1) == Some(&'*') {
            index = skip_block_comment(&chars, index, &mut line);
        } else if here == '\'' {
            index = skip_quote_or_lifetime(&chars, index, &mut line);
        } else if starts_a_token(&chars, index) {
            match scan_string_literal(&chars, index, &mut line, &mut found) {
                Some(after) => index = after,
                None => index += 1,
            }
        } else {
            index += 1;
        }
    }
    found
}

/// Past a block comment, counting the lines it spans. They nest in Rust, so
/// the depth is real and not decoration.
fn skip_block_comment(chars: &[char], at: usize, line: &mut usize) -> usize {
    let mut index = at + 2;
    let mut depth = 1usize;
    while index < chars.len() && depth > 0 {
        if chars[index] == '/' && chars.get(index + 1) == Some(&'*') {
            depth += 1;
            index += 2;
        } else if chars[index] == '*' && chars.get(index + 1) == Some(&'/') {
            depth -= 1;
            index += 2;
        } else {
            if chars[index] == '\n' {
                *line += 1;
            }
            index += 1;
        }
    }
    index
}

/// Past a char literal, or past the quote that opens a lifetime.
///
/// A lifetime is a single quote that never closes, so mistaking one for a
/// char literal would swallow the rest of the file up to the next quote —
/// including every string literal in between.
fn skip_quote_or_lifetime(chars: &[char], at: usize, line: &mut usize) -> usize {
    if chars.get(at + 1) == Some(&'\\') {
        let mut index = at + 2;
        while index < chars.len() && chars[index] != '\'' {
            if chars[index] == '\n' {
                *line += 1;
            }
            index += 1;
        }
        index + 1
    } else if chars.get(at + 2) == Some(&'\'') {
        at + 3
    } else {
        at + 1
    }
}

/// Whether a token could begin here, rather than this being the middle of
/// an identifier: the `b` and `r` in `abort` open no byte string.
fn starts_a_token(chars: &[char], at: usize) -> bool {
    let could_open = matches!(chars[at], '"' | 'r' | 'b' | 'c');
    let boundary = at == 0 || !(chars[at - 1].is_alphanumeric() || chars[at - 1] == '_');
    could_open && boundary
}

/// Whether the escape beginning at `at` (the index of its `\`) denotes a
/// space, and how many source characters it spans.
///
/// `\x20` and `\u{20}` **are** spaces, and this tree writes one deliberately
/// at the head of a continuation line so the leading space of an output line
/// survives the continuation escape that would otherwise eat it. A scanner
/// that read `\x20` as an ordinary character would call every one of those
/// indented lines a hole in a sentence.
fn escape_is_a_space(chars: &[char], at: usize) -> Option<usize> {
    let tail: String = chars[at..chars.len().min(at + 6)].iter().collect();
    if tail.starts_with("\\x20") {
        Some(4)
    } else if tail.starts_with("\\u{20}") {
        Some(6)
    } else {
        None
    }
}

/// The run of spaces currently open inside one string literal, and what
/// stands on either side of it.
struct RunTracker {
    /// How many spaces long, so far.
    run: usize,
    /// Where it started: source line, and index into the file's characters.
    run_line: usize,
    run_at: usize,
    /// Whether an ordinary character of the message precedes it. False at
    /// the start of the literal and after every newline the message itself
    /// carries.
    anchored: bool,
    /// The first non-space character of the message's current line, and how
    /// many spaces stood in front of it.
    line_head: Option<char>,
    leading_spaces: usize,
    /// The last non-space character before the run.
    previous: Option<char>,
    /// Whether a space has already been seen on this line, and — recorded
    /// when the `:` itself was read — whether the most recent `:` closed the
    /// line's very first word. `run:` does; `"it failed":` does not.
    space_seen: bool,
    colon_closed_first_word: bool,
    /// What has been found so far, before the exemption list is consulted.
    runs: Vec<BakedRun>,
}

impl RunTracker {
    fn new(at: usize, line: usize) -> Self {
        RunTracker {
            run: 0,
            run_line: line,
            run_at: at,
            anchored: false,
            line_head: None,
            leading_spaces: 0,
            previous: None,
            space_seen: false,
            colon_closed_first_word: false,
            runs: Vec::new(),
        }
    }

    /// One space of the message, however it was spelled in the source.
    fn space(&mut self, at: usize, line: usize) {
        if self.run == 0 {
            self.run_at = at;
            self.run_line = line;
        }
        self.run += 1;
        self.space_seen = true;
        if self.line_head.is_none() {
            self.leading_spaces += 1;
        }
    }

    /// A newline the *message* carries. What follows it is that line's
    /// indentation, and deliberate.
    fn newline(&mut self) {
        self.run = 0;
        self.anchored = false;
        self.line_head = None;
        self.leading_spaces = 0;
        self.previous = None;
        self.space_seen = false;
        self.colon_closed_first_word = false;
    }

    /// A continuation escape: rustc removes the newline and the whitespace
    /// after it, so nothing there reaches the message and the characters on
    /// either side of it end up adjacent.
    fn continuation(&mut self) {
        self.run = 0;
    }

    /// One ordinary character of the message, which is what closes a run.
    fn ordinary(&mut self, chars: &[char], ch: char) {
        self.close(chars, Some(ch));
        self.anchored = true;
        self.run = 0;
        if ch == ':' {
            self.colon_closed_first_word = !self.space_seen;
        }
        self.line_head.get_or_insert(ch);
        self.previous = Some(ch);
    }

    /// Record the run that `next` just ended — or, when `next` is `None`,
    /// the run that ran into the literal's closing quote — unless it is
    /// layout rather than a hole in a sentence.
    fn close(&mut self, chars: &[char], next: Option<char>) {
        if self.run < BAKED_RUN || !self.anchored {
            // Nothing of the message precedes it: this is the indentation
            // of a continuation line, which is how a laid-out message is
            // written.
            return;
        }
        // A label padded out to a column before its separator. Nobody
        // writes `word   : value` in a sentence, and every report this tree
        // prints is built out of exactly that shape.
        if next == Some(':') {
            return;
        }
        // The gap *after* such a separator — but only where the `:` closed
        // the line's first word, which is what makes it a label. A `:` deep
        // inside a sentence closes a clause, and the hole after it is a
        // hole: `... flattened to "it failed":          {error}` is the
        // defect, `run:      {}` is a column.
        if self.previous == Some(':') && self.colon_closed_first_word {
            return;
        }
        // A line of a laid-out block rather than a line of prose: a line
        // indented as a block, or the `#` comment header of a generated
        // file. Those blocks are column tables whose spacing is their
        // content — `remu64/tests/isa_surface.expected` is compared byte for
        // byte — and no sentence in this tree opens with a `#` or with an
        // indent this deep. One or two leading spaces is a list bullet, not
        // a block, and stays in scope.
        if self.line_head == Some('#') || self.leading_spaces >= BAKED_RUN {
            return;
        }
        self.runs.push(BakedRun {
            line: self.run_line,
            column: column_of(chars, self.run_at),
            spaces: self.run,
            excerpt: excerpt(chars, self.run_at, self.run),
        });
    }
}

/// Scan one string literal starting at `at` (which may carry a `b`, `c`
/// and/or `r` prefix), push any baked run it holds, and answer the index
/// just past its closing quote. `None` if no literal starts here after all.
fn scan_string_literal(
    chars: &[char],
    at: usize,
    line: &mut usize,
    found: &mut Vec<BakedRun>,
) -> Option<usize> {
    let mut index = at;
    if matches!(chars.get(index), Some('b') | Some('c')) {
        index += 1;
    }
    let raw = chars.get(index) == Some(&'r');
    if raw {
        index += 1;
    }
    let mut hashes = 0usize;
    while raw && chars.get(index) == Some(&'#') {
        hashes += 1;
        index += 1;
    }
    if chars.get(index) != Some(&'"') {
        return None;
    }
    index += 1;
    if raw {
        return Some(skip_raw_string(chars, index, hashes, line));
    }

    let mut content = String::new();
    let mut tracker = RunTracker::new(index, *line);
    let end = loop {
        if index >= chars.len() {
            break chars.len();
        }
        let here = chars[index];
        if here == '"' {
            // A run that ran into the closing quote is padding out to a
            // fixed width — which is a *value*, and a value is what
            // BAKED_RUN_EXEMPT is for.
            tracker.close(chars, None);
            break index + 1;
        }
        if here == '\\' {
            if let Some(width) = escape_is_a_space(chars, index) {
                tracker.space(index, *line);
                content.push(' ');
                index += width;
                continue;
            }
            match chars.get(index + 1) {
                None => break chars.len(),
                Some('\n') | Some('\r') => {
                    index += 1;
                    while index < chars.len() && chars[index].is_whitespace() {
                        if chars[index] == '\n' {
                            *line += 1;
                        }
                        index += 1;
                    }
                    tracker.continuation();
                }
                Some('n') | Some('r') => {
                    tracker.newline();
                    content.push('\n');
                    index += 2;
                }
                // Every other escape is one ordinary character.
                Some(other) => {
                    tracker.ordinary(chars, *other);
                    content.push(*other);
                    index += 2;
                }
            }
            continue;
        }
        if here == '\n' || here == '\r' {
            if here == '\n' {
                *line += 1;
                content.push('\n');
            }
            tracker.newline();
            index += 1;
            continue;
        }
        if here == ' ' {
            tracker.space(index, *line);
            content.push(' ');
            index += 1;
            continue;
        }
        tracker.ordinary(chars, here);
        content.push(here);
        index += 1;
    };

    if !BAKED_RUN_EXEMPT
        .iter()
        .any(|(needle, _)| content.contains(needle))
    {
        found.append(&mut tracker.runs);
    }
    Some(end)
}

/// Past a raw string's closing quote and hashes, counting the lines it
/// spans.
fn skip_raw_string(chars: &[char], from: usize, hashes: usize, line: &mut usize) -> usize {
    let mut index = from;
    while index < chars.len() {
        if chars[index] == '\n' {
            *line += 1;
        }
        if chars[index] == '"'
            && (0..hashes).all(|offset| chars.get(index + 1 + offset) == Some(&'#'))
        {
            return index + 1 + hashes;
        }
        index += 1;
    }
    index
}

/// The 1-based column `at` sits at on its source line.
fn column_of(chars: &[char], at: usize) -> usize {
    let start = chars[..at]
        .iter()
        .rposition(|c| *c == '\n')
        .map_or(0, |p| p + 1);
    at - start + 1
}

/// The text on either side of a run, clipped to its own source line, so a
/// failure shows the hole rather than only a coordinate.
fn excerpt(chars: &[char], at: usize, run: usize) -> String {
    const AROUND: usize = 42;
    let line_start = chars[..at]
        .iter()
        .rposition(|c| *c == '\n')
        .map_or(0, |p| p + 1);
    let line_end = chars[at..]
        .iter()
        .position(|c| *c == '\n')
        .map_or(chars.len(), |p| at + p);
    let from = at.saturating_sub(AROUND).max(line_start);
    let to = (at + run + AROUND).min(line_end);
    let mut text = String::new();
    if from > line_start {
        text.push('…');
    }
    text.extend(chars[from..to].iter());
    if to < line_end {
        text.push('…');
    }
    text
}

/// Every `.rs` file under the roots [`tree_digest`] digests.
pub(crate) fn rust_sources_under_digested_roots(workspace: &Path) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for root in DIGESTED_ROOTS {
        collect_inputs(&workspace.join(root), &mut paths).expect("walking a crate directory");
    }
    paths.retain(|path| path.extension().and_then(|e| e.to_str()) == Some("rs"));
    paths.sort();
    paths
}

/// No message in this workspace carries a run of spaces `rustfmt` baked
/// into the middle of it.
#[test]
fn no_string_literal_carries_indentation_baked_into_the_middle_of_it() {
    let workspace = workspace_root();
    let sources = rust_sources_under_digested_roots(&workspace);
    assert!(
        sources.len() > 100,
        "the walk found only {} .rs files under {DIGESTED_ROOTS:?}; a scan that found nothing to scan proves nothing",
        sources.len()
    );

    let mut offences = Vec::new();
    for path in &sources {
        let text = std::fs::read_to_string(path).expect("reading a source file");
        let rel = workspace_relative(&workspace, path);
        for run in baked_runs_in(&text) {
            offences.push(format!(
                "{rel}:{}:{}: {} spaces in `{}`",
                run.line, run.column, run.spaces, run.excerpt
            ));
        }
    }

    assert!(
        offences.is_empty(),
        "{} string-literal run(s) of {BAKED_RUN}+ spaces sit in the middle of a message. A backslash continuation strips the source indentation; rustfmt rejoining the literal turns that indentation into spaces the reader sees. Rewrite the message so it reads as one sentence — a single long source line is fine, rustfmt leaves long literals alone — or, if the run is a value rather than prose, add the literal to BAKED_RUN_EXEMPT with the reason:\n{}",
        offences.len(),
        offences.join("\n")
    );
}

/// The fixtures below are built at run time rather than written out, so
/// that a scanner reading *this* file does not find its own examples.
fn spaces(n: usize) -> String {
    " ".repeat(n)
}

/// A hole in the middle of a sentence is the whole point.
#[test]
fn a_run_between_two_words_of_a_message_is_found() {
    let source = format!(
        "assert!(ok, \"RAX counts the iterations that{}actually ran\");",
        spaces(10)
    );
    let found = baked_runs_in(&source);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].line, 1);
    assert_eq!(found[0].spaces, 10);
}

/// The first thing this gets wrong: a run that is not in the string.
#[test]
fn a_run_after_the_closing_quote_is_not_in_the_string() {
    let source = format!("(0xed, \"in\"),{}// in eax, dx", spaces(8));
    assert_eq!(baked_runs_in(&source), Vec::new());
}

/// The second thing it gets wrong: a `"` inside a comment that is never
/// closed, which flips a comment-blind scan into a literal it never leaves.
#[test]
fn a_quote_inside_a_comment_does_not_open_a_literal() {
    let source = format!(
        "// the register is spelled \"r/m\", not r-slash-m\nlet gap = 1;{}// {}x\n",
        spaces(4),
        spaces(4)
    );
    assert_eq!(baked_runs_in(&source), Vec::new());
}

/// What the continuation escape is *for*: indentation the compiler removes
/// is not in the message, however much of it there is.
#[test]
fn indentation_a_continuation_escape_strips_is_not_in_the_message() {
    let source = "assert!(ok, \"one sentence \\\n             split over two lines\");";
    assert_eq!(baked_runs_in(source), Vec::new());
}

/// A literal is tracked across source lines: a run on an interior line of a
/// multi-line literal is exactly as baked as one on a rejoined single line,
/// and a per-line scan cannot see it.
#[test]
fn a_run_on_an_interior_line_of_a_multi_line_literal_is_found() {
    let source = format!(
        "assert!(\n    ok,\n    \"\n{{}} case(s) never produced both answers of a flag rule{}they compare:\n{{}}\n\",\n);",
        spaces(14)
    );
    let found = baked_runs_in(&source);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].spaces, 14);
    assert_eq!(found[0].line, 4, "the interior line, not the opening one");
}

/// Indentation after a newline the message itself carries is how a
/// multi-line message is laid out.
#[test]
fn indentation_after_a_newline_in_the_message_is_layout() {
    let source = format!("println!(\"first\\n{}second\");", spaces(6));
    assert_eq!(baked_runs_in(&source), Vec::new());
}

/// A label padded out to its `:`, which is what every report in this tree
/// is built from.
#[test]
fn a_label_padded_out_to_its_separator_is_a_column() {
    let before = format!("println!(\"binaries{}: {{}}\", n);", spaces(23));
    assert_eq!(baked_runs_in(&before), Vec::new());
    let after = format!("eprintln!(\"run:{}{{}}\", counts);", spaces(6));
    assert_eq!(baked_runs_in(&after), Vec::new());
}

/// A `:` deep inside a sentence closes a clause, not a label, and the hole
/// after it is still a hole.
#[test]
fn a_colon_in_the_middle_of_a_sentence_does_not_make_a_column() {
    let source = format!(
        "assert!(ok, \"rather than being flattened to it failed:{}{{error}}\");",
        spaces(18)
    );
    let found = baked_runs_in(&source);
    assert_eq!(found.len(), 1, "{found:?}");
}

/// A `#` comment header of a generated file, or a line indented as a block,
/// is a column table rather than prose.
#[test]
fn a_line_of_a_laid_out_block_is_not_a_sentence() {
    let hashed = format!(
        "const HEADER: &str = \"\\\n#     Executes{}-- a handler ran.\n\";",
        spaces(11)
    );
    assert_eq!(baked_runs_in(&hashed), Vec::new());
    let indented = format!("println!(\"{}decoy:{}the control\");", spaces(9), spaces(4));
    assert_eq!(baked_runs_in(&indented), Vec::new());
}

/// One or two leading spaces is a bullet on a list item, not a block, and a
/// hole later in that line is a hole. `final_forms.rs` had exactly this.
#[test]
fn a_two_space_bullet_does_not_excuse_the_rest_of_the_line() {
    let source = format!(
        "wrong.push(format!(\"  {{}}: claims {{:?}}, which appears twice{}so which one is meant is undecided\", name, code));",
        spaces(18)
    );
    let found = baked_runs_in(&source);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].spaces, 18);
}

/// `\x20` is a space, not a character: the tree writes one at the head of a
/// continuation line so the output line keeps its leading space. Read as an
/// ordinary character it would make the line's indent zero, and every
/// indented line of every report a hole in a sentence.
#[test]
fn an_escaped_space_counts_as_a_space() {
    let source = format!(
        "println!(\"the byte scan is a superset\\n\\\n         \\x20{}also reached, so this is a floor\\n\");",
        spaces(9)
    );
    assert_eq!(baked_runs_in(&source), Vec::new());
}

/// The second exemption, checked the same way as the first.
#[test]
fn the_usage_table_is_excused_and_nothing_else_is() {
    let table = format!(
        "eprintln!(\"usage: cargo xtask <task> [args...]\\n\\\n         \\x20 gate{}fmt --check\\n\");",
        spaces(6)
    );
    assert_eq!(baked_runs_in(&table), Vec::new());
    let prose = format!(
        "eprintln!(\"how the tasks work\\n\\\n         \\x20 gate{}fmt --check\\n\");",
        spaces(6)
    );
    assert_eq!(
        baked_runs_in(&prose).len(),
        1,
        "one leading space is a row of a table only because the list says \
         this literal is one"
    );
}

/// The exemption list is load-bearing, and this is what it bears: the same
/// literal with any other text in it is reported.
#[test]
fn the_brand_string_is_excused_and_nothing_else_is() {
    let brand = format!("let b = \"AMD64 Emulator  in Pure Rust{}\";", spaces(20));
    assert_eq!(
        baked_runs_in(&brand),
        Vec::new(),
        "the CPUID brand string is a value and BAKED_RUN_EXEMPT says so"
    );
    let other = format!(
        "let b = \"Some Other Machine In Some Language{}\";",
        spaces(20)
    );
    let found = baked_runs_in(&other);
    assert_eq!(
        found.len(),
        1,
        "without the exemption the same shape is reported, so the entry is \
         excusing something real rather than decorating the list: {found:?}"
    );
}

/// A raw string carries no escapes, so no continuation and no defect: its
/// spacing is whatever was typed, which is the point of writing one.
#[test]
fn a_raw_string_is_left_alone() {
    let source = format!("let fixture = r\"col{}col\";", spaces(6));
    assert_eq!(baked_runs_in(&source), Vec::new());
}
