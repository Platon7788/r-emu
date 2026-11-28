//! Fixtures more than one module's tests share.

#![cfg(test)]

use crate::gate::preflight::HostFacts;
use crate::gate::room::Room;
use crate::gate::steps::{GATE, Step};
use std::path::{Path, PathBuf};

pub(crate) const CAPABLE: HostFacts = HostFacts {
    windows: true,
    x86_64: true,
    avx: true,
    mode32: true,
    semver_checks: true,
    pefile: true,
    missing_pdbs: Vec::new(),
    unreadable_pdb_keys: Vec::new(),
    verified_pdbs: 0,
    symbol_roots: Vec::new(),
    published_ref: true,
    metadata_problems: Vec::new(),
    verified_metadata: 0,
    metadata_root: String::new(),
    build_room: Room::PLENTY,
    artifact_room: None,
    temp_room: Room::PLENTY,
    admin_share: Ok(String::new()),
    dump_folder_corpus: Ok(String::new()),
    job: Ok(()),
    x86_optout_host: Ok(5),
};

/// A scratch metadata store under TEMP, removed on drop.
pub(crate) struct ScratchStore(pub(crate) PathBuf);

impl Drop for ScratchStore {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Look a step up by name rather than by index.
///
/// Written after inserting `clippy-no-pdb` broke three tests that said
/// `GATE[2]`: an index is a claim about the *shape* of the list that every
/// insertion invalidates, while the step's identity is what those tests are
/// actually about. `the_gate_runs_the_documented_steps_in_order` above is
/// the one place the order is pinned, deliberately.
pub(crate) fn step(name: &str) -> &'static Step {
    GATE.iter()
        .find(|s| s.name == name)
        .unwrap_or_else(|| panic!("the gate has no step named {name}"))
}

/// Every production line under `xtask/src`, for the guards that assert about
/// the gate's own code: each `.rs` file in path order, as
/// [`production_part`] leaves it. Read at run time, because `include_str!`
/// names one file and the code these guards read is spread over several.
pub(crate) fn production_sources() -> String {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("reading xtask/src") {
            let path = entry.expect("reading xtask/src").path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                out.push(path);
            }
        }
    }
    let mut paths = Vec::new();
    walk(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut paths,
    );
    paths.sort();
    let mut code = String::new();
    let mut files = 0usize;
    for path in &paths {
        let text = std::fs::read_to_string(path).expect("reading an xtask source");
        let Some(part) = production_part(&text) else {
            continue;
        };
        files += 1;
        code.push_str(&part);
        code.push('\n');
    }
    assert!(
        files > 1,
        "found {files} production file(s) under xtask/src; a scan that read one file is the scan this helper replaced"
    );
    code
}

/// The production text of one source file, or `None` for a test-only file.
///
/// A file whose first item is `#![cfg(test)]` (after its `//!` doc and
/// blank lines) is test-only by construction: the attribute removes the
/// whole module from every build that is not a test, so none of it is
/// production code, and it is skipped whole. Anywhere else, a line that
/// reads `#![cfg(test)]` (inside a raw string, say) skips nothing.
///
/// Otherwise the text is kept as written, comments and literals included,
/// with only the span of each `#[cfg(test)]` module blanked (spaces,
/// newlines kept) — the spans [`cfg_test_module_spans`] finds for the
/// reservation guard. Code that follows a test module in the middle of a
/// file is read like any other.
pub(crate) fn production_part(text: &str) -> Option<String> {
    let first_item = text
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with("//"));
    if first_item == Some("#![cfg(test)]") {
        return None;
    }
    let mut chars: Vec<char> = text.chars().collect();
    let masked: Vec<char> = masked(text).chars().collect();
    for (from, to) in cfg_test_module_spans(&masked).0 {
        for c in &mut chars[from..to] {
            if *c != '\n' {
                *c = ' ';
            }
        }
    }
    Some(chars.into_iter().collect())
}

/// `source` with every comment and the contents of every string and
/// character literal replaced by spaces, newlines kept, so every byte
/// offset and line number is the source's. A brace or a call spelled
/// inside a literal or a comment is then neither code nor a site.
pub(crate) fn masked(source: &str) -> String {
    let chars: Vec<char> = source.chars().collect();
    let mut out: Vec<char> = chars.clone();
    let blank = |out: &mut Vec<char>, from: usize, to: usize| {
        for c in &mut out[from..to] {
            if *c != '\n' {
                *c = ' ';
            }
        }
    };
    let ident = |c: char| c.is_alphanumeric() || c == '_';
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        if c == '/' && next == Some('/') {
            let end = (i..chars.len())
                .find(|&j| chars[j] == '\n')
                .unwrap_or(chars.len());
            blank(&mut out, i, end);
            i = end;
        } else if c == '/' && next == Some('*') {
            let (mut depth, mut j) = (1usize, i + 2);
            while j < chars.len() && depth > 0 {
                if chars[j] == '/' && chars.get(j + 1) == Some(&'*') {
                    depth += 1;
                    j += 2;
                } else if chars[j] == '*' && chars.get(j + 1) == Some(&'/') {
                    depth -= 1;
                    j += 2;
                } else {
                    j += 1;
                }
            }
            blank(&mut out, i, j);
            i = j;
        } else if c == 'r'
            && (i == 0 || !ident(chars[i - 1]) || chars[i - 1] == 'b')
            && matches!(next, Some('"') | Some('#'))
            && {
                let hashes = chars[i + 1..].iter().take_while(|&&h| h == '#').count();
                chars.get(i + 1 + hashes) == Some(&'"')
            }
        {
            let hashes = chars[i + 1..].iter().take_while(|&&h| h == '#').count();
            let open = i + 1 + hashes;
            let mut j = open + 1;
            let end = loop {
                if j >= chars.len() {
                    break chars.len();
                }
                if chars[j] == '"'
                    && chars[j + 1..]
                        .iter()
                        .take(hashes)
                        .filter(|&&h| h == '#')
                        .count()
                        == hashes
                {
                    break j;
                }
                j += 1;
            };
            blank(&mut out, open + 1, end);
            i = (end + 1 + hashes).min(chars.len());
        } else if c == '"' {
            let mut j = i + 1;
            while j < chars.len() && chars[j] != '"' {
                j += if chars[j] == '\\' { 2 } else { 1 };
            }
            let end = j.min(chars.len());
            blank(&mut out, i + 1, end);
            i = end + 1;
        } else if c == '\'' {
            // A character literal (`'x'`, `'\n'`, `'\u{..}'`), not a
            // lifetime (`'a`).
            let close = if next == Some('\\') {
                (i + 2..(i + 12).min(chars.len())).find(|&j| chars[j] == '\'')
            } else if chars.get(i + 2) == Some(&'\'') {
                Some(i + 2)
            } else {
                None
            };
            match close {
                Some(end) => {
                    blank(&mut out, i + 1, end);
                    i = end + 1;
                }
                None => i += 1,
            }
        } else {
            i += 1;
        }
    }
    out.into_iter().collect()
}

/// The span of every `#[cfg(test)]` module in `code`, which is a
/// source already [`masked`], as char offsets: `mod name { .. }` to its
/// closing brace, or `mod name;`. Also the names of the `mod name;`
/// modules, whose files hold tests only. Split out of the reservation
/// guard's `production_code` so [`production_sources`] leaves out the
/// same spans and nothing more.
pub(crate) fn cfg_test_module_spans(code: &[char]) -> (Vec<(usize, usize)>, Vec<String>) {
    let text: String = code.iter().collect();
    let mut external = Vec::new();
    let mut spans = Vec::new();
    for (at, _) in text.match_indices("#[cfg(test)]") {
        let start = text[..at].chars().count();
        let mut j = start + "#[cfg(test)]".len();
        let mut pathed = false;
        // Further attributes and whitespace, then an optional
        // visibility, then `mod`.
        loop {
            while j < code.len() && code[j].is_whitespace() {
                j += 1;
            }
            if code.get(j) == Some(&'#') && code.get(j + 1) == Some(&'[') {
                pathed |= code[j..].iter().take(7).collect::<String>() == "#[path ";
                let mut depth = 0i32;
                while j < code.len() {
                    match code[j] {
                        '[' => depth += 1,
                        ']' => {
                            depth -= 1;
                            if depth == 0 {
                                j += 1;
                                break;
                            }
                        }
                        _ => {}
                    }
                    j += 1;
                }
                continue;
            }
            break;
        }
        let rest: String = code[j..(j + 64).min(code.len())].iter().collect();
        let rest = rest
            .strip_prefix("pub(crate) ")
            .or_else(|| rest.strip_prefix("pub(super) "))
            .or_else(|| rest.strip_prefix("pub "))
            .unwrap_or(&rest);
        let Some(after_mod) = rest.strip_prefix("mod ") else {
            continue;
        };
        let name: String = after_mod
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        let Some(stop) = (j..code.len()).find(|&k| code[k] == '{' || code[k] == ';') else {
            continue;
        };
        if code[stop] == ';' {
            // A `#[path]` module is a file outside this tree (a shared
            // test fixture), not one to leave out of it.
            if !pathed {
                external.push(name);
            }
            spans.push((start, stop + 1));
            continue;
        }
        let mut depth = 0i32;
        let mut end = code.len();
        for (k, &c) in code.iter().enumerate().skip(stop) {
            if c == '{' {
                depth += 1;
            } else if c == '}' {
                depth -= 1;
                if depth == 0 {
                    end = k + 1;
                    break;
                }
            }
        }
        spans.push((start, end));
    }
    (spans, external)
}

/// Every `.rs` file under `dir`, recursively and sorted, less the files
/// that hold tests only. Split out of the reservation guard (task
/// ARCH-AUDIT-1) so the layer guard leaves out the same files.
pub(crate) fn production_files_under(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(at) = pending.pop() {
        for entry in std::fs::read_dir(&at)
            .unwrap_or_else(|error| panic!("reading {}: {error}", at.display()))
            .filter_map(Result::ok)
        {
            let path = entry.path();
            if path.is_dir() {
                pending.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                files.push(path);
            }
        }
    }
    files.sort();
    // The files of `#[cfg(test)] mod name;` modules hold tests only:
    // `a.rs` declaring `mod t;` is `a/t.rs`; `mod.rs` or `lib.rs`
    // declaring it is `t.rs` beside it.
    let mut test_only: Vec<PathBuf> = Vec::new();
    for path in &files {
        let text = std::fs::read_to_string(path).expect("reading a source file");
        for module in cfg_test_module_spans(&masked(&text).chars().collect::<Vec<char>>()).1 {
            let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
            let parent = path.parent().expect("a file has a directory");
            let base = if stem == "mod" || stem == "lib" {
                parent.to_path_buf()
            } else {
                parent.join(stem)
            };
            let file = base.join(format!("{module}.rs"));
            let dir = base.join(&module).join("mod.rs");
            assert!(
                file.is_file() || dir.is_file(),
                "{} declares #[cfg(test)] mod {module}; and neither {} nor {} exists: the scan would not know which file to leave out",
                path.display(),
                file.display(),
                dir.display()
            );
            test_only.push(if file.is_file() { file } else { dir });
        }
    }
    // And the modules a test-only module declares are test-only too:
    // `a/tests.rs`'s `mod sweep;` is `a/tests/sweep.rs` (task K3h-d).
    let test_dirs: Vec<PathBuf> = test_only
        .iter()
        .filter(|f| f.file_name().is_some_and(|n| n != "mod.rs"))
        .map(|f| f.with_extension(""))
        .chain(
            test_only
                .iter()
                .filter(|f| f.file_name().is_some_and(|n| n == "mod.rs"))
                .filter_map(|f| f.parent().map(Path::to_path_buf)),
        )
        .collect();
    files.retain(|f| !test_only.contains(f) && !test_dirs.iter().any(|d| f.starts_with(d)));
    files
}

/// A test module in the middle of a file hides only itself: what follows it
/// is production code and is read.
#[test]
fn production_part_reads_the_code_after_a_mid_file_test_module() {
    let source = "fn a() {}\n\n#[cfg(test)]\nmod tests {\n    fn hidden() { let s = \"}\"; }\n}\n\nfn after() {}\n";
    let part = production_part(source).expect("a production file");
    assert!(part.contains("fn a() {}"), "{part}");
    assert!(!part.contains("hidden"), "{part}");
    assert!(part.contains("fn after() {}"), "{part}");
    assert_eq!(part.lines().count(), source.lines().count(), "{part}");
}

/// Only a file whose first item is `#![cfg(test)]` is skipped whole; the
/// same line anywhere else skips nothing.
#[test]
fn only_a_leading_cfg_test_attribute_makes_a_file_test_only() {
    assert_eq!(
        production_part("//! Doc.\n\n#![cfg(test)]\n\nfn f() {}\n"),
        None
    );
    let late = "fn f() {}\n\nconst S: &str = r\"\n#![cfg(test)]\n\";\n";
    assert_eq!(production_part(late).as_deref(), Some(late));
}
