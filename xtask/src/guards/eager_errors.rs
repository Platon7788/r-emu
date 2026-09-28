//! No engine or memory path builds an error it may drop on success.

#![cfg(test)]

use crate::gate::tree::workspace_relative;
use crate::guards::string_literal_indentation::rust_sources_under_digested_roots;
use crate::util::workspace_root;
use std::path::PathBuf;

/// The combinators whose argument is evaluated whether or not it is used.
/// `ok_or_else`, `unwrap_or_else`, `or_else`, `map_or_else` and `then`
/// take a closure instead.
const EAGER_COMBINATORS: &[&str] = &[".ok_or(", ".unwrap_or(", ".or(", ".map_or(", ".then_some("];

/// Where `source` hands an eager combinator an `EmulatorError` it builds on
/// the spot, as `(line, excerpt)`. Whitespace between the parenthesis and
/// the error is skipped, because rustfmt breaks exactly these calls across
/// lines; a match that sits after `//` on its own line is prose, not code.
fn eager_errors_in(source: &str) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    for combinator in EAGER_COMBINATORS {
        for (at, _) in source.match_indices(combinator) {
            let line_start = source[..at].rfind('\n').map_or(0, |p| p + 1);
            if source[line_start..at].contains("//") {
                continue;
            }
            let mut rest = source[at + combinator.len()..].trim_start();
            if let Some(inner) = rest.strip_prefix("Err(") {
                rest = inner.trim_start();
            }
            while let Some(inner) = ["crate::", "remu64::", "error::"]
                .iter()
                .find_map(|prefix| rest.strip_prefix(prefix))
            {
                rest = inner;
            }
            if rest.starts_with("EmulatorError::") {
                let line = source[..at].matches('\n').count() + 1;
                let line_end = source[at..].find('\n').map_or(source.len(), |p| at + p);
                found.push((line, source[line_start..line_end].trim().to_string()));
            }
        }
    }
    found.sort();
    found
}

/// **No memory backing or engine path builds an `EmulatorError` on its
/// success path** (task PERFREG).
///
/// `OwnedMemory::permissions` and `MemoryTrait::read` answered a hit with
/// `find_region(..).ok_or(EmulatorError::UnmappedMemory { .. })?`, which
/// builds the error on every call and drops it on every hit. That cost
/// nothing while `EmulatorError`'s drop glue was a leaf LLVM inlined and
/// folded away for a variant it could see. `6064b55` (ERRSIZE) boxed two
/// payloads that own a `String`, the glue grew a stack frame and a
/// non-tail call, and it stopped being inlined: 5 out-of-line call sites
/// at `6eb1857`, 237 at `6064b55`, in a `codegen-units=1` build of the
/// `ratios` bench. Three of them ran per instruction — the executability
/// check twice, through a `check_executable` that the call pushed over the
/// inlining threshold, and the fetch once. `hot_loop` went from 39.0 to
/// 48.6 ns at `6064b55` (the controller's bisect, cg1), and main
/// (`d06115e`) retired 12% more instructions than `6eb1857` at cg1 (PMC).
/// The story and the figures are in `remu64/benches/perf.recorded`'s
/// PERFREG note.
///
/// The fix does not depend on the glue's size, which is why it is the fix:
/// an error built only on the miss is never dropped on the hit. Clippy
/// will not keep it that way — `unnecessary_lazy_evaluations` calls
/// `ok_or_else(|| EmulatorError::Variant { .. })` needless and asks for
/// the eager form back, which is why four of the sites are `let .. else`
/// — so this check does, and its message names that way out.
///
/// It is a text scan for a literal `EmulatorError::` (optionally behind
/// `Err(` and `crate::`/`remu64::`/`error::`), so it does **not** see: an
/// eager call to a helper that returns one (`.ok_or(unmapped(a))`, which
/// also runs on every hit — a helper, `#[cold]` or not, belongs inside the
/// closure or the `else`, where this check has no opinion on it); an alias
/// (`Self::Error::`, `E::`); an error built into a local and dropped on
/// the hit; or a line on which `//` appears earlier inside a string
/// literal. It sees every one of the twelve sites that existed. The scope
/// is every crate's `src/` on purpose, cold paths included: which paths
/// are hot is not visible to a text scan, and building the error only on
/// the failure is never wrong. Tests and benches are not scanned.
#[test]
fn no_engine_or_memory_path_builds_an_error_it_may_drop_on_success() {
    let workspace = workspace_root();
    let sources: Vec<PathBuf> = rust_sources_under_digested_roots(&workspace)
        .into_iter()
        .filter(|path| {
            let rel = workspace_relative(&workspace, path);
            rel.split('/').nth(1) == Some("src") && !rel.starts_with("xtask/")
        })
        .collect();
    assert!(
        sources.len() > 50,
        "the walk found only {} .rs files under the crates' src/ directories; a scan that found nothing to scan proves nothing",
        sources.len()
    );

    let mut offences = Vec::new();
    for path in &sources {
        let text = std::fs::read_to_string(path).expect("reading a source file");
        let rel = workspace_relative(&workspace, path);
        for (line, excerpt) in eager_errors_in(&text) {
            offences.push(format!("{rel}:{line}: {excerpt}"));
        }
    }

    assert!(
        offences.is_empty(),
        "{} call(s) build an EmulatorError as the argument of an eager combinator, so the error is constructed on every call and dropped on every success. Since 6064b55 that drop is an out-of-line call, and on a per-instruction path it cost hot_loop about 20% (task PERFREG, remu64/benches/perf.recorded). Build the error only on the failure. `let Some(x) = .. else {{ return Err(EmulatorError::..) }};` works everywhere. The closure form (ok_or_else, unwrap_or_else, or_else, map_or_else, then) works only when a field is computed: when every field is a plain value, clippy's unnecessary_lazy_evaluations, a gate step under -D warnings, calls the closure needless and asks for the eager form back:\n{}",
        offences.len(),
        offences.join("\n")
    );
}

/// The eager shape is found across the line break rustfmt puts in it, and
/// behind `Err(` and a path prefix.
#[test]
fn an_eager_error_is_found_in_the_shapes_rustfmt_writes() {
    let err = ["Emulator", "Error::UnmappedMemory {"].concat();
    let source = format!(
        "let r = self\n    .find_region(a)\n    .ok_or({err}\n        address: a,\n    }})?;\nlet p = q.unwrap_or(Err(crate::{err} }}));\nlet c = d.then_some({err} }});\n"
    );
    let found = eager_errors_in(&source);
    assert_eq!(
        found.iter().map(|(line, _)| *line).collect::<Vec<_>>(),
        vec![3, 6, 7],
        "{found:?}"
    );
}

/// The lazy forms, a different error type and a comment are not offences.
#[test]
fn a_lazy_error_a_comment_and_another_type_are_not_eager_errors() {
    let err = ["Emulator", "Error::UnmappedMemory {"].concat();
    let source = format!(
        "let r = x.ok_or_else(|| {err} }})?;\nlet s = y.ok_or(Other::Missing)?;\n// was `.ok_or({err} }})`\nlet t = z.or_else(|_| Err({err} }}));\n"
    );
    assert_eq!(eager_errors_in(&source), Vec::new());
}
