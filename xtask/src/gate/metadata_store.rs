//! The pre-flight's Windows metadata store, held to its pinned manifest.

use crate::gate::preflight::HostFacts;
use crate::gate::sha256::sha256_hex;
use std::path::Path;

/// The file that pins the Windows metadata store the R9 oracles read: its
/// `PINNED` list (name, SHA-256, NuGet package and version) and its
/// `DEFAULT_ROOT` (task R9, slice T0). Compiled in, so the pre-flight and the
/// legs read one list, and that list is in the tree the gate digests.
pub(crate) const WIN32_METADATA_SOURCE: &str =
    include_str!("../../../rdex/tests/win32_metadata/mod.rs");

/// The store's own manifest, written by `sha256sum`.
pub(crate) const METADATA_MANIFEST: &str = "SHA256SUMS";

/// The string literal of `pub const {name}: &str = "...";` in `source`, with
/// `\\` read as `\`, or `None` when the constant is not there in that shape.
fn const_str(source: &str, name: &str) -> Option<String> {
    let header = format!("pub const {name}: &str = \"");
    let start = source.find(&header)? + header.len();
    let body = &source[start..];
    Some(body[..body.find("\";")?].replace("\\\\", "\\"))
}

/// The string literals of `pub const {name}: &[(&str, ...)] = &[ ... ];` in
/// `source`, `width` per entry, with `\\` read as `\`. Empty when the constant
/// is not there, or its literals do not divide into entries of `width` — so a
/// reshaped list reads as no list, which the pre-flight refuses rather than
/// passing a store checked against nothing.
fn const_string_tuples(source: &str, name: &str, width: usize) -> Vec<Vec<String>> {
    let header = format!("pub const {name}: &[(");
    let Some(start) = source.find(&header) else {
        return Vec::new();
    };
    let body = &source[start..];
    let Some(open) = body.find("= &[") else {
        return Vec::new();
    };
    let body = &body[open + 4..];
    let body = &body[..body.find("];").unwrap_or(body.len())];
    let literals: Vec<String> = body
        .split('"')
        .skip(1)
        .step_by(2)
        .map(|literal| literal.replace("\\\\", "\\"))
        .collect();
    if width == 0 || !literals.len().is_multiple_of(width) {
        return Vec::new();
    }
    literals.chunks(width).map(<[String]>::to_vec).collect()
}

/// `RDEX_WIN32_METADATA` (`from_env`) when it is set, else the
/// `DEFAULT_ROOT` of `rdex/tests/win32_metadata/mod.rs` (`source`) — the rule
/// the legs use. A `DEFAULT_ROOT` that is not a plain, non-empty `&str`
/// literal (a raw string, say) is a named problem, never the empty path the
/// files would then be looked for under (fix round 1, M4).
pub(crate) fn metadata_store_root(
    from_env: Option<String>,
    source: &str,
) -> Result<String, String> {
    match from_env {
        Some(value) if !value.trim().is_empty() => Ok(value.trim().to_string()),
        _ => const_str(source, "DEFAULT_ROOT")
            .filter(|root| !root.is_empty())
            .ok_or_else(|| {
                "DEFAULT_ROOT in rdex/tests/win32_metadata/mod.rs is not a plain, non-empty `&str` literal (reshaped?), so there is no store to check; set RDEX_WIN32_METADATA or restore its shape".to_string()
            }),
    }
}

/// The store's root as the pass line and the refusal name it, and what
/// [`check_metadata_store`] found there; a root that could not be read is
/// itself the one problem.
pub(crate) fn metadata_facts(root: Result<String, String>) -> (String, MetadataCheck) {
    match root {
        Ok(root) => {
            let check = check_metadata_store(
                Path::new(&root),
                &const_string_tuples(WIN32_METADATA_SOURCE, "PINNED", 3),
            );
            (root, check)
        }
        Err(why) => (
            "(no root)".to_string(),
            MetadataCheck {
                verified: 0,
                problems: vec![why],
            },
        ),
    }
}

/// What [`check_metadata_store`] found: how many pinned files are verified,
/// and one line per failed check, each naming its file.
#[derive(Debug, Default)]
pub(crate) struct MetadataCheck {
    pub(crate) verified: usize,
    pub(crate) problems: Vec<String>,
}

/// The entries of a `sha256sum` manifest as (name, digest), and one problem
/// per line in neither of the two spellings `sha256sum` writes
/// (`<hex> *<name>` binary, `<hex>  <name>` text). A second copy of
/// `parse_manifest` in `rdex/tests/win32_metadata/mod.rs`, because xtask has
/// no dependencies; both are held to the cases in
/// `rdex/tests/win32_metadata/manifest_lines.expected` (fix round 1, M5).
fn parse_sha256sums(text: &str) -> (Vec<(String, String)>, Vec<String>) {
    let mut listed = Vec::new();
    let mut malformed = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        let parsed = line.split_once(' ').and_then(|(digest, rest)| {
            let name = rest.strip_prefix('*').or_else(|| rest.strip_prefix(' '))?;
            let hex = digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit());
            (hex && !name.is_empty()).then(|| (name.to_string(), digest.to_ascii_lowercase()))
        });
        match parsed {
            Some(entry) => listed.push(entry),
            None => malformed.push(format!(
                "{METADATA_MANIFEST} line {} is not `<sha256> *<name>`: {line:?}",
                index + 1
            )),
        }
    }
    (listed, malformed)
}

/// Every file of `pinned` (name, SHA-256, NuGet package and version) checked
/// under `root`, every failure named at once: the file exists, its SHA-256
/// is the pinned value, and the store's `SHA256SUMS` has a line for it that
/// says the same. The manifest is checked against `pinned`, never trusted
/// instead of it, so a store swapped together with its manifest is refused.
/// An empty `pinned` is itself a problem: a check against nothing is not a
/// pass.
pub(crate) fn check_metadata_store(root: &Path, pinned: &[Vec<String>]) -> MetadataCheck {
    let mut check = MetadataCheck::default();
    if pinned.is_empty() {
        check.problems.push(
            "PINNED in rdex/tests/win32_metadata/mod.rs reads as no list at all (reshaped?), so there is nothing to check the store against".to_string(),
        );
        return check;
    }
    let manifest = std::fs::read(root.join(METADATA_MANIFEST))
        .map_err(|e| e.to_string())
        .and_then(|bytes| String::from_utf8(bytes).map_err(|e| e.to_string()));
    let listed = match &manifest {
        Err(why) => {
            check.problems.push(format!(
                "{METADATA_MANIFEST} in {} cannot be read ({why}), so the store says nothing about what it holds",
                root.display()
            ));
            Vec::new()
        }
        Ok(text) => {
            let (listed, malformed) = parse_sha256sums(text);
            check.problems.extend(malformed);
            listed
        }
    };
    for entry in pinned {
        let [name, digest, source] = entry.as_slice() else {
            continue;
        };
        let mut problems = Vec::new();
        match std::fs::read(root.join(name)) {
            Err(why) => problems.push(format!(
                "{name} is missing from {} ({why}); fetch {source} from nuget.org by hand",
                root.display()
            )),
            Ok(bytes) => {
                let found = sha256_hex(&bytes);
                if found != *digest {
                    problems.push(format!(
                        "{name} has SHA-256 {found}, pinned {digest}; fetch {source} from nuget.org by hand"
                    ));
                }
            }
        }
        if manifest.is_ok() {
            let lines: Vec<&String> = listed
                .iter()
                .filter(|(listed, _)| listed == name)
                .map(|(_, listed)| listed)
                .collect();
            if lines.is_empty() {
                problems.push(format!("{METADATA_MANIFEST} has no line for {name}"));
            }
            for listed in lines {
                if listed != digest {
                    problems.push(format!(
                        "{METADATA_MANIFEST} says {name} is {listed}, pinned {digest}"
                    ));
                }
            }
        }
        if problems.is_empty() && manifest.is_ok() {
            check.verified += 1;
        }
        check.problems.extend(problems);
    }
    check
}

/// The pre-flight's line about the metadata store when it passed (task R9,
/// slice T0), so a log says which store the metadata legs measured against.
pub(crate) fn metadata_store_pass_line(facts: &HostFacts) -> String {
    format!(
        "metadata store: {} file(s) verified by SHA-256 in {}",
        facts.verified_metadata, facts.metadata_root
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gate::preflight::preflight;
    use crate::test_support::{CAPABLE, ScratchStore};

    /// Fix round 2 (the controller's probe): a digest that differs from the
    /// true one **only in its last hex character** is refused by name, in
    /// both comparisons — the file's hash against `PINNED`, and the manifest's
    /// line against `PINNED`. A flipped byte changes the whole digest, so
    /// every other injection here survives a compare of only the first half;
    /// a typo at the end of a `PINNED` or `SHA256SUMS` digest would not.
    #[test]
    fn a_digest_wrong_only_in_its_last_character_is_refused() {
        let root = std::env::temp_dir().join(format!("xtask-r9t0-last-{}", std::process::id()));
        let _scratch = ScratchStore(root.clone());
        std::fs::create_dir_all(&root).unwrap();
        let abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let near = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ae";
        assert_eq!(abc[..63], near[..63]);
        std::fs::write(root.join("One.winmd"), b"abc").unwrap();
        let pinned = |digest: &str| {
            vec![vec![
                "One.winmd".to_string(),
                digest.to_string(),
                "Pkg.One 1.0.0".to_string(),
            ]]
        };

        // `PINNED` is wrong in its last character; the file and the manifest
        // are the true bytes and digest.
        std::fs::write(root.join(METADATA_MANIFEST), format!("{abc} *One.winmd\n")).unwrap();
        let check = check_metadata_store(&root, &pinned(near));
        assert_eq!(check.verified, 0, "{:#?}", check.problems);
        assert_eq!(
            check.problems,
            vec![
                format!(
                    "One.winmd has SHA-256 {abc}, pinned {near}; fetch Pkg.One 1.0.0 from nuget.org by hand"
                ),
                format!("SHA256SUMS says One.winmd is {abc}, pinned {near}"),
            ]
        );

        // The manifest's line is wrong in its last character; `PINNED` and
        // the file agree.
        std::fs::write(root.join(METADATA_MANIFEST), format!("{near} *One.winmd\n")).unwrap();
        let check = check_metadata_store(&root, &pinned(abc));
        assert_eq!(check.verified, 0, "{:#?}", check.problems);
        assert_eq!(
            check.problems,
            vec![format!("SHA256SUMS says One.winmd is {near}, pinned {abc}")]
        );
    }

    /// Task R9, slice T0: the pre-flight's list is parsed out of
    /// `rdex/tests/win32_metadata/mod.rs`, so a reshaped constant would make
    /// it empty and the check vacuous. Held here: the four pinned files are
    /// read with 64-hex digests and a package each, the default root is the
    /// project's store, and an empty list is a problem, not a pass.
    #[test]
    fn the_metadata_store_list_is_read_from_its_file() {
        let pinned = const_string_tuples(WIN32_METADATA_SOURCE, "PINNED", 3);
        let names: Vec<&str> = pinned.iter().map(|entry| entry[0].as_str()).collect();
        assert_eq!(
            names,
            [
                "Windows.Win32.winmd",
                "Windows.Wdk.winmd",
                "w32md.nupkg",
                "wdk.nupkg"
            ]
        );
        for entry in &pinned {
            assert!(
                entry[1].len() == 64
                    && entry[1]
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "{entry:?}"
            );
            assert!(entry[2].starts_with("Microsoft.Windows."), "{entry:?}");
        }
        assert_eq!(
            const_str(WIN32_METADATA_SOURCE, "DEFAULT_ROOT").as_deref(),
            Some("D:\\remu64-metadata")
        );
        assert!(const_string_tuples(WIN32_METADATA_SOURCE, "PINNED", 5).is_empty());
        let check = check_metadata_store(Path::new("D:\\nowhere"), &[]);
        assert_eq!(check.verified, 0);
        assert!(
            check.problems[0].contains("reads as no list"),
            "{:?}",
            check.problems
        );
    }

    /// The metadata store's pass line is the design's words (§2c).
    #[test]
    fn the_metadata_store_pass_line_names_its_root() {
        let line = metadata_store_pass_line(&HostFacts {
            verified_metadata: 4,
            metadata_root: "D:\\remu64-metadata".into(),
            ..CAPABLE
        });
        assert_eq!(
            line,
            "metadata store: 4 file(s) verified by SHA-256 in D:\\remu64-metadata"
        );
    }

    /// Fix round 1, M4: a `DEFAULT_ROOT` rewritten out of the shape the
    /// pre-flight reads (a raw string, an empty literal) is a named problem
    /// at `[1/N]`, not the empty path, under which every file would be
    /// "missing from" a blank root with no cause given. `RDEX_WIN32_METADATA`
    /// still wins when it is set, and a blank value of it is not a root.
    #[test]
    fn an_unreadable_default_root_is_a_named_problem() {
        assert_eq!(
            metadata_store_root(None, WIN32_METADATA_SOURCE).as_deref(),
            Ok("D:\\remu64-metadata")
        );
        assert_eq!(
            metadata_store_root(Some(" E:\\store ".into()), WIN32_METADATA_SOURCE).as_deref(),
            Ok("E:\\store")
        );
        for reshaped in [
            "pub const DEFAULT_ROOT: &str = r\"D:\\remu64-metadata\";",
            "pub const DEFAULT_ROOT: &str = \"\";",
            "",
        ] {
            let root = metadata_store_root(Some("  ".into()), reshaped);
            let why = root.clone().expect_err(reshaped);
            assert!(
                why.contains("DEFAULT_ROOT in rdex/tests/win32_metadata/mod.rs is not a plain"),
                "{why}"
            );
            let (named, check) = metadata_facts(root);
            assert_eq!((named.as_str(), check.verified), ("(no root)", 0));
            let err = preflight(HostFacts {
                metadata_problems: check.problems,
                metadata_root: named,
                ..CAPABLE
            })
            .expect_err("a store with no root must not pass");
            assert!(
                err.contains(
                    "the Windows metadata store (no root) is not the pinned one: 1 problem(s)"
                ) && err
                    .contains("DEFAULT_ROOT in rdex/tests/win32_metadata/mod.rs is not a plain"),
                "{err}"
            );
        }
    }

    /// The manifest cases both `sha256sum` parsers are held to (fix round 1,
    /// M5): this one and `parse_manifest` in
    /// `rdex/tests/win32_metadata/mod.rs`, whose test runs the same file.
    const MANIFEST_CASES: &str =
        include_str!("../../../rdex/tests/win32_metadata/manifest_lines.expected");

    /// Every case of `manifest_lines.expected`, read alone as a one-line
    /// manifest, gives the answer the file states: the entry, the named
    /// malformed line, or nothing.
    #[test]
    fn the_manifest_parser_answers_the_shared_cases() {
        let mut kinds = [0usize; 3];
        for case in MANIFEST_CASES
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
        {
            let (expect, line) = case.split_once(" | ").expect("`<expect> | <line>`");
            let line = line
                .replace("\\r", "\r")
                .replace("\\t", "\t")
                .replace("\\u{feff}", "\u{feff}");
            let (entries, malformed) = parse_sha256sums(&line);
            if expect == "malformed" {
                kinds[1] += 1;
                assert!(entries.is_empty(), "{case}: {entries:?}");
                assert_eq!(
                    malformed,
                    vec![format!(
                        "SHA256SUMS line 1 is not `<sha256> *<name>`: {:?}",
                        line.trim_end_matches('\r')
                    )],
                    "{case}"
                );
            } else if expect == "skip" {
                kinds[2] += 1;
                assert!(entries.is_empty() && malformed.is_empty(), "{case}");
            } else {
                let entry = expect.strip_prefix("ok ").expect("ok, malformed or skip");
                let (name, digest) = entry.rsplit_once(' ').expect("ok <name> <digest>");
                kinds[0] += 1;
                assert!(malformed.is_empty(), "{case}: {malformed:?}");
                assert_eq!(
                    entries,
                    vec![(name.to_string(), digest.to_string())],
                    "{case}"
                );
            }
        }
        assert!(kinds[0] >= 6 && kinds[1] >= 9 && kinds[2] >= 1, "{kinds:?}");
    }
}
