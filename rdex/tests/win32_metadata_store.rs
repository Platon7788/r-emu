//! The pinned Windows metadata store, checked from the rdex side (task R9,
//! slice T0).
//!
//! `win32_metadata/mod.rs` is the module every R9 oracle opens the store
//! through. Slice T0 had no such oracle, so this file was its first caller;
//! since slice T1, `clr_metadata_host_oracle.rs` reads both pinned winmd
//! files through it as well (their signatures since T1, their interop rows
//! and attribute values since T2).
//!
//! Two kinds of test:
//! - the store on this host, verified by `sha2` against `PINNED` and the
//!   store's own `SHA256SUMS` (the gate's pre-flight makes the same check
//!   with xtask's hand-written SHA-256, so the two hashes and `sha256sum`
//!   are three witnesses of one digest);
//! - a scratch store that is wrong in every way at once, to hold `open` to
//!   naming each failure together.

mod host_files;
mod win32_metadata;

use std::path::PathBuf;

use win32_metadata::{
    DEFAULT_ROOT, MANIFEST, PINNED, STRICT_ENV, metadata_root, open_in, parse_manifest, sha256_hex,
    verify_store,
};

/// Every pinned file under the store this run reads is the pinned bytes, and
/// the store's manifest agrees. Under `RDEX_REQUIRE_WIN32_METADATA_ORACLE=1`
/// a store that is not is a failure naming each file; without it, a skip
/// that says why.
#[test]
fn every_pinned_file_is_verified_in_the_store() {
    let root = metadata_root();
    match verify_store(&root) {
        Ok(names) => assert_eq!(names.len(), PINNED.len()),
        Err(problems) => {
            let message = format!(
                "the Windows metadata store {} is not the pinned one ({} problem(s)):\n  - {}",
                root.display(),
                problems.len(),
                problems.join("\n  - ")
            );
            if win32_metadata::strict() {
                panic!("{message}\nUnder {STRICT_ENV}=1 this is a failure, not a skip.");
            }
            eprintln!("skipped: {message}");
        }
    }
}

/// `PINNED` is well formed: unique names, lowercase SHA-256 digests, and a
/// NuGet package and version for each, which the refusal text names.
#[test]
fn the_pinned_list_is_well_formed() {
    assert!(PINNED.len() >= 4, "{PINNED:?}");
    for (index, (name, digest, source)) in PINNED.iter().enumerate() {
        assert!(
            digest.len() == 64
                && digest
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "{name}: {digest}"
        );
        assert!(source.starts_with("Microsoft.Windows."), "{name}: {source}");
        assert!(
            PINNED[..index].iter().all(|(other, _, _)| other != name),
            "{name} is pinned twice"
        );
    }
    assert_eq!(DEFAULT_ROOT, "D:\\remu64-metadata");
}

/// The SHA-256 `open` uses is SHA-256: the FIPS 180-4 example of `abc`.
#[test]
fn the_hash_is_sha256() {
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

/// Both spellings `sha256sum` writes are read, and a line in neither is
/// named with its number.
#[test]
fn the_manifest_is_read_as_sha256sum_writes_it() {
    let a = "a".repeat(64);
    let b = "B".repeat(64);
    let (entries, malformed) = parse_manifest(&format!(
        "{a} *one.winmd\r\n{b}  two.nupkg\n\nnot a line\n{a} three\n"
    ));
    assert_eq!(
        entries,
        vec![
            ("one.winmd".to_string(), a.clone()),
            ("two.nupkg".to_string(), b.to_ascii_lowercase()),
        ]
    );
    assert_eq!(malformed.len(), 2, "{malformed:?}");
    assert!(malformed[0].contains("line 4"), "{malformed:?}");
    assert!(malformed[1].contains("line 5"), "{malformed:?}");
}

/// The manifest cases both `sha256sum` parsers are held to (fix round 1,
/// M5): this one and xtask's `parse_sha256sums`, which runs the same file in
/// `the_manifest_parser_answers_the_shared_cases` there.
const MANIFEST_CASES: &str = include_str!("win32_metadata/manifest_lines.expected");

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
        let (entries, malformed) = parse_manifest(&line);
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

/// Fix round 2 (the controller's probe, mirrored from xtask): a digest that
/// differs from the true one only in its last hex character is refused by
/// name, in both comparisons — the file's hash against the pinned value, and
/// the manifest's line against it. A flipped byte changes the whole digest,
/// so only this catches a compare of part of it.
#[test]
fn a_digest_wrong_only_in_its_last_character_is_refused() {
    let root = std::path::Path::new("D:\\scratch");
    let abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let near = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ae";
    assert_eq!(abc[..63], near[..63]);
    let bytes = Ok(b"abc".to_vec());

    let manifest = Ok(format!("{abc} *One.winmd\n"));
    assert_eq!(
        win32_metadata::problems_of(root, "One.winmd", near, &manifest, &bytes),
        vec![
            format!("One.winmd has SHA-256 {abc}, and PINNED says {near}"),
            format!("SHA256SUMS says One.winmd is {abc}, and PINNED says {near}"),
        ]
    );

    let manifest = Ok(format!("{near} *One.winmd\n"));
    assert_eq!(
        win32_metadata::problems_of(root, "One.winmd", abc, &manifest, &bytes),
        vec![format!(
            "SHA256SUMS says One.winmd is {near}, and PINNED says {abc}"
        )]
    );
    let manifest = Ok(format!("{abc} *One.winmd\n"));
    assert!(win32_metadata::problems_of(root, "One.winmd", abc, &manifest, &bytes).is_empty());
}

/// A scratch store under TEMP, removed on drop.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A store wrong in every way at once: one pinned file absent, one present
/// with other bytes, the manifest missing a line for one file and
/// contradicting `PINNED` for another. `open` names each failure of the
/// file asked for, together, and `verify_store` names every file's.
#[test]
fn a_wrong_store_is_refused_naming_every_failure_at_once() {
    let root = std::env::temp_dir().join(format!("rdex-r9t0-store-{}", std::process::id()));
    let _scratch = Scratch(root.clone());
    std::fs::create_dir_all(&root).unwrap();
    let (win32, win32_digest, _) = PINNED[0];
    let (wdk, wdk_digest, _) = PINNED[1];
    // Win32 is absent. Wdk is present with other bytes, and the manifest
    // says it is the pinned digest, which the bytes are not.
    std::fs::write(root.join(wdk), b"not the WDK metadata").unwrap();
    let wrong = "0".repeat(64);
    std::fs::write(
        root.join(MANIFEST),
        format!("{wrong} *{win32}\n{wdk_digest} *{wdk}\nnonsense\n"),
    )
    .unwrap();

    let err = open_in(&root, win32).expect_err("an absent file must be refused");
    assert_eq!(err.name, win32);
    let text = err.to_string();
    assert!(text.contains(&format!("{win32} is missing from")), "{text}");
    assert!(
        text.contains(&format!(
            "SHA256SUMS says {win32} is {wrong}, and PINNED says {win32_digest}"
        )),
        "{text}"
    );
    assert!(text.contains("line 3"), "{text}");
    assert!(text.contains(STRICT_ENV), "{text}");
    assert!(text.contains(&root.display().to_string()), "{text}");

    let err = open_in(&root, wdk).expect_err("other bytes must be refused");
    let found = sha256_hex(b"not the WDK metadata");
    assert_eq!(
        err.problems[0],
        format!("{wdk} has SHA-256 {found}, and PINNED says {wdk_digest}")
    );

    let err = open_in(&root, "crt.winmd").expect_err("an unpinned name is refused");
    assert!(err.problems[0].contains("not in PINNED"), "{err}");

    let problems = verify_store(&root).expect_err("the whole store is refused");
    for (name, _, _) in &PINNED[2..] {
        assert!(
            problems
                .iter()
                .any(|p| p.starts_with(&format!("{name} is missing from"))),
            "{problems:#?}"
        );
        assert!(
            problems.contains(&format!("SHA256SUMS has no line for {name}")),
            "{problems:#?}"
        );
    }
    assert_eq!(
        problems.iter().filter(|p| p.contains("line 3")).count(),
        1,
        "a malformed line is named once, not once per file: {problems:#?}"
    );
}

/// A store whose manifest is absent is refused naming it, not trusted.
#[test]
fn a_store_without_its_manifest_is_refused() {
    let root = std::env::temp_dir().join(format!("rdex-r9t0-nomanifest-{}", std::process::id()));
    let _scratch = Scratch(root.clone());
    std::fs::create_dir_all(&root).unwrap();
    let problems = verify_store(&root).expect_err("no manifest, no store");
    assert!(
        problems
            .iter()
            .any(|p| p.starts_with("SHA256SUMS in ") && p.contains("cannot be read")),
        "{problems:#?}"
    );
}
