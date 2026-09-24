//! The pinned Windows metadata store the R9 oracles read (task R9, slice T0).
//!
//! This module does for Microsoft's ECMA-335 prototype metadata what
//! `symbol_store/mod.rs` does for PDBs: it says where the files are, which
//! bytes they must be, and it refuses anything else by name.
//!
//! # Where it is
//!
//! `RDEX_WIN32_METADATA`, one directory, when it is set; otherwise
//! [`DEFAULT_ROOT`]. The store holds the files of [`PINNED`], a
//! `SHA256SUMS` written by `sha256sum` over them, and a `README.txt`.
//!
//! `D:\remu64-metadata` is the project's own store. It was placed by hand on
//! 2026-09-24, and it is placed by hand again whenever it is rebuilt: the
//! files are under the Windows SDK licence terms, which require acceptance,
//! so **none of them is in git and no script fetches them**. Only the
//! hashes are here.
//!
//! # Rebuilding it
//!
//! Download each NuGet package named in the third column of [`PINNED`] from
//! nuget.org by hand, accepting its licence. Keep the `.nupkg` under the name
//! [`PINNED`] gives it, and extract the `.winmd` from the package's root.
//! Then write the manifest in the store, naming the four files so that
//! neither `README.txt` nor the half-written `SHA256SUMS` is hashed into it:
//!
//! ```text
//! sha256sum -b Windows.Win32.winmd Windows.Wdk.winmd w32md.nupkg wdk.nupkg > SHA256SUMS
//! ```
//!
//! and compare it with [`PINNED`].
//!
//! # What is checked
//!
//! **The authority is this file**, not the store. [`PINNED`] is in the tree
//! the gate digests, and the store's own `SHA256SUMS` is its manifest,
//! checked *against* [`PINNED`]. A store whose files were swapped together
//! with its manifest is still refused.
//!
//! [`open`] returns a file's bytes only when the file exists, its SHA-256 is
//! the pinned value, and `SHA256SUMS` has a line for it that says the same.
//! Every one of those that fails is named, together, in one [`Missing`].
//! [`verify_store`] does the same for every pinned file at once.
//!
//! `cargo xtask gate`'s pre-flight reads [`PINNED`] and [`DEFAULT_ROOT`] out of
//! this file with `include_str!` and makes the same three checks with its own
//! dependency-free SHA-256. Keep both constants in their shape: one string
//! literal per field, no escaped quote inside one.
//!
//! # The strict variable
//!
//! Under `RDEX_REQUIRE_WIN32_METADATA_ORACLE=1` ([`STRICT_ENV`]), a leg that
//! cannot open a pinned file fails, naming the file, the root and the
//! variable. Without it, the leg says it skipped and why. Every leg that
//! reads the store goes through [`open`] or [`open_or_skip`]: a leg never
//! compares against a file it has not verified.

#![allow(dead_code)]

use std::path::PathBuf;

use sha2::{Digest, Sha256};

/// The variable that names the store's directory.
pub const ROOT_ENV: &str = "RDEX_WIN32_METADATA";

/// The store when `RDEX_WIN32_METADATA` is not set.
pub const DEFAULT_ROOT: &str = "D:\\remu64-metadata";

/// The variable that turns a leg's skip into a failure.
pub const STRICT_ENV: &str = "RDEX_REQUIRE_WIN32_METADATA_ORACLE";

/// The store's own manifest, in `sha256sum` format.
pub const MANIFEST: &str = "SHA256SUMS";

/// Every file of the store: its name in the store, its SHA-256 (lowercase
/// hex), and the NuGet package and version it comes from.
///
/// `cargo xtask gate`'s pre-flight parses this list, three string literals
/// per entry. A new source (VectRE's `crt.winmd`, §2b of the R9 design) is
/// one more line here.
pub const PINNED: &[(&str, &str, &str)] = &[
    (
        "Windows.Win32.winmd",
        "0c0e5f11543fd654f9fad44c1952494bf407d6b067d93c2e5eef4fcf5d42edde",
        "Microsoft.Windows.SDK.Win32Metadata 71.0.26-preview (the .winmd at the package root)",
    ),
    (
        "Windows.Wdk.winmd",
        "54b8e48866b0a7e066981b63bb6f82fc6947fe8c57e2b5cb4513b1537aa836c2",
        "Microsoft.Windows.WDK.Win32Metadata 0.13.25-experimental (the .winmd at the package root)",
    ),
    (
        "w32md.nupkg",
        "758efe32666596b8596c58a8c46631da23757a914713b4e88403bbfa5110cb38",
        "Microsoft.Windows.SDK.Win32Metadata 71.0.26-preview (the .nupkg itself)",
    ),
    (
        "wdk.nupkg",
        "79079a449d8f621052bcaf13039e411d1c1b77aec4a89cf04d96518d0a619617",
        "Microsoft.Windows.WDK.Win32Metadata 0.13.25-experimental (the .nupkg itself)",
    ),
];

/// The store this run reads: `RDEX_WIN32_METADATA` when set, else
/// [`DEFAULT_ROOT`].
pub fn metadata_root() -> PathBuf {
    match std::env::var(ROOT_ENV) {
        Ok(value) if !value.trim().is_empty() => PathBuf::from(value.trim()),
        _ => PathBuf::from(DEFAULT_ROOT),
    }
}

/// Why a pinned file could not be opened: every reason at once, each naming
/// the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Missing {
    /// The file asked for.
    pub name: String,
    /// The store it was looked for in.
    pub root: PathBuf,
    /// One line per failed check.
    pub problems: Vec<String>,
}

impl std::fmt::Display for Missing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the Windows metadata store {} cannot give {} ({} problem(s)):\n  - {}\nThe files are under the Windows SDK licence and are placed by the owner, never by a script; see rdex/tests/win32_metadata/mod.rs. Under {STRICT_ENV}=1 this is a failure, not a skip.",
            self.root.display(),
            self.name,
            self.problems.len(),
            self.problems.join("\n  - ")
        )
    }
}

/// The SHA-256 of `bytes`, lowercase hex.
pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The lines of a `sha256sum` manifest as (name, digest), in order, and one
/// problem per line that is not in that format. `sha256sum` writes
/// `<64 hex> *<name>` in binary mode and `<64 hex>  <name>` in text mode;
/// both are read. xtask's `parse_sha256sums` is a second copy of this rule
/// (xtask has no dependencies and cannot use this module); both are held to
/// the cases in `manifest_lines.expected` beside this file.
pub fn parse_manifest(text: &str) -> (Vec<(String, String)>, Vec<String>) {
    let mut entries = Vec::new();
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
            Some(entry) => entries.push(entry),
            None => malformed.push(format!(
                "{MANIFEST} line {} is not `<sha256> *<name>`: {line:?}",
                index + 1
            )),
        }
    }
    (entries, malformed)
}

/// The problems with pinned file `name` under `root`, given the store's
/// manifest text (`Err` when it could not be read) and a way to read the
/// file. Empty when the file is verified. Public so that
/// `win32_metadata_store.rs` can hold both comparisons to the whole digest
/// with a pinned value of its choosing (fix round 2).
pub fn problems_of(
    root: &std::path::Path,
    name: &str,
    pinned: &str,
    manifest: &Result<String, String>,
    bytes: &Result<Vec<u8>, String>,
) -> Vec<String> {
    let mut problems = Vec::new();
    match bytes {
        Err(why) => problems.push(format!("{name} is missing from {}: {why}", root.display())),
        Ok(bytes) => {
            let found = sha256_hex(bytes);
            if found != pinned {
                problems.push(format!(
                    "{name} has SHA-256 {found}, and PINNED says {pinned}"
                ));
            }
        }
    }
    match manifest {
        Err(why) => problems.push(format!(
            "{MANIFEST} in {} cannot be read, so nothing says what {name} should be: {why}",
            root.display()
        )),
        Ok(text) => {
            let (entries, malformed) = parse_manifest(text);
            problems.extend(malformed);
            let lines: Vec<&String> = entries
                .iter()
                .filter(|(listed, _)| listed == name)
                .map(|(_, digest)| digest)
                .collect();
            if lines.is_empty() {
                problems.push(format!("{MANIFEST} has no line for {name}"));
            }
            for digest in lines {
                if digest != pinned {
                    problems.push(format!(
                        "{MANIFEST} says {name} is {digest}, and PINNED says {pinned}"
                    ));
                }
            }
        }
    }
    problems
}

fn read_manifest(root: &std::path::Path) -> Result<String, String> {
    std::fs::read(root.join(MANIFEST))
        .map_err(|e| e.to_string())
        .and_then(|bytes| String::from_utf8(bytes).map_err(|e| e.to_string()))
}

/// The bytes of pinned file `name`, only when it exists, its SHA-256 is the
/// pinned one, and `SHA256SUMS` agrees. Otherwise every failed check, named.
pub fn open(name: &str) -> Result<Vec<u8>, Missing> {
    open_in(&metadata_root(), name)
}

/// [`open`] against an explicit `root`.
pub fn open_in(root: &std::path::Path, name: &str) -> Result<Vec<u8>, Missing> {
    let missing = |problems| Missing {
        name: name.to_string(),
        root: root.to_path_buf(),
        problems,
    };
    let Some((_, pinned, _)) = PINNED.iter().find(|(pinned, _, _)| *pinned == name) else {
        return Err(missing(vec![format!(
            "{name} is not in PINNED, so no digest says what it should be"
        )]));
    };
    let bytes = std::fs::read(root.join(name)).map_err(|e| e.to_string());
    let problems = problems_of(root, name, pinned, &read_manifest(root), &bytes);
    match bytes {
        Ok(bytes) if problems.is_empty() => Ok(bytes),
        _ => Err(missing(problems)),
    }
}

/// Every pinned file under `root` checked at once: the names verified, or
/// every problem of every file.
pub fn verify_store(root: &std::path::Path) -> Result<Vec<&'static str>, Vec<String>> {
    let manifest = read_manifest(root);
    let mut problems = Vec::new();
    for (name, pinned, _) in PINNED {
        let bytes = std::fs::read(root.join(name)).map_err(|e| e.to_string());
        for problem in problems_of(root, name, pinned, &manifest, &bytes) {
            if !problems.contains(&problem) {
                problems.push(problem);
            }
        }
    }
    if problems.is_empty() {
        Ok(PINNED.iter().map(|(name, _, _)| *name).collect())
    } else {
        Err(problems)
    }
}

/// Whether [`STRICT_ENV`] is set to `1`.
pub fn strict() -> bool {
    std::env::var(STRICT_ENV).is_ok_and(|value| value == "1")
}

/// [`open`] for a leg: the bytes, or — when the file cannot be verified — a
/// panic naming the file, the root and [`STRICT_ENV`] under that variable,
/// and a skip line without it.
pub fn open_or_skip(leg: &str, name: &str) -> Option<Vec<u8>> {
    match open(name) {
        Ok(bytes) => Some(bytes),
        Err(missing) if strict() => panic!("{leg}: {missing}"),
        Err(missing) => {
            eprintln!("{leg}: skipped, {missing}");
            None
        }
    }
}
