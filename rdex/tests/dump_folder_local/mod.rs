//! The local dump-folder corpus (task ARCH-AUDIT-2a2): real vex0r folders,
//! and every record made from them, stay outside git (the owner's ruling of
//! 2026-10-19: the repository gets public releases, so no data derived from
//! a real capture is tracked). Two variables name them:
//!
//! * `RDEX_DUMP_FOLDER_CORPUS`: the root of the folders, read-only, never
//!   written;
//! * `RDEX_DUMP_FOLDER_RECORDS`: a directory of records made from them:
//!   `taxonomy.tsv` (what each folder is: see [`Local`]), and the parity
//!   test's recordings.
//!
//! A test without them skips. Under `RDEX_REQUIRE_DUMP_FOLDER_CORPUS=1`
//! (the gate's strict set) it fails, naming the variable. Each test file
//! reads that variable itself and hands the answer to [`local`], so every
//! file that gates on it says so in its own source.

#![allow(dead_code)]

use std::path::{Path, PathBuf};

/// What the taxonomy (design §3) says one directory is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A folder that opens.
    Opens,
    /// Opens fully, but has no independent VectRE recording yet.
    OpensUnrecorded,
    /// Opens through Memory64; the legacy recording plan cannot open it.
    /// Independently checked against the minidump's Memory64List instead.
    Memory64Unrecorded,
    /// A producer staging directory containing metadata only.
    Staging,
    /// A kernel capture: refused `PE0281`.
    Kernel,
    /// An empty placeholder beside its published sibling: `NoManifest`
    /// naming the sibling.
    Placeholder,
}

/// One directory of the corpus, by its path under the root (`\`-separated).
#[derive(Debug, Clone)]
pub struct Folder {
    pub path: String,
    pub kind: Kind,
    /// Roles a test looks a folder up by: `largest` (the largest v2
    /// folder), `measure` (the folders the off-line measurement opens).
    pub tags: Vec<String>,
}

/// The corpus and its records.
///
/// `taxonomy.tsv` holds one directory per line, `<kind>\t<path>[\t<tags>]`,
/// `kind` one of `opens`, `opens-unrecorded`, `memory64-unrecorded`, `kernel`, `placeholder`,
/// `staging`, `tags` comma-separated; `#` starts a comment. Every descendant
/// directory is visited. An unlisted directory must hold no manifest.
pub struct Local {
    pub root: PathBuf,
    pub records: PathBuf,
    pub folders: Vec<Folder>,
}

impl Local {
    /// The folders of `kind`, in the taxonomy's order.
    pub fn of(&self, kind: Kind) -> Vec<&str> {
        self.folders
            .iter()
            .filter(|f| f.kind == kind)
            .map(|f| f.path.as_str())
            .collect()
    }

    /// The folders that open.
    pub fn opens(&self) -> Vec<&str> {
        self.folders
            .iter()
            .filter(|f| {
                matches!(
                    f.kind,
                    Kind::Opens | Kind::OpensUnrecorded | Kind::Memory64Unrecorded
                )
            })
            .map(|f| f.path.as_str())
            .collect()
    }

    /// The folders carrying `tag`.
    pub fn tagged(&self, tag: &str) -> Vec<&str> {
        self.folders
            .iter()
            .filter(|f| f.tags.iter().any(|t| t == tag))
            .map(|f| f.path.as_str())
            .collect()
    }

    /// What the taxonomy says of `path`, if it lists it.
    pub fn kind_of(&self, path: &str) -> Option<Kind> {
        self.folders.iter().find(|f| f.path == path).map(|f| f.kind)
    }

    /// A record's path in the records directory.
    pub fn record(&self, name: &str) -> PathBuf {
        self.records.join(name)
    }
}

const CORPUS: &str = "RDEX_DUMP_FOLDER_CORPUS";
const RECORDS: &str = "RDEX_DUMP_FOLDER_RECORDS";

/// The local corpus, or `None` (the test skips). `required` is the caller's
/// reading of `RDEX_REQUIRE_DUMP_FOLDER_CORPUS == "1"`: then a missing
/// variable, directory or taxonomy is a panic naming it.
pub fn local(required: bool, what: &str) -> Option<Local> {
    let fail = |why: String| -> Option<Local> {
        if required {
            panic!(
                "{why}, so this did not measure {what}; the local dump-folder corpus is required here (RDEX_REQUIRE_DUMP_FOLDER_CORPUS=1, or an off-line measurement)"
            );
        }
        eprintln!("skipping {what}: {why}");
        None
    };
    let dir = |var: &str| -> Result<PathBuf, String> {
        match std::env::var_os(var).filter(|v| !v.is_empty()) {
            None => Err(format!("{var} is not set")),
            Some(v) if !Path::new(&v).is_dir() => Err(format!(
                "{var} names {}, which is not a directory",
                Path::new(&v).display()
            )),
            Some(v) => Ok(PathBuf::from(v)),
        }
    };
    let root = match dir(CORPUS) {
        Ok(root) => root,
        Err(why) => return fail(why),
    };
    let records = match dir(RECORDS) {
        Ok(records) => records,
        Err(why) => return fail(why),
    };
    let taxonomy = records.join("taxonomy.tsv");
    let text = match std::fs::read_to_string(&taxonomy) {
        Ok(text) => text,
        Err(e) => return fail(format!("{} cannot be read ({e})", taxonomy.display())),
    };
    let mut folders = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim_end();
        if line.trim().is_empty() {
            continue;
        }
        let mut cols = line.split('\t');
        let kind = match cols.next() {
            Some("opens") => Kind::Opens,
            Some("opens-unrecorded") => Kind::OpensUnrecorded,
            Some("memory64-unrecorded") => Kind::Memory64Unrecorded,
            Some("staging") => Kind::Staging,
            Some("kernel") => Kind::Kernel,
            Some("placeholder") => Kind::Placeholder,
            other => panic!("{}:{}: kind {other:?}", taxonomy.display(), n + 1),
        };
        let path = cols
            .next()
            .unwrap_or_else(|| panic!("{}:{}: no path", taxonomy.display(), n + 1))
            .to_string();
        let tags = cols
            .next()
            .map(|t| t.split(',').map(str::to_string).collect())
            .unwrap_or_default();
        folders.push(Folder { path, kind, tags });
    }
    if folders.is_empty() {
        return fail(format!("{} lists no folder", taxonomy.display()));
    }
    Some(Local {
        root,
        records,
        folders,
    })
}

/// Every descendant directory, `\`-separated. Enumeration errors and links
/// are explicit failures: neither an inaccessible subtree nor a cycle can
/// make a corpus capture silently disappear.
pub fn directories(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut pending = vec![(root.to_path_buf(), String::new())];
    while let Some((path, prefix)) = pending.pop() {
        for entry in std::fs::read_dir(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        {
            let entry = entry.unwrap();
            let meta = std::fs::symlink_metadata(entry.path()).unwrap();
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                assert_eq!(
                    meta.file_attributes() & 0x400,
                    0,
                    "corpus reparse point: {}",
                    entry.path().display()
                );
            }
            assert!(
                !meta.file_type().is_symlink(),
                "corpus link: {}",
                entry.path().display()
            );
            if !meta.is_dir() {
                continue;
            }
            let name = entry
                .file_name()
                .into_string()
                .expect("UTF-8 corpus directory name");
            let relative = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}\\{name}")
            };
            out.push(relative.clone());
            pending.push((entry.path(), relative));
        }
    }
    out.sort();
    out
}

/// Staging may reserve an owner and empty directories, but no capture
/// payload. A manifest or any other file requires explicit classification.
pub fn staging_metadata_only(root: &Path) -> bool {
    let mut pending = vec![root.to_path_buf()];
    while let Some(path) = pending.pop() {
        for entry in std::fs::read_dir(path).unwrap() {
            let entry = entry.unwrap();
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                pending.push(entry.path());
            } else if !kind.is_file() || entry.file_name() != ".capture-owner" {
                return false;
            }
        }
    }
    true
}
