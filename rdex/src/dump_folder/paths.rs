//! A path the manifest names, held to the folder (task ARCH-AUDIT-2a2,
//! design §5.6): relative, only normal components, no `:` (an alternate
//! stream, a drive), no reserved device name, and resolving under the
//! folder once junctions and symbolic links are followed. VectRE's `inside`
//! checks the components only.
//!
//! The escape check canonicalises each distinct directory a file lies in
//! (two in a v2 folder: the folder and `_capture`), once, and refuses a file
//! that is itself a link: one `symlink_metadata` per file, which the stat of
//! its length needs anyway.

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};

/// The reserved device names of Windows, matched without regard to case
/// and to an extension (`NUL.txt` is `NUL`).
const DEVICES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9", "CONIN$",
    "CONOUT$",
];

/// A file the manifest names, resolved: its path and length.
#[derive(Debug, Clone)]
pub(crate) struct Resolved {
    pub(crate) path: PathBuf,
    pub(crate) len: u64,
}

/// Resolves names under one folder, caching each directory's canonical form.
pub(crate) struct Paths {
    folder: PathBuf,
    canonical: Option<PathBuf>,
    directories: HashMap<PathBuf, Option<PathBuf>>,
    /// Files stat'ed, for the bytes-read bound's count of opens.
    pub(crate) stats: u64,
}

impl Paths {
    pub(crate) fn new(folder: &Path) -> Paths {
        Paths {
            folder: folder.to_path_buf(),
            canonical: std::fs::canonicalize(folder).ok(),
            directories: HashMap::new(),
            stats: 0,
        }
    }

    /// `name` under the folder, by the rules alone (no file system).
    pub(crate) fn lexical(&self, name: &str) -> Result<PathBuf, String> {
        if name.is_empty() {
            return Err("an empty path".into());
        }
        if name.contains(':') {
            return Err(format!(
                "{name:?} names a drive or an alternate data stream (it holds a ':')"
            ));
        }
        let rel = Path::new(name);
        for component in rel.components() {
            match component {
                Component::Normal(part) => {
                    let part = part.to_string_lossy();
                    let stem = part
                        .split('.')
                        .next()
                        .unwrap_or("")
                        .trim_end_matches([' ', '.'])
                        .to_ascii_uppercase();
                    if DEVICES.contains(&stem.as_str()) {
                        return Err(format!("{name:?} names the device {stem}"));
                    }
                }
                Component::ParentDir => {
                    return Err(format!("{name:?} climbs out of the folder (..)"));
                }
                Component::CurDir => return Err(format!("{name:?} holds a '.' component")),
                Component::RootDir | Component::Prefix(_) => {
                    return Err(format!("{name:?} is not relative to the folder"));
                }
            }
        }
        Ok(self.folder.join(rel))
    }

    /// `name` resolved and stat'ed: the rules, then a regular file that is
    /// not a link, in a directory whose canonical form is under the
    /// folder's. `Err` names why (`PE0282`).
    pub(crate) fn file(&mut self, name: &str) -> Result<Resolved, String> {
        let path = self.lexical(name)?;
        let parent = path.parent().unwrap_or(&self.folder).to_path_buf();
        let canonical_folder = self.canonical.clone();
        let inside = self
            .directories
            .entry(parent.clone())
            .or_insert_with(|| std::fs::canonicalize(&parent).ok())
            .clone();
        match (inside, canonical_folder) {
            (Some(dir), Some(folder)) if dir.starts_with(&folder) => {}
            (Some(dir), Some(_)) => {
                return Err(format!(
                    "{name:?} lies in {}, outside the folder once links are followed",
                    dir.display()
                ));
            }
            (None, _) => return Err(format!("{name:?}: its directory is not there")),
            (_, None) => return Err("the folder itself cannot be resolved".into()),
        }
        self.stats += 1;
        let meta = std::fs::symlink_metadata(&path).map_err(|e| format!("{name:?}: {e}"))?;
        if meta.file_type().is_symlink() {
            return Err(format!("{name:?} is a link, not a file of the folder"));
        }
        if !meta.is_file() {
            return Err(format!("{name:?} is not a file"));
        }
        Ok(Resolved {
            path,
            len: meta.len(),
        })
    }
}
