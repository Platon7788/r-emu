//! The disk-image search: the file that stands in for a module a capture
//! did not hold, held to the module's recorded identity, and the typed
//! answer of that search (task ARCH-AUDIT-2a1 moved it down from
//! `minidump_modules`, layer 2, so the process snapshot in layer 1 can
//! name its vocabulary; every item keeps its public path there through a
//! `pub use`). The module docs of [`crate::minidump_modules`] say where the
//! search looks and why.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::Result;
use minidump::{CodeView, MinidumpModule, Module};
use remu64::Permission;

use crate::cancel::{self, Checkpoint};
use crate::diagnostics::{
    DISK_IMAGE_IDENTITY_MISMATCH, DISK_IMAGE_NOT_FOUND, Diagnostics, RECORDED_PATH_REFUSED, Refusal,
};
use crate::limits::{MAX_DISK_IMAGE_FILE_SIZE, MAX_SYMBOL_STORES};
use crate::minidump_loader::MinidumpLoader;
use crate::pe_debug::{DebugPayload, read_pe_debug_directory};
use crate::pe_image::{ImageSource, LoadOptions, PeImage};
use crate::process_trait::ModuleInfo;
// ===========================================================================
// Images from disk (item 19)
// ===========================================================================

/// Where [`MinidumpLoader::module_image_from_disk_with`] looks for a module's
/// file. Built with a constructor and the builder methods; its fields are
/// private (task R27 fix round 1: an options type in the facade is built, not
/// spelled out).
///
/// **By default it looks nowhere.** The path to look at comes from the dump,
/// which may come from an adversary, so reading this machine's disk is the
/// caller's decision: [`searching`](Self::searching), or the builder methods
/// one by one. (Until 2026-12-03 `new()` searched the recorded path and
/// `_NT_SYMBOL_PATH`, and could not be told not to.)
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DiskImageOptions {
    /// Local symbol-store directories, searched in order after the recorded
    /// path, by the image key (see the module docs).
    symbol_stores: Vec<PathBuf>,
    /// Also search the local directories `_NT_SYMBOL_PATH` names, after
    /// `symbol_stores`.
    use_nt_symbol_path: bool,
    /// Open the path the dump recorded, when its shape allows.
    use_recorded_path: bool,
    /// Open the path the dump recorded whatever its shape — see
    /// [`any_recorded_path`](Self::any_recorded_path).
    allow_any_recorded_path: bool,
    dependency_directories: Vec<PathBuf>,
    api_sets: Option<Arc<crate::apiset::ApiSetMap>>,
}

impl Default for DiskImageOptions {
    /// [`DiskImageOptions::new`].
    fn default() -> Self {
        DiskImageOptions::new()
    }
}

impl DiskImageOptions {
    /// No disk access at all: nothing is searched until a builder method asks.
    pub fn new() -> Self {
        DiskImageOptions {
            symbol_stores: Vec::new(),
            use_nt_symbol_path: false,
            use_recorded_path: false,
            allow_any_recorded_path: false,
            dependency_directories: Vec::new(),
            api_sets: None,
        }
    }

    /// The recorded path, then `_NT_SYMBOL_PATH`: the search
    /// [`DumpWithDiskImages`](crate::minidump_modules::DumpWithDiskImages)
    /// makes.
    pub fn searching() -> Self {
        DiskImageOptions::new()
            .recorded_path(true)
            .nt_symbol_path(true)
    }

    /// Whether the path the dump recorded is opened, when it is
    /// drive-absolute. Off in [`new`](Self::new).
    pub fn recorded_path(mut self, use_it: bool) -> Self {
        self.use_recorded_path = use_it;
        self
    }

    /// An explicit directory for named PE dependencies used by function probes.
    /// No system directory or environment search is added implicitly.
    pub fn library_directory(mut self, directory: impl Into<PathBuf>) -> Self {
        self.dependency_directories.push(directory.into());
        self
    }
    /// The caller's API-set namespace for named disk dependencies.
    pub fn api_set_map(mut self, map: crate::apiset::ApiSetMap) -> Self {
        self.api_sets = Some(Arc::new(map));
        self
    }
    pub(crate) fn probe_api_sets(&self) -> Option<&crate::apiset::ApiSetMap> {
        self.api_sets.as_deref()
    }
    pub(crate) fn dependency_bytes(
        &self,
        name: &str,
        checkpoint: &Checkpoint<'_>,
    ) -> std::result::Result<Option<(PathBuf, Vec<u8>)>, cancel::Cancelled> {
        if name.is_empty()
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
            || matches!(name, "." | "..")
        {
            return Ok(None);
        }
        let filename = if Path::new(name).extension().is_some() {
            name.to_string()
        } else {
            format!("{name}.dll")
        };
        for directory in self.dependency_directories.iter().take(MAX_SYMBOL_STORES) {
            let path = directory.join(&filename);
            if let Ok(Some(bytes)) = read_candidate_under(&path, checkpoint)? {
                return Ok(Some((path, bytes)));
            }
        }
        Ok(None)
    }

    /// Open the path the dump recorded **whatever its shape** (and whether or
    /// not [`recorded_path`](Self::recorded_path) is on). Off by
    /// default: the path comes from the dump, which may come from an
    /// adversary, and a UNC path (`\\host\share\x.dll`) makes the first
    /// `metadata` call open an SMB session — leaking the analyst's NTLM
    /// credentials and announcing the analysis — while a device path
    /// (`\\.\…`, `\\?\GLOBALROOT\…`) or a relative one names something
    /// other than a file the dump's machine had. By default only a
    /// drive-absolute path (`C:\…`, or `\\?\C:\…`) is opened; every other
    /// shape is refused by name (`PE0077`). The caller's own stores are
    /// the caller's configuration and are not subject to this.
    ///
    /// **The check is by the path's shape, not by where it leads** (review
    /// N6): a drive-absolute path on a mapped network drive letter, through
    /// a junction or symbolic link to a UNC target, or naming a legacy DOS
    /// device under a drive path (`C:\x\COM1.dll` on older Windows) is still
    /// opened. None of those reaches a host the dump's author chooses the
    /// way `\\attacker\share` does, but a caller who needs the guarantee
    /// that nothing off this machine is touched must resolve the path
    /// (`GetFinalPathNameByHandleW`, the drive type) before handing the
    /// module in, or copy the images it trusts into a local store.
    pub fn any_recorded_path(mut self, allow: bool) -> Self {
        self.allow_any_recorded_path = allow;
        self
    }

    /// Add a local store, searched in the order added, after the recorded
    /// path and before `_NT_SYMBOL_PATH`, by the image key (see the module
    /// docs).
    pub fn store(mut self, directory: impl Into<PathBuf>) -> Self {
        self.symbol_stores.push(directory.into());
        self
    }

    /// Whether the local directories `_NT_SYMBOL_PATH` names are searched,
    /// after the stores added with [`store`](Self::store). Off in
    /// [`new`](Self::new).
    pub fn nt_symbol_path(mut self, use_it: bool) -> Self {
        self.use_nt_symbol_path = use_it;
        self
    }

    /// Whether `_NT_SYMBOL_PATH` is searched (the field stays private: a
    /// `pub(crate)` field reads to `cargo semver-checks` as a public field
    /// hidden, task ARCH-AUDIT-2a1 step 0).
    #[cfg(any(test, feature = "oracle"))]
    pub(crate) fn uses_nt_symbol_path(&self) -> bool {
        self.use_nt_symbol_path
    }
}

/// How a file found for a module was held to the dump's record of it. Every
/// variant but the last means `TimeDateStamp` and `SizeOfImage` matched;
/// they differ in whether the `RSDS` record (the PDB's GUID and age) was
/// compared too.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum IdentityCheck {
    /// The `RSDS` GUID and age matched as well.
    RsdsMatched,
    /// The dump carries no `RSDS` (PDB 7.0) CodeView record for the
    /// module, so there was nothing to compare.
    NoRsdsInDump,
    /// The dump carries an `RSDS` record and the file none, so there was
    /// nothing to compare it with.
    NoRsdsInFile,
    /// The producer edited the module's `SizeOfImage` and did not say the
    /// original, so the size was not compared: `TimeDateStamp` matched, and
    /// the `RSDS` GUID and age, which both sides carry, matched (task
    /// ARCH-AUDIT-2a1; never answered by `memory_with_disk_images`, whose
    /// modules carry no edits).
    RsdsMatchedSizeOfImageEdited,
}

/// The shape of a recorded path that is not opened by default (`PE0077`) —
/// see [`DiskImageOptions::any_recorded_path`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum RecordedPathShape {
    /// `\\host\share\…`, `//host/share/…` or `\\?\UNC\…`: opening it opens a
    /// network share.
    Unc,
    /// `\\.\…`: a device.
    Device,
    /// `\\?\` followed by anything but a drive-absolute path
    /// (`\\?\GLOBALROOT\…`): a device path in the Win32 file namespace.
    Win32Device,
    /// `\??\…`: an NT object-manager path.
    NtObjectManager,
    /// A relative or drive-relative path (`x.dll`, `C:x.dll`, `\x.dll`),
    /// which names a file relative to this process, not the dump's machine.
    Relative,
}

impl RecordedPathShape {
    /// The phrase the `PE0077` note uses for this shape.
    pub fn why(self) -> &'static str {
        match self {
            RecordedPathShape::Unc => "a UNC path, which would open a network share",
            RecordedPathShape::Device => "a device path",
            RecordedPathShape::Win32Device => "a device path in the Win32 file namespace",
            RecordedPathShape::NtObjectManager => "an NT object-manager path",
            RecordedPathShape::Relative => {
                "a relative or drive-relative path, which names a file relative to this process, not the dump's machine"
            }
        }
    }
}

/// Why a module's disk-image search ended without an image: one typed
/// reason, the refusal that decided it (see [`DiskImageOutcome::Refused`]).
///
/// `Display` is the sentence the search's `Err` or diagnostic carried
/// before this type existed; [`MinidumpLoader::module_image_from_disk_with`]
/// returns the ones that end a search as its `Err`, so
/// `error.downcast_ref::<DiskImageRefusal>()` reads them back.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum DiskImageRefusal {
    /// The module handed in is not one the dump lists, so there is no
    /// identity to check a file against. Ends the search (`Err`).
    NotListed {
        /// The name handed in.
        name: String,
        /// The base handed in.
        base: u64,
    },
    /// The path the dump recorded was not opened, by its shape (`PE0077`).
    RecordedPathRefused {
        /// The recorded path.
        path: String,
        /// Its shape.
        shape: RecordedPathShape,
    },
    /// The file name the dump recorded cannot be a path component under a
    /// store (empty, `.`, `..`, or carrying a colon), so no store was
    /// searched.
    FileNameUnusable {
        /// The recorded file name.
        name: String,
    },
    /// A file at `path` is not the image the dump recorded (`PE0071`).
    IdentityMismatch {
        /// The file.
        path: PathBuf,
        /// What differs: `TimeDateStamp`, `SizeOfImage` or `RSDS`, with
        /// both values.
        why: String,
    },
    /// A file at `path` is not a PE image this loader maps — a corrupt or
    /// foreign file.
    NotAnImage {
        /// The file.
        path: PathBuf,
        /// The loader's refusal.
        error: String,
    },
    /// A file at `path` is larger than the ceiling
    /// ([`MAX_DISK_IMAGE_FILE_SIZE`]) by its metadata. Ends the search
    /// (`Err`).
    TooLarge {
        /// The file.
        path: PathBuf,
        /// Its length by its metadata.
        len: u64,
        /// The ceiling.
        limit: u64,
    },
    /// A file at `path` read past the ceiling though its metadata said it
    /// was within it: it changed while it was being read. Ends the search
    /// (`Err`).
    ChangedWhileRead {
        /// The file.
        path: PathBuf,
        /// The ceiling.
        limit: u64,
    },
    /// A file at `path` exists and could not be read. Ends the search
    /// (`Err`).
    Unreadable {
        /// The file.
        path: PathBuf,
        /// The I/O error.
        error: String,
    },
    /// Whether anything is at `path` could not be asked: the probe failed
    /// with an error that is not "no such file" — access denied, a sharing
    /// violation, a network failure (task R27 fix round 1). The search goes
    /// on past it.
    Unprobeable {
        /// The path probed.
        path: PathBuf,
        /// The I/O error.
        error: String,
    },
    /// The file at `path` is the image the dump recorded but cannot be
    /// mapped at the module's base. Ends the search (`Err`).
    NotMappableAtBase {
        /// The file.
        path: PathBuf,
        /// The recorded file name.
        name: String,
        /// The module's base.
        base: u64,
        /// The loader's refusal.
        error: String,
    },
    /// The file at `path` could be the module, but whether it is cannot be
    /// decided: the producer edited a field the identity rests on (`edit`,
    /// `SizeOfImage`) without saying its original, and the two sides do not
    /// both carry an `RSDS` record to decide by (task ARCH-AUDIT-2a1; never
    /// answered by `memory_with_disk_images`, whose modules carry no edits).
    #[non_exhaustive]
    IdentityUndecidable {
        /// The file.
        path: PathBuf,
        /// The producer's edit that left the identity undecided.
        edit: crate::origin::ProducerEditKind,
    },
}

impl std::fmt::Display for DiskImageRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DiskImageRefusal::NotListed { name, base } => write!(
                f,
                "{name} at {base:#x} is not a module this dump lists, so there is no identity to check a file against"
            ),
            DiskImageRefusal::RecordedPathRefused { path, shape } => write!(
                f,
                "the path the dump recorded, {path:?}, is {}; it is not opened unless DiskImageOptions::any_recorded_path asks",
                shape.why()
            ),
            DiskImageRefusal::FileNameUnusable { name } => write!(
                f,
                "the stores: the recorded file name {name:?} cannot be a path component"
            ),
            DiskImageRefusal::IdentityMismatch { path, why } => write!(f, "{path:?}: {why}"),
            DiskImageRefusal::NotAnImage { path, error } => {
                write!(f, "{path:?}: not a PE image this loader maps ({error})")
            }
            DiskImageRefusal::TooLarge { path, len, limit } => write!(
                f,
                "{path:?} is {len} bytes, above MAX_DISK_IMAGE_FILE_SIZE ({limit})"
            ),
            DiskImageRefusal::ChangedWhileRead { path, limit } => write!(
                f,
                "{path:?} reads past {limit} bytes, the ceiling (MAX_DISK_IMAGE_FILE_SIZE), though its metadata said it was within it: the file changed while it was being read, and is refused"
            ),
            DiskImageRefusal::Unreadable { path, error } => write!(f, "reading {path:?}: {error}"),
            DiskImageRefusal::Unprobeable { path, error } => {
                write!(f, "{path:?}: could not be probed ({error})")
            }
            DiskImageRefusal::NotMappableAtBase {
                path,
                name,
                base,
                error,
            } => write!(
                f,
                "{path:?} is the image the dump recorded for {name} but cannot be mapped at its base {base:#x}: {error}"
            ),
            DiskImageRefusal::IdentityUndecidable { path, edit } => write!(
                f,
                "{path:?}: whether it is the module's image is undecidable: the producer edited the module's {edit:?} without saying its original, and the dump and the file do not both carry an RSDS record to decide by"
            ),
        }
    }
}

impl std::error::Error for DiskImageRefusal {}

/// What one module's disk-image search answered — what
/// [`DumpWithDiskImages::disk_image_outcome`](crate::minidump_modules::DumpWithDiskImages::disk_image_outcome) keeps per module (task R27,
/// VectRE request R27), so a consumer learns why a module has no image
/// without a second search.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum DiskImageOutcome {
    /// The file at `path` is the module's image; the view serves from it.
    Found {
        /// The file, as the search named it: the recorded path, or a
        /// candidate under a symbol store.
        path: PathBuf,
        /// How it was held to the dump's record.
        identity_checked: IdentityCheck,
    },
    /// No file was at any place the search looked, and nothing was refused
    /// on the way (`PE0070`).
    NoFileMatches {
        /// Every path probed, in search order: the recorded path, then per
        /// store its flat and two-tier candidates. Bounded by the search:
        /// at most `1 + 2 × MAX_SYMBOL_STORES` paths.
        searched: Vec<PathBuf>,
        /// Store directories past [`MAX_SYMBOL_STORES`] (the caller's and
        /// `_NT_SYMBOL_PATH`'s), which were not searched.
        stores_not_searched: usize,
    },
    /// The search ended without an image because of this refusal: one that
    /// ended the search (an unreadable or oversized file, an image that
    /// cannot be mapped at the module's base), or else the **first**
    /// refusal in search order among the places it looked (the recorded
    /// path's shape, the file name, a path that could not be probed, a file
    /// that is not the module or not an image). Every place looked and why
    /// each was passed over is in the `PE0070` of
    /// [`MinidumpLoader::module_image_from_disk_with`].
    Refused(DiskImageRefusal),
    /// No read, stretch or query of the view has searched for this module
    /// yet ([`DumpWithDiskImages::disk_image_outcome_if_searched`](crate::minidump_modules::DumpWithDiskImages::disk_image_outcome_if_searched)).
    NotSearchedYet,
    /// The file at `path` passed the identity check, and the section table
    /// the producer captured for the module differs from the file's
    /// (`difference`, the first difference as `PE0262` names it): the file is
    /// not the image the process had, so it stands in for nothing (task
    /// ARCH-AUDIT-2a1). Answered by the process snapshot, and inside rdex by
    /// the layout check the census and the call stacks walk; never by
    /// `memory_with_disk_images`, which does not check layout.
    #[non_exhaustive]
    SetAsideByLayout {
        /// The file.
        path: PathBuf,
        /// How its identity was held to the module.
        identity_checked: IdentityCheck,
        /// The first difference between the captured section table and the
        /// file's.
        difference: String,
    },
    /// The module has nothing to hold a file to — the producer declared no
    /// identity, and the captured headers give none: they are not captured
    /// (or do not read as a PE's), or they are and their
    /// `FileHeader.TimeDateStamp` cannot be read — so no file was searched for, and none stands in (task
    /// ARCH-AUDIT-2a1 fix round 1, review A M7 and fix-1 m14; a `PE0278`
    /// names which). Answered by the process snapshot only.
    NoIdentity,
}

/// [`DiskImageOutcome::NotSearchedYet`], lent by the view.
pub(crate) static NOT_SEARCHED_YET: DiskImageOutcome = DiskImageOutcome::NotSearchedYet;

/// What the dump recorded about a module, which a file must match to stand
/// in for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ModuleIdentity {
    pub(crate) path: String,
    pub(crate) file_name: String,
    pub(crate) base: u64,
    pub(crate) size_of_image: u32,
    pub(crate) time_date_stamp: u32,
    /// `RSDS` GUID (file byte order) and age, when the dump carried a
    /// CodeView record.
    pub(crate) pdb: Option<([u8; 16], u32)>,
    /// The producer edited `SizeOfImage` without saying its original
    /// (task ARCH-AUDIT-2a1): the size is not compared, and the `RSDS`
    /// record of both sides decides, or nothing does.
    pub(crate) size_edited: Option<crate::origin::ProducerEditKind>,
}

/// Why a file is not, or cannot be shown to be, a module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum IdentityFailure {
    /// A field differs, with both values.
    Mismatch(String),
    /// The producer's edit leaves the identity undecided.
    Undecidable(crate::origin::ProducerEditKind),
}

impl ModuleIdentity {
    pub(crate) fn of(module: &MinidumpModule) -> Self {
        let path = module.code_file().to_string();
        let file_name = path
            .rsplit_once(['/', '\\'])
            .map_or(path.as_str(), |(_, name)| name)
            .to_string();
        let pdb = match &module.codeview_info {
            Some(CodeView::Pdb70(raw)) => {
                let guid = &raw.signature;
                let mut bytes = [0u8; 16];
                bytes[0..4].copy_from_slice(&guid.data1.to_le_bytes());
                bytes[4..6].copy_from_slice(&guid.data2.to_le_bytes());
                bytes[6..8].copy_from_slice(&guid.data3.to_le_bytes());
                bytes[8..16].copy_from_slice(&guid.data4);
                Some((bytes, raw.age))
            }
            _ => None,
        };
        ModuleIdentity {
            path,
            file_name,
            base: module.raw.base_of_image,
            size_of_image: module.raw.size_of_image,
            time_date_stamp: module.raw.time_date_stamp,
            pdb,
            size_edited: None,
        }
    }

    /// The symbol-store directory name of the image.
    pub(crate) fn store_key(&self) -> String {
        format!("{:08X}{:x}", self.time_date_stamp, self.size_of_image)
    }

    /// Where to look in the stores, in order: per store the
    /// flat layout `<store>/<name>/<key>/<name>` and the two-tier
    /// (`index2.txt`) one, which files under the name's first two
    /// characters, lowercased.
    pub(crate) fn candidates(&self, stores: &[PathBuf]) -> Vec<PathBuf> {
        let mut candidates = Vec::new();
        let key = self.store_key();
        let prefix: String = self
            .file_name
            .to_ascii_lowercase()
            .chars()
            .take(2)
            .collect();
        for store in stores {
            candidates.push(store.join(&self.file_name).join(&key).join(&self.file_name));
            if prefix.chars().count() == 2 {
                candidates.push(
                    store
                        .join(&prefix)
                        .join(&self.file_name)
                        .join(&key)
                        .join(&self.file_name),
                );
            }
        }
        candidates
    }

    /// Why `image` is not this module, or `None` when it is.
    #[cfg(test)]
    pub(crate) fn mismatch(&self, image: &PeImage) -> Option<String> {
        self.check(image).err()
    }

    /// How `image` was held to this module when it is the module, or why it
    /// is not (an undecidable identity reads as the reason it is not).
    #[cfg(test)]
    pub(crate) fn check(&self, image: &PeImage) -> std::result::Result<IdentityCheck, String> {
        self.check_full(image).map_err(|failure| match failure {
            IdentityFailure::Mismatch(why) => why,
            IdentityFailure::Undecidable(edit) => {
                format!("undecidable: the producer edited {edit:?}")
            }
        })
    }

    /// [`check`](Self::check), the two ways of failing told apart.
    pub(crate) fn check_full(
        &self,
        image: &PeImage,
    ) -> std::result::Result<IdentityCheck, IdentityFailure> {
        if image.time_date_stamp() != self.time_date_stamp {
            return Err(IdentityFailure::Mismatch(format!(
                "TimeDateStamp {:#010x}, the dump recorded {:#010x}",
                image.time_date_stamp(),
                self.time_date_stamp
            )));
        }
        if self.size_edited.is_none() && image.size_of_image() != u64::from(self.size_of_image) {
            return Err(IdentityFailure::Mismatch(format!(
                "SizeOfImage {:#x}, the dump recorded {:#x}",
                image.size_of_image(),
                self.size_of_image
            )));
        }
        let file_pdb = || {
            read_pe_debug_directory(image).ok().and_then(|entries| {
                entries.into_iter().find_map(|entry| match entry.payload {
                    DebugPayload::CodeView(info) => Some((info.guid, info.age)),
                    _ => None,
                })
            })
        };
        let Some((guid, age)) = self.pdb else {
            return match self.size_edited {
                Some(edit) => Err(IdentityFailure::Undecidable(edit)),
                None => Ok(IdentityCheck::NoRsdsInDump),
            };
        };
        match (file_pdb(), self.size_edited) {
            (None, Some(edit)) => Err(IdentityFailure::Undecidable(edit)),
            (None, None) => Ok(IdentityCheck::NoRsdsInFile),
            (Some((file_guid, file_age)), _) if file_guid != guid || file_age != age => {
                Err(IdentityFailure::Mismatch(format!(
                    "RSDS {file_guid:02x?} age {file_age}, the dump recorded {guid:02x?} age {age}"
                )))
            }
            (Some(_), Some(_)) => Ok(IdentityCheck::RsdsMatchedSizeOfImageEdited),
            (Some(_), None) => Ok(IdentityCheck::RsdsMatched),
        }
    }
}

/// Why the path a dump recorded is not opened by default, or `None` for a
/// drive-absolute path (`C:\…`, `C:/…`, `\\?\C:\…`) — see
/// [`DiskImageOptions::any_recorded_path`].
#[cfg(test)]
pub(crate) fn recorded_path_refusal(path: &str) -> Option<&'static str> {
    openable_recorded_path(path)
        .err()
        .map(RecordedPathShape::why)
}

/// What to open for a recorded path, or the shape that refuses it. The string
/// returned is the string that was checked, so the check and the open cannot
/// come to disagree.
pub(crate) fn openable_recorded_path(path: &str) -> std::result::Result<String, RecordedPathShape> {
    fn drive_absolute(path: &str) -> bool {
        let bytes = path.as_bytes();
        bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && matches!(bytes[2], b'\\' | b'/')
    }
    let normalised = path.replace('/', "\\");
    if let Some(rest) = normalised.strip_prefix(r"\\?\") {
        if rest
            .get(..4)
            .is_some_and(|head| head.eq_ignore_ascii_case(r"UNC\"))
        {
            return Err(RecordedPathShape::Unc);
        }
        // Behind a device prefix Windows resolves `..` past the drive
        // (`//?/C:/../UNC/host/share` is a network share), unless the prefix is
        // spelled with backslashes only. No real path here has such a component.
        let dots = |part: &str| !part.is_empty() && part.trim_end_matches(['.', ' ']).is_empty();
        if drive_absolute(rest) && !rest.split('\\').any(dots) {
            return Ok(normalised);
        }
        return Err(RecordedPathShape::Win32Device);
    }
    if normalised.starts_with(r"\\.\") {
        return Err(RecordedPathShape::Device);
    }
    if normalised.starts_with(r"\\") {
        return Err(RecordedPathShape::Unc);
    }
    if normalised.starts_with(r"\??\") {
        return Err(RecordedPathShape::NtObjectManager);
    }
    if drive_absolute(&normalised) {
        return Ok(normalised);
    }
    Err(RecordedPathShape::Relative)
}

/// Whether a file name recorded in the dump can be used as a path component
/// under a symbol store: not empty, not `.` or `..`, no drive or stream
/// colon. (Separators cannot occur: the name is the last component.)
pub(crate) fn usable_file_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains(':')
}

/// The local directories `_NT_SYMBOL_PATH` names: plain elements, the
/// caches of `srv*`/`symsrv*` elements, and `cache*` elements — every
/// `*`-separated part that is not a URL or a DLL name. Nothing is fetched.
pub(crate) fn nt_symbol_path_directories(value: &str) -> Vec<PathBuf> {
    let mut directories = Vec::new();
    for element in value.split(';').map(str::trim).filter(|e| !e.is_empty()) {
        let parts: Vec<&str> = element.split('*').collect();
        if parts.len() == 1 {
            directories.push(PathBuf::from(element));
            continue;
        }
        for part in &parts[1..] {
            let lower = part.to_ascii_lowercase();
            if part.is_empty() || lower.contains("://") || lower.ends_with(".dll") {
                continue;
            }
            directories.push(PathBuf::from(part));
        }
    }
    directories
}

/// Read a candidate file, bounded by [`MAX_DISK_IMAGE_FILE_SIZE`]. `None`
/// for a file that is not there. Every filesystem probe of the disk-image
/// search is a call of this function.
///
/// "Not there" is what the filesystem says, not any failure to ask it
/// (task R27 fix round 1, I3): `NotFound`, `NotADirectory` (a component of
/// the path is a file, so nothing can be under it) and `InvalidFilename`
/// (the path cannot name a file on this machine) are no file; every other
/// error of the probe — access denied, a sharing violation, a network
/// failure — is [`DiskImageRefusal::Unprobeable`], which the search records
/// and goes on past.
///
/// The file is read in chunks of [`DISK_READ_CHUNK`] bytes, `checkpoint`
/// asked before each (task K3h-f: a 348 MB image read whole held a cancel
/// 365 to 520 ms): `Err(Cancelled)` once it says so, and the bytes read are
/// freed on the reaper.
pub(crate) fn read_candidate_under(
    path: &Path,
    checkpoint: &Checkpoint<'_>,
) -> std::result::Result<std::result::Result<Option<Vec<u8>>, DiskImageRefusal>, cancel::Cancelled>
{
    read_candidate_capped(path, MAX_DISK_IMAGE_FILE_SIZE, checkpoint)
}

/// [`read_candidate_under`] under a ceiling of `max` bytes
/// ([`MAX_DISK_IMAGE_FILE_SIZE`] in production; a test's few bytes, so its
/// edge is tested without a gigabyte file).
pub(crate) fn read_candidate_capped(
    path: &Path,
    max: u64,
    checkpoint: &Checkpoint<'_>,
) -> std::result::Result<std::result::Result<Option<Vec<u8>>, DiskImageRefusal>, cancel::Cancelled>
{
    #[cfg(test)]
    test_hooks::PROBES.with(|probes| probes.set(probes.get() + 1));
    let metadata = match probe_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) => return Ok(no_file_or_unprobeable(path, error)),
    };
    if !metadata.is_file() {
        return Ok(Ok(None));
    }
    if metadata.len() > max {
        return Ok(Err(DiskImageRefusal::TooLarge {
            path: path.to_path_buf(),
            len: metadata.len(),
            limit: max,
        }));
    }
    Ok(read_at_most_under(path, max, metadata.len(), checkpoint)?.map(Some))
}

/// The bytes [`read_at_most_under`] reads between two asks of its
/// checkpoint: 1 MiB, a millisecond or less from a disk cache.
pub(crate) const DISK_READ_CHUNK: usize = 1 << 20;

/// `std::fs::metadata`, with a test's injected failure in front of it.
pub(crate) fn probe_metadata(path: &Path) -> std::io::Result<std::fs::Metadata> {
    #[cfg(test)]
    if let Some(kind) = test_hooks::injected_probe_error(path) {
        return Err(std::io::Error::new(kind, "injected by the test"));
    }
    std::fs::metadata(path)
}

/// A failed probe of `path`: no file there (`Ok(None)`), or
/// [`DiskImageRefusal::Unprobeable`] — see [`read_candidate_under`].
pub(crate) fn no_file_or_unprobeable(
    path: &Path,
    error: std::io::Error,
) -> std::result::Result<Option<Vec<u8>>, DiskImageRefusal> {
    use std::io::ErrorKind;
    match error.kind() {
        ErrorKind::NotFound | ErrorKind::NotADirectory | ErrorKind::InvalidFilename => Ok(None),
        _ => Err(DiskImageRefusal::Unprobeable {
            path: path.to_path_buf(),
            error: error.to_string(),
        }),
    }
}

/// Read `path` whole, refusing it by name once it proves longer than `max`
/// bytes. The metadata check above is a promise the file made a moment
/// ago; the read is what allocates, so the read holds the ceiling itself —
/// through `take(max + 1)`, the one byte past the cap being the proof — and
/// a file that grew between the two calls is refused, not read to its new
/// end (G8-3).
#[cfg(test)]
pub(crate) fn read_at_most(
    path: &Path,
    max: u64,
) -> std::result::Result<Vec<u8>, DiskImageRefusal> {
    cancel::uncancelled(read_at_most_under(path, max, 0, &Checkpoint::never()))
}

/// The read above (the whole file, refused once it proves longer than
/// `max`), in chunks of [`DISK_READ_CHUNK`] bytes, `checkpoint` asked
/// before each. `expected` is the length the filesystem stated a
/// moment ago, already held to `max` by the caller: the buffer is reserved
/// for it once (at most `max`), so the read never moves what it has read
/// (a 348 MB buffer regrown by doubling copies it again). The read itself
/// still holds the ceiling, past whatever `expected` said.
pub(crate) fn read_at_most_under(
    path: &Path,
    max: u64,
    expected: u64,
    checkpoint: &Checkpoint<'_>,
) -> std::result::Result<std::result::Result<Vec<u8>, DiskImageRefusal>, cancel::Cancelled> {
    match std::fs::File::open(path) {
        Ok(file) => read_capped(file, path, max, expected, checkpoint),
        Err(error) => Ok(Err(DiskImageRefusal::Unreadable {
            path: path.to_path_buf(),
            error: error.to_string(),
        })),
    }
}

/// [`read_at_most_under`]'s read, from any reader (a test's, which fails
/// on cue): an interrupted read is asked again, any other error refuses
/// the file as [`DiskImageRefusal::Unreadable`] naming `path`.
pub(crate) fn read_capped(
    reader: impl std::io::Read,
    path: &Path,
    max: u64,
    expected: u64,
    checkpoint: &Checkpoint<'_>,
) -> std::result::Result<std::result::Result<Vec<u8>, DiskImageRefusal>, cancel::Cancelled> {
    use std::io::Read;
    let unreadable = |error: std::io::Error| DiskImageRefusal::Unreadable {
        path: path.to_path_buf(),
        error: error.to_string(),
    };
    let mut limited = reader.take(max.saturating_add(1));
    let expected = usize::try_from(expected.min(max)).unwrap_or(0);
    let mut bytes = checkpoint.heavy(Vec::with_capacity(expected));
    let mut chunk = vec![0u8; DISK_READ_CHUNK];
    loop {
        checkpoint.check()?;
        let read = match limited.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Ok(Err(unreadable(error))),
        };
        bytes.extend_from_slice(&chunk[..read]);
        if bytes.len() as u64 > max {
            return Ok(Err(DiskImageRefusal::ChangedWhileRead {
                path: path.to_path_buf(),
                limit: max,
            }));
        }
    }
    Ok(Ok(bytes.into_inner()))
}

/// A disk-image search with its options resolved: the store directories,
/// `_NT_SYMBOL_PATH`'s read once, capped at [`MAX_SYMBOL_STORES`] (the ones
/// past the cap kept, so a miss can name them), and whether the recorded
/// path is opened whatever its shape. [`DumpWithDiskImages`](crate::minidump_modules::DumpWithDiskImages) resolves one
/// when it is made and searches every module with it (task R27 fix round 1,
/// M2: the environment is read once per view, not once per module).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SearchPlan {
    pub(crate) stores: Vec<PathBuf>,
    pub(crate) skipped: Vec<PathBuf>,
    pub(crate) use_recorded_path: bool,
    pub(crate) allow_any_recorded_path: bool,
    /// A 32-bit process's recorded `\Windows\System32\` path is looked for
    /// under `\Windows\SysWOW64\` first ([`wow64_redirected`]). Set by the
    /// process snapshot of a 32-bit process only (task ARCH-AUDIT-2a1 fix
    /// round 1, review B I3); the old view's search is pinned and does not.
    pub(crate) wow64_redirect: bool,
}

/// `path` with its `\Windows\System32\` directory replaced by
/// `\Windows\SysWOW64\`, matched without regard to case: where the WoW64
/// file-system redirector sent a 32-bit process that opened the recorded
/// path. A 32-bit writer records the path the process saw, and the same path
/// opened from a 64-bit process is the 64-bit file. `None` for any other path.
pub(crate) fn wow64_redirected(path: &str) -> Option<PathBuf> {
    const WINDOWS: &str = "\\windows\\";
    const SYSTEM32: &str = "system32\\";
    let lower = path.to_ascii_lowercase();
    let at = lower.find("\\windows\\system32\\")? + WINDOWS.len();
    Some(PathBuf::from(format!(
        "{}SysWOW64\\{}",
        &path[..at],
        &path[at + SYSTEM32.len()..]
    )))
}

#[cfg(test)]
#[test]
fn a_system32_path_is_redirected_to_syswow64_and_no_other_path_is() {
    assert_eq!(
        wow64_redirected(r"C:\WINDOWS\System32\mshtml.dll"),
        Some(PathBuf::from(r"C:\WINDOWS\SysWOW64\mshtml.dll"))
    );
    assert_eq!(
        wow64_redirected(r"D:\Windows\system32\drivers\x.sys"),
        Some(PathBuf::from(r"D:\Windows\SysWOW64\drivers\x.sys"))
    );
    assert_eq!(wow64_redirected(r"C:\Program Files\x\System32\a.dll"), None);
    assert_eq!(wow64_redirected(r"C:\Windows\SysWOW64\a.dll"), None);
}

impl SearchPlan {
    /// This plan, looking for a 32-bit process's `System32` paths under
    /// `SysWOW64` first when `on`.
    pub(crate) fn redirecting_wow64(mut self, on: bool) -> Self {
        self.wow64_redirect = on;
        self
    }

    /// `options` with `_NT_SYMBOL_PATH` read from this process's
    /// environment when they ask for it.
    pub(crate) fn of(options: &DiskImageOptions) -> Self {
        let value = options
            .use_nt_symbol_path
            .then(|| std::env::var("_NT_SYMBOL_PATH").ok())
            .flatten();
        SearchPlan::resolve(options, value.as_deref())
    }

    /// `options` with `nt_symbol_path` as `_NT_SYMBOL_PATH`'s value — used
    /// only when the options ask for it.
    pub(crate) fn resolve(options: &DiskImageOptions, nt_symbol_path: Option<&str>) -> Self {
        let mut stores = options.symbol_stores.clone();
        if options.use_nt_symbol_path
            && let Some(value) = nt_symbol_path
        {
            stores.extend(nt_symbol_path_directories(value));
        }
        let skipped = stores.split_off(stores.len().min(MAX_SYMBOL_STORES));
        SearchPlan {
            stores,
            skipped,
            use_recorded_path: options.use_recorded_path || options.allow_any_recorded_path,
            allow_any_recorded_path: options.allow_any_recorded_path,
            wow64_redirect: false,
        }
    }
}
impl MinidumpLoader<'_> {
    /// The module's image **as the file on disk has it**, mapped at the
    /// module's own base — VectRE item 19, for the `.pdata`, exports and
    /// code bytes a `MiniDumpNormal` dump does not carry.
    ///
    /// Looked for at the path the dump recorded, then in `_NT_SYMBOL_PATH`'s
    /// local stores by the image key (see the module docs); accepted only
    /// when its `TimeDateStamp`, `SizeOfImage` and (when both sides have
    /// one) `RSDS` GUID and age are the dump's; mapped with
    /// [`PeImage::load_at`] at `module.base_address`; tagged
    /// [`ImageSource::Disk`]. `Ok(None)` when no file matches — a dump from
    /// another machine whose `ntdll.dll` is a different build, say;
    /// [`module_image_from_disk_with`](Self::module_image_from_disk_with)
    /// says where it looked and why each file was passed over. `Err` for a
    /// module this dump does not list, or a matching file the loader
    /// refuses to map there.
    pub fn module_image_from_disk(&self, module: &ModuleInfo) -> Result<Option<PeImage>> {
        self.module_image_from_disk_with(module, &DiskImageOptions::searching())
            .map(|(image, _)| image)
    }

    /// [`module_image_from_disk`](Self::module_image_from_disk) with the
    /// search spelled out and its findings returned: a `PE0071` note per
    /// file passed over for its identity, a `PE0070` when nothing matched.
    /// An `Err` is a [`DiskImageRefusal`] (`error.downcast_ref`) — one of
    /// those that end a search. [`DumpWithDiskImages`](crate::minidump_modules::DumpWithDiskImages) makes this search
    /// with the default options and keeps its answer per module
    /// ([`DumpWithDiskImages::disk_image_outcome`](crate::minidump_modules::DumpWithDiskImages::disk_image_outcome)).
    pub fn module_image_from_disk_with(
        &self,
        module: &ModuleInfo,
        options: &DiskImageOptions,
    ) -> Result<(Option<PeImage>, Diagnostics)> {
        let search = self.search_disk_image(module, &SearchPlan::of(options));
        match search.image {
            Ok(image) => Ok((image, search.diagnostics)),
            Err(refusal) => Err(anyhow::Error::new(refusal)),
        }
    }

    /// The one disk-image search, with every answer kept: the image, the
    /// typed outcome, the diagnostics.
    pub(crate) fn search_disk_image(&self, module: &ModuleInfo, plan: &SearchPlan) -> DiskSearch {
        cancel::uncancelled(self.search_disk_image_under(module, plan, &Checkpoint::never()))
    }

    /// [`search_disk_image`](Self::search_disk_image) asking `checkpoint`
    /// per chunk of each file read and around each load (task K3h-f: the
    /// dump door's search read and mapped a 348 MB image twice without
    /// asking, its first ask 365 to 520 ms in). `Err(Cancelled)` once it
    /// says so: no answer is kept, and what was read or mapped is freed on
    /// the reaper.
    pub(crate) fn search_disk_image_under(
        &self,
        module: &ModuleInfo,
        plan: &SearchPlan,
        checkpoint: &Checkpoint<'_>,
    ) -> std::result::Result<DiskSearch, cancel::Cancelled> {
        let Some(record) = self
            .get_modules()
            .iter()
            .find(|candidate| candidate.base_address() == module.base_address)
        else {
            let refusal = DiskImageRefusal::NotListed {
                name: module.name.clone(),
                base: module.base_address,
            };
            return Ok(DiskSearch {
                outcome: DiskImageOutcome::Refused(refusal.clone()),
                image: Err(refusal),
                diagnostics: Diagnostics::new(),
            });
        };
        search_for_identity(&ModuleIdentity::of(record), plan, checkpoint)
    }
}

/// The one disk-image search for a module whose identity is `identity`
/// (the dump's record of it, or a producer's declaration, task
/// ARCH-AUDIT-2a1): [`MinidumpLoader::search_disk_image_under`]'s search,
/// for any producer.
pub(crate) fn search_for_identity(
    identity: &ModuleIdentity,
    plan: &SearchPlan,
    checkpoint: &Checkpoint<'_>,
) -> std::result::Result<DiskSearch, cancel::Cancelled> {
    {
        let mut diagnostics = Diagnostics::new();
        let ended = |refusal: DiskImageRefusal, diagnostics: Diagnostics| DiskSearch {
            outcome: DiskImageOutcome::Refused(refusal.clone()),
            image: Err(refusal),
            diagnostics,
        };
        let identity = identity.clone();
        let mut looked = Vec::new();
        let mut searched = Vec::new();
        let mut first_refusal: Option<DiskImageRefusal> = None;

        let (stores, skipped) = (&plan.stores, &plan.skipped);
        let mut candidates = Vec::new();
        let recorded = match openable_recorded_path(&identity.path) {
            Err(_) if plan.allow_any_recorded_path => Ok(identity.path.clone()),
            checked => checked,
        };
        match recorded {
            _ if !plan.use_recorded_path => {}
            Err(shape) => {
                let refusal = DiskImageRefusal::RecordedPathRefused {
                    path: identity.path.clone(),
                    shape,
                };
                diagnostics.push(Refusal::note(
                    identity.file_name.clone(),
                    refusal.to_string(),
                    RECORDED_PATH_REFUSED,
                ));
                looked.push(format!("{:?}: refused, {}", identity.path, shape.why()));
                first_refusal.get_or_insert(refusal);
            }
            Ok(path) => {
                if plan.wow64_redirect
                    && let Some(redirected) = wow64_redirected(&path)
                {
                    candidates.push(redirected);
                }
                candidates.push(PathBuf::from(path));
            }
        }
        if usable_file_name(&identity.file_name) {
            candidates.extend(identity.candidates(stores));
        } else if !stores.is_empty() {
            let refusal = DiskImageRefusal::FileNameUnusable {
                name: identity.file_name.clone(),
            };
            looked.push(refusal.to_string());
            first_refusal.get_or_insert(refusal);
        }
        for path in candidates {
            let file = match read_candidate_under(&path, checkpoint)? {
                Ok(Some(file)) => file,
                Ok(None) => {
                    looked.push(format!("{path:?}: no file"));
                    searched.push(path);
                    continue;
                }
                Err(refusal @ DiskImageRefusal::Unprobeable { .. }) => {
                    looked.push(refusal.to_string());
                    first_refusal.get_or_insert(refusal);
                    continue;
                }
                Err(refusal) => return Ok(ended(refusal, diagnostics)),
            };
            // Identity first, at the preferred base: a file that is not the
            // module must not be relocated, and one that cannot be mapped at
            // all is not the module either.
            let loaded = PeImage::load_under(&file, LoadOptions::strict(), checkpoint);
            if checkpoint.was_cancelled() {
                checkpoint.bury(file);
                if let Ok(loaded) = loaded {
                    checkpoint.bury(loaded);
                }
                return Err(cancel::Cancelled);
            }
            let probe = match loaded {
                Ok((image, _)) => image,
                Err(error) => {
                    let refusal = DiskImageRefusal::NotAnImage {
                        path,
                        error: anyhow::Error::from(error).to_string(),
                    };
                    looked.push(refusal.to_string());
                    first_refusal.get_or_insert(refusal);
                    checkpoint.release(file);
                    continue;
                }
            };
            let identity_checked = match identity.check_full(&probe) {
                Ok(checked) => checked,
                Err(IdentityFailure::Undecidable(edit)) => {
                    let refusal = DiskImageRefusal::IdentityUndecidable { path, edit };
                    looked.push(refusal.to_string());
                    first_refusal.get_or_insert(refusal);
                    checkpoint.release(probe);
                    checkpoint.release(file);
                    continue;
                }
                Err(IdentityFailure::Mismatch(why)) => {
                    diagnostics.push(Refusal::note(
                        identity.file_name.clone(),
                        format!(
                            "{path:?} is not the image the dump recorded at {:#x}: {why}",
                            identity.base
                        ),
                        DISK_IMAGE_IDENTITY_MISMATCH,
                    ));
                    let refusal = DiskImageRefusal::IdentityMismatch { path, why };
                    looked.push(refusal.to_string());
                    first_refusal.get_or_insert(refusal);
                    checkpoint.release(probe);
                    checkpoint.release(file);
                    continue;
                }
            };
            // The probe's mapping is a third of a gigabyte for `msedge.dll`:
            // freed off the caller's thread when the call can be cancelled.
            checkpoint.release(probe);
            checkpoint.check()?;
            let mapped =
                PeImage::load_under(&file, LoadOptions::strict().base(identity.base), checkpoint);
            checkpoint.release(file);
            if checkpoint.was_cancelled() {
                if let Ok(mapped) = mapped {
                    checkpoint.bury(mapped);
                }
                return Err(cancel::Cancelled);
            }
            return Ok(match mapped {
                Ok((image, _)) => DiskSearch {
                    image: Ok(Some(image.with_source(ImageSource::Disk))),
                    outcome: DiskImageOutcome::Found {
                        path,
                        identity_checked,
                    },
                    diagnostics,
                },
                Err(error) => ended(
                    DiskImageRefusal::NotMappableAtBase {
                        path,
                        name: identity.file_name.clone(),
                        base: identity.base,
                        error: format!("{:#}", anyhow::Error::from(error)),
                    },
                    diagnostics,
                ),
            });
        }
        let skipped_note = if skipped.is_empty() {
            String::new()
        } else {
            format!(
                "; {} store directories past MAX_SYMBOL_STORES ({MAX_SYMBOL_STORES}) were not searched: {skipped:?}",
                skipped.len()
            )
        };
        diagnostics.push(Refusal::degraded(
            identity.file_name.clone(),
            format!(
                "no file on this machine is the image the dump recorded for {} at {:#x} (TimeDateStamp {:#010x}, SizeOfImage {:#x}): {}{skipped_note}",
                identity.path,
                identity.base,
                identity.time_date_stamp,
                identity.size_of_image,
                looked.join("; ")
            ),
            DISK_IMAGE_NOT_FOUND,
        ));
        let outcome = match first_refusal {
            Some(refusal) => DiskImageOutcome::Refused(refusal),
            None => DiskImageOutcome::NoFileMatches {
                searched,
                stores_not_searched: skipped.len(),
            },
        };
        Ok(DiskSearch {
            image: Ok(None),
            outcome,
            diagnostics,
        })
    }
}

/// What a slot keeps of its search: the image the view serves from, if
/// any, and the typed outcome.
pub(crate) struct SlotSearch {
    pub(crate) image: Option<Arc<DiskImage>>,
    pub(crate) outcome: DiskImageOutcome,
}

impl SlotSearch {
    pub(crate) fn of(search: DiskSearch) -> Self {
        SlotSearch {
            image: search
                .image
                .ok()
                .flatten()
                .map(|image| Arc::new(DiskImage::new(image))),
            outcome: search.outcome,
        }
    }
}

/// One disk-image search's answers:
/// [`MinidumpLoader::module_image_from_disk_with`]'s result (a refusal that
/// ended the search is its `Err`), the typed outcome, and the diagnostics.
pub(crate) struct DiskSearch {
    pub(crate) image: std::result::Result<Option<PeImage>, DiskImageRefusal>,
    pub(crate) outcome: DiskImageOutcome,
    pub(crate) diagnostics: Diagnostics,
}

/// A module's disk image and the ranges of it [`DumpWithDiskImages`](crate::minidump_modules::DumpWithDiskImages) may
/// answer from: `(start, end, permissions)` VAs, sorted, not overlapping.
pub(crate) struct DiskImage {
    pub(crate) image: PeImage,
    pub(crate) served: Vec<(u64, u64, Permission)>,
}

/// `IMAGE_SCN_MEM_WRITE`.
const SECTION_WRITABLE: u32 = 0x8000_0000;
/// `IMAGE_DIRECTORY_ENTRY_IAT`.
const IAT_DIRECTORY: usize = 12;

impl DiskImage {
    /// What the file can honestly stand in for: the headers, and every
    /// section the process cannot have written — no `IMAGE_SCN_MEM_WRITE`
    /// — each with its own permissions, minus the import address table,
    /// which the loader writes whatever section holds it. A writable
    /// section (`.data`, `.bss`, a writable `.tls`) is process state, and
    /// the file's initial bytes for it would be a wrong answer that looks
    /// right; it is left unmapped, as in the dump.
    ///
    /// What still reads its on-disk value: a slot the loader writes inside a
    /// read-only section other than the IAT — the load config's CFG
    /// check-function pointers are the known case. Those are a handful of
    /// words; a consumer that needs them reads a full dump.
    pub(crate) fn new(image: PeImage) -> Self {
        let base = image.base();
        let at = |rva: u32| base.checked_add(u64::from(rva));
        let mut served = Vec::new();
        if let Some(end) = at(image.size_of_headers()) {
            served.push((base, end, Permission::READ));
        }
        for section in image.sections() {
            if section.characteristics & SECTION_WRITABLE != 0 {
                continue;
            }
            let (Some(start), Some(end)) = (
                at(section.rva),
                section.rva.checked_add(section.mapped_size).and_then(at),
            ) else {
                continue;
            };
            served.push((
                start,
                end,
                crate::pe_image::characteristics_to_permission(section.characteristics),
            ));
        }
        if let Some((rva, size)) = image.data_directory(IAT_DIRECTORY)
            && size != 0
            && let (Some(iat_start), Some(iat_end)) = (at(rva), rva.checked_add(size).and_then(at))
        {
            served = served
                .into_iter()
                .flat_map(|(start, end, permissions)| {
                    let mut pieces = Vec::new();
                    if start < iat_start.min(end) {
                        pieces.push((start, iat_start.min(end), permissions));
                    }
                    if iat_end.max(start) < end {
                        pieces.push((iat_end.max(start), end, permissions));
                    }
                    pieces
                })
                .collect();
        }
        served.sort_unstable_by_key(|&(start, _, _)| start);
        DiskImage { image, served }
    }

    /// The served range holding `addr`.
    pub(crate) fn range_of(&self, addr: u64) -> Option<(u64, u64, Permission)> {
        let index = self
            .served
            .partition_point(|&(start, _, _)| start <= addr)
            .checked_sub(1)?;
        let range = self.served[index];
        (addr < range.1).then_some(range)
    }
}

/// The search's test seams (task R27's `outcome_tests` drives them): the
/// probes made on this thread, and probes made to fail.
#[cfg(test)]
pub(crate) mod test_hooks {
    use std::path::{Path, PathBuf};

    thread_local! {
        /// The filesystem probes `read_candidate_under` made on this thread.
        pub(crate) static PROBES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    }

    thread_local! {
        /// Probes the test makes fail: `probe_metadata` answers the error kind
        /// for the path instead of asking the filesystem.
        pub(crate) static INJECTED: std::cell::RefCell<Vec<(PathBuf, std::io::ErrorKind)>> =
            const { std::cell::RefCell::new(Vec::new()) };
    }

    /// The error `probe_metadata` is to answer for `path` on this thread.
    pub(crate) fn injected_probe_error(path: &Path) -> Option<std::io::ErrorKind> {
        INJECTED.with(|injected| {
            injected
                .borrow()
                .iter()
                .find(|(at, _)| at == path)
                .map(|&(_, kind)| kind)
        })
    }
}
