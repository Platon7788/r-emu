//! What a dump says about its modules beyond the module list — wave 6 task
//! 8, VectRE items 19, 20 and 21:
//!
//! - **Images from disk** ([`MinidumpLoader::module_image_from_disk`]): a
//!   `MiniDumpNormal` dump captures no module pages (measured on this host: of
//!   `ntdll.dll` the normal dump `tests/call_stack_host_oracle.rs` writes
//!   holds only a 256-byte instruction window around each thread parked in
//!   it), so its `.pdata`, exports and
//!   code bytes exist only in the file. The file is found at the recorded
//!   path, then in a caller's symbol stores and `_NT_SYMBOL_PATH`'s local
//!   ones, **accepted only when its identity is the dump's** —
//!   `TimeDateStamp` and `SizeOfImage`, and the `RSDS` GUID and age when both
//!   sides carry one — and mapped at the module's own base with its
//!   relocations applied. The recorded path is opened only when it is a
//!   drive-absolute path (a dump is input; a UNC path would open a network
//!   share). [`DumpWithDiskImages`] is the memory view that falls back to
//!   those images for the headers and the sections the process cannot have
//!   written — never for `.data`, `.bss` or the IAT, whose file bytes are not
//!   the process's.
//! - **Call stacks** ([`MinidumpLoader::call_stack_of`] and its siblings):
//!   [`crate::call_stack`] over that view, bounded by the thread's own stack
//!   descriptor.
//! - **Hidden modules** ([`MinidumpLoader::hidden_modules`]): five kinds of
//!   evidence that an image is in the process without being in the list a
//!   tool reads — see [`HiddenEvidence`].
//!
//! # Symbol stores: the key is the image's, not the PDB's
//!
//! The consumer's request said "by RSDS GUID in a symbol store". That is the
//! key of the **PDB**; a symbol store files an **image** under
//! `<name>/<TimeDateStamp:08X><SizeOfImage:x>/<name>` (`symstore.exe`'s
//! rule, and the path `symchk` and every debugger ask a server for). So the
//! store is searched by the image key, and the `RSDS` record is what the
//! candidate is *checked* against. Only local directories are searched —
//! the `srv*<cache>*https://…` element contributes its cache, nothing is
//! fetched (the plan's out-of-scope line). A store entry kept compressed
//! (`ntdll.dl_`) or as a `file.ptr` redirect is not read: such a store shows
//! as `PE0070` "no file" for that key, which is true of what was looked at.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use anyhow::{Result, bail};
use minidump::{CodeView, MinidumpMemoryInfoList, MinidumpModule, MinidumpThreadList, Module};
use remu64::memory::{MemoryRegionMut, MemoryRegionRef, MemoryTrait, Stretch};
use remu64::{AccessKind, EmulatorError, Permission};

use crate::call_stack::{CallStackOptions, Frame, UnwindTables, call_stack_with};
use crate::cancel::{self, Checkpoint, ReadOptions};
use crate::diagnostics::{
    DISK_IMAGE_IDENTITY_MISMATCH, DISK_IMAGE_NOT_FOUND, Diagnostics, HIDDEN_MODULE,
    LDR_LIST_UNREADABLE, MEMORY_INFO_ABSENT, MEMORY_INFO_ROW_INCONSISTENT,
    MEMORY_INFO_TOO_MANY_ROWS, RECORDED_PATH_REFUSED, Refusal,
};
use crate::limits::{
    MAX_CALL_STACK_FRAMES, MAX_DISK_IMAGE_FILE_SIZE, MAX_HIDDEN_MODULE_CANDIDATES,
    MAX_HIDDEN_MODULES, MAX_MEMORY_INFO_ROWS, MAX_SYMBOL_STORES,
};
use crate::minidump_loader::{ExceptionRecord, MinidumpLoader};
use crate::minidump_memory::MinidumpMemory;
use crate::pe_debug::{DebugPayload, read_pe_debug_directory};
use crate::pe_image::{ImageSource, LoadOptions, PeImage};
use crate::peb::{
    LDR_FLAG_PROCESS_ATTACH_CALLED, LdrEntry, LdrList, ldr_pointer, peb_image_base_address,
    walk_ldr_list,
};
use crate::process_trait::{ModuleHit, ModuleInfo};

// ===========================================================================
// Images from disk (item 19)
// ===========================================================================

/// Where [`MinidumpLoader::module_image_from_disk_with`] looks beyond the
/// path the dump recorded. Built with [`new`](Self::new) (or `default()`)
/// and the builder methods; its fields are private (task R27 fix round 1:
/// an options type in the facade is built, not spelled out).
///
/// `DiskImageOptions::default()` is [`DiskImageOptions::new()`]: the
/// search [`DumpWithDiskImages`] makes, `_NT_SYMBOL_PATH` included. (Until
/// task R27 a derived `Default` left `_NT_SYMBOL_PATH` out, so the default
/// options searched less than the view did.)
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DiskImageOptions {
    /// Local symbol-store directories, searched in order after the recorded
    /// path, by the image key (see the module docs).
    symbol_stores: Vec<PathBuf>,
    /// Also search the local directories `_NT_SYMBOL_PATH` names, after
    /// `symbol_stores`.
    use_nt_symbol_path: bool,
    /// Open the path the dump recorded whatever its shape — see
    /// [`any_recorded_path`](Self::any_recorded_path).
    allow_any_recorded_path: bool,
}

impl Default for DiskImageOptions {
    /// [`DiskImageOptions::new`].
    fn default() -> Self {
        DiskImageOptions::new()
    }
}

impl DiskImageOptions {
    /// The recorded path, then `_NT_SYMBOL_PATH`.
    pub fn new() -> Self {
        DiskImageOptions {
            symbol_stores: Vec::new(),
            use_nt_symbol_path: true,
            allow_any_recorded_path: false,
        }
    }

    /// Open the path the dump recorded **whatever its shape**. Off by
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
    /// after the stores added with [`store`](Self::store). On in
    /// [`new`](Self::new).
    pub fn nt_symbol_path(mut self, use_it: bool) -> Self {
        self.use_nt_symbol_path = use_it;
        self
    }
}

/// How a file found for a module was held to the dump's record of it. Every
/// variant means `TimeDateStamp` and `SizeOfImage` matched; they differ in
/// whether the `RSDS` record (the PDB's GUID and age) was compared too.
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
        }
    }
}

impl std::error::Error for DiskImageRefusal {}

/// What one module's disk-image search answered — what
/// [`DumpWithDiskImages::disk_image_outcome`] keeps per module (task R27,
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
    /// yet ([`DumpWithDiskImages::disk_image_outcome_if_searched`]).
    NotSearchedYet,
}

/// [`DiskImageOutcome::NotSearchedYet`], lent by the view.
static NOT_SEARCHED_YET: DiskImageOutcome = DiskImageOutcome::NotSearchedYet;

/// What the dump recorded about a module, which a file must match to stand
/// in for it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ModuleIdentity {
    path: String,
    file_name: String,
    base: u64,
    size_of_image: u32,
    time_date_stamp: u32,
    /// `RSDS` GUID (file byte order) and age, when the dump carried a
    /// CodeView record.
    pdb: Option<([u8; 16], u32)>,
}

impl ModuleIdentity {
    fn of(module: &MinidumpModule) -> Self {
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
        }
    }

    /// The symbol-store directory name of the image.
    fn store_key(&self) -> String {
        format!("{:08X}{:x}", self.time_date_stamp, self.size_of_image)
    }

    /// Where to look in the stores, in order: per store the
    /// flat layout `<store>/<name>/<key>/<name>` and the two-tier
    /// (`index2.txt`) one, which files under the name's first two
    /// characters, lowercased.
    fn candidates(&self, stores: &[PathBuf]) -> Vec<PathBuf> {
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
    fn mismatch(&self, image: &PeImage) -> Option<String> {
        self.check(image).err()
    }

    /// How `image` was held to this module when it is the module, or why it
    /// is not.
    fn check(&self, image: &PeImage) -> std::result::Result<IdentityCheck, String> {
        if image.time_date_stamp() != self.time_date_stamp {
            return Err(format!(
                "TimeDateStamp {:#010x}, the dump recorded {:#010x}",
                image.time_date_stamp(),
                self.time_date_stamp
            ));
        }
        if image.size_of_image() != u64::from(self.size_of_image) {
            return Err(format!(
                "SizeOfImage {:#x}, the dump recorded {:#x}",
                image.size_of_image(),
                self.size_of_image
            ));
        }
        let Some((guid, age)) = self.pdb else {
            return Ok(IdentityCheck::NoRsdsInDump);
        };
        let file_pdb = read_pe_debug_directory(image).ok().and_then(|entries| {
            entries.into_iter().find_map(|entry| match entry.payload {
                DebugPayload::CodeView(info) => Some((info.guid, info.age)),
                _ => None,
            })
        });
        match file_pdb {
            None => Ok(IdentityCheck::NoRsdsInFile),
            Some((file_guid, file_age)) if file_guid != guid || file_age != age => Err(format!(
                "RSDS {file_guid:02x?} age {file_age}, the dump recorded {guid:02x?} age {age}"
            )),
            Some(_) => Ok(IdentityCheck::RsdsMatched),
        }
    }
}

/// Why the path a dump recorded is not opened by default, or `None` for a
/// drive-absolute path (`C:\…`, `C:/…`, `\\?\C:\…`) — see
/// [`DiskImageOptions::any_recorded_path`].
#[cfg(test)]
fn recorded_path_refusal(path: &str) -> Option<&'static str> {
    recorded_path_shape(path).map(RecordedPathShape::why)
}

/// The shape of a recorded path that is not opened by default, or `None`
/// for a drive-absolute one — [`recorded_path_refusal`]'s rule, typed.
fn recorded_path_shape(path: &str) -> Option<RecordedPathShape> {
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
            return Some(RecordedPathShape::Unc);
        }
        if drive_absolute(rest) {
            return None;
        }
        return Some(RecordedPathShape::Win32Device);
    }
    if normalised.starts_with(r"\\.\") {
        return Some(RecordedPathShape::Device);
    }
    if normalised.starts_with(r"\\") {
        return Some(RecordedPathShape::Unc);
    }
    if normalised.starts_with(r"\??\") {
        return Some(RecordedPathShape::NtObjectManager);
    }
    if drive_absolute(&normalised) {
        return None;
    }
    Some(RecordedPathShape::Relative)
}

/// Whether a file name recorded in the dump can be used as a path component
/// under a symbol store: not empty, not `.` or `..`, no drive or stream
/// colon. (Separators cannot occur: the name is the last component.)
fn usable_file_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains(':')
}

/// The local directories `_NT_SYMBOL_PATH` names: plain elements, the
/// caches of `srv*`/`symsrv*` elements, and `cache*` elements — every
/// `*`-separated part that is not a URL or a DLL name. Nothing is fetched.
fn nt_symbol_path_directories(value: &str) -> Vec<PathBuf> {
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
fn read_candidate_under(
    path: &Path,
    checkpoint: &Checkpoint<'_>,
) -> std::result::Result<std::result::Result<Option<Vec<u8>>, DiskImageRefusal>, cancel::Cancelled>
{
    read_candidate_capped(path, MAX_DISK_IMAGE_FILE_SIZE, checkpoint)
}

/// [`read_candidate_under`] under a ceiling of `max` bytes
/// ([`MAX_DISK_IMAGE_FILE_SIZE`] in production; a test's few bytes, so its
/// edge is tested without a gigabyte file).
fn read_candidate_capped(
    path: &Path,
    max: u64,
    checkpoint: &Checkpoint<'_>,
) -> std::result::Result<std::result::Result<Option<Vec<u8>>, DiskImageRefusal>, cancel::Cancelled>
{
    #[cfg(test)]
    outcome_tests::PROBES.with(|probes| probes.set(probes.get() + 1));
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
const DISK_READ_CHUNK: usize = 1 << 20;

/// `std::fs::metadata`, with a test's injected failure in front of it.
fn probe_metadata(path: &Path) -> std::io::Result<std::fs::Metadata> {
    #[cfg(test)]
    if let Some(kind) = outcome_tests::injected_probe_error(path) {
        return Err(std::io::Error::new(kind, "injected by the test"));
    }
    std::fs::metadata(path)
}

/// A failed probe of `path`: no file there (`Ok(None)`), or
/// [`DiskImageRefusal::Unprobeable`] — see [`read_candidate_under`].
fn no_file_or_unprobeable(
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
fn read_at_most(path: &Path, max: u64) -> std::result::Result<Vec<u8>, DiskImageRefusal> {
    cancel::uncancelled(read_at_most_under(path, max, 0, &Checkpoint::never()))
}

/// The read above (the whole file, refused once it proves longer than
/// `max`), in chunks of [`DISK_READ_CHUNK`] bytes, `checkpoint` asked
/// before each. `expected` is the length the filesystem stated a
/// moment ago, already held to `max` by the caller: the buffer is reserved
/// for it once (at most `max`), so the read never moves what it has read
/// (a 348 MB buffer regrown by doubling copies it again). The read itself
/// still holds the ceiling, past whatever `expected` said.
fn read_at_most_under(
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
fn read_capped(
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
/// path is opened whatever its shape. [`DumpWithDiskImages`] resolves one
/// when it is made and searches every module with it (task R27 fix round 1,
/// M2: the environment is read once per view, not once per module).
#[derive(Debug, Clone, PartialEq, Eq)]
struct SearchPlan {
    stores: Vec<PathBuf>,
    skipped: Vec<PathBuf>,
    allow_any_recorded_path: bool,
}

impl SearchPlan {
    /// `options` with `_NT_SYMBOL_PATH` read from this process's
    /// environment when they ask for it.
    fn of(options: &DiskImageOptions) -> Self {
        let value = options
            .use_nt_symbol_path
            .then(|| std::env::var("_NT_SYMBOL_PATH").ok())
            .flatten();
        SearchPlan::resolve(options, value.as_deref())
    }

    /// `options` with `nt_symbol_path` as `_NT_SYMBOL_PATH`'s value — used
    /// only when the options ask for it.
    fn resolve(options: &DiskImageOptions, nt_symbol_path: Option<&str>) -> Self {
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
            allow_any_recorded_path: options.allow_any_recorded_path,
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
        self.module_image_from_disk_with(module, &DiskImageOptions::new())
            .map(|(image, _)| image)
    }

    /// [`module_image_from_disk`](Self::module_image_from_disk) with the
    /// search spelled out and its findings returned: a `PE0071` note per
    /// file passed over for its identity, a `PE0070` when nothing matched.
    /// An `Err` is a [`DiskImageRefusal`] (`error.downcast_ref`) — one of
    /// those that end a search. [`DumpWithDiskImages`] makes this search
    /// with the default options and keeps its answer per module
    /// ([`DumpWithDiskImages::disk_image_outcome`]).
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
    fn search_disk_image(&self, module: &ModuleInfo, plan: &SearchPlan) -> DiskSearch {
        cancel::uncancelled(self.search_disk_image_under(module, plan, &Checkpoint::never()))
    }

    /// [`search_disk_image`](Self::search_disk_image) asking `checkpoint`
    /// per chunk of each file read and around each load (task K3h-f: the
    /// dump door's search read and mapped a 348 MB image twice without
    /// asking, its first ask 365 to 520 ms in). `Err(Cancelled)` once it
    /// says so: no answer is kept, and what was read or mapped is freed on
    /// the reaper.
    fn search_disk_image_under(
        &self,
        module: &ModuleInfo,
        plan: &SearchPlan,
        checkpoint: &Checkpoint<'_>,
    ) -> std::result::Result<DiskSearch, cancel::Cancelled> {
        let mut diagnostics = Diagnostics::new();
        let ended = |refusal: DiskImageRefusal, diagnostics: Diagnostics| DiskSearch {
            outcome: DiskImageOutcome::Refused(refusal.clone()),
            image: Err(refusal),
            diagnostics,
        };
        let Some(record) = self
            .get_modules()
            .iter()
            .find(|candidate| candidate.base_address() == module.base_address)
        else {
            return Ok(ended(
                DiskImageRefusal::NotListed {
                    name: module.name.clone(),
                    base: module.base_address,
                },
                diagnostics,
            ));
        };
        let identity = ModuleIdentity::of(record);
        let mut looked = Vec::new();
        let mut searched = Vec::new();
        let mut first_refusal: Option<DiskImageRefusal> = None;

        let (stores, skipped) = (&plan.stores, &plan.skipped);
        let mut candidates = Vec::new();
        match recorded_path_shape(&identity.path) {
            Some(shape) if !plan.allow_any_recorded_path => {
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
            _ => candidates.push(PathBuf::from(&identity.path)),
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
            let identity_checked = match identity.check(&probe) {
                Ok(checked) => checked,
                Err(why) => {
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

    /// A memory view of this dump that answers every page the dump did not
    /// capture inside a listed module out of the module's image on disk —
    /// [`DumpWithDiskImages`]. The dump's own bytes always win.
    pub fn memory_with_disk_images(&self) -> DumpWithDiskImages<'_> {
        DumpWithDiskImages::new(self)
    }
}

/// One module's slot in [`DumpWithDiskImages`]: its range and, once asked
/// for, the answer of its one disk-image search.
struct DiskSlot {
    info: ModuleInfo,
    searched: OnceLock<SlotSearch>,
}

/// What a slot keeps of its search: the image the view serves from, if
/// any, and the typed outcome.
struct SlotSearch {
    image: Option<Arc<DiskImage>>,
    outcome: DiskImageOutcome,
}

impl SlotSearch {
    fn of(search: DiskSearch) -> Self {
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
struct DiskSearch {
    image: std::result::Result<Option<PeImage>, DiskImageRefusal>,
    outcome: DiskImageOutcome,
    diagnostics: Diagnostics,
}

/// A module's disk image and the ranges of it [`DumpWithDiskImages`] may
/// answer from: `(start, end, permissions)` VAs, sorted, not overlapping.
struct DiskImage {
    image: PeImage,
    served: Vec<(u64, u64, Permission)>,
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
    fn new(image: PeImage) -> Self {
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
    fn range_of(&self, addr: u64) -> Option<(u64, u64, Permission)> {
        let index = self
            .served
            .partition_point(|&(start, _, _)| start <= addr)
            .checked_sub(1)?;
        let range = self.served[index];
        (addr < range.1).then_some(range)
    }
}

/// A dump's memory with the modules' disk images behind it.
///
/// A read is answered by the dump when the dump captured the address, and
/// otherwise — inside a listed module, in its headers or a section the
/// process cannot have written, and outside its IAT — by
/// [`MinidumpLoader::module_image_from_disk`], loaded on the first read that
/// needs it and kept, with that section's own permissions. A writable
/// section the dump did not capture (`.data`, `.bss`) and the IAT stay
/// unmapped, as in the dump: the file's bytes there are the image before
/// the process ran, not the process. Outside every module, an uncaptured
/// address is unmapped too. Read-only: `map`, `unmap` and `protect` are
/// refused, `find_region_mut` answers `None`.
///
/// Each module is searched for at most once, by whatever asks first, and
/// the answer is kept: the image, and the typed
/// [`disk_image_outcome`](Self::disk_image_outcome) — which file, how it was
/// checked, or why there is none (task R27).
///
/// [`stretch_at`](MemoryTrait::stretch_at) says the same without reading:
/// `Held` where the dump or a disk image answers a read, `Absent` up to the
/// next captured range or served range where neither does (task R26.3), so
/// a walk over a module of a `MiniDumpNormal` dump steps over its holes
/// instead of stopping at the first one.
///
/// `Sync`, so a call-stack walk of every thread can share one.
pub struct DumpWithDiskImages<'l> {
    loader: &'l MinidumpLoader<'l>,
    dump: MinidumpMemory<'l>,
    /// Captured ranges, sorted, `[start, end)`.
    captured: Vec<(u64, u64)>,
    /// Modules, sorted by base, one a base (the first the list gives).
    modules: Vec<DiskSlot>,
    /// The search every module is searched with: the default options,
    /// resolved once.
    plan: SearchPlan,
    /// How many searches this view has made (task R27 fix round 1, I1): a
    /// search that probes nothing (a refused recorded path, no stores) is
    /// still a search.
    #[cfg(test)]
    searches: std::sync::atomic::AtomicU64,
}

impl<'l> DumpWithDiskImages<'l> {
    fn new(loader: &'l MinidumpLoader<'_>) -> Self {
        Self::with_plan(loader, SearchPlan::of(&DiskImageOptions::default()))
    }

    fn with_plan(loader: &'l MinidumpLoader<'_>, plan: SearchPlan) -> Self {
        // Lifetime shortening, no unsafe: `&'l MinidumpLoader<'a>` with
        // `'a: 'l` coerces to `&'l MinidumpLoader<'l>` because the loader is
        // covariant in its lifetime.
        let loader: &'l MinidumpLoader<'l> = loader;
        let dump = MinidumpMemory::new(loader.get_dump());
        let mut captured = dump.memory_ranges();
        captured.sort_unstable();
        let mut modules: Vec<DiskSlot> = loader
            .get_modules()
            .iter()
            .map(|module| DiskSlot {
                info: ModuleInfo {
                    name: module.code_file().to_string(),
                    base_address: module.base_address(),
                    size: module.size(),
                    path: Some(module.code_file().to_string()),
                },
                searched: OnceLock::new(),
            })
            .collect();
        // A stable sort, then one slot a base: of modules a hostile list
        // places at one base, the first in the list's order is kept — the
        // one `module_image_from_disk_with` checks a file against — so
        // `slot_at` and `slot_of` cannot pick two different slots, and two
        // searches, for one base (task R27 fix round 1, M1).
        modules.sort_by_key(|slot| slot.info.base_address);
        modules.dedup_by_key(|slot| slot.info.base_address);
        DumpWithDiskImages {
            loader,
            dump,
            captured,
            modules,
            plan,
            #[cfg(test)]
            searches: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// The dump's own view, without the fallback.
    pub fn dump(&self) -> &MinidumpMemory<'l> {
        &self.dump
    }

    /// The disk image behind the module at `base`, loading it if no read has
    /// yet — `None` when the module has none this machine can supply.
    ///
    /// `None` covers both answers of
    /// [`MinidumpLoader::module_image_from_disk`]: `Ok(None)` (no file
    /// matched) and `Err` (a refusal that ended the search, such as a
    /// matching file the loader refused to map). The view keeps its one
    /// search's answer for the view's life and never retries; it reads
    /// nothing from such a module but what the dump captured, and
    /// [`stretch_at`](MemoryTrait::stretch_at) answers `Absent` there. Why a
    /// module has no image is [`disk_image_outcome`](Self::disk_image_outcome),
    /// from the same search.
    pub fn disk_image(&self, base: u64) -> Option<&PeImage> {
        let slot = self.slot_at(base)?;
        self.image_of(slot).map(|disk| &disk.image)
    }

    /// What the disk-image search for the module at `module_base` answered
    /// (task R27) — the file that became its image and how it was checked,
    /// the paths probed when no file was there, or the refusal that left it
    /// without one. `None` when no listed module has that base.
    ///
    /// Asking may search, exactly as the first read inside the module
    /// would: the view searches each module **at most once** for its life,
    /// whichever of a read, [`stretch_at`](MemoryTrait::stretch_at),
    /// [`disk_image`](Self::disk_image) or this asks first, and every later
    /// question answers from what that search kept. The search is
    /// [`MinidumpLoader::module_image_from_disk_with`] with
    /// [`DiskImageOptions::default()`] — the recorded path, then
    /// `_NT_SYMBOL_PATH`'s local stores. So this never answers
    /// [`DiskImageOutcome::NotSearchedYet`];
    /// [`disk_image_outcome_if_searched`](Self::disk_image_outcome_if_searched)
    /// is the question that does not search.
    pub fn disk_image_outcome(&self, module_base: u64) -> Option<&DiskImageOutcome> {
        let slot = self.slot_at(module_base)?;
        Some(&self.searched(slot).outcome)
    }

    /// [`disk_image_outcome`](Self::disk_image_outcome) without searching:
    /// [`DiskImageOutcome::NotSearchedYet`] for a listed module nothing has
    /// asked about yet, `None` when no listed module has that base.
    pub fn disk_image_outcome_if_searched(&self, module_base: u64) -> Option<&DiskImageOutcome> {
        let slot = self.slot_at(module_base)?;
        Some(
            slot.searched
                .get()
                .map_or(&NOT_SEARCHED_YET, |searched| &searched.outcome),
        )
    }

    /// The slot of the module whose base is `base`.
    fn slot_at(&self, base: u64) -> Option<&DiskSlot> {
        self.modules
            .binary_search_by_key(&base, |slot| slot.info.base_address)
            .ok()
            .map(|index| &self.modules[index])
    }

    /// The slot's one search, made on first need and kept.
    fn searched<'s>(&'s self, slot: &'s DiskSlot) -> &'s SlotSearch {
        slot.searched.get_or_init(|| {
            #[cfg(test)]
            self.searches
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            SlotSearch::of(self.loader.search_disk_image(&slot.info, &self.plan))
        })
    }

    /// [`disk_image`](Self::disk_image), the search (when no read has made
    /// it yet) asking `checkpoint` per chunk of each file read and around
    /// each load (task K3h-f). `Err(Cancelled)` once it says so: the slot
    /// keeps no answer, so a later question searches again.
    pub(crate) fn disk_image_under(
        &self,
        base: u64,
        checkpoint: &Checkpoint<'_>,
    ) -> std::result::Result<Option<&PeImage>, cancel::Cancelled> {
        let Some(slot) = self.slot_at(base) else {
            return Ok(None);
        };
        if slot.searched.get().is_none() {
            #[cfg(test)]
            self.searches
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let search = self
                .loader
                .search_disk_image_under(&slot.info, &self.plan, checkpoint)?;
            // Another thread's search may have answered first: its answer
            // is the one kept, and this one is freed off the thread.
            if let Err(lost) = slot.searched.set(SlotSearch::of(search)) {
                checkpoint.release(lost);
            }
        }
        Ok(self.image_of(slot).map(|disk| &disk.image))
    }

    /// The ranges, `[start, end)` as addresses and sorted, where the disk
    /// image of the module at `base` stands in for what the dump did not
    /// capture (its headers and the sections the process cannot write, less
    /// the IAT), when a search already found one; `None` otherwise. Never
    /// searches (task K3h-g: the dump door compares the captured bytes with
    /// the file there).
    pub(crate) fn served_ranges(&self, base: u64) -> Option<Vec<(u64, u64)>> {
        let slot = self.slot_at(base)?;
        let disk = slot.searched.get()?.image.as_deref()?;
        Some(disk.served.iter().map(|&(s, e, _)| (s, e)).collect())
    }

    fn image_of<'s>(&'s self, slot: &'s DiskSlot) -> Option<&'s DiskImage> {
        self.searched(slot).image.as_deref()
    }

    /// The module slot containing `addr`.
    fn slot_of(&self, addr: u64) -> Option<&DiskSlot> {
        let index = self
            .modules
            .partition_point(|slot| slot.info.base_address <= addr)
            .checked_sub(1)?;
        let slot = &self.modules[index];
        let end = slot.info.base_address.checked_add(slot.info.size)?;
        (addr < end).then_some(slot)
    }

    /// The first captured range starting above `addr`, so a fallback region
    /// never covers bytes the dump has.
    fn next_captured_after(&self, addr: u64) -> u64 {
        let index = self.captured.partition_point(|&(start, _)| start <= addr);
        self.captured
            .get(index)
            .map_or(u64::MAX, |&(start, _)| start)
    }

    /// The disk-image region for an uncaptured `addr` inside a served range,
    /// cut at the range's end and at the next captured range.
    fn fallback(&self, addr: u64) -> Option<MemoryRegionRef<'_>> {
        let slot = self.slot_of(addr)?;
        let disk = self.image_of(slot)?;
        let (_, range_end, permissions) = disk.range_of(addr)?;
        let base = disk.image.base();
        let bytes = disk.image.image();
        let offset = usize::try_from(addr.checked_sub(base)?).ok()?;
        if offset >= bytes.len() {
            return None;
        }
        let limit = self.next_captured_after(addr).min(range_end);
        let end = usize::try_from(limit.checked_sub(base)?)
            .ok()?
            .min(bytes.len());
        if end <= offset {
            return None;
        }
        // The run of the disk image's bytes at `offset`, or a view of its
        // zero fill (task FUZZ-F1): the read that asked walks on to the next.
        let chunk = bytes.view_at(offset)?;
        Some(MemoryRegionRef {
            address: addr,
            data: &chunk[..chunk.len().min(end - offset)],
            permissions,
        })
    }
}

/// A module's disk image as the stretch rule reads it: where the image
/// starts, how many bytes it has, and the ranges of it the view serves.
struct ServedView<'a> {
    /// The image's base, where its RVA 0 is.
    base: u64,
    /// `SizeOfImage`, the image's length in bytes.
    len: u64,
    /// [`DiskImage::served`].
    served: &'a [(u64, u64, Permission)],
}

/// What [`DumpWithDiskImages::stretch_at`] answers at an `addr` the dump
/// did not capture, `next_captured` being where the dump's next captured
/// range starts (task R26.3). The rule is the read's
/// ([`DumpWithDiskImages::fallback`]) turned into ranges: `addr` is served
/// only by the module slot whose base is the highest at or below it, when
/// `addr` is below that slot's end, the slot has a disk image, `addr` lies
/// inside the image, and the served range starting highest at or below
/// `addr` still holds it. That is `Held` up to the first place any of those
/// can change, and `Absent` up to the same place otherwise. The places are
/// the next captured range, the next slot's base, the slot's end, the
/// image's start or end, and the next served range's start or the served
/// range's end. Three binary searches: over the slots, over the served
/// ranges, and the dump's own over its captured ranges.
fn uncaptured_stretch<'a, T>(
    addr: u64,
    next_captured: u64,
    slots: &'a [T],
    span: impl Fn(&T) -> (u64, Option<u64>),
    image: impl FnOnce(&'a T) -> Option<ServedView<'a>>,
) -> Stretch {
    let index = slots.partition_point(|slot| span(slot).0 <= addr);
    let mut end = next_captured;
    if let Some(next) = slots.get(index) {
        end = end.min(span(next).0);
    }
    let Some(slot) = index.checked_sub(1).map(|i| &slots[i]) else {
        return Stretch::Absent { end };
    };
    // A slot whose end overflows serves nothing (`slot_of`).
    let Some(slot_end) = span(slot).1.filter(|&slot_end| addr < slot_end) else {
        return Stretch::Absent { end };
    };
    end = end.min(slot_end);
    let Some(view) = image(slot) else {
        return Stretch::Absent { end };
    };
    if addr < view.base {
        return Stretch::Absent {
            end: end.min(view.base),
        };
    }
    // An image end past the top of the address space holds every address
    // above its base.
    if let Some(image_end) = view.base.checked_add(view.len) {
        if addr >= image_end {
            return Stretch::Absent { end };
        }
        end = end.min(image_end);
    }
    let at = view.served.partition_point(|&(start, _, _)| start <= addr);
    if let Some(&(next_start, _, _)) = view.served.get(at) {
        end = end.min(next_start);
    }
    match at.checked_sub(1).map(|i| view.served[i]) {
        Some((_, range_end, _)) if addr < range_end => Stretch::Held {
            end: end.min(range_end),
        },
        _ => Stretch::Absent { end },
    }
}

impl MemoryTrait for DumpWithDiskImages<'_> {
    fn find_region(&self, addr: u64) -> Option<MemoryRegionRef<'_>> {
        self.dump.find_region(addr).or_else(|| self.fallback(addr))
    }

    /// What the view holds, from its three sorted lists (task R26.3): the
    /// dump's captured ranges are `Held` to their ends. An address the dump
    /// did not capture is `Held` where a disk image serves it — inside a
    /// listed module, in its headers or a section the process cannot have
    /// written, outside its IAT — and `Absent` everywhere else: outside every
    /// module, in a module with no disk image this machine can supply, and
    /// in a writable section or the IAT. Either answer runs to the next
    /// place that can change it, the next captured range or the next served
    /// range or module boundary, whichever comes first
    /// (`uncaptured_stretch`). A module's disk image is loaded to answer,
    /// as the read of that address would load it.
    ///
    /// `Absent` means **unreadable through this view**: a read there fails
    /// as unmapped. It does not mean the process had nothing mapped there; a
    /// `.data` page the dump did not capture was mapped in the process and
    /// is `Absent` here. For a module whose image could not be had,
    /// [`DumpWithDiskImages::disk_image_outcome`] says why, from the same
    /// search.
    ///
    /// **`Absent` against `Unknown`:** an answer is `Absent` when the lists
    /// settle it, and `Unknown` only where the dump's own view answers
    /// neither `Held` nor `Absent` (it answers one of the two for every
    /// address today). Loading a module's image settles whether it serves,
    /// so no address inside a module is left unknown. Each call is three
    /// binary searches, over the captured ranges, the modules and one image's
    /// served ranges, plus that image's first load; walking a module takes
    /// one call per stretch.
    fn stretch_at(&self, addr: u64) -> Stretch {
        match self.dump.stretch_at(addr) {
            held @ Stretch::Held { .. } => held,
            Stretch::Absent { end: next_captured } => uncaptured_stretch(
                addr,
                next_captured,
                &self.modules,
                |slot| {
                    let base = slot.info.base_address;
                    (base, base.checked_add(slot.info.size))
                },
                |slot| {
                    self.image_of(slot).map(|disk| ServedView {
                        base: disk.image.base(),
                        len: disk.image.image().len() as u64,
                        served: &disk.served,
                    })
                },
            ),
            _ => Stretch::Unknown,
        }
    }

    fn find_region_mut(&mut self, _addr: u64) -> Option<MemoryRegionMut<'_>> {
        None
    }

    fn permissions(&self, addr: u64) -> remu64::Result<Permission> {
        match self.dump.permissions(addr) {
            Ok(permissions) => Ok(permissions),
            Err(error) => match self.fallback(addr) {
                Some(region) => Ok(region.permissions),
                None => Err(error),
            },
        }
    }

    fn map(&mut self, _addr: u64, _size: usize, _perms: Permission) -> remu64::Result<()> {
        Err(EmulatorError::InvalidArgument(
            "DumpWithDiskImages is a read-only view; nothing can be mapped into it".into(),
        ))
    }

    fn unmap(&mut self, _addr: u64, _size: usize) -> remu64::Result<()> {
        Err(EmulatorError::InvalidArgument(
            "DumpWithDiskImages is a read-only view; nothing can be unmapped from it".into(),
        ))
    }

    fn protect(&mut self, addr: u64, size: usize, _perms: Permission) -> remu64::Result<()> {
        Err(EmulatorError::PermissionDenied {
            address: addr,
            size,
            kind: AccessKind::Write,
        })
    }
}

// ===========================================================================
// Call stacks (item 21)
// ===========================================================================

/// "Where it crashed", in one value: the exception record, the faulting
/// thread's call stack from the context at the fault, and the module and
/// function the faulting address is in.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct CrashSummary {
    /// The dump's exception record.
    pub record: ExceptionRecord,
    /// The faulting thread.
    pub thread_id: u32,
    /// Its call stack from the context at the fault; the last frame says why
    /// the walk ended. Empty only when the walk could not start (a 32-bit
    /// dump, a thread the list does not have).
    pub frames: Vec<Frame>,
    /// The module holding `record.address`.
    pub faulting_module: Option<ModuleHit>,
    /// The `RUNTIME_FUNCTION` holding `record.address`, as the first frame
    /// found it when the first frame is the faulting address.
    pub faulting_function: Option<(u64, u64)>,
}

impl MinidumpLoader<'_> {
    /// The thread's stack as the thread list records it, `[low, high)`:
    /// the captured stack memory's start and end. `high` is the thread's
    /// `StackBase` (held to `GetCurrentThreadStackLimits` by
    /// `tests/call_stack_host_oracle.rs`).
    pub fn thread_stack_range(&self, thread_id: u32) -> Option<(u64, u64)> {
        let list = self.get_dump().get_stream::<MinidumpThreadList>().ok()?;
        let thread = list.get_thread(thread_id)?;
        let start = thread.raw.stack.start_of_memory_range;
        let end = start.checked_add(u64::from(thread.raw.stack.memory.data_size))?;
        Some((start, end))
    }

    /// The call stack of `thread_id` — VectRE item 21. From the thread's
    /// context ([`get_thread_context`](Self::get_thread_context), which for
    /// the faulting thread of a crash dump is the context at the fault),
    /// through [`memory_with_disk_images`](Self::memory_with_disk_images) so a
    /// `MiniDumpNormal` dump's modules are unwound from their files, with the
    /// dump's dynamic function tables, bounded by the thread's stack. Never
    /// scans; the last frame names why the walk ended. See
    /// [`crate::call_stack`].
    pub fn call_stack_of(&self, thread_id: u32, max_frames: usize) -> Result<Vec<Frame>> {
        self.call_stack_of_with(thread_id, &CallStackOptions::new(max_frames))
    }

    /// [`call_stack_of`](Self::call_stack_of) under the caller's
    /// [`CallStackOptions`] — the door for a scan past code nothing
    /// describes (`options.scan`). The thread's own stack range bounds the
    /// walk unless `options.stack` names another.
    pub fn call_stack_of_with(
        &self,
        thread_id: u32,
        options: &CallStackOptions,
    ) -> Result<Vec<Frame>> {
        let memory = self.memory_with_disk_images();
        let tables = UnwindTables::new();
        self.walk_thread(&memory, &tables, thread_id, options)
    }

    /// The faulting thread's call stack from the context at the fault, when
    /// the dump was written for an exception; `Ok(None)` for a dump of a
    /// running process.
    pub fn crash_call_stack(&self, max_frames: usize) -> Result<Option<Vec<Frame>>> {
        let Some(record) = self.exception() else {
            return Ok(None);
        };
        self.call_stack_of(record.thread_id, max_frames).map(Some)
    }

    /// Every thread's call stack, in the thread list's order, the walks run
    /// in parallel under the `parallel` feature and sharing one
    /// [`UnwindTables`] and one memory view. A thread whose walk could not
    /// start (no context) is left out; every other thread is present with
    /// its stop on its last frame.
    pub fn thread_stacks_all(&self, max_frames: usize) -> Vec<(u32, Vec<Frame>)> {
        let memory = self.memory_with_disk_images();
        let tables = UnwindTables::new();
        let ids = self.thread_ids();
        let walk = |&thread_id: &u32| {
            self.walk_thread(
                &memory,
                &tables,
                thread_id,
                &CallStackOptions::new(max_frames),
            )
            .ok()
            .map(|frames| (thread_id, frames))
        };
        #[cfg(feature = "parallel")]
        {
            use rayon::prelude::*;
            ids.par_iter().filter_map(walk).collect()
        }
        #[cfg(not(feature = "parallel"))]
        {
            ids.iter().filter_map(walk).collect()
        }
    }

    /// The one call a "where it crashed" view makes: `None` for a dump with
    /// no exception record. The frames are
    /// [`crash_call_stack`](Self::crash_call_stack)'s at
    /// [`MAX_CALL_STACK_FRAMES`], empty when that walk could not start.
    pub fn crash_summary(&self) -> Option<CrashSummary> {
        let record = self.exception()?;
        let frames = self
            .call_stack_of(record.thread_id, MAX_CALL_STACK_FRAMES)
            .unwrap_or_default();
        let faulting_module = self.find_module_for_address(record.address);
        let faulting_function = frames
            .first()
            .filter(|frame| frame.rip == record.address)
            .and_then(|frame| frame.function);
        Some(CrashSummary {
            thread_id: record.thread_id,
            record,
            frames,
            faulting_module,
            faulting_function,
        })
    }

    fn walk_thread(
        &self,
        memory: &DumpWithDiskImages<'_>,
        tables: &UnwindTables,
        thread_id: u32,
        options: &CallStackOptions,
    ) -> Result<Vec<Frame>> {
        // The registers only: the unwinder never reads the TEB, so a thread
        // whose TEB is refused keeps its call stack (PEB-TEB64 fix round 1).
        let context = self.thread_registers(thread_id)?;
        let dynamic = self.dynamic_function_tables();
        let stack = options.stack.or_else(|| self.thread_stack_range(thread_id));
        let options = options.clone().stack(stack);
        call_stack_with(
            memory,
            &|pc| self.find_module_for_address(pc),
            &context,
            tables,
            &dynamic,
            &options,
        )
    }
}

// ===========================================================================
// Hidden modules (item 20)
// ===========================================================================

/// An image in the process that some list does not show.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct HiddenModule {
    /// Where the image (or the region holding it) begins.
    pub base: u64,
    /// Its size: `SizeOfImage` where a header or loader entry gave one, the
    /// region's extent otherwise.
    pub size: u64,
    /// What says it is there.
    pub evidence: HiddenEvidence,
}

/// The evidence behind a [`HiddenModule`] — evidence, not a verdict: a
/// module the loader unlinked from one list is what anti-dump code does,
/// and it is also what a process mid-unload looks like for an instant.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum HiddenEvidence {
    /// In `PEB.Ldr` and not in the dump's module list — the list a dump
    /// writer took from somewhere other than the loader, or edited.
    InLdrNotInList {
        /// `BaseDllName`.
        name: String,
    },
    /// In the dump's module list and in none of the three `Ldr` lists —
    /// unlinked from all of them (the dump writer still found it, by the
    /// memory manager's image list).
    InListNotInLdr {
        /// The module list's name for it.
        name: String,
    },
    /// In some `Ldr` lists and not in `which` — the unlink an anti-dump
    /// routine does on the one list a tool walks.
    UnlinkedFromLdrList {
        /// The list it is missing from.
        which: LdrList,
        /// `BaseDllName`.
        name: String,
    },
    /// A page-aligned `MZ` header with a valid `PE\0\0` at its `e_lfanew`,
    /// in an allocation with an executable page, that no listed module
    /// covers — the manual-map shape (`VirtualAlloc` and a copy, no
    /// `LoadLibrary`).
    PeHeaderInRegionNotInList {
        /// `NumberOfSections` of the header found.
        section_count: u16,
    },
    /// A `MEM_IMAGE` allocation (the memory manager mapped an image
    /// section there) that no listed module covers.
    ImageRegionNotInList {
        /// `(allocation base, extent)`.
        region: (u64, u64),
        /// `NumberOfSections`, when the header page was captured.
        section_count: Option<u16>,
    },
}

/// `MEM_IMAGE`.
const MEM_IMAGE: u32 = 0x0100_0000;
/// `MEM_MAPPED`: a view of a section that is not an image.
const MEM_MAPPED: u32 = 0x0004_0000;
/// `MEM_PRIVATE`: memory the process allocated for itself.
const MEM_PRIVATE: u32 = 0x0002_0000;
/// `MEM_COMMIT`.
const MEM_COMMIT: u32 = 0x1000;
/// `MEM_RESERVE`: an address range reserved and not committed.
const MEM_RESERVE: u32 = 0x2000;
/// `PAGE_EXECUTE` | `_READ` | `_READWRITE` | `_WRITECOPY`.
const PAGE_EXECUTE_ANY: u32 = 0x10 | 0x20 | 0x40 | 0x80;
/// The page an image header begins on.
const PAGE: u64 = 0x1000;

/// `NumberOfSections` and `SizeOfImage` of a PE header at the start of
/// `page`, or `None` when `page` does not start with `MZ` or its
/// `e_lfanew` does not name `PE\0\0` inside the page.
fn pe_header_at(page: &[u8]) -> Option<(u16, u32)> {
    if page.get(0..2)? != b"MZ" {
        return None;
    }
    let lfanew = u32::from_le_bytes(page.get(0x3c..0x40)?.try_into().ok()?) as usize;
    if page.get(lfanew..lfanew.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    let sections_at = lfanew.checked_add(6)?;
    let sections = u16::from_le_bytes(
        page.get(sections_at..sections_at.checked_add(2)?)?
            .try_into()
            .ok()?,
    );
    // SizeOfImage is at +56 of the optional header in PE32 and PE32+ alike.
    let size_at = lfanew.checked_add(24 + 56)?;
    let size_of_image = u32::from_le_bytes(
        page.get(size_at..size_at.checked_add(4)?)?
            .try_into()
            .ok()?,
    );
    Some((sections, size_of_image))
}

impl MinidumpLoader<'_> {
    /// The PEB of the world this loader presents — the 32-bit PEB of an x86
    /// dump, the 64-bit PEB of an x86-64 dump — out of a TEB proven to be of
    /// that world's width by its own `NtTib.Self`
    /// ([`process_environment_blocks`](Self::process_environment_blocks)`.of_width(..)`).
    ///
    /// It used to read `TEB.ProcessEnvironmentBlock` at the architecture's
    /// offset out of whatever TEB the thread list named, and a writer lists
    /// its own world's TEB: on an x86 dump listing TEB64s (an owner's dump of
    /// a WOW64 process) `+0x30` is the TEB64's `NtTib.Self`, and the answer
    /// was the TEB itself (task PEB-TEB64). `Err` carries the
    /// [`TebRefusal`](crate::teb_worlds::TebRefusal) (downcast to it) when no
    /// thread proves the world's TEB or its PEB word is not captured
    /// (`MiniDumpWithProcessThreadData` brings TEBs), and for ARM64.
    pub fn peb_address(&self) -> Result<u64> {
        let architecture = self.architecture();
        let Some(width) = crate::teb_worlds::TebWidth::of(architecture) else {
            return Err(anyhow::Error::new(
                crate::teb_worlds::TebRefusal::UnsupportedArchitecture,
            ));
        };
        match self.process_environment_blocks().of_width(width) {
            Ok(peb) => Ok(peb.address),
            Err(refusal) => Err(anyhow::Error::new(*refusal).context(format!(
                "the {}-bit PEB (the world this {architecture:?} dump presents)",
                width.bits()
            ))),
        }
    }

    /// Images in the process that some list does not show — VectRE item 20.
    /// Five kinds of evidence ([`HiddenEvidence`]): the dump's module list
    /// against `PEB.Ldr`, the three `Ldr` lists against each other, a sweep
    /// of every captured page start for an `MZ`/`PE` header no module
    /// covers that the module set's rule calls a module (`judge_header`: its
    /// own region, or its allocation where that is read, is executable; else
    /// its layout), and the `MEM_IMAGE` regions of the memory-info list no
    /// module covers. Sorted by base.
    ///
    /// **Covers** means a listed base, or a listed module's **proven** extent
    /// (its header declares the claim and a second witness agrees) off a 64
    /// KiB boundary — never its claimed range alone, which an enlarged
    /// `SizeOfImage` would turn into a hiding place. What sits inside a claim
    /// nothing proves, and that the memory manager does not decide, is named
    /// undecided (`PE0230`) rather than reported or dropped; a captured header
    /// on a 64 KiB boundary is never covered by any range.
    ///
    /// **Refuses** a dump it cannot check in full: one whose `PEB.Ldr` it
    /// cannot read (the loader's lists live in `ntdll`'s data and the
    /// process heap, captured by a full-memory dump, not by
    /// `MiniDumpNormal`), one with no memory-info list (no allocation,
    /// protection or type is known for any page), and one with a
    /// memory-info row it had to leave out of the `MEM_IMAGE` evidence (a
    /// row that ends past the address space or begins below its own
    /// allocation), and one whose memory-info list does not record
    /// `AllocationBase` for every image whose header it holds (`PE0231`: the
    /// module set's per-image witness, task MODSRC — one writer records each
    /// region's own `BaseAddress` there). The refusal is the message of the
    /// `PE0074` / `PE0075` / `PE0076` / `PE0231` that
    /// [`hidden_modules_with_diagnostics`] reports while going on with the
    /// evidences it could check.
    ///
    /// [`hidden_modules_with_diagnostics`]: Self::hidden_modules_with_diagnostics
    pub fn hidden_modules(&self) -> Result<Vec<HiddenModule>> {
        let (found, diagnostics) = self.hidden_modules_with_diagnostics()?;
        strict(found, &diagnostics)
    }

    /// [`hidden_modules`](Self::hidden_modules), continuing past an
    /// unreadable `PEB.Ldr` (`PE0074`) or a missing memory-info list
    /// (`PE0075`, the header sweep and the `MEM_IMAGE` evidence not run) or
    /// one longer than [`MAX_MEMORY_INFO_ROWS`] (`PE0080`, the same two not
    /// run), naming each inconsistent memory-info row it left out (`PE0076`),
    /// rows at one base that disagree (`PE0234`), and allocation bases it cannot
    /// read (`PE0231`, with a `PE0232` when most images record them and some do
    /// not). The header sweep always runs when there is a memory-info list: an
    /// allocation base that is not read only stops being a witness, and the
    /// `MEM_IMAGE` evidence groups rows by headers and region types (the module
    /// set's `image_runs`), splitting by `AllocationBase` only where both rows'
    /// are read. Every swept header it does not report is named — `PE0225` (data,
    /// from a file layout), `PE0226` (undecided), `PE0230` (inside a claim) —
    /// never dropped. A `PE0073` note per module found. `Err` only for a sweep past
    /// [`MAX_HIDDEN_MODULE_CANDIDATES`] or a result past
    /// [`MAX_HIDDEN_MODULES`].
    pub fn hidden_modules_with_diagnostics(&self) -> Result<(Vec<HiddenModule>, Diagnostics)> {
        self.hidden_under(&Checkpoint::never())
    }

    /// [`hidden_modules_with_diagnostics`](Self::hidden_modules_with_diagnostics)
    /// under `options` (task R8): the same modules and diagnostics, or an
    /// error whose root is [`Cancelled`](crate::cancel::Cancelled) once the
    /// options' probe answers `true` — the header sweep reads every captured
    /// page start, 110 ms on a full dump holding `msedge.dll` — never a list
    /// swept in part.
    pub fn hidden_modules_with(
        &self,
        options: &ReadOptions,
    ) -> Result<(Vec<HiddenModule>, Diagnostics)> {
        let checkpoint = options.checkpoint();
        let found = self.hidden_under(&checkpoint);
        checkpoint.settle(found)
    }

    /// The body of the lenient doors; once `checkpoint` says the call is
    /// cancelled, the answer is not the dump's and the caller settles.
    fn hidden_under(
        &self,
        checkpoint: &Checkpoint<'_>,
    ) -> Result<(Vec<HiddenModule>, Diagnostics)> {
        let mut diagnostics = Diagnostics::new();
        let mut found = Vec::new();
        let listed: Vec<(u64, u64, String)> = self
            .get_modules()
            .iter()
            .map(|module| {
                let path = module.code_file().to_string();
                let name = path
                    .rsplit_once(['/', '\\'])
                    .map_or(path.as_str(), |(_, name)| name)
                    .to_string();
                (module.base_address(), module.size(), name)
            })
            .collect();
        let memory = MinidumpMemory::new(self.get_dump());

        // --- the loader's lists ---
        let mut ldr_bases: Vec<u64> = Vec::new();
        match self.ldr_lists(&memory) {
            Ok((lists, image_base)) => {
                ldr_bases.extend(lists.iter().flatten().map(|entry| entry.base));
                found.extend(ldr_evidence(&lists, image_base, &listed));
                refuse_past_the_ceiling(&found)?;
            }
            Err(error) => diagnostics.push(Refusal::degraded(
                "PEB.Ldr",
                format!(
                    "the loader's module lists could not be read out of this dump, so the three Ldr evidences (in Ldr and not listed, listed and not in Ldr, unlinked from one list) were not checked: {error:#}"
                ),
                LDR_LIST_UNREADABLE,
            )),
        }
        // The other WOW64 world, the same lists `module_set` judges
        // (`other_world_ldr_lists`). Its bases belong in `known` and in the
        // allocation witness: leaving them out made the two doors trust
        // different rows of one dump.
        if let Some((_, Ok(lists))) = self.other_world_ldr_lists(&memory) {
            ldr_bases.extend(lists.iter().flatten().map(|entry| entry.base));
        }

        // --- the memory manager's view: MEM_IMAGE regions, and the
        // allocation each header candidate lives in ---
        let rows: Vec<InfoRow> = match self.get_dump().get_stream::<MinidumpMemoryInfoList>() {
            Ok(infos) => {
                // The count is the file's: refuse a list past the ceiling
                // before building anything on it (G8-2).
                let count = infos.iter().take(MAX_MEMORY_INFO_ROWS + 1).count();
                if count > MAX_MEMORY_INFO_ROWS {
                    diagnostics.push(Refusal::degraded(
                        "MemoryInfoListStream",
                        format!(
                            "the dump's memory-info list has more than MAX_MEMORY_INFO_ROWS ({MAX_MEMORY_INFO_ROWS}) rows ({count} counted before the walk stopped), so it is not walked: the header sweep (PeHeaderInRegionNotInList) and the MEM_IMAGE evidence (ImageRegionNotInList) were not run"
                        ),
                        MEMORY_INFO_TOO_MANY_ROWS,
                    ));
                    return Ok(finish(found, diagnostics));
                }
                // One row per base, the same resolution the module set makes
                // (`resolve_rows`, fix round M-FINAL I-3).
                let (rows, entry) = module_set::resolve_rows(
                    infos
                        .iter()
                        .map(|info| InfoRow {
                            base: info.raw.base_address,
                            allocation_base: info.raw.allocation_base,
                            size: info.raw.region_size,
                            state: info.raw.state,
                            protection: info.raw.protection,
                            kind: info.raw._type,
                            allocation_protection: info.raw.allocation_protection,
                        })
                        .collect(),
                );
                if let Some(entry) = entry {
                    diagnostics.push(entry);
                }
                rows
            }
            Err(error) => {
                // Full result or named refusal: without the memory-info list
                // there is no allocation, protection or type for any page,
                // and "every page is executable" (the view's synthetic RWX)
                // reported ten false manual maps on a clean process (review
                // I3). Neither evidence is run, and the entry says why.
                diagnostics.push(memory_info_refusal(&error));
                return Ok(finish(found, diagnostics));
            }
        };
        checkpoint.check()?;
        // Is `AllocationBase` evidence, image by image? The module set's own
        // witness (`AllocationWitness`, task MODSRC fix round 3 and its security
        // reviews), against the listed and `Ldr` images whose headers the dump
        // holds: one writer records each region's own `BaseAddress` there, and
        // grouping by it makes every section of every module an "image".
        let known: std::collections::HashMap<u64, Option<u64>> = listed
            .iter()
            .map(|&(base, _, _)| base)
            .chain(ldr_bases.iter().copied())
            .map(|base| (base, module_set::size_of_image_at(&memory, base)))
            .collect();
        let header_proven: Vec<(u64, u64)> = known
            .iter()
            .filter_map(|(&base, &size)| Some((base, size?)))
            .collect();
        let witness = module_set::AllocationWitness::of(&rows, &header_proven);
        for entry in witness.refusals(module_set::WITNESS_CONSEQUENCE) {
            diagnostics.push(entry);
        }
        // The rows whose `AllocationBase` is read, held to their allocation: a
        // listed module's second witness where its image records allocation
        // bases, and the `PE0076` for a row that cannot belong to its own. No
        // image of this door is built from them.
        let trusted_rows: Vec<InfoRow> = rows
            .iter()
            .filter(|row| witness.trusts_row(row))
            .copied()
            .collect();
        let allocations = image_allocations(&trusted_rows, &mut diagnostics);

        // The images the region types show — the module set's grouping
        // (`image_runs`), every row taking part: by allocation where both rows'
        // allocation bases are read, by headers and contiguity where they are
        // not, and cut at every captured header on a 64 KiB boundary. A row is
        // never dropped for an untrusted allocation base (the security review of
        // `94a83ba4`): missing evidence is not agreement.
        let granule_headers = module_set::granule_headers(&memory, checkpoint)?;
        checkpoint.check()?;
        let runs = module_set::image_runs(
            &rows,
            &known,
            |base| module_set::size_of_image_at(&memory, base),
            &granule_headers,
            |row| witness.trusts_row(row),
        );

        // What a listed module covers — the module set's rule, one function
        // (`SweepSkip`, `ClaimIndex`; the coordinator's ruling on `8a1ef053`): a
        // listed module's **claimed** range never suppresses evidence. A header
        // or an image is absorbed only at a listed base, or inside a listed
        // module's **proven** extent (its header declares the claim and a second
        // witness agrees) and not on a 64 KiB boundary, where a mapping of its own
        // may begin. Inside a claim nothing proves, it is undecided (`PE0230`),
        // never silent.
        let starts: Vec<u64> = granule_headers
            .iter()
            .copied()
            .chain(known.keys().copied())
            .collect();
        let seconds = module_set::ExtentWitnesses::new(Some(&witness), allocations, &runs, starts);
        let listed_modules: Vec<module_set::SetModule> = listed
            .iter()
            .map(|&(base, size, _)| module_set::SetModule {
                base,
                size,
                provenance: module_set::ModuleProvenance::Listed,
                header_verdict: module_set::header_verdict(
                    &module_set::ModuleProvenance::Listed,
                    false,
                    seconds.trusts(base),
                ),
                name: None,
                other_names: Vec::new(),
                extent: seconds.extent(base, size, known.get(&base).copied().flatten()),
                bytes: module_set::ModuleCapture {
                    captured: 0,
                    header: false,
                },
            })
            .collect();
        let skip = module_set::SweepSkip::new(
            &listed_modules,
            listed.iter().map(|&(base, _, _)| base).collect(),
            trusted_rows.iter().map(|row| row.allocation_base).collect(),
        );
        let claims = module_set::ClaimIndex::new(&listed_modules);
        let candidates = header_sweep(&memory, &|address| skip.skips(address), checkpoint)?;
        checkpoint.check()?;
        let from_memory_info = memory_info_evidence(
            &rows,
            &runs,
            &skip,
            &claims,
            &candidates,
            |row| witness.trusts_row(row),
            |base| module_set::header_at(&memory, base),
            |base| module_set::header_layout(&memory, base),
            &mut diagnostics,
        );
        for module in from_memory_info {
            found.push(module);
            refuse_past_the_ceiling(&found)?;
        }

        Ok(finish(found, diagnostics))
    }

    /// The other world's three `Ldr` lists (fix round M-FINAL): `None` where
    /// the process has no other world — the dump proves there is none, or the
    /// architecture has no x86 worlds — and the reason where the dump does not
    /// prove its PEB.
    fn other_world_ldr_lists(
        &self,
        memory: &MinidumpMemory<'_>,
    ) -> Option<(crate::teb_worlds::TebWidth, Result<[Vec<LdrEntry>; 3]>)> {
        use crate::teb_worlds::{TebRefusal, TebWidth};
        let other = TebWidth::of(self.architecture())?.other();
        let architecture = match other {
            TebWidth::Bits32 => crate::ProcessArchitecture::X86,
            TebWidth::Bits64 => crate::ProcessArchitecture::X64,
        };
        let peb = match self.process_environment_blocks().of_width(other) {
            Ok(peb) => peb.address,
            Err(TebRefusal::NoSuchWorld { .. } | TebRefusal::UnsupportedArchitecture) => {
                return None;
            }
            Err(refusal) => return Some((other, Err(anyhow::Error::new(*refusal)))),
        };
        let lists = (|| {
            let ldr = ldr_pointer(memory, peb, architecture)?;
            let [a, b, c] = LdrList::ALL;
            Ok([
                walk_ldr_list(memory, ldr, architecture, a)?,
                walk_ldr_list(memory, ldr, architecture, b)?,
                walk_ldr_list(memory, ldr, architecture, c)?,
            ])
        })();
        Some((other, lists))
    }

    /// The three `Ldr` lists, in [`LdrList::ALL`]'s order, and
    /// `PEB.ImageBaseAddress`.
    fn ldr_lists(&self, memory: &MinidumpMemory<'_>) -> Result<([Vec<LdrEntry>; 3], u64)> {
        let architecture = self.architecture();
        let peb = self.peb_address()?;
        let ldr = ldr_pointer(memory, peb, architecture)?;
        let image_base = peb_image_base_address(memory, peb, architecture)?;
        let [a, b, c] = LdrList::ALL;
        Ok((
            [
                walk_ldr_list(memory, ldr, architecture, a)?,
                walk_ldr_list(memory, ldr, architecture, b)?,
                walk_ldr_list(memory, ldr, architecture, c)?,
            ],
            image_base,
        ))
    }
}

/// The strict door's rule: every diagnostic that means "an evidence was
/// not checked in full" is a refusal — `PE0074` (the loader's lists),
/// `PE0075` (the memory-info list), `PE0076` (a memory-info row left out
/// of the `MEM_IMAGE` evidence, review N1), `PE0080` (a memory-info list
/// past `MAX_MEMORY_INFO_ROWS`, task H1) and `PE0231` (allocation bases not
/// read for some image, or the header sweep not run for want of them, task
/// MODSRC), `PE0226` (a swept header neither the memory manager nor its
/// layout decides) and `PE0230` (a header or `MEM_IMAGE` region inside a
/// listed module's claim that nothing proves) and `PE0234` (memory-info rows
/// at one base that disagree, fix round M-FINAL I-3).
///
/// The last two are the coordinator's ruling on `7881c5a7`. The strict
/// door's contract is **every evidence checked in full**, and an undecided
/// header or region is exactly a place a hidden module can sit: for a strict
/// caller it is unchecked, not "no". The lenient door keeps all of them as
/// diagnostics beside what it found.
fn strict(found: Vec<HiddenModule>, diagnostics: &Diagnostics) -> Result<Vec<HiddenModule>> {
    for code in [
        LDR_LIST_UNREADABLE,
        MEMORY_INFO_ABSENT,
        MEMORY_INFO_ROW_INCONSISTENT,
        MEMORY_INFO_TOO_MANY_ROWS,
        crate::diagnostics::MODULE_SET_ALLOCATION_BASES_UNRECORDED,
        crate::diagnostics::MODULE_SET_LAYOUT_UNDECIDED,
        crate::diagnostics::MODULE_SET_INSIDE_CLAIMED_RANGE,
        crate::diagnostics::MEMORY_INFO_ROWS_DISAGREE,
    ] {
        if let Some(unchecked) = diagnostics.by_code(code).first() {
            bail!("{}", unchecked.message);
        }
    }
    Ok(found)
}

/// The `PE0075` for a memory-info list the dump does not give: absent (the
/// writer was not asked for it) or present and unreadable, each named as
/// what it is (review N2). `MinidumpLoader::load` already refuses a
/// memory-info list that fails to parse, so the second arm is reached only
/// by a stream that parsed at load and not here — kept so that the cause
/// is never misreported rather than because a test dump reaches it.
fn memory_info_refusal(error: &minidump::Error) -> Refusal {
    let cause = match error {
        minidump::Error::StreamNotFound => {
            "the dump has no memory-info list (it was written without MiniDumpWithFullMemoryInfo)"
                .to_string()
        }
        other => format!("the dump's memory-info list is present but cannot be read ({other})"),
    };
    Refusal::degraded(
        "MemoryInfoListStream",
        format!(
            "{cause}, so no page's allocation, protection or type is known: the header sweep (PeHeaderInRegionNotInList) and the MEM_IMAGE evidence (ImageRegionNotInList) were not run"
        ),
        MEMORY_INFO_ABSENT,
    )
}

/// Sort the findings by base and add a `PE0073` note per finding.
fn finish(
    mut found: Vec<HiddenModule>,
    mut diagnostics: Diagnostics,
) -> (Vec<HiddenModule>, Diagnostics) {
    found.sort_by_key(|module| module.base);
    for module in &found {
        diagnostics.push(Refusal::note(
            format!("{:#x}", module.base),
            format!(
                "an image at {:#x} ({:#x} bytes) that a list does not show: {:?}",
                module.base, module.size, module.evidence
            ),
            HIDDEN_MODULE,
        ));
    }
    (found, diagnostics)
}

/// The three `Ldr` evidences: the loader's three lists (in
/// [`LdrList::ALL`]'s order) against each other and against the dump's
/// module list, `listed` as `(base, size, name)`.
///
/// Two kinds of entry are **expected** to be missing from
/// `InInitializationOrder`, and are not evidence there: the process image
/// (`image_base`), which the loader never initialises as a DLL, and an
/// entry whose `Flags` lack [`LDR_FLAG_PROCESS_ATTACH_CALLED`] — one the
/// loader has not initialised: loaded with `DONT_RESOLVE_DLL_REFERENCES`,
/// or caught mid-load by the dump (both measured; see the constant). Every
/// other absence from any list is.
fn ldr_evidence(
    lists: &[Vec<LdrEntry>; 3],
    image_base: u64,
    listed: &[(u64, u64, String)],
) -> Vec<HiddenModule> {
    let mut found = Vec::new();
    let mut bases: Vec<(u64, u64, String, u32)> = Vec::new();
    for entries in lists {
        for entry in entries {
            if !bases.iter().any(|(base, _, _, _)| *base == entry.base) {
                bases.push((entry.base, entry.size, entry.name.clone(), entry.flags));
            }
        }
    }
    for (base, size, name, flags) in &bases {
        if !listed.iter().any(|(listed_base, _, _)| listed_base == base) {
            found.push(HiddenModule {
                base: *base,
                size: *size,
                evidence: HiddenEvidence::InLdrNotInList { name: name.clone() },
            });
        }
        let never_initialised = *base == image_base || flags & LDR_FLAG_PROCESS_ATTACH_CALLED == 0;
        for (which, entries) in LdrList::ALL.iter().zip(lists) {
            let exempt = *which == LdrList::InInitializationOrder && never_initialised;
            if !exempt && !entries.iter().any(|entry| entry.base == *base) {
                found.push(HiddenModule {
                    base: *base,
                    size: *size,
                    evidence: HiddenEvidence::UnlinkedFromLdrList {
                        which: *which,
                        name: name.clone(),
                    },
                });
            }
        }
    }
    for (base, size, name) in listed {
        if !bases.iter().any(|(ldr_base, _, _, _)| ldr_base == base) {
            found.push(HiddenModule {
                base: *base,
                size: *size,
                evidence: HiddenEvidence::InListNotInLdr { name: name.clone() },
            });
        }
    }
    found
}

/// One `MINIDUMP_MEMORY_INFO`, the fields the hidden-module check reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct InfoRow {
    base: u64,
    allocation_base: u64,
    size: u64,
    state: u32,
    protection: u32,
    kind: u32,
    /// `AllocationProtect`: the protection the allocation was made with.
    allocation_protection: u32,
}

impl InfoRow {
    /// `[base, base + size)`, or `None` when the sum overflows.
    fn end(&self) -> Option<u64> {
        self.base.checked_add(self.size)
    }
}

/// One unit of work in the memory-info pass, counted by the unit test that
/// holds the pass to O(n log n) (G8-2) — a count, not a clock, so the test
/// says the same thing on a loaded host. Nothing outside `cfg(test)`.
#[inline(always)]
fn tick() {
    #[cfg(test)]
    tests::STEPS.with(|steps| steps.set(steps.get() + 1));
}

/// Refuse a hidden-module list that has grown past [`MAX_HIDDEN_MODULES`].
fn refuse_past_the_ceiling(found: &[HiddenModule]) -> Result<()> {
    if found.len() > MAX_HIDDEN_MODULES {
        bail!(
            "the hidden-module check found more than MAX_HIDDEN_MODULES ({MAX_HIDDEN_MODULES}) images no list shows, and stopped; a dump built to exhaust the reader is refused rather than listed"
        );
    }
    Ok(())
}

/// Half-open intervals `[start, end)` — `end` a `u128`, so an interval
/// that reaches the top of the address space is represented exactly —
/// answering "does any of them hold this address" in `O(log n)`: sorted by
/// start, with the furthest end reached by any interval up to each index.
/// Overlapping intervals are answered exactly (the prefix maximum is what
/// makes that so), which is the shape a hostile list is free to take.
struct Spans {
    starts: Vec<u64>,
    reach: Vec<u128>,
}

impl Spans {
    fn new(mut spans: Vec<(u64, u128)>) -> Self {
        spans.sort_unstable_by(|a, b| {
            tick();
            a.0.cmp(&b.0)
        });
        let mut reach = Vec::with_capacity(spans.len());
        let mut furthest = 0u128;
        for &(_, end) in &spans {
            tick();
            furthest = furthest.max(end);
            reach.push(furthest);
        }
        Spans {
            starts: spans.into_iter().map(|(start, _)| start).collect(),
            reach,
        }
    }

    fn contains(&self, address: u64) -> bool {
        let at = self.starts.partition_point(|&start| {
            tick();
            start <= address
        });
        at > 0 && self.reach[at - 1] > u128::from(address)
    }
}

/// The two memory-info evidences, from the rows, the images the region types
/// show (`runs`, [`module_set::image_runs`]), what the listed modules cover
/// (`skip`, `claims`) and the header sweep's `candidates` (sorted, as
/// [`header_sweep`] returns them): one [`HiddenEvidence::ImageRegionNotInList`]
/// per image no listed module covers, in base order, then one
/// [`HiddenEvidence::PeHeaderInRegionNotInList`] per candidate outside every
/// image that [`module_set::call_header`] admits — with its `PE0226` when it is
/// undecided.
///
/// **Covered** is the module set's rule ([`module_set::SweepSkip`]): a listed
/// base, or a listed module's **proven** extent off a 64 KiB boundary. A claimed
/// range covers nothing (the coordinator's ruling on `8a1ef053`): an image or a
/// header inside one that nothing proves is not a finding and not silence either
/// — it is named undecided (`PE0230`) — except that an image whose captured
/// header sits on a 64 KiB boundary is never absorbed by any range and is a
/// finding. `trusts_row` says whose `AllocationBase` is read; `header_at` and
/// `layout_at` read a header the way the sweep did.
///
/// Every step is `O(log n)` or amortised constant over sorted input, so the
/// pass is `O((rows + runs + modules + candidates) log rows)` — the unit test
/// `the_memory_info_pass_is_n_log_n_by_count` holds it to that by counting
/// (G8-2: a linear `find` per row made it quadratic in the rows).
#[expect(
    clippy::too_many_arguments,
    reason = "the pass's inputs are the door's evidence, each named; a struct would only rename them"
)]
fn memory_info_evidence(
    rows: &[InfoRow],
    runs: &[module_set::ImageRun],
    skip: &module_set::SweepSkip,
    claims: &module_set::ClaimIndex,
    candidates: &[(u64, u16, u32)],
    trusts_row: impl Fn(&InfoRow) -> bool,
    header_at: impl Fn(u64) -> Option<(u16, u32)>,
    layout_at: impl Fn(u64) -> module_set::HeaderLayout,
    diagnostics: &mut Diagnostics,
) -> Vec<HiddenModule> {
    let mut found = Vec::new();
    for run in runs {
        tick();
        if skip.skips(run.base) {
            continue;
        }
        if let Some(inside) = claims.claimant_of(run.base)
            && !run.begins_a_mapping()
        {
            diagnostics.push(Refusal::degraded(
                format!("{:#x}", run.base),
                format!(
                    "a MEM_IMAGE region at {:#x} ({:#x} bytes) inside the claimed range of the listed module at {inside:#x}, which no second witness proves: whether it is that module's own section or another image is not told apart by this dump, so it is reported as undecided rather than as hidden or as covered",
                    run.base, run.extent
                ),
                crate::diagnostics::MODULE_SET_INSIDE_CLAIMED_RANGE,
            ));
            continue;
        }
        found.push(HiddenModule {
            base: run.base,
            size: run.size(),
            evidence: HiddenEvidence::ImageRegionNotInList {
                region: (run.base, run.extent),
                section_count: header_at(run.base).map(|(sections, _)| sections),
            },
        });
    }

    let in_an_image = module_set::run_spans(runs);
    let addresses: Vec<u64> = candidates.iter().map(|&(base, _, _)| base).collect();
    let witnesses = header_witnesses(rows, &addresses, trusts_row);
    for (&(base, sections, size_of_image), &witness) in candidates.iter().zip(&witnesses) {
        tick();
        if skip.skips(base) {
            continue;
        }
        if in_an_image.contains(base) {
            // Off a 64 KiB boundary, inside a run the proven-extent rule did
            // not absorb: a note, not silence. On the boundary the run split
            // already gave the header its own image.
            if !base.is_multiple_of(0x1_0000)
                && let Some(run) = runs.iter().find(|run| {
                    base > run.base
                        && u128::from(base) < u128::from(run.base) + u128::from(run.span())
                })
            {
                diagnostics.push(module_set::header_inside_unproven_run(base, run.base));
            }
            continue;
        }
        let call = module_set::call_header(base, witness, layout_at(base), claims);
        // Every verdict is said, a refusal included (fix round M-FINAL, C1):
        // a header this door does not report is never dropped in silence.
        if let Some(entry) = call.entry {
            diagnostics.push(entry);
        }
        if !call.admit || call.inside.is_some() {
            continue;
        }
        found.push(HiddenModule {
            base,
            size: u64::from(size_of_image),
            evidence: HiddenEvidence::PeHeaderInRegionNotInList {
                section_count: sections,
            },
        });
    }
    found
}

/// The committed `MEM_IMAGE` allocations, as `(AllocationBase, extent)`,
/// sorted by base — the extent reaching the end of the allocation's last
/// `MEM_IMAGE` row, committed or reserved. An allocation is one with at least
/// one committed `MEM_IMAGE` row; its reserved rows are part of it: an image
/// linked with 64 KiB section alignment leaves reserved space after its last
/// committed section, inside its `SizeOfImage` (the 32-bit `kernel32.dll` of
/// every x86 witness dump: committed rows end `0xe5000` in, reserved ones
/// `0xf3000`, `SizeOfImage` `0xf0000`; measured 2026-10-09). Every sum and difference is checked: a row whose `BaseAddress +
/// RegionSize` overflows, or which begins below its own `AllocationBase`,
/// is left out and named (`PE0076`), never folded in by wrapping (review
/// I4: a wrapped extent near 2^64 would have hidden every header above that
/// base).
///
/// Sorted and merged by `AllocationBase` — `O(n log n)`. Wave 6 task 8
/// looked each row's base up with a linear `find` over the bases already
/// kept, which is `O(n²)` in distinct bases (G8-2, measured by the outside
/// review at 110 ms for 8,000 rows and 449 ms for 16,000).
fn image_allocations(rows: &[InfoRow], diagnostics: &mut Diagnostics) -> Vec<(u64, u64)> {
    // `(AllocationBase, extent, committed)` per row.
    let mut spans: Vec<(u64, u64, bool)> = Vec::new();
    for row in rows {
        tick();
        if row.kind != MEM_IMAGE || (row.state != MEM_COMMIT && row.state != MEM_RESERVE) {
            continue;
        }
        let extent = row
            .end()
            .filter(|_| row.base >= row.allocation_base)
            .and_then(|end| end.checked_sub(row.allocation_base));
        let Some(extent) = extent else {
            diagnostics.push(Refusal::degraded(
                format!("{:#x}", row.base),
                format!(
                    "a MEM_IMAGE memory-info row at {:#x} of {:#x} bytes cannot belong to its AllocationBase {:#x} (it ends past the address space or begins below the allocation); the row is left out",
                    row.base, row.size, row.allocation_base
                ),
                MEMORY_INFO_ROW_INCONSISTENT,
            ));
            continue;
        };
        spans.push((row.allocation_base, extent, row.state == MEM_COMMIT));
    }
    spans.sort_unstable_by(|a, b| {
        tick();
        a.0.cmp(&b.0)
    });
    // `(base, extent, has a committed row)`.
    let mut allocations: Vec<(u64, u64, bool)> = Vec::with_capacity(spans.len());
    for (base, extent, committed) in spans {
        tick();
        match allocations.last_mut() {
            Some((known_base, known, any)) if *known_base == base => {
                *known = (*known).max(extent);
                *any |= committed;
            }
            _ => allocations.push((base, extent, committed)),
        }
    }
    allocations
        .into_iter()
        .filter(|&(_, _, committed)| committed)
        .map(|(base, extent, _)| (base, extent))
        .collect()
}

/// For each address of `addresses` (ascending), whether the allocation it
/// lies in — the `AllocationBase` of the **first row in the list's order**
/// that holds it ([`holding_rows`]) — has a committed executable region. The
/// candidate's own allocation, not whatever its header's `SizeOfImage` reaches
/// (review I3: a data-only header whose declared size runs into a neighbouring
/// allocation's code is not a mapped image).
#[cfg(test)]
fn executable_allocations(rows: &[InfoRow], addresses: &[u64]) -> Vec<bool> {
    let executable = executable_allocation_bases(rows);
    holding_rows(rows, addresses)
        .into_iter()
        .map(|row| row.is_some_and(|index| executable.contains(&rows[index].allocation_base)))
        .collect()
}

/// Every `AllocationBase` some committed executable row names. All rows: one
/// whose base is not read can only add an allocation here, never take one away.
fn executable_allocation_bases(rows: &[InfoRow]) -> HashSet<u64> {
    rows.iter()
        .filter(|row| {
            tick();
            is_executable(row)
        })
        .map(|row| row.allocation_base)
        .collect()
}

/// A committed row with an executable protection.
fn is_executable(row: &InfoRow) -> bool {
    row.state == MEM_COMMIT && row.protection & PAGE_EXECUTE_ANY != 0
}

/// For each address of `addresses` (ascending), what the memory-info list says
/// about a header there, for [`module_set::judge_header`]
/// ([`module_set::HeaderWitness`]): whether the region holding it is
/// executable; whether an executable row names as its allocation either the
/// header's own address or the holding row's `AllocationBase` — the latter only
/// where `trusts_row` reads it **and** it is consistent
/// ([`consistent_allocation_bases`]); and whether its allocation is a data-file
/// view — every consistent row naming that allocation is one `trusts_row`
/// reads, is `MEM_MAPPED`, and has no execute bit in `Protect` or
/// `AllocationProtect` (fix round M-FINAL2, I-C). A row whose `AllocationBase`
/// is not evidence is not a view: the header is undecided, not data. A dump
/// editor must change every trusted row of the allocation to make a header
/// data. All empty where no row holds it.
fn header_witnesses(
    rows: &[InfoRow],
    addresses: &[u64],
    trusts_row: impl Fn(&InfoRow) -> bool,
) -> Vec<module_set::HeaderWitness> {
    let executable = executable_allocation_bases(rows);
    let consistent = consistent_allocation_bases(rows);
    // Per allocation base: every consistent row naming it is trusted and a
    // data-file view. One row `trusts_row` does not read poisons the
    // allocation — its AllocationBase is not evidence, so the rows are not
    // one view the memory manager attested.
    let mut views: std::collections::HashMap<u64, bool> = std::collections::HashMap::new();
    for (row, &consistent) in rows.iter().zip(&consistent) {
        tick();
        if !consistent {
            continue;
        }
        let view = trusts_row(row)
            && row.kind == MEM_MAPPED
            && (row.protection | row.allocation_protection) & PAGE_EXECUTE_ANY == 0;
        *views.entry(row.allocation_base).or_insert(true) &= view;
    }
    holding_rows(rows, addresses)
        .into_iter()
        .zip(addresses)
        .map(|(row, &address)| {
            let Some(index) = row else {
                return module_set::HeaderWitness::default();
            };
            let row = &rows[index];
            let by_allocation =
                trusts_row(row) && consistent[index] && executable.contains(&row.allocation_base);
            module_set::HeaderWitness {
                own: Some(is_executable(row)),
                allocation: Some(by_allocation || executable.contains(&address)),
                data_view: trusts_row(row)
                    && consistent[index]
                    && views.get(&row.allocation_base).copied().unwrap_or(false),
                kind: Some(row.kind),
            }
        })
        .collect()
}

/// For each row, whether its `AllocationBase` is internally consistent: at or
/// below the row, and the start of a contiguous chain of rows that all name it
/// — the row at the allocation base itself, then each row beginning where the
/// one before ended. An `AllocationBase` above its row, or one no chain of rows
/// reaches, is not read (fix round M-FINAL, C1). `O(rows log rows)`.
fn consistent_allocation_bases(rows: &[InfoRow]) -> Vec<bool> {
    let mut by_base: Vec<usize> = (0..rows.len()).collect();
    by_base.sort_by_key(|&index| rows[index].base);
    let mut consistent: Vec<bool> = rows.iter().map(|_| false).collect();
    let mut previous: Option<usize> = None;
    for index in by_base {
        tick();
        let row = &rows[index];
        consistent[index] = row.allocation_base == row.base
            || previous.is_some_and(|before| {
                let before_row = &rows[before];
                consistent[before]
                    && before_row.allocation_base == row.allocation_base
                    && before_row.end() == Some(row.base)
            });
        previous = Some(index);
    }
    consistent
}

/// For each address of `addresses` (ascending), the index of the **first row in
/// the list's order** that holds it.
///
/// One sweep over the rows by base, keeping the rows that begin at or
/// below the current address in a min-heap by list position: a row whose
/// end the sweep has passed can never hold a later address, so it is
/// dropped when it reaches the top, and the top is then the first row in
/// list order that holds the address — the answer a linear `find` per
/// address gave, in `O((rows + addresses) log rows)` (G8-2).
fn holding_rows(rows: &[InfoRow], addresses: &[u64]) -> Vec<Option<usize>> {
    use std::cmp::Reverse;
    use std::collections::BinaryHeap;

    let mut by_base: Vec<usize> = (0..rows.len()).collect();
    by_base.sort_unstable_by(|&a, &b| {
        tick();
        rows[a].base.cmp(&rows[b].base)
    });
    let mut next = 0;
    let mut open: BinaryHeap<Reverse<usize>> = BinaryHeap::new();
    let mut answers = Vec::with_capacity(addresses.len());
    for &address in addresses {
        while let Some(&index) = by_base.get(next)
            && rows[index].base <= address
        {
            tick();
            open.push(Reverse(index));
            next += 1;
        }
        while let Some(&Reverse(index)) = open.peek() {
            tick();
            if rows[index].end().is_some_and(|end| address < end) {
                break;
            }
            open.pop();
        }
        answers.push(open.peek().map(|&Reverse(index)| index));
    }
    answers
}

/// Every page start in the captured regions that holds a PE header **no
/// listed module covers**, as `(address, NumberOfSections, SizeOfImage)`,
/// sorted. The regions are swept in parallel under `parallel`.
///
/// **Page starts, not every `MZ`** (ruled by the wave's controller): a
/// module the loader mapped and a manual map both begin an allocation, and
/// an allocation begins a page; a PE embedded at an arbitrary offset — in a
/// resource, or a file read into a heap buffer — is not a module in the
/// process, and finding those is `pe_resources::embedded_images`' job.
///
/// Bounded while it runs: the count of uncovered candidates is kept across
/// the sweep, and the sweep stops and refuses at
/// [`MAX_HIDDEN_MODULE_CANDIDATES`] + 1, so the list it allocates never
/// grows past the ceiling.
///
/// Asks `checkpoint` every [`cancel::PER_READ`] pages of every region, on
/// every worker (task R8); a cancelled sweep stops, and the caller refuses.
fn header_sweep(
    memory: &MinidumpMemory<'_>,
    covered: &(dyn Fn(u64) -> bool + Sync),
    checkpoint: &Checkpoint<'_>,
) -> Result<Vec<(u64, u16, u32)>> {
    header_sweep_every(memory, covered, checkpoint, PAGE)
}

/// The bytes a PE header at `offset` of a captured region's `data` is read
/// from, by the sweep and by every other header reader of both doors
/// (`module_set::header_at`): up to one page, never past the region.
fn header_slice(data: &[u8], offset: usize) -> &[u8] {
    &data[offset..offset.saturating_add(PAGE as usize).min(data.len())]
}

/// [`header_sweep`] at every multiple of `every` (a multiple of [`PAGE`])
/// rather than every page start.
fn header_sweep_every(
    memory: &MinidumpMemory<'_>,
    covered: &(dyn Fn(u64) -> bool + Sync),
    checkpoint: &Checkpoint<'_>,
    every: u64,
) -> Result<Vec<(u64, u16, u32)>> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let counted = AtomicUsize::new(0);
    let regions: Vec<&MemoryRegionRef<'_>> = memory.regions().collect();
    let sweep = |region: &&MemoryRegionRef<'_>| -> Vec<(u64, u16, u32)> {
        let mut out = Vec::new();
        // Asked once per region as well as every `PER_READ` pages inside one
        // (fix round 1, F9): a full dump holds tens of thousands of regions
        // under 64 pages, and a stride that starts afresh per region never
        // reached zero in them. One ask per region is a flag load and a call.
        if checkpoint.poll() {
            return out;
        }
        // A range that starts in the last page (0xFFFF_FFFF_FFFF_F001 and
        // up) holds no page start: the next one does not fit in a u64.
        // `next_multiple_of` panicked there in a debug build and wrapped in
        // release (G8-1); the checked form says there is nothing to sweep.
        let Some(mut address) = region.address.checked_next_multiple_of(every) else {
            return out;
        };
        let mut stride = checkpoint.stride(cancel::PER_READ);
        while let Some(offset) = address
            .checked_sub(region.address)
            .and_then(|offset| usize::try_from(offset).ok())
            .filter(|&offset| offset < region.data.len())
        {
            if counted.load(Ordering::Relaxed) > MAX_HIDDEN_MODULE_CANDIDATES || stride.tick() {
                break;
            }
            if let Some((sections, size)) = pe_header_at(header_slice(region.data, offset))
                && !covered(address)
            {
                if counted.fetch_add(1, Ordering::Relaxed) >= MAX_HIDDEN_MODULE_CANDIDATES {
                    break;
                }
                out.push((address, sections, size));
            }
            let Some(next) = address.checked_add(every) else {
                break;
            };
            address = next;
        }
        out
    };
    #[cfg(feature = "parallel")]
    let mut found: Vec<(u64, u16, u32)> = {
        use rayon::prelude::*;
        regions.par_iter().flat_map_iter(sweep).collect()
    };
    #[cfg(not(feature = "parallel"))]
    let mut found: Vec<(u64, u16, u32)> = regions.iter().flat_map(sweep).collect();
    if counted.load(Ordering::Relaxed) > MAX_HIDDEN_MODULE_CANDIDATES {
        bail!(
            "the header sweep found more than MAX_HIDDEN_MODULE_CANDIDATES ({MAX_HIDDEN_MODULE_CANDIDATES}) page-aligned PE headers that no listed module covers, and stopped; a dump that sprays headers is refused rather than listed"
        );
    }
    found.sort_unstable();
    Ok(found)
}

mod module_set;
pub use module_set::{
    HeaderLayout, HeaderVerdict, ModuleCapture, ModuleExtent, ModuleName, ModuleNameSource,
    ModuleProvenance, ModuleSet, SetModule, TypedRun,
};
pub(crate) use module_set::{InfoRowPass, resolved_row_spans};

#[cfg(test)]
mod outcome_tests;

#[cfg(test)]
mod tests {
    use super::*;

    thread_local! {
        /// The work [`tick`] counts, per test thread.
        pub(super) static STEPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    }

    /// `n` distinct `MEM_IMAGE` allocations (every other one executable),
    /// half of them covered by a listed module, and one header candidate
    /// per allocation plus one in the gap after it — the shape that made
    /// the first draft's pass quadratic (G8-2), with every lookup the pass
    /// makes exercised. Returns the work [`memory_info_evidence`] counted.
    fn steps_for(n: u64) -> (u64, usize) {
        let rows: Vec<InfoRow> = (0..n)
            .rev()
            .map(|index| InfoRow {
                base: 0x1000_0000 + index * 0x4000,
                allocation_base: 0x1000_0000 + index * 0x4000,
                size: 0x2000,
                state: MEM_COMMIT,
                protection: if index % 2 == 0 { 0x20 } else { 0x04 },
                kind: if index % 3 == 0 { MEM_IMAGE } else { 0x2_0000 },
                allocation_protection: 0,
            })
            .collect();
        let listed: Vec<(u64, u64, bool)> = (0..n / 2)
            .map(|index| (0x1000_0000 + index * 0x8000, 0x2000, index % 2 == 0))
            .collect();
        let (skip, claims) = cover_of(&listed);
        let candidates: Vec<(u64, u16, u32)> = (0..n)
            .flat_map(|index| {
                let base = 0x1000_0000 + index * 0x4000;
                [(base, 3, 0x2000), (base + 0x2000, 3, 0x2000)]
            })
            .collect();
        let runs = runs_of(&rows);
        let mut diagnostics = Diagnostics::new();
        STEPS.with(|steps| steps.set(0));
        let found = memory_info_evidence(
            &rows,
            &runs,
            &skip,
            &claims,
            &candidates,
            |_| true,
            |_| None,
            |_| HeaderLayout::Undecided,
            &mut diagnostics,
        );
        (STEPS.with(|steps| steps.get()), found.len())
    }

    /// G8-2, by count and not by clock: sixteen times the rows costs at most
    /// `16 × log(16n)/log(n)` times the work, with slack — under 32× here.
    /// A quadratic pass is 256× at this step and fails by an order of
    /// magnitude; the numbers are printed so a reader sees the margin.
    #[test]
    fn the_memory_info_pass_is_n_log_n_by_count() {
        let (small, found_small) = steps_for(4_096);
        let (large, found_large) = steps_for(65_536);
        let ratio = large as f64 / small as f64;
        eprintln!(
            "memory-info pass: 4,096 rows -> {small} steps ({found_small} found); 65,536 rows -> {large} steps ({found_large} found); ratio {ratio:.2}"
        );
        assert!(
            found_small > 0 && found_large > found_small,
            "the pass found nothing, so it measured nothing"
        );
        assert!(
            ratio < 32.0,
            "sixteen times the rows cost {ratio:.1} times the work ({small} -> {large} steps): the memory-info pass is no longer O(n log n)"
        );
    }

    /// The indexed lookups answer what the linear rules they replaced
    /// answered — including on overlapping rows, which a hostile list is
    /// free to carry and where "the first row in list order" matters.
    #[test]
    fn the_indexed_lookups_agree_with_the_linear_rules_they_replace() {
        let row = |base: u64, allocation_base: u64, size: u64, protection: u32| InfoRow {
            base,
            allocation_base,
            size,
            state: MEM_COMMIT,
            protection,
            kind: MEM_IMAGE,
            allocation_protection: 0,
        };
        let rows = [
            row(0x5000, 0x5000, 0x3000, 0x04),
            // Overlaps the row above and comes later in the list: the
            // earlier row decides for 0x5000..0x8000.
            row(0x4000, 0x4000, 0x6000, 0x20),
            row(0x9000, 0x9000, 0x1000, 0x20),
            row(0xF000, 0xF000, u64::MAX, 0x20),
            row(0x2_0000, 0x1_F000, 0x1000, 0x20),
        ];
        let linear = |address: u64| -> bool {
            let Some(allocation) = rows
                .iter()
                .find(|row| row.base <= address && row.end().is_some_and(|end| address < end))
                .map(|row| row.allocation_base)
            else {
                return false;
            };
            rows.iter().any(|row| {
                row.allocation_base == allocation
                    && row.state == MEM_COMMIT
                    && row.protection & PAGE_EXECUTE_ANY != 0
            })
        };
        let addresses: Vec<u64> = (0..0x30).map(|page| page * 0x1000).collect();
        let indexed = executable_allocations(&rows, &addresses);
        for (address, answer) in addresses.iter().zip(&indexed) {
            assert_eq!(
                *answer,
                linear(*address),
                "executable allocation at {address:#x}"
            );
        }

        let spans = [
            (0x1000u64, 0x3000u64),
            (0x2000, 0x1_0000),
            (0x9_0000, u64::MAX),
        ];
        let index = Spans::new(
            spans
                .iter()
                .map(|&(base, size)| (base, u128::from(base) + u128::from(size)))
                .collect(),
        );
        for address in [
            0,
            0xFFF,
            0x1000,
            0x2FFF,
            0x3000,
            0x1_1FFF,
            0x1_2000,
            0x8_FFFF,
            0x9_0000,
            u64::MAX,
        ] {
            let linear = spans
                .iter()
                .any(|&(base, size)| address >= base && address - base < size);
            assert_eq!(index.contains(address), linear, "covered at {address:#x}");
        }

        // The merge by AllocationBase keeps the largest extent, sorted.
        let mut diagnostics = Diagnostics::new();
        assert_eq!(
            image_allocations(&rows, &mut diagnostics),
            [
                (0x4000, 0x6000),
                (0x5000, 0x3000),
                (0x9000, 0x1000),
                (0x1_F000, 0x2000)
            ],
            "{diagnostics}"
        );
        assert_eq!(
            diagnostics.by_code(MEMORY_INFO_ROW_INCONSISTENT).len(),
            1,
            "the row whose end overflows"
        );
    }

    /// G8-3: the read holds the ceiling itself — a file one byte past it is
    /// refused by name, whatever its metadata said a moment earlier; one at
    /// it is read whole.
    #[test]
    fn a_file_read_past_the_ceiling_is_refused_by_the_read() {
        let dir = std::env::temp_dir().join(format!("rdex-read-at-most-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("grown.dll");
        std::fs::write(&path, [0x4Du8; 17]).expect("the file");
        let refused = read_at_most(&path, 16).expect_err("17 bytes against a ceiling of 16");
        assert!(
            refused.to_string().contains("reads past 16 bytes"),
            "{refused:#}"
        );
        assert_eq!(read_at_most(&path, 17).expect("at the ceiling").len(), 17);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Task K3h-d (mutation sweep): the size ceiling is inclusive, and a
    /// file past it is refused by its metadata, as `TooLarge` naming its
    /// length, before a byte is read (the read's own `ChangedWhileRead` is
    /// for a file that grew between the two).
    #[test]
    fn a_file_at_the_size_ceiling_is_read_and_one_past_it_is_too_large() {
        let dir = std::env::temp_dir().join(format!("rdex-capped-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let at = dir.join("at.dll");
        let past = dir.join("past.dll");
        std::fs::write(&at, [0x4Du8; 16]).expect("the file");
        std::fs::write(&past, [0x4Du8; 17]).expect("the file");
        let never = Checkpoint::never();
        let read = cancel::uncancelled(read_candidate_capped(&at, 16, &never));
        assert_eq!(read.expect("at the ceiling").map(|b| b.len()), Some(16));
        let refused = cancel::uncancelled(read_candidate_capped(&past, 16, &never));
        match refused {
            Err(DiskImageRefusal::TooLarge { len, limit, .. }) => {
                assert_eq!((len, limit), (17, 16))
            }
            other => panic!("17 bytes against a ceiling of 16: {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A reader that answers each call from a script: an error, or bytes.
    struct Scripted(std::collections::VecDeque<std::io::Result<Vec<u8>>>);

    impl std::io::Read for Scripted {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            match self.0.pop_front() {
                None => Ok(0),
                Some(Err(error)) => Err(error),
                Some(Ok(bytes)) => {
                    buf[..bytes.len()].copy_from_slice(&bytes);
                    Ok(bytes.len())
                }
            }
        }
    }

    /// Task K3h-d (mutation sweep): an interrupted read is asked again and
    /// the file is read whole; any other error refuses it as unreadable,
    /// naming the error, and is never retried into an answer.
    #[test]
    fn an_interrupted_read_is_retried_and_another_error_refuses_the_file() {
        use std::io::{Error, ErrorKind};
        let path = Path::new("scripted.dll");
        let never = Checkpoint::never();
        let script = |first: Error| {
            Scripted(
                vec![Err(first), Ok(b"MZ".to_vec()), Ok(b"..".to_vec())]
                    .into_iter()
                    .collect(),
            )
        };
        let interrupted = Error::new(ErrorKind::Interrupted, "a signal");
        let read = cancel::uncancelled(read_capped(script(interrupted), path, 16, 0, &never));
        assert_eq!(read.expect("retried").as_slice(), b"MZ..");
        let broken = Error::other("the disk went away");
        let refused = cancel::uncancelled(read_capped(script(broken), path, 16, 0, &never));
        match refused {
            Err(DiskImageRefusal::Unreadable { error, .. }) => {
                assert!(error.contains("the disk went away"), "{error}")
            }
            other => panic!("another error is a refusal: {other:?}"),
        }
    }

    /// What listed modules `(base, claimed, proven)` cover, as the door builds it:
    /// a proven one's header and allocation both declare its claim, an unproven
    /// one's are not captured.
    fn cover_of(listed: &[(u64, u64, bool)]) -> (module_set::SweepSkip, module_set::ClaimIndex) {
        let modules: Vec<module_set::SetModule> = listed
            .iter()
            .map(|&(base, size, proven)| module_set::SetModule {
                base,
                size,
                provenance: module_set::ModuleProvenance::Listed,
                header_verdict: module_set::HeaderVerdict::Undecided,
                name: None,
                other_names: Vec::new(),
                extent: module_set::ModuleExtent {
                    claimed: size,
                    header: proven.then_some(size),
                    allocation: proven.then_some(size),
                    typed: None,
                },
                bytes: module_set::ModuleCapture {
                    captured: 0,
                    header: false,
                },
            })
            .collect();
        (
            module_set::SweepSkip::new(
                &modules,
                listed.iter().map(|&(base, _, _)| base).collect(),
                std::collections::HashSet::new(),
            ),
            module_set::ClaimIndex::new(&modules),
        )
    }

    /// The images the region types show, every allocation base read — what the
    /// door builds for a dump whose writer records them.
    fn runs_of(rows: &[InfoRow]) -> Vec<module_set::ImageRun> {
        module_set::image_runs(
            rows,
            &std::collections::HashMap::new(),
            |_| None,
            &[],
            |_| true,
        )
    }

    /// The whole memory-info pass, by the **linear rules H1 replaced** — the
    /// `covered` and in-an-image tests (linear `any`) and the holding row
    /// (linear `find`), over the same images and the same judgement, assembled
    /// in the same order — kept here as the reference the indexed pass is held
    /// to.
    fn memory_info_evidence_linear(
        rows: &[InfoRow],
        runs: &[module_set::ImageRun],
        listed: &[(u64, u64, bool)],
        candidates: &[(u64, u16, u32)],
    ) -> Vec<HiddenModule> {
        let inside = |address: u64, base: u64, size: u64| {
            address >= base && u128::from(address) < u128::from(base) + u128::from(size)
        };
        // A listed base, or a proven extent off a 64 KiB boundary.
        let absorbed = |address: u64| {
            listed.iter().any(|&(base, size, proven)| {
                base == address
                    || (proven && inside(address, base, size) && !address.is_multiple_of(0x1_0000))
            })
        };
        let claimed = |address: u64| {
            listed
                .iter()
                .any(|&(base, size, _)| base != address && inside(address, base, size))
        };
        let mut found = Vec::new();
        for run in runs {
            let mapping = run.header.is_some() && run.base.is_multiple_of(0x1_0000);
            if absorbed(run.base) || (claimed(run.base) && !mapping) {
                continue;
            }
            found.push(HiddenModule {
                base: run.base,
                size: run.size(),
                evidence: HiddenEvidence::ImageRegionNotInList {
                    region: (run.base, run.extent),
                    section_count: None,
                },
            });
        }
        for &(base, sections, size_of_image) in candidates {
            let in_an_image = runs
                .iter()
                .any(|run| base >= run.base && base - run.base < run.extent);
            if in_an_image || absorbed(base) {
                continue;
            }
            let holding = rows
                .iter()
                .find(|row| row.base <= base && row.end().is_some_and(|end| base < end));
            let own = holding
                .map(|row| row.state == MEM_COMMIT && row.protection & PAGE_EXECUTE_ANY != 0);
            // The holding row's allocation where it is consistent, or the
            // header's own address, linear: any committed executable row naming
            // either. (Consistency itself is `consistent_allocation_bases`'s,
            // tested on its own.)
            let consistent = consistent_allocation_bases(rows);
            let names = |allocation: u64| {
                rows.iter().any(|row| {
                    row.allocation_base == allocation
                        && row.state == MEM_COMMIT
                        && row.protection & PAGE_EXECUTE_ANY != 0
                })
            };
            let allocation = holding.map(|holding| {
                let index = rows
                    .iter()
                    .position(|row| std::ptr::eq(row, holding))
                    .expect("a row of rows");
                (consistent[index] && names(holding.allocation_base)) || names(base)
            });
            // The data view, linear: every consistent row naming the holding
            // row's allocation is MEM_MAPPED with no execute bit in either field.
            let data_view = holding.is_some_and(|holding| {
                let index = rows
                    .iter()
                    .position(|row| std::ptr::eq(row, holding))
                    .expect("a row of rows");
                consistent[index]
                    && rows.iter().zip(&consistent).all(|(row, &consistent)| {
                        !consistent
                            || row.allocation_base != holding.allocation_base
                            || (row.kind == MEM_MAPPED
                                && (row.protection | row.allocation_protection) & PAGE_EXECUTE_ANY
                                    == 0)
                    })
            });
            let verdict = module_set::judge_header(
                module_set::HeaderWitness {
                    own,
                    allocation,
                    data_view,
                    kind: holding.map(|row| row.kind),
                },
                || HeaderLayout::Undecided,
            );
            if matches!(verdict, module_set::SweptHeader::DataMemory)
                || (!verdict.by_the_memory_manager() && claimed(base))
            {
                continue;
            }
            found.push(HiddenModule {
                base,
                size: u64::from(size_of_image),
                evidence: HiddenEvidence::PeHeaderInRegionNotInList {
                    section_count: sections,
                },
            });
        }
        found
    }

    /// Item 4 (fix round 1): the indexed pass answers exactly what the
    /// linear rules it replaced answer, on a seeded battery of dump-shaped
    /// row sets — many modules, allocations split across several rows,
    /// overlaps, uncovered images, high addresses. `hidden_modules_test`
    /// pins the whole public function on live dumps; this pins that the
    /// index did not change *what* it computes, on inputs a live dump
    /// (whose base addresses differ every run) cannot pin deterministically.
    #[test]
    fn the_indexed_memory_info_pass_equals_the_linear_rules_on_dump_shaped_data() {
        // SplitMix64, so the battery is deterministic.
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = || {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };

        for case in 0..200 {
            let row_count = 1 + (next() % 400) as usize;
            let mut rows = Vec::with_capacity(row_count);
            // A pool of allocation bases, so several rows share an allocation.
            let bases: Vec<u64> = (0..1 + (next() % 40))
                .map(|_| (next() % 0x40) * 0x1_0000 + 0x1_0000)
                .collect();
            for _ in 0..row_count {
                let allocation_base = bases[(next() % bases.len() as u64) as usize];
                // base at or after the allocation most of the time, sometimes
                // before it (an inconsistent row), sometimes very high.
                let base = match next() % 8 {
                    0 => allocation_base.wrapping_sub((next() % 0x2000) * 0x1000),
                    1 => u64::MAX - (next() % 0x4000) * 0x1000,
                    _ => allocation_base + (next() % 0x20) * 0x1000,
                };
                let size = (next() % 0x40) * 0x1000;
                let state_word = if next() % 4 == 0 {
                    0x1_0000
                } else {
                    MEM_COMMIT
                }; // MEM_FREE
                let kind = match next() % 3 {
                    0 => MEM_IMAGE,
                    1 => 0x2_0000, // MEM_PRIVATE
                    _ => 0x4_0000, // MEM_MAPPED
                };
                let protection = if next() % 2 == 0 { 0x20 } else { 0x04 };
                rows.push(InfoRow {
                    base,
                    allocation_base,
                    size,
                    state: state_word,
                    protection,
                    kind,
                    allocation_protection: 0,
                });
            }
            // A module list covering some allocations.
            let mut listed: Vec<(u64, u64, bool)> = Vec::new();
            for &base in &bases {
                if next() % 2 == 0 {
                    listed.push((base, (1 + next() % 0x18) * 0x1000, next() % 2 == 0));
                }
            }
            // Header candidates at page starts, ascending (as header_sweep
            // returns them), some inside images, some not.
            let mut candidates: Vec<(u64, u16, u32)> = (0..next() % 30)
                .map(|_| {
                    let base = (next() % 0x50) * 0x1_0000 + (next() % 0x10) * 0x1000;
                    (base, (next() % 8) as u16, ((next() % 0x40) * 0x1000) as u32)
                })
                .collect();
            candidates.sort_unstable();
            candidates.dedup_by_key(|&mut (base, _, _)| base);

            let (skip, claims) = cover_of(&listed);
            let runs = runs_of(&rows);
            let mut diagnostics = Diagnostics::new();
            let indexed = memory_info_evidence(
                &rows,
                &runs,
                &skip,
                &claims,
                &candidates,
                |_| true,
                |_| None,
                |_| HeaderLayout::Undecided,
                &mut diagnostics,
            );
            let linear = memory_info_evidence_linear(&rows, &runs, &listed, &candidates);
            assert_eq!(
                indexed,
                linear,
                "case {case}: the indexed pass and the linear rules disagree on {} rows, {} modules, {} candidates",
                rows.len(),
                listed.len(),
                candidates.len()
            );
        }
    }

    #[test]
    fn nt_symbol_path_contributes_its_local_directories_and_nothing_remote() {
        let directories = nt_symbol_path_directories(
            r"srv*C:\symbols*https://msdl.microsoft.com/download/symbols; D:\local ;cache*E:\cache;symsrv*symsrv.dll*F:\store*http://x",
        );
        assert_eq!(
            directories,
            [
                PathBuf::from(r"C:\symbols"),
                PathBuf::from(r"D:\local"),
                PathBuf::from(r"E:\cache"),
                PathBuf::from(r"F:\store"),
            ]
        );
    }

    fn identity(name: &str, time_date_stamp: u32, size_of_image: u32) -> ModuleIdentity {
        ModuleIdentity {
            path: format!(r"C:\Windows\System32\{name}"),
            file_name: name.to_string(),
            base: 0x7ff0_0000_0000,
            size_of_image,
            time_date_stamp,
            pdb: None,
        }
    }

    /// The image key is `symstore`'s: the stamp as eight upper-case hex
    /// digits, the size in lower-case hex without padding; both layouts, and
    /// a non-ASCII name does not split a character for the two-tier prefix.
    #[test]
    fn the_store_candidates_are_the_image_key_in_both_layouts() {
        let stores = [PathBuf::from("S")];
        let candidates = identity("ntdll.dll", 0x0a1b_2c3d, 0x1f_6000).candidates(&stores);
        assert_eq!(
            candidates,
            [
                PathBuf::from("S")
                    .join("ntdll.dll")
                    .join("0A1B2C3D1f6000")
                    .join("ntdll.dll"),
                PathBuf::from("S")
                    .join("nt")
                    .join("ntdll.dll")
                    .join("0A1B2C3D1f6000")
                    .join("ntdll.dll"),
            ]
        );
        let wide = identity("\u{44f}\u{434}\u{440}\u{43e}.dll", 1, 2).candidates(&stores);
        assert_eq!(wide.len(), 2);
    }

    fn entry(base: u64, name: &str) -> LdrEntry {
        LdrEntry {
            entry: base + 0x10,
            base,
            size: 0x1000,
            name: name.to_string(),
            full_name: format!(r"C:\{name}"),
            flags: 0x0028_a2cc,
        }
    }

    /// Each `Ldr` evidence, on lists built to show it: the exe (base 1)
    /// absent from `InInitializationOrder` and nothing said; `b.dll`
    /// unlinked from `InMemoryOrder`; `c.dll` in the loader's lists and not
    /// the dump's; `d.dll` in the dump's list and none of the loader's.
    #[test]
    fn each_ldr_evidence_is_named_and_the_process_image_is_exempt_from_init_order() {
        let exe = entry(0x1000, "a.exe");
        let b = entry(0x2000, "b.dll");
        let c = entry(0x3000, "c.dll");
        let lists = [
            vec![exe.clone(), b.clone(), c.clone()],
            vec![exe.clone(), c.clone()],
            vec![b.clone(), c.clone()],
        ];
        let listed = vec![
            (0x1000, 0x1000, "a.exe".to_string()),
            (0x2000, 0x1000, "b.dll".to_string()),
            (0x4000, 0x1000, "d.dll".to_string()),
        ];
        let found = ldr_evidence(&lists, 0x1000, &listed);
        assert_eq!(
            found,
            [
                HiddenModule {
                    base: 0x2000,
                    size: 0x1000,
                    evidence: HiddenEvidence::UnlinkedFromLdrList {
                        which: LdrList::InMemoryOrder,
                        name: "b.dll".into(),
                    },
                },
                HiddenModule {
                    base: 0x3000,
                    size: 0x1000,
                    evidence: HiddenEvidence::InLdrNotInList {
                        name: "c.dll".into()
                    },
                },
                HiddenModule {
                    base: 0x4000,
                    size: 0x1000,
                    evidence: HiddenEvidence::InListNotInLdr {
                        name: "d.dll".into()
                    },
                },
            ]
        );
    }

    /// A page is a header only with `PE\0\0` at its `e_lfanew`.
    #[test]
    fn a_page_is_a_header_only_with_the_pe_signature_where_e_lfanew_says() {
        let mut page = vec![0u8; 0x1000];
        page[0..2].copy_from_slice(b"MZ");
        page[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        assert_eq!(pe_header_at(&page), None, "MZ alone");
        page[0x80..0x84].copy_from_slice(b"PE\0\0");
        page[0x86..0x88].copy_from_slice(&3u16.to_le_bytes());
        page[0x80 + 24 + 56..0x80 + 24 + 60].copy_from_slice(&0x5000u32.to_le_bytes());
        assert_eq!(pe_header_at(&page), Some((3, 0x5000)));
        page[0x3c..0x40].copy_from_slice(&0x2000u32.to_le_bytes());
        assert_eq!(pe_header_at(&page), None, "e_lfanew past the page");
    }

    /// A file whose stamp or size is not the module's is not the module —
    /// held on this test binary's own image, a PE on Windows (the only host
    /// the case is compiled for; review N3: it used to return silently).
    #[cfg(windows)]
    #[test]
    fn a_file_with_another_stamp_or_size_is_not_the_module() {
        let file = std::fs::read(std::env::current_exe().expect("the test binary's path"))
            .expect("the test binary is readable");
        let image = PeImage::load(&file).expect("the test binary is a PE this loader maps");
        let stamp = image.time_date_stamp();
        let size = image.size_of_image() as u32;
        assert_eq!(identity("x.exe", stamp, size).mismatch(&image), None);
        assert!(
            identity("x.exe", stamp ^ 1, size)
                .mismatch(&image)
                .is_some_and(|why| why.contains("TimeDateStamp"))
        );
        assert!(
            identity("x.exe", stamp, size + 0x1000)
                .mismatch(&image)
                .is_some_and(|why| why.contains("SizeOfImage"))
        );
    }

    /// M1: the RSDS record is compared too — a GUID one byte off, or the
    /// same GUID at another age, is another build. Held on this test
    /// binary's own CodeView record, a PE only on Windows — the only host
    /// the case is compiled for (review N3: it used to return silently
    /// where the binary could not be read or loaded).
    #[cfg(windows)]
    #[test]
    fn a_file_with_another_rsds_guid_or_age_is_not_the_module() {
        let file = std::fs::read(std::env::current_exe().expect("the test binary's path"))
            .expect("the test binary is readable");
        let image = PeImage::load(&file).expect("the test binary is a PE this loader maps");
        let (guid, age) = read_pe_debug_directory(&image)
            .expect("the test binary's debug directory")
            .into_iter()
            .find_map(|entry| match entry.payload {
                DebugPayload::CodeView(info) => Some((info.guid, info.age)),
                _ => None,
            })
            .expect("rustc links an RSDS record into the test binary");
        let mut module = identity(
            "x.exe",
            image.time_date_stamp(),
            image.size_of_image() as u32,
        );
        module.pdb = Some((guid, age));
        assert_eq!(module.mismatch(&image), None);
        let mut flipped = guid;
        flipped[5] ^= 0x01;
        module.pdb = Some((flipped, age));
        assert!(
            module
                .mismatch(&image)
                .is_some_and(|why| why.contains("RSDS"))
        );
        module.pdb = Some((guid, age.wrapping_add(1)));
        assert!(
            module
                .mismatch(&image)
                .is_some_and(|why| why.contains("RSDS"))
        );
    }

    /// I6: every shape a dump could record that is not a drive-absolute
    /// path is refused by name; the drive-absolute ones are opened.
    #[test]
    fn a_recorded_path_is_opened_only_when_it_is_drive_absolute() {
        for path in [
            r"C:\Windows\System32\ntdll.dll",
            "C:/Windows/System32/ntdll.dll",
            r"\\?\C:\Windows\System32\ntdll.dll",
        ] {
            assert_eq!(recorded_path_refusal(path), None, "{path}");
        }
        for (path, why) in [
            (r"\\attacker\share\ntdll.dll", "UNC"),
            ("//attacker/share/ntdll.dll", "UNC"),
            (r"\\?\UNC\attacker\share\ntdll.dll", "UNC"),
            (r"\\.\PhysicalDrive0", "device"),
            (r"\\?\GLOBALROOT\Device\HarddiskVolume1\x.dll", "device"),
            (r"\??\C:\x.dll", "NT object-manager"),
            (r"ntdll.dll", "relative"),
            (r"..\..\x.dll", "relative"),
            (r"C:x.dll", "relative"),
            (r"\Windows\x.dll", "relative"),
        ] {
            let refusal = recorded_path_refusal(path).unwrap_or_else(|| panic!("{path} opened"));
            assert!(refusal.contains(why), "{path}: {refusal}");
        }
        for name in ["", ".", "..", "x.dll:stream", "C:"] {
            assert!(!usable_file_name(name), "{name:?}");
        }
        assert!(usable_file_name("ntdll.dll"));
    }

    fn row(base: u64, allocation_base: u64, size: u64, protection: u32, kind: u32) -> InfoRow {
        InfoRow {
            base,
            allocation_base,
            size,
            state: MEM_COMMIT,
            protection,
            kind,
            allocation_protection: 0,
        }
    }

    /// N1: the strict door refuses a result from which a memory-info row
    /// was left out (`PE0076`), as it does for `PE0074` and `PE0075`; the
    /// same findings with no such diagnostic pass through unchanged.
    #[test]
    fn an_inconsistent_memory_info_row_refuses_the_strict_door_and_not_the_lenient_one() {
        // Review N1: the lenient door's diagnostics, as a dump with one
        // row that cannot belong to its allocation produces them.
        let rows = [row(0x0f_0000, 0x10_0000, 0x1000, 0x02, MEM_IMAGE)];
        let mut diagnostics = Diagnostics::new();
        assert_eq!(image_allocations(&rows, &mut diagnostics), []);
        let found = vec![HiddenModule {
            base: 0x20_0000,
            size: 0x1000,
            evidence: HiddenEvidence::PeHeaderInRegionNotInList { section_count: 3 },
        }];
        let error = strict(found.clone(), &diagnostics)
            .expect_err("the strict door must refuse a result with a row left out")
            .to_string();
        assert!(
            error.contains("cannot belong to its AllocationBase"),
            "{error}"
        );
        assert_eq!(strict(found.clone(), &Diagnostics::new()).unwrap(), found);
    }

    /// Review N2: the `PE0075` names its cause — absent, or present and not
    /// readable — and never says "written without" for the second.
    #[test]
    fn the_memory_info_refusal_names_absent_apart_from_unreadable() {
        let absent = memory_info_refusal(&minidump::Error::StreamNotFound);
        assert_eq!(absent.code, MEMORY_INFO_ABSENT);
        assert!(
            absent
                .message
                .contains("written without MiniDumpWithFullMemoryInfo")
        );
        let unreadable = memory_info_refusal(&minidump::Error::StreamReadFailure);
        assert_eq!(unreadable.code, MEMORY_INFO_ABSENT);
        assert!(
            unreadable.message.contains("present but cannot be read"),
            "{}",
            unreadable.message
        );
        assert!(!unreadable.message.contains("written without"));
    }

    /// I4: a row that ends below its allocation, or past the address space,
    /// is named and left out — never an extent made by wrapping.
    #[test]
    fn an_inconsistent_memory_info_row_is_named_and_left_out() {
        let rows = [
            row(0x10_0000, 0x10_0000, 0x1000, 0x02, MEM_IMAGE),
            row(0x10_1000, 0x10_0000, 0x3000, 0x20, MEM_IMAGE),
            // Same allocation, but begins below it: the wrap of review I4.
            row(0x0f_0000, 0x10_0000, 0x1000, 0x02, MEM_IMAGE),
            row(u64::MAX - 0xfff, 0x20_0000, 0x2000, 0x02, MEM_IMAGE),
        ];
        let mut diagnostics = Diagnostics::new();
        let allocations = image_allocations(&rows, &mut diagnostics);
        assert_eq!(allocations, [(0x10_0000, 0x4000)]);
        assert_eq!(diagnostics.by_code(MEMORY_INFO_ROW_INCONSISTENT).len(), 2);
    }

    /// An image's allocation is every row of it, the reserved ones too: a
    /// 32-bit `kernel32.dll` linked with 64 KiB section alignment has reserved
    /// space after its last committed section, inside its `SizeOfImage`
    /// (witness corpus, 2026-10-09: committed rows end 0xe5000 in, the
    /// reserved rows 0xf3000, `SizeOfImage` 0xf0000). An allocation with no
    /// committed `MEM_IMAGE` row is still none, and a free row is no part of
    /// one.
    #[test]
    fn an_image_allocation_reaches_its_reserved_rows() {
        let reserved = |base: u64, allocation_base: u64, size: u64| InfoRow {
            state: MEM_RESERVE,
            ..row(base, allocation_base, size, 0, MEM_IMAGE)
        };
        let rows = [
            row(0x10_0000, 0x10_0000, 0x1000, 0x02, MEM_IMAGE),
            reserved(0x10_1000, 0x10_0000, 0xf000),
            row(0x11_0000, 0x10_0000, 0x5000, 0x20, MEM_IMAGE),
            reserved(0x11_5000, 0x10_0000, 0xe000),
            // Reserved only: no committed row, no allocation.
            reserved(0x20_0000, 0x20_0000, 0x4000),
            // A free row naming the allocation is not part of it.
            InfoRow {
                state: 0x1_0000,
                ..row(0x30_0000, 0x30_0000, 0x1000, 0x02, MEM_IMAGE)
            },
            // A committed row of another type is no image allocation.
            row(0x40_0000, 0x40_0000, 0x1000, 0x02, 0x2_0000),
        ];
        let mut diagnostics = Diagnostics::new();
        assert_eq!(
            image_allocations(&rows, &mut diagnostics),
            [(0x10_0000, 0x2_3000)]
        );
        assert!(diagnostics.is_empty(), "{diagnostics}");
    }

    /// A claim is never confirmed across another image's start: a captured PE
    /// header on a 64 KiB granule, or a known base, strictly inside the
    /// claimed range is foreign to it wherever the typed run ends — here the
    /// run ends 0x4000 short of that header, inside the one-granule allowance
    /// `confirms` gives a 64 KiB-aligned image's last section.
    #[test]
    fn a_typed_run_short_of_a_foreign_header_does_not_confirm_the_claim() {
        let base = 0x1000_0000u64;
        let claimed = 0x5_b000u64;
        let foreign = base + 0x5_0000;
        let run = module_set::ImageRun {
            base,
            extent: 0x4_c000,
            header: Some(claimed),
            known: true,
            foreign: None,
        };
        // Without the start, the allowance confirms the claim.
        let blind = module_set::ExtentWitnesses::new(None, Vec::new(), &[run], Vec::new());
        assert!(blind.extent(base, claimed, Some(claimed)).is_proven());
        // Its own base and the claim's end are not inside it.
        let edges =
            module_set::ExtentWitnesses::new(None, Vec::new(), &[run], vec![base, base + claimed]);
        assert!(edges.extent(base, claimed, Some(claimed)).is_proven());
        let seen = module_set::ExtentWitnesses::new(
            None,
            Vec::new(),
            &[run],
            vec![base + claimed, foreign, base],
        );
        let extent = seen.extent(base, claimed, Some(claimed));
        assert_eq!(extent.typed.and_then(|typed| typed.foreign), Some(foreign));
        assert!(
            !extent.is_proven() && extent.is_contradicted(),
            "{extent:?}"
        );
        // A foreign row the run already met, earlier, is kept.
        let met = module_set::ImageRun {
            foreign: Some(base + 0x2_0000),
            ..run
        };
        let both = module_set::ExtentWitnesses::new(None, Vec::new(), &[met], vec![foreign]);
        assert_eq!(
            both.extent(base, claimed, Some(claimed))
                .typed
                .and_then(|typed| typed.foreign),
            Some(base + 0x2_0000)
        );
    }

    /// I3: the allocation that counts is the candidate's own, by
    /// `AllocationBase` — a neighbour's code does not make a data-only header
    /// a mapped image, however far its `SizeOfImage` claims to reach.
    /// What the memory-info list says about a header, for the one judgement
    /// both doors make: its own region's protection always, its allocation's
    /// only where that row's `AllocationBase` is read, and nothing where no row
    /// holds it.
    #[test]
    fn a_headers_witnesses_are_its_own_region_and_its_read_allocation() {
        let row = |base: u64, allocation_base: u64, protection: u32| InfoRow {
            base,
            allocation_base,
            size: 0x1000,
            state: MEM_COMMIT,
            protection,
            kind: 0x2_0000,
            allocation_protection: 0,
        };
        let rows = [
            row(0x10_0000, 0x10_0000, 0x04),
            row(0x10_1000, 0x10_0000, 0x20),
            row(0x20_0000, 0x20_0000, 0x40),
            row(0x30_0000, 0x30_0000, 0x04),
            InfoRow {
                state: 0x2000,
                ..row(0x40_0000, 0x40_0000, 0x20)
            },
        ];
        let addresses = [0x10_0000, 0x20_0000, 0x30_0000, 0x40_0000, 0x50_0000];
        assert_eq!(
            pair(&header_witnesses(&rows, &addresses, |_| true)),
            [
                (Some(false), Some(true)),
                (Some(true), Some(true)),
                (Some(false), Some(false)),
                (Some(false), Some(false)),
                (None, None),
            ]
        );
        assert_eq!(
            pair(&header_witnesses(&rows, &addresses, |row| row.base != 0x10_0000)),
            [
                (Some(false), Some(true)),
                (Some(true), Some(true)),
                (Some(false), Some(false)),
                (Some(false), Some(false)),
                (None, None),
            ],
            "an allocation base not read: the header's own address is still an executable allocation"
        );

        // Fix round M-FINAL, C1: the header row's AllocationBase edited to name
        // an allocation nothing executable names — read as no allocation, and
        // the header's own address still names the executable one.
        let mut forged = rows;
        forged[0].allocation_base = 0x1_0000;
        assert_eq!(
            pair(&header_witnesses(&forged, &[0x10_0000], |_| true)),
            [(Some(false), Some(true))]
        );
        // And a header whose own address no executable row names, in a row
        // whose AllocationBase names an executable allocation it has no chain to:
        // inconsistent, not read.
        let rows = [
            row(0x60_0000, 0x60_0000, 0x20),
            row(0x70_0000, 0x60_0000, 0x04),
        ];
        assert_eq!(
            pair(&header_witnesses(&rows, &[0x70_0000], |_| true)),
            [(Some(false), Some(false))]
        );
        // With the chain in place it is read.
        let rows = [
            row(0x60_0000, 0x60_0000, 0x20),
            InfoRow {
                size: 0x10_0000 - 0x1000,
                ..row(0x60_1000, 0x60_0000, 0x04)
            },
            row(0x70_0000, 0x60_0000, 0x04),
        ];
        assert_eq!(
            pair(&header_witnesses(&rows, &[0x70_0000], |_| true)),
            [(Some(false), Some(true))]
        );
    }

    /// `(own, allocation)` of each witness.
    fn pair(witnesses: &[module_set::HeaderWitness]) -> Vec<(Option<bool>, Option<bool>)> {
        witnesses
            .iter()
            .map(|witness| (witness.own, witness.allocation))
            .collect()
    }

    /// Fix round M-FINAL2, I-C: a header is in a data-file view only when every
    /// consistent row of its allocation is `MEM_MAPPED` with no execute bit in
    /// `Protect` or `AllocationProtect` — one row of another type, one execute
    /// bit in either field, or a holding row whose allocation is not read
    /// consistently, and it is not.
    #[test]
    fn a_data_view_is_every_row_of_the_allocation_mapped_and_not_executable() {
        let row = |base: u64,
                   allocation_base: u64,
                   kind: u32,
                   protection: u32,
                   allocation_protection: u32| InfoRow {
            base,
            allocation_base,
            size: 0x1000,
            state: MEM_COMMIT,
            protection,
            kind,
            allocation_protection,
        };
        let view = |rows: &[InfoRow]| -> (bool, Option<u32>) {
            let witness = header_witnesses(rows, &[0x10_0000], |_| true)[0];
            (witness.data_view, witness.kind)
        };
        let mapped = [
            row(0x10_0000, 0x10_0000, MEM_MAPPED, 0x02, 0x02),
            row(0x10_1000, 0x10_0000, MEM_MAPPED, 0x04, 0x02),
        ];
        assert_eq!(view(&mapped), (true, Some(MEM_MAPPED)));
        let mut private = mapped;
        private[1].kind = MEM_PRIVATE;
        assert!(!view(&private).0, "every row, not the header's alone");
        let mut executable = mapped;
        executable[1].protection = 0x20;
        assert!(!view(&executable).0, "no execute bit in Protect");
        let mut allocated_executable = mapped;
        allocated_executable[0].allocation_protection = 0x40;
        assert!(!view(&allocated_executable).0, "nor in AllocationProtect");
        // The same execute bit in both fields — the common case, a view mapped
        // and allocated execute-read — is still an execute bit.
        let mut both = mapped;
        both[1].protection = 0x20;
        both[1].allocation_protection = 0x20;
        assert!(!view(&both).0, "an execute bit in both fields");
        let mut forged = mapped;
        forged[0].allocation_base = 0x1_0000;
        assert!(
            !view(&forged).0,
            "an inconsistent allocation base is no view"
        );
        // A row of another allocation is not this one's.
        let mut neighbour = mapped.to_vec();
        neighbour.push(row(0x20_0000, 0x20_0000, MEM_PRIVATE, 0x40, 0x40));
        assert!(view(&neighbour).0);
        assert_eq!(
            header_witnesses(&mapped, &[0x30_0000], |_| true)[0],
            module_set::HeaderWitness::default(),
            "no row holds it"
        );
    }

    /// S1: `data_view` counts only rows whose `AllocationBase` is read. A writer
    /// that does not record the field leaves each row its own base, so a mapped
    /// read-write header beside an executable row of the same mapping looks
    /// like a one-row data view. It is undecided, not data memory. The same
    /// rows with the field read and no execute bit stay a data view.
    #[test]
    fn an_untrusted_allocation_is_not_a_data_view() {
        let row = |base: u64, allocation_base: u64, protection: u32| InfoRow {
            base,
            allocation_base,
            size: 0x1000,
            state: MEM_COMMIT,
            protection,
            kind: MEM_MAPPED,
            allocation_protection: 0x02,
        };
        // The writer stores each row's own base in AllocationBase. The header
        // is mapped and read-write; the next page of the mapping is executable.
        let rows = [
            row(0x10_0000, 0x10_0000, 0x02),
            row(0x10_1000, 0x10_1000, 0x20),
        ];
        let untrusted = header_witnesses(&rows, &[0x10_0000], |_| false);
        assert!(
            !untrusted[0].data_view,
            "an unread AllocationBase is not a data view"
        );
        assert_eq!(
            module_set::judge_header(untrusted[0], || module_set::HeaderLayout::FileLayout),
            module_set::SweptHeader::Undecided
        );
        // One shared base the writer did record, with an execute bit: not data.
        let shared = [
            row(0x10_0000, 0x10_0000, 0x02),
            row(0x10_1000, 0x10_0000, 0x20),
        ];
        let mixed = header_witnesses(&shared, &[0x10_0000], |_| true);
        assert!(!mixed[0].data_view);
        assert_ne!(
            module_set::judge_header(mixed[0], || module_set::HeaderLayout::Mapped),
            module_set::SweptHeader::DataMemory
        );
        let quiet = [
            row(0x10_0000, 0x10_0000, 0x02),
            row(0x10_1000, 0x10_0000, 0x04),
        ];
        let trusted = header_witnesses(&quiet, &[0x10_0000], |_| true);
        assert!(trusted[0].data_view);
        assert_eq!(
            module_set::judge_header(trusted[0], || module_set::HeaderLayout::FileLayout),
            module_set::SweptHeader::DataMemory
        );
    }

    /// An `AllocationBase` is read only when it is at or below its row and a
    /// contiguous chain of rows naming it starts there.
    #[test]
    fn an_allocation_base_is_consistent_only_through_a_contiguous_chain() {
        let row = |base: u64, size: u64, allocation_base: u64| InfoRow {
            base,
            allocation_base,
            size,
            state: MEM_COMMIT,
            protection: 0x04,
            kind: 0x2_0000,
            allocation_protection: 0,
        };
        let rows = [
            row(0x3000, 0x1000, 0x1000),
            row(0x1000, 0x1000, 0x1000),
            row(0x2000, 0x1000, 0x1000),
            // A gap before it: no chain.
            row(0x5000, 0x1000, 0x1000),
            // Above itself.
            row(0x6000, 0x1000, 0x7000),
            // The chain names another allocation before it.
            row(0x7000, 0x1000, 0x6000),
        ];
        assert_eq!(
            consistent_allocation_bases(&rows),
            [true, true, true, false, false, false]
        );
    }

    /// The coordinator's ruling on `8a1ef053`, at the unit seam: a listed
    /// module's **claimed** range covers nothing. Inside a claim nothing
    /// proves, an image region is undecided (`PE0230`, no finding) unless a
    /// captured header begins it on a 64 KiB boundary, which is a finding; a
    /// header the memory manager calls a module is a finding, one it does not
    /// decide is undecided. A proven extent absorbs what is inside it off the
    /// boundary, and nothing on it.
    #[test]
    fn a_claimed_range_covers_nothing_and_a_proven_one_nothing_on_a_granule() {
        let image = |base: u64, header: Option<u64>| module_set::ImageRun {
            base,
            extent: 0x1000,
            header,
            known: false,
            foreign: None,
        };
        let row = |base: u64, protection: u32| InfoRow {
            base,
            allocation_base: base,
            size: 0x1000,
            state: MEM_COMMIT,
            protection,
            kind: 0x2_0000,
            allocation_protection: 0,
        };
        // Unproven: 0x100_0000 claims 16 MiB. Proven: 0x400_0000, 0x40_0000 bytes.
        let (skip, claims) = cover_of(&[
            (0x100_0000, 0x100_0000, false),
            (0x400_0000, 0x40_0000, true),
        ]);
        let runs = [
            // Inside the claim, no header: undecided.
            image(0x100_1000, None),
            // A header on a granule inside the claim: a finding.
            image(0x110_0000, Some(0x1000)),
            // A header off a granule inside the claim: undecided.
            image(0x110_1000, Some(0x1000)),
            // Inside the proven extent: absorbed.
            image(0x400_1000, None),
            // A header on a granule inside it: a finding.
            image(0x410_0000, Some(0x1000)),
        ];
        let rows = [
            // Executable: the memory manager calls it a module.
            row(0x120_0000, 0x40),
            // Not executable, allocation unread: undecided inside the claim.
            row(0x121_0000, 0x04),
            // Inside the proven extent, on a granule.
            row(0x402_0000, 0x40),
            // Inside it, off a granule: absorbed.
            row(0x402_1000, 0x40),
        ];
        let candidates = [
            (0x120_0000, 1, 0x1000),
            (0x121_0000, 1, 0x1000),
            (0x402_0000, 1, 0x1000),
            (0x402_1000, 1, 0x1000),
        ];
        let mut diagnostics = Diagnostics::new();
        let found = memory_info_evidence(
            &rows,
            &runs,
            &skip,
            &claims,
            &candidates,
            |_| false,
            |_| None,
            |_| HeaderLayout::Undecided,
            &mut diagnostics,
        );
        let bases: Vec<u64> = found.iter().map(|module| module.base).collect();
        assert_eq!(bases, [0x110_0000, 0x410_0000, 0x120_0000, 0x402_0000]);
        let undecided: Vec<String> = diagnostics
            .by_code("PE0230")
            .iter()
            .map(|entry| entry.subject.clone())
            .collect();
        assert_eq!(undecided, ["0x1001000", "0x1101000", "0x1210000"]);
        assert!(
            diagnostics.by_code("PE0230")[0]
                .message
                .contains("inside the claimed range of the listed module at 0x1000000"),
            "{diagnostics}"
        );
        assert!(diagnostics.by_code("PE0226").is_empty(), "{diagnostics}");
    }

    /// S4: an off-granule header inside a `MEM_IMAGE` run whose extent is not
    /// proven is named (`PE0230`) and not reported as its own module. The same
    /// header inside a proven extent stays absorbed, with no note.
    #[test]
    fn an_off_granule_header_in_an_unproven_image_run_is_named() {
        let run = module_set::ImageRun {
            base: 0x500_0000,
            extent: 0x3000,
            header: Some(0x3000),
            known: false,
            foreign: None,
        };
        // A run below it: the note names the run the header is inside, not
        // the first run below the header.
        let below = module_set::ImageRun {
            base: 0x400_0000,
            extent: 0x2000,
            header: None,
            known: false,
            foreign: None,
        };
        let candidate = [(0x500_1000u64, 1u16, 0x1000u32)];
        let (skip, claims) = cover_of(&[]);
        let mut diagnostics = Diagnostics::new();
        let found = memory_info_evidence(
            &[],
            &[below, run],
            &skip,
            &claims,
            &candidate,
            |_| false,
            |_| None,
            |_| HeaderLayout::FileLayout,
            &mut diagnostics,
        );
        assert!(
            found.iter().all(|module| module.base != 0x500_1000),
            "{found:?}"
        );
        let notes = diagnostics.by_code("PE0230");
        assert_eq!(notes.len(), 1, "{diagnostics}");
        assert!(
            notes[0].message.contains("0x5000000"),
            "{}",
            notes[0].message
        );

        let (proven_skip, proven_claims) = cover_of(&[(0x500_0000, 0x3000, true)]);
        let mut quiet = Diagnostics::new();
        let absorbed = memory_info_evidence(
            &[],
            &[run],
            &proven_skip,
            &proven_claims,
            &candidate,
            |_| false,
            |_| None,
            |_| HeaderLayout::FileLayout,
            &mut quiet,
        );
        assert!(
            absorbed.iter().all(|module| module.base != 0x500_1000),
            "{absorbed:?}"
        );
        assert!(quiet.by_code("PE0230").is_empty(), "{quiet}");
    }

    /// The coordinator's ruling on `7881c5a7`: the strict door refuses on an
    /// undecided header (`PE0226`) and on what sits undecided inside an
    /// unproven claim (`PE0230`), by that code's own message, while the lenient
    /// door's findings beside it are unchanged. Each code alone, out of the
    /// real pass.
    #[test]
    fn the_strict_door_refuses_what_is_undecided_and_the_lenient_one_keeps_its_findings() {
        let row = |base: u64, protection: u32| InfoRow {
            base,
            allocation_base: base,
            size: 0x1000,
            state: MEM_COMMIT,
            protection,
            kind: 0x2_0000,
            allocation_protection: 0,
        };
        let rows = [row(0x120_0000, 0x40), row(0x121_0000, 0x04)];
        let candidates = [(0x120_0000, 1, 0x1000), (0x121_0000, 1, 0x1000)];
        // (listed modules, the code the undecided header gets)
        for (listed, code) in [
            (Vec::new(), "PE0226"),
            (vec![(0x100_0000u64, 0x100_0000u64, false)], "PE0230"),
        ] {
            let (skip, claims) = cover_of(&listed);
            let mut diagnostics = Diagnostics::new();
            let found = memory_info_evidence(
                &rows,
                &[],
                &skip,
                &claims,
                &candidates,
                |_| false,
                |_| None,
                |_| HeaderLayout::Undecided,
                &mut diagnostics,
            );
            assert!(
                found.iter().any(|module| module.base == 0x120_0000),
                "{code}: the lenient door keeps the decided finding: {found:x?}"
            );
            let said = diagnostics.by_code(code);
            assert_eq!(said.len(), 1, "{code}: {diagnostics}");
            let others: Vec<&str> = diagnostics.iter().map(|entry| entry.code).collect();
            assert_eq!(others, [code], "{code} alone");
            let refused = strict(found, &diagnostics).expect_err("the strict door refuses");
            assert_eq!(refused.to_string(), said[0].message, "{code}");
        }
    }

    #[test]
    fn only_the_candidates_own_allocation_can_make_it_executable() {
        const PRIVATE: u32 = 0x2_0000;
        let rows = [
            // A: a data-only header, RW.
            row(0x10_0000, 0x10_0000, 0x1_0000, 0x04, PRIVATE),
            // B: the next allocation, RX.
            row(0x11_0000, 0x11_0000, 0x1_0000, 0x20, PRIVATE),
            // C: header page read-only, code page RX, one allocation.
            row(0x20_0000, 0x20_0000, 0x1000, 0x02, PRIVATE),
            row(0x20_1000, 0x20_0000, 0x1000, 0x20, PRIVATE),
        ];
        assert_eq!(
            executable_allocations(&rows, &[0x10_0000, 0x11_0000, 0x20_0000, 0x30_0000]),
            [false, true, true, false],
            "A is RW; B is RX; C has an RX page in its own allocation; 0x300000 is in no row"
        );
    }

    /// I2 and N5: an image the loader has not initialised — `Flags`
    /// without `LDR_FLAG_PROCESS_ATTACH_CALLED` — is in `InLoadOrder` and
    /// `InMemoryOrder` and not in `InInitializationOrder`, and that is not an
    /// unlink. Two measured shapes: a `DONT_RESOLVE_DLL_REFERENCES` load
    /// (`0x0020a2c0`) and a module caught mid-load (`0x0020a2c4`, `ImageDll`
    /// set). The same absence with the bit set (`0x0028a2cc`) is.
    #[test]
    fn a_module_the_loader_never_initialised_is_not_unlinked_from_init_order() {
        let exe = entry(0x1000, "a.exe");
        let mut dont_resolve = entry(0x2000, "msimg32.dll");
        dont_resolve.flags = 0x0020_a2c0;
        let unlinked = entry(0x3000, "b.dll");
        let mut mid_load = entry(0x4000, "version.dll");
        mid_load.flags = 0x0020_a2c4;
        let lists = [
            vec![
                exe.clone(),
                dont_resolve.clone(),
                unlinked.clone(),
                mid_load.clone(),
            ],
            vec![
                exe.clone(),
                dont_resolve.clone(),
                unlinked.clone(),
                mid_load.clone(),
            ],
            vec![],
        ];
        let listed = vec![
            (0x1000, 0x1000, "a.exe".to_string()),
            (0x2000, 0x1000, "msimg32.dll".to_string()),
            (0x3000, 0x1000, "b.dll".to_string()),
            (0x4000, 0x1000, "version.dll".to_string()),
        ];
        assert_eq!(
            ldr_evidence(&lists, 0x1000, &listed),
            [HiddenModule {
                base: 0x3000,
                size: 0x1000,
                evidence: HiddenEvidence::UnlinkedFromLdrList {
                    which: LdrList::InInitializationOrder,
                    name: "b.dll".into(),
                },
            }]
        );
    }

    /// A module slot of a [`Layout`]: `(base, size, image)`.
    type SlotSpec = (u64, u64, Option<(u64, u64, Vec<(u64, u64)>)>);

    /// A synthetic dump layout for [`uncaptured_stretch`]: captured ranges,
    /// module slots and their disk images, all plain integer ranges above
    /// `top` (task R26.3).
    #[derive(Debug, Clone)]
    struct Layout {
        captured: Vec<(u64, u64)>,
        /// `(base, size, image)`, sorted by base; the image is
        /// `(base offset, len, served ranges as offsets)`.
        slots: Vec<SlotSpec>,
        /// The served ranges as absolute addresses, one list per slot.
        served: Vec<Vec<(u64, u64, Permission)>>,
    }

    impl Layout {
        fn span(slot: &SlotSpec) -> (u64, Option<u64>) {
            (slot.0, slot.0.checked_add(slot.1))
        }

        /// The dump's own answer, then the rule, as `stretch_at` combines them.
        fn stretch_at(&self, addr: u64) -> Stretch {
            if let Some(&(_, end)) = self
                .captured
                .iter()
                .find(|&&(start, end)| start <= addr && addr < end)
            {
                return Stretch::Held { end };
            }
            let next_captured = self
                .captured
                .iter()
                .map(|&(start, _)| start)
                .find(|&start| start > addr)
                .unwrap_or(u64::MAX);
            uncaptured_stretch(addr, next_captured, &self.slots, Self::span, |slot| {
                let index = self
                    .slots
                    .iter()
                    .position(|candidate| std::ptr::eq(candidate, slot))
                    .expect("a slot of this layout");
                slot.2.as_ref().map(|&(offset, len, _)| ServedView {
                    base: slot.0.saturating_add(offset),
                    len,
                    served: &self.served[index],
                })
            })
        }

        /// The per-byte truth, written as the read path decides it
        /// (`find_region`: the dump, then `fallback`), one linear scan per
        /// question and no search.
        fn held(&self, addr: u64) -> bool {
            if self
                .captured
                .iter()
                .any(|&(start, end)| start <= addr && addr < end)
            {
                return true;
            }
            let Some(index) = self.slots.iter().rposition(|slot| slot.0 <= addr) else {
                return false;
            };
            let slot = &self.slots[index];
            let Some(end) = slot.0.checked_add(slot.1) else {
                return false;
            };
            if addr >= end {
                return false;
            }
            let Some((offset, len, _)) = slot.2 else {
                return false;
            };
            let base = slot.0.saturating_add(offset);
            if addr < base || addr - base >= len {
                return false;
            }
            let served = &self.served[index];
            served
                .iter()
                .rposition(|&(start, _, _)| start <= addr)
                .is_some_and(|at| addr < served[at].1)
        }

        /// Every address where the answer may change: the most stretches a
        /// walk may take, plus one.
        fn boundaries(&self) -> usize {
            self.captured.len() * 2
                + self.slots.len() * 2
                + self.served.iter().map(|s| s.len() * 2 + 2).sum::<usize>()
        }
    }

    /// `(start, len)` offsets in a window of 1 KiB, made `[start, end)`,
    /// sorted by start.
    fn ranges(count: usize) -> impl proptest::strategy::Strategy<Value = Vec<(u64, u64)>> {
        use proptest::strategy::Strategy as _;
        proptest::collection::vec((0u64..1024, 1u64..160), 0..count).prop_map(|mut ranges| {
            ranges.sort_unstable();
            ranges
                .into_iter()
                .map(|(start, len)| (start, start + len))
                .collect()
        })
    }

    fn layout() -> impl proptest::strategy::Strategy<Value = (u64, Layout)> {
        use proptest::strategy::{Just, Strategy as _};
        let image = proptest::option::of((0u64..64, 1u64..400, ranges(5)));
        let slot = (0u64..1024, 1u64..600, image);
        (
            proptest::prop_oneof![Just(0u64), Just(u64::MAX - 2049)],
            ranges(6),
            proptest::collection::vec(slot, 0..5),
        )
            .prop_map(|(top, captured, mut slots)| {
                // Captured ranges are disjoint (the dump view keeps them so).
                let mut disjoint: Vec<(u64, u64)> = Vec::new();
                for (start, end) in captured {
                    if disjoint.last().is_none_or(|&(_, last)| last <= start) {
                        disjoint.push((top + start, top + end));
                    }
                }
                slots.sort_by_key(|slot| slot.0);
                let slots: Vec<_> = slots
                    .into_iter()
                    .map(|(base, size, image)| (top + base, size, image))
                    .collect();
                let served = slots
                    .iter()
                    .map(|slot| match &slot.2 {
                        Some((offset, _, ranges)) => ranges
                            .iter()
                            .map(|&(start, end)| {
                                let base = slot.0.saturating_add(*offset);
                                (
                                    base.saturating_add(start),
                                    base.saturating_add(end),
                                    Permission::READ,
                                )
                            })
                            .collect(),
                        None => Vec::new(),
                    })
                    .collect();
                (
                    top,
                    Layout {
                        captured: disjoint,
                        slots,
                        served,
                    },
                )
            })
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig { cases: 512, ..Default::default() })]

        /// The oracle is per-byte truth (task R26.3): walking the window from
        /// its first address by `stretch_at`, every stretch is `Held` or
        /// `Absent`, never `Unknown`; every byte of a `Held` stretch is one a
        /// read is answered at and every byte of an `Absent` one is not; the
        /// stretches tile the window exactly (each ends above where it
        /// began, the next begins at its end); and there are no more of them
        /// than places the answer can change.
        #[test]
        fn stretches_tile_a_layout_and_agree_with_every_byte((top, layout) in layout()) {
            let (low, high) = (top, top + 2048);
            let mut at = low;
            let mut stretches = 0usize;
            while at < high {
                let (end, held) = match layout.stretch_at(at) {
                    Stretch::Held { end } => (end, true),
                    Stretch::Absent { end } => (end, false),
                    other => {
                        return Err(proptest::test_runner::TestCaseError::fail(format!(
                            "{other:?} at {at:#x} over {layout:x?}"
                        )));
                    }
                };
                proptest::prop_assert!(end > at, "an empty stretch at {:#x}", at);
                for byte in at..end.min(high) {
                    proptest::prop_assert_eq!(
                        layout.held(byte),
                        held,
                        "byte {:#x} of the stretch from {:#x} to {:#x} over {:x?}",
                        byte,
                        at,
                        end,
                        layout
                    );
                }
                stretches += 1;
                at = end;
            }
            proptest::prop_assert!(
                stretches <= layout.boundaries() + 1,
                "{} stretches for {} boundaries",
                stretches,
                layout.boundaries()
            );
        }
    }
}
