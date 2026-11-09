//! A folder snapshot's key (task ARCH-AUDIT-2a2, design §5.4, VectRE's
//! amendments 3 and A4): VectRE's formula, SHA-256 over a prefix and the
//! sorted `(base u64 LE, size u64 LE, SHA-256 of the whole file)` of each
//! member file. The membership is the version's:
//!
//! * [`SnapshotKeyVersion::V2`] (ordinary folders' default): every file that holds at
//!   least one byte of the snapshot's memory — the captured module files, the
//!   region files and the `capture_segments` files, the 64-bit world's
//!   modules of a two-world snapshot included; prefix
//!   `vectre dump folder key v2\n`.
//! * [`SnapshotKeyVersion::V3`]: V2's members, plus a Memory64 placement
//!   vector: count u64 LE, then sorted `(base, len, file offset)`
//!   as u64 LE, permission bits as u32 LE, and the computed whole-file digest.
//!   The prefix is `vectre dump folder key v3\n`. This is the default for
//!   Memory64 folders: the same container can place different bytes at one
//!   address. Path bytes and manifest digests are not serialized, but paths
//!   determine file membership and piece boundaries. `memory64_ranges[].file`
//!   rejects a second canonical spelling of one container. Ordinary region,
//!   segment and module files are not checked this way: their spellings of
//!   that container in a hybrid folder remain separate members, each with
//!   one whole-file read, up to the row cap. Hard links also remain distinct
//!   members; both can change the key and multiply whole-file hashing.
//!   The vector holds final captured pieces only when Memory64 contributes;
//!   otherwise it is empty, even for an explicit `key_with(V3)` request.
//!   Ordinary folders continue to default to V2.
//! * [`SnapshotKeyVersion::V1`]: VectRE's `snapshot_identity` at 182338d7,
//!   its plan's membership (the modules it maps, the regions it maps a byte
//!   of), prefix `vectre dump folder key v1\n` — a pinned legacy vector, so
//!   VectRE's migrate-on-miss stays checkable.
//!
//! Any future change of membership adds a version; a version's formula and
//! membership never change. The manifest's own `sha256` values are never
//! trusted: each file is read whole, and a disagreement is listed
//! (`KeyMismatch`, `PE0289`) with the computed key kept.

use std::io::Read;
use std::path::PathBuf;

use sha2::{Digest, Sha256};

use super::folder::KeyFile;
use crate::cancel::{Cancelled, Checkpoint};

/// Which key: its formula and its membership.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum SnapshotKeyVersion {
    /// VectRE's legacy key at 182338d7: its plan's membership.
    V1,
    /// Whole-file membership: every file that holds a byte of memory.
    /// Use `key()` to select the version the capture needs.
    V2,
    /// V2's files plus final placement when Memory64 contributes. The
    /// placement vector is empty for other folders, even when requested
    /// explicitly; their default remains V2.
    V3,
}

impl SnapshotKeyVersion {
    /// The bytes the hashed text starts with.
    pub fn prefix(self) -> &'static [u8] {
        match self {
            SnapshotKeyVersion::V1 => b"vectre dump folder key v1\n",
            SnapshotKeyVersion::V2 => b"vectre dump folder key v2\n",
            SnapshotKeyVersion::V3 => b"vectre dump folder key v3\n",
        }
    }
}

/// A file whose computed SHA-256 differs from the one the manifest declares
/// (`PE0289`): the key is the computed one.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct KeyMismatch {
    /// The file.
    pub path: PathBuf,
    /// What the manifest declares, as written.
    pub declared: String,
    /// What its bytes hash to, lowercase hex.
    pub computed: String,
}

impl KeyMismatch {
    /// The diagnostics registry's code of a mismatch, `PE0289`
    /// (`dump-folder-file-hash-differs`): a mismatch is not a diagnostic of
    /// the snapshot (the key is computed later, on demand), so this is how a
    /// consumer names it (fix round 1, review I6).
    pub fn code(&self) -> &'static str {
        crate::diagnostics::DUMP_FOLDER_FILE_HASH_DIFFERS
    }
}

/// A folder snapshot's key.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct SnapshotKey {
    /// The SHA-256.
    pub digest: [u8; 32],
    /// Which key.
    pub version: SnapshotKeyVersion,
    /// How many files it covers.
    pub files: u32,
    /// How many bytes were hashed.
    pub bytes: u64,
    /// Each file whose bytes disagree with the manifest's `sha256`.
    pub mismatches: Vec<KeyMismatch>,
}

impl SnapshotKey {
    /// The digest in lowercase hex, VectRE's spelling.
    pub fn hex(&self) -> String {
        hex(&self.digest)
    }
}

/// Why no key was computed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum KeyRefusal {
    /// The caller's cancel probe answered `true`; nothing is cached.
    Cancelled,
    /// A member file could not be read whole.
    #[non_exhaustive]
    FileUnreadable {
        /// The file.
        path: PathBuf,
        /// Why.
        error: String,
    },
    /// `SnapshotKeyVersion::V1` only: VectRE's 182338d7 plan refuses this
    /// folder (it would not open it), so it has no V1 key; the V2 key is
    /// unaffected (fix round 1: the fuzz target found a folder whose refusal
    /// was reported as an unreadable file).
    #[non_exhaustive]
    NoLegacyKey {
        /// The `RGN` code VectRE's plan refuses with (`RGN0004`, `RGN0005`).
        rgn: String,
    },
}

impl std::fmt::Display for KeyRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeyRefusal::Cancelled => write!(f, "{Cancelled}"),
            KeyRefusal::FileUnreadable { path, error } => write!(
                f,
                "the snapshot's key needs every member file whole, and {} cannot be read: {error}",
                path.display()
            ),
            KeyRefusal::NoLegacyKey { rgn } => write!(
                f,
                "VectRE's 182338d7 plan refuses this folder ({rgn}), so it has no V1 key; the V2 key is unaffected"
            ),
        }
    }
}

impl std::error::Error for KeyRefusal {}

impl From<Cancelled> for KeyRefusal {
    fn from(_: Cancelled) -> Self {
        KeyRefusal::Cancelled
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A file is hashed through a buffer of this many bytes.
const HASH_BUFFER: usize = 1 << 20;

/// The SHA-256 of one whole file, read in 1 MiB pieces, the probe asked
/// between them.
fn hash_file(file: &KeyFile, checkpoint: &Checkpoint<'_>) -> Result<([u8; 32], u64), KeyRefusal> {
    let unreadable = |error: std::io::Error| KeyRefusal::FileUnreadable {
        path: file.path.clone(),
        error: error.to_string(),
    };
    let mut handle = std::fs::File::open(&file.path).map_err(unreadable)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; HASH_BUFFER];
    let mut total = 0u64;
    loop {
        checkpoint.check()?;
        match handle.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
                total += n as u64;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(unreadable(e)),
        }
    }
    Ok((hasher.finalize().into(), total))
}

/// Each file's digest and length once read, shared by the versions of one
/// snapshot's key (most of their members are the same files): one read of
/// each file per snapshot.
pub(crate) type DigestCache = std::sync::Mutex<std::collections::HashMap<PathBuf, ([u8; 32], u64)>>;

/// The key of `files` under `version`: sorted by `(base, size, path)`
/// (VectRE's tuple order, independent of any listing or timestamp), each
/// file hashed whole (in parallel under the `parallel` feature), or taken
/// from `cache`.
pub(crate) fn compute(
    version: SnapshotKeyVersion,
    files: &[KeyFile],
    layout: &[crate::piece_memory::Piece],
    cache: &DigestCache,
    checkpoint: &Checkpoint<'_>,
) -> Result<SnapshotKey, KeyRefusal> {
    let mut sorted: Vec<&KeyFile> = files.iter().collect();
    sorted.sort_by(|a, b| (a.base, a.size, &a.path).cmp(&(b.base, b.size, &b.path)));
    let one = |file: &KeyFile| -> Result<([u8; 32], u64), KeyRefusal> {
        let known = cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&file.path)
            .copied();
        if let Some(known) = known {
            return Ok(known);
        }
        let hashed = hash_file(file, checkpoint)?;
        cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(file.path.clone(), hashed);
        Ok(hashed)
    };
    #[cfg(feature = "parallel")]
    let hashed: Vec<Result<([u8; 32], u64), KeyRefusal>> = {
        use rayon::prelude::*;
        sorted.par_iter().map(|file| one(file)).collect()
    };
    #[cfg(not(feature = "parallel"))]
    let hashed: Vec<Result<([u8; 32], u64), KeyRefusal>> =
        sorted.iter().map(|file| one(file)).collect();
    let mut hasher = Sha256::new();
    hasher.update(version.prefix());
    let mut bytes = 0u64;
    let mut mismatches = Vec::new();
    let mut digests = std::collections::HashMap::new();
    // A cancel anywhere wins over an unreadable file (nothing is cached).
    if hashed
        .iter()
        .any(|r| matches!(r, Err(KeyRefusal::Cancelled)))
    {
        return Err(KeyRefusal::Cancelled);
    }
    for (file, result) in sorted.iter().zip(hashed) {
        let (digest, len) = result?;
        digests.insert(file.path.as_path(), digest);
        hasher.update(file.base.to_le_bytes());
        hasher.update(file.size.to_le_bytes());
        hasher.update(digest);
        bytes += len;
        if let Some(declared) = &file.declared {
            let computed = hex(&digest);
            if !declared.eq_ignore_ascii_case(&computed) {
                mismatches.push(KeyMismatch {
                    path: file.path.clone(),
                    declared: declared.clone(),
                    computed,
                });
            }
        }
    }
    if version == SnapshotKeyVersion::V3 {
        let mut ordered: Vec<_> = layout.iter().collect();
        ordered.sort_by_key(|piece| piece.base);
        hasher.update((ordered.len() as u64).to_le_bytes());
        for piece in ordered {
            checkpoint.check()?;
            hasher.update(piece.base.to_le_bytes());
            hasher.update(piece.len.to_le_bytes());
            hasher.update(piece.offset.to_le_bytes());
            hasher.update(piece.permissions.bits().to_le_bytes());
            hasher.update(digests[piece.file.as_path()]);
        }
    }
    Ok(SnapshotKey {
        digest: hasher.finalize().into(),
        version,
        files: u32::try_from(sorted.len()).unwrap_or(u32::MAX),
        bytes,
        mismatches,
    })
}
