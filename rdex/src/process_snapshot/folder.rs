//! What a dumper said of its capture (task ARCH-AUDIT-2a2): the folder's
//! passport, kept beside the snapshot (`ProcessSnapshot::folder_passport`)
//! and filled by `dump_folder`, which re-exports every item here at its
//! own path. Defined here so that `process_snapshot` names no item of the
//! producer above it (`RDEX_LAYERS`: the snapshot holds the passport, the
//! producer fills it).

use std::path::PathBuf;

use crate::origin::ProducerEditKind;

/// Which manifest dialect a folder was written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum FolderDialect {
    /// `schema_version: 1`: `main` + `sidecars`, regions in
    /// `regions_manifest.json`.
    V1,
    /// `schema_version: 2` as vex0r 0.1.0 writes it: modules with a file
    /// role, `artifacts[]`, `capture{}`.
    V2Vex0r,
    /// `schema_version: 2` without any file role (VectRE's synthetic
    /// passport fixtures): `file` is the producer's, `header_changes` its
    /// declared edits.
    V2Passport,
}

/// The dumper (v2 `dumper{}`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct DumperInfo {
    /// Its name (`vex0r`).
    pub name: Option<String>,
    /// Its version.
    pub version: Option<String>,
    /// When it captured, as it wrote it.
    pub captured_utc: Option<String>,
    /// How long the capture took.
    pub capture_ms: Option<u64>,
    /// Whether the process was suspended while captured; `false` is a
    /// `PE0287` Degraded (bytes from different moments).
    pub process_suspended: Option<bool>,
}

/// The process (`process{}`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct ProcessInfo {
    /// Its id.
    pub pid: Option<u32>,
    /// Its image name.
    pub name: Option<String>,
    /// 32 or 64, as the manifest declares it (required).
    pub bitness: u32,
    /// Whether the dumper saw a WoW64 process (v2).
    pub wow64: Option<bool>,
    /// The OS version `(major, minor, build)` (v2).
    pub os: Option<(u32, u32, u32)>,
    /// Its command line (v2).
    pub command_line: Option<String>,
    /// Its creation time, a `FILETIME` (v2).
    pub created_at_filetime: Option<u64>,
}

/// One module the manifest lists with a base (or, in v1, whose file gives
/// it one).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct FolderModule {
    /// Its base.
    pub base: u64,
    /// Its original `SizeOfImage`.
    pub size: u64,
    /// Its name.
    pub name: String,
    /// 32 or 64: the manifest's (v2), or the header's.
    pub bitness: Option<u32>,
    /// The file of process bytes the snapshot maps (v2 `capture_file`; the
    /// v1 module file).
    pub captured_file: Option<PathBuf>,
    /// The dumper's rebuilt PE, its imports repaired: v2 `analysis_file`,
    /// or the v1 module file when it carries `.idata2`. Read it with
    /// `PeImage::load` as a file; it is never memory.
    pub analysis_file: Option<PathBuf>,
    /// Where the module came from on the capturing machine (v2).
    pub disk_path: Option<String>,
    /// The dumper's status for it.
    pub status: Option<String>,
    /// What the analysis file has that the capture has not (v2
    /// `header_changes`).
    pub analysis_edits: Vec<ProducerEditKind>,
    /// The producer's appendix past the original `SizeOfImage`, `(rva,
    /// len)`: kept off the address space (`SnapshotModule::producer_appendix`).
    pub appendix: Option<(u32, u32)>,
    /// The import repair's status, as the dumper wrote it (v2).
    pub iat_repair: Option<String>,
    /// `false` when the module is not in the snapshot's modules: dropped by
    /// a finding of `diagnostics()`, or of a world the snapshot does not
    /// hold.
    pub in_snapshot: bool,
}

/// A module the dumper skipped.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct SkippedModule {
    /// Its name.
    pub name: String,
    /// Why, as the dumper said.
    pub reason: Option<String>,
    /// Its base, when the manifest gives one (a v2 skipped module with a
    /// base is still in the snapshot's modules, its bytes not captured).
    pub base: Option<u64>,
}

/// What backs a folder's region, typed (VectRE's amendment A1): from the
/// v2 row's `type`, else the v1 `MappedSection` category hint.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum FolderRegionKind {
    /// `image` (`MEM_IMAGE`).
    Image,
    /// `mapped` (`MEM_MAPPED`), or the v1 hint `MappedSection`.
    Mapped,
    /// `private` (`MEM_PRIVATE`).
    Private,
    /// Any other value, kept as written (a `PE0284` note says so).
    Other(String),
}

/// One region of the folder: a v2 memory-map row, or a v1 captured region.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct FolderRegion {
    /// Its base.
    pub base: u64,
    /// Its size.
    pub size: u64,
    /// Its file of captured bytes, if one was written.
    pub file: Option<PathBuf>,
    /// The protection as the dumper spelled it (`RW`, or v2's raw `protect`
    /// in hex when the spelling is absent).
    pub protection: Option<String>,
    /// What backs it.
    pub kind: Option<FolderRegionKind>,
    /// The dumper's category: a hint, not a fact.
    pub category: Option<String>,
    /// The dumper's hints: not facts.
    pub hints: Vec<String>,
    /// Its holes, `(offset, size)`: bytes the process did not give.
    pub holes: Vec<(u64, u64)>,
    /// How many of its bytes the snapshot maps (holes, a short file and
    /// cuts left out).
    pub mapped: u64,
}

/// What the dumper said of the capture: the folder's passport.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct FolderPassport {
    /// The folder.
    pub folder: PathBuf,
    /// `schema_version`.
    pub schema_version: u32,
    /// The dialect.
    pub dialect: FolderDialect,
    /// The dumper (v2).
    pub dumper: Option<DumperInfo>,
    /// The process.
    pub process: ProcessInfo,
    /// `dump_status`.
    pub dump_status: Option<String>,
    /// `capture.generation_id` (v2).
    pub generation_id: Option<String>,
    /// `image_base_main`.
    pub main_base: Option<u64>,
    /// Every module with a base, sorted by base.
    pub modules: Vec<FolderModule>,
    /// The modules the dumper skipped.
    pub skipped_modules: Vec<SkippedModule>,
    /// Every region, sorted by base.
    pub regions: Vec<FolderRegion>,
}

/// One file of a folder snapshot's key: `(base, size, file)` as VectRE's
/// formula takes it, and the SHA-256 the manifest declares for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KeyFile {
    pub(crate) base: u64,
    pub(crate) size: u64,
    pub(crate) path: PathBuf,
    pub(crate) declared: Option<String>,
}

/// VectRE's plan of a folder at 182338d7, replayed (`dump_folder::legacy`):
/// the `V1` key's members, its entries in VectRE's recorded `P` format
/// (`kind\tbase\tsize\tfile\tmapped\tname`), and its `RGN` counts.
#[derive(Debug, Clone, Default)]
pub(crate) struct LegacyPlan {
    pub(crate) files: Vec<KeyFile>,
    pub(crate) p_lines: Vec<String>,
    pub(crate) rgn: std::collections::BTreeMap<String, u64>,
    /// VectRE's pieces: `(base, len, file, offset)`, sorted by base.
    pub(crate) pieces: Vec<(u64, u64, PathBuf, u64)>,
}

/// How a folder snapshot computes its legacy plan, on first need: it reads
/// the head of every module file as VectRE did, which `load` does not.
pub(crate) type LegacySource = std::sync::Arc<dyn Fn() -> Result<LegacyPlan, String> + Send + Sync>;

/// What a folder snapshot's key is computed over, per version: the files
/// that hold a byte of the snapshot's memory (`V2`), and VectRE's plan's
/// membership at 182338d7 (`V1`, the legacy vector).
#[derive(Clone)]
pub(crate) struct KeyInputs {
    pub(crate) folder: PathBuf,
    pub(crate) v1: LegacySource,
    pub(crate) v2: Vec<KeyFile>,
    pub(crate) layout: Vec<crate::piece_memory::Piece>,
}

impl std::fmt::Debug for KeyInputs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyInputs")
            .field("folder", &self.folder)
            .field("v2", &self.v2.len())
            .finish()
    }
}
