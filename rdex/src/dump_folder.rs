//! A vex0r dumper folder — manifest v1, or v2 as vex0r 0.1.0 writes it —
//! opened as the parts of one process snapshot (task ARCH-AUDIT-2a2, the
//! snapshot's third producer; rdex owns the format, the owner's decision of
//! 2026-10-14). VectRE drops its RGN plan for this door.
//!
//! # The rules, in one place
//!
//! * **No byte is presented as captured unless the process held it.** A v2
//!   module maps its *captured* file only; the analysis file (the dumper's
//!   rebuilt PE) is a path in the passport, never memory. A v1 module maps
//!   its file to the original `SizeOfImage`; the dumper's `.idata2` tail is
//!   the producer's appendix, off the address space.
//! * A schema-2 state capture's `memory64_ranges` name byte extents inside
//!   a shared container, including file offsets and holes. Extents and
//!   offsets are checked before mapping; container digests are computed.
//!   These folders default to the offset-aware V3 key; V1/V2 stay fixed.
//! * **A v1 header the dumper edited** is served visibly: `SizeOfImage` and
//!   `NumberOfSections` restored from the folder's own evidence
//!   (`Origin::Restored`: `.idata2`'s RVA, and one fewer section; held to
//!   this host's disk files on 1,217 corpus modules), every other edit as
//!   `Origin::ProducerEdit` (the v1 edit profile, in `dump_folder/v1.rs`).
//! * **A byte nobody holds is never zeros**: holes, a short file's tail, a
//!   dropped file have no piece, so they read as unmapped (`Absent`).
//! * **The folder is evidence, not a request**: contradictions are resolved
//!   here, each named in the snapshot's diagnostics (`PE0282`..`PE0288`; a
//!   file whose hash differs from the declared one is named by the key
//!   instead, `KeyMismatch::code()`, `PE0289`), and `from_parts` gets consistent
//!   parts. A folder that cannot be a capture is refused whole (`PE0280`,
//!   `PE0281`), never redirected: an empty placeholder beside its published
//!   sibling names the sibling.
//! * **Lazy**: `load` reads the manifest(s), each module file's header page
//!   (and its debug record), and the appendices; `into_parts` maps the pieces
//!   (`PieceMemory::map`: opens, no reads). The key reads every byte, once,
//!   when asked.
//!
//! The manifest reader is `serde_json`'s streaming deserializer with
//! hand-written visitors (`dump_folder/json.rs`); every field it meets is
//! read or ignored by name (`dump_folder/fields.rs`), and an unknown one is
//! counted (`PE0288`).
//!
//! # Who reads the passport
//!
//! rdex reads the dumper's folder and its passport (`dump_manifest.json`,
//! and v1's `regions_manifest.json`) itself; VectRE does not hand them to
//! it (the owner's decision of 2026-10-19).
//!
//! * **Why one reader.** Two readers of one format drift apart without a
//!   test noticing. The instance already found is v2's module `file`
//!   (findings E10 and E13 of the design): a reader that maps the file a
//!   module names serves the dumper's reconstruction, header edits and
//!   appendix included, as if the process held it. This reader maps the
//!   captured file and keeps the analysis file a path.
//! * **What it depends on.** The dumper's (vex0r's) versioned format, not
//!   VectRE: `schema_version` 1 and 2 are read, above 2 is refused
//!   (`PE0280`), and an unknown dialect degrades or refuses by code (A3).
//! * **What it does not trust.** The bytes come from the folder's files,
//!   never from the passport; a declared `sha256` is compared with the one
//!   computed, never used in its place; a module's identity is checked
//!   against its PE header, and the header wins (`PE0284`); `category` and
//!   `hints` are hints, not facts.
//! * **The independent path.** `ProcessSnapshot::from_parts` builds a
//!   snapshot from parts with no passport at all: any producer, VectRE
//!   included, can use it if the dumper's format changes or goes away.
//! * **What holds it to the format.** The V1 key parity against VectRE's
//!   recording (`dump_folder_parity.rs`, under
//!   `RDEX_REQUIRE_DUMP_FOLDER_CORPUS`, in the gate): the same folders, the
//!   same files and offsets, the same key.
//!
//! **The folder's files, by name** (review m4). The door reads only files a
//! manifest names (the dump manifest, the regions manifest it names, the
//! module, region, segment and analysis files of its entries) and
//! `.capture-owner` (the release check, v2); it lists the folder for a
//! `*.kernel.json` (kernel-capture evidence), and, when the folder has no
//! manifest, looks for its `.tmp` manifest and lists the parent for the
//! published sibling. Every other file is never read unless an entry names
//! it: `report.json` and `report.txt` (the dumper's human report, a
//! rendering of what the manifest holds) among them. Nothing in the code
//! names those two; they go unread because no entry names them.

mod fields;
mod findings;
mod json;
mod legacy;
mod manifest;
mod paths;
mod pe;
mod plan;
#[cfg(test)]
mod tests;
mod v1;
mod v2;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::cancel::{Cancelled, ReadOptions};
use crate::diagnostics::{
    DUMP_FOLDER_FIELD_UNKNOWN, DUMP_FOLDER_KERNEL_CAPTURE, DUMP_FOLDER_PRODUCER_FINDING,
    DUMP_FOLDER_REFUSED, Diagnostics,
};
use crate::disk_image::DiskImageOptions;
use crate::piece_memory::{PieceMemory, PieceRefusal};
use crate::process_snapshot::{KeyInputs, ProcessSnapshot, SnapshotParts, SnapshotRefusal};

pub use crate::process_snapshot::folder::{
    DumperInfo, FolderDialect, FolderModule, FolderPassport, FolderRegion, FolderRegionKind,
    ProcessInfo, SkippedModule,
};

use json::Cx;
use manifest::{DumpManifest, ReadFailure};

/// The dump manifest's name.
const MANIFEST: &str = "dump_manifest.json";
/// The v1 regions manifest's name when the dump manifest names none.
const REGIONS_MANIFEST: &str = "regions_manifest.json";
/// A user-mode address never reaches this: the kernel half of x64.
const KERNEL_HALF: u64 = 0xFFFF_8000_0000_0000;

/// Why a folder was refused as a whole. Every variant but `KernelCapture`
/// (`PE0281`), `Pieces` and `Snapshot` (their own codes) is `PE0280`.
/// Every variant with fields is `#[non_exhaustive]`: match it as
/// `Variant { field, .. }`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DumpFolderRefusal {
    /// The path is not a folder, nor a manifest in one.
    #[non_exhaustive]
    NotAFolder {
        /// The path.
        path: PathBuf,
    },
    /// The folder holds a link, or a subfolder that cannot be listed. A link
    /// may lead to another machine, so none is followed and nothing is read.
    #[non_exhaustive]
    LinkInside {
        /// The link, or the subfolder.
        path: PathBuf,
    },
    /// The folder holds no `dump_manifest.json`.
    #[non_exhaustive]
    NoManifest {
        /// The folder.
        folder: PathBuf,
        /// The published sibling `X_<generation>` this empty placeholder
        /// was reserved for: its `.capture-owner` is its suffix and its
        /// manifest's `capture.generation_id`. Never opened in its place.
        staged_sibling: Option<PathBuf>,
        /// A `dump_manifest.json.tmp` is there: the capture is being written.
        temp_manifest: bool,
    },
    /// The manifest cannot be read.
    #[non_exhaustive]
    ManifestUnreadable {
        /// The manifest.
        path: PathBuf,
        /// Why.
        error: String,
    },
    /// The manifest is larger than `MAX_DUMP_MANIFEST_BYTES`: refused before
    /// a byte of it is read.
    #[non_exhaustive]
    ManifestTooLarge {
        /// The manifest.
        path: PathBuf,
        /// Its size.
        bytes: u64,
        /// The cap.
        limit: u64,
    },
    /// The manifest is not JSON.
    #[non_exhaustive]
    ManifestSyntax {
        /// The manifest.
        path: PathBuf,
        /// Where, 1-based.
        line: usize,
        /// Where, 1-based.
        column: usize,
        /// `serde_json`'s message.
        error: String,
    },
    /// A value has the wrong JSON type, a list is past its ceiling, or the
    /// nesting is past 16 levels.
    #[non_exhaustive]
    ManifestShape {
        /// The manifest.
        path: PathBuf,
        /// The field's path (`modules[].codeview`).
        field: String,
        /// What it should have been.
        expected: String,
        /// Where, 1-based (0 when the check is not the parser's).
        line: usize,
    },
    /// An object of the manifest has one key twice.
    #[non_exhaustive]
    DuplicateKey {
        /// The manifest.
        path: PathBuf,
        /// The key's path.
        field: String,
        /// Where, 1-based.
        line: usize,
        /// Where, 1-based.
        column: usize,
    },
    /// No `schema_version`, or 0.
    #[non_exhaustive]
    SchemaMissing {
        /// The manifest.
        path: PathBuf,
    },
    /// A `schema_version` above 2: reading it as 2 could map a
    /// reconstruction as captured (v2 changed what `file` means).
    #[non_exhaustive]
    SchemaUnsupported {
        /// The version.
        version: u64,
    },
    /// `process.bitness` is absent or not 32 or 64 (no header guess: a
    /// 64-bit main header in a WoW64 folder would guess wrong).
    BitnessUnknown,
    /// `capture.release_state` is not `confirmed`.
    #[non_exhaustive]
    NotReleased {
        /// The state.
        state: String,
    },
    /// `.capture-owner` names another generation than the manifest's.
    #[non_exhaustive]
    GenerationMismatch {
        /// `.capture-owner`'s.
        owner: String,
        /// `capture.generation_id`.
        manifest: String,
    },
    /// An artifact of another generation than the capture's.
    #[non_exhaustive]
    MixedGenerations {
        /// The artifact's file.
        file: String,
        /// Its generation.
        generation: String,
    },
    /// More entries than their ceiling.
    #[non_exhaustive]
    TooMany {
        /// What.
        what: String,
        /// How many were reached.
        count: usize,
        /// The ceiling.
        limit: usize,
    },
    /// Two v2 memory-map rows or two Memory64 ranges share an address.
    #[non_exhaustive]
    RegionsOverlap {
        /// The lower row's base.
        first: u64,
        /// The base of the row that starts inside it.
        second: u64,
    },
    /// Not one byte is mapped.
    NothingCaptured,
    /// Bytes are declared in a representation this reader cannot serve.
    #[non_exhaustive]
    UnsupportedCapture {
        /// The unsupported representation.
        shape: String,
    },
    /// A kernel-driver capture (`PE0281`), deferred to a later track.
    #[non_exhaustive]
    KernelCapture {
        /// What says so.
        evidence: String,
    },
    /// The pieces were refused (their own code).
    Pieces(PieceRefusal),
    /// The parts were refused (their own code).
    Snapshot(SnapshotRefusal),
    /// The caller's cancel probe answered `true`.
    Cancelled(Cancelled),
}

impl DumpFolderRefusal {
    /// The diagnostics registry's code: `PE0280` (and for `Cancelled`, which
    /// refuses nothing about the folder), `PE0281` for a kernel capture, the
    /// pieces' and the parts' own codes.
    pub fn code(&self) -> &'static str {
        match self {
            DumpFolderRefusal::KernelCapture { .. } => DUMP_FOLDER_KERNEL_CAPTURE,
            DumpFolderRefusal::Pieces(pieces) => pieces.code(),
            DumpFolderRefusal::Snapshot(snapshot) => snapshot.code(),
            _ => DUMP_FOLDER_REFUSED,
        }
    }
}

impl std::fmt::Display for DumpFolderRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let code = self.code();
        match self {
            DumpFolderRefusal::NotAFolder { path } => write!(
                f,
                "{code}: {} is not a dumper folder, nor a manifest in one",
                path.display()
            ),
            DumpFolderRefusal::LinkInside { path } => write!(
                f,
                "{code}: {} is a link or a folder that cannot be listed; a dumper folder holds only its own files",
                path.display()
            ),
            DumpFolderRefusal::NoManifest {
                folder,
                staged_sibling,
                temp_manifest,
            } => {
                write!(f, "{code}: {} holds no {MANIFEST}", folder.display())?;
                if let Some(sibling) = staged_sibling {
                    write!(
                        f,
                        "; it is the empty placeholder of a capture published as {} (its .capture-owner and capture.generation_id name that suffix): open that folder",
                        sibling.display()
                    )?;
                }
                if *temp_manifest {
                    write!(
                        f,
                        "; a {MANIFEST}.tmp is there: the capture is still being written"
                    )?;
                }
                Ok(())
            }
            DumpFolderRefusal::ManifestUnreadable { path, error } => {
                write!(f, "{code}: {} cannot be read: {error}", path.display())
            }
            DumpFolderRefusal::ManifestTooLarge { path, bytes, limit } => write!(
                f,
                "{code}: {} is {bytes} bytes, more than MAX_DUMP_MANIFEST_BYTES ({limit}); none of it was read",
                path.display()
            ),
            DumpFolderRefusal::ManifestSyntax {
                path,
                line,
                column,
                error,
            } => write!(
                f,
                "{code}: {} is not JSON at line {line}, column {column}: {error}",
                path.display()
            ),
            DumpFolderRefusal::ManifestShape {
                path,
                field,
                expected,
                line,
            } => {
                write!(f, "{code}: {}", path.display())?;
                if *line != 0 {
                    write!(f, " at line {line}")?;
                }
                write!(f, ": {field} is not {expected}")
            }
            DumpFolderRefusal::DuplicateKey {
                path,
                field,
                line,
                column,
            } => write!(
                f,
                "{code}: {} has the key {field} twice in one object (line {line}, column {column}); two readers that keep a different one would disagree",
                path.display()
            ),
            DumpFolderRefusal::SchemaMissing { path } => {
                write!(f, "{code}: {} has no schema_version, or 0", path.display())
            }
            DumpFolderRefusal::SchemaUnsupported { version } => write!(
                f,
                "{code}: schema_version {version} is newer than 2, and reading it as 2 could map a reconstruction as captured"
            ),
            DumpFolderRefusal::BitnessUnknown => write!(
                f,
                "{code}: process.bitness is absent or not 32 or 64, and no header is taken for it"
            ),
            DumpFolderRefusal::NotReleased { state } => write!(
                f,
                "{code}: capture.release_state is {state:?}, not \"confirmed\": the dumper did not release this capture"
            ),
            DumpFolderRefusal::GenerationMismatch { owner, manifest } => write!(
                f,
                "{code}: .capture-owner names generation {owner:?} and the manifest's capture.generation_id is {manifest:?}: the folder is being written by another capture"
            ),
            DumpFolderRefusal::MixedGenerations { file, generation } => write!(
                f,
                "{code}: the artifact {file} is of generation {generation:?}, not the capture's"
            ),
            DumpFolderRefusal::TooMany { what, count, limit } => {
                write!(f, "{code}: more than {limit} {what} ({count} reached)")
            }
            DumpFolderRefusal::RegionsOverlap { first, second } => write!(
                f,
                "{code}: the capture extent at {second:#x} starts inside the extent at {first:#x}"
            ),
            DumpFolderRefusal::NothingCaptured => {
                write!(f, "{code}: not one byte of the folder can be mapped")
            }
            DumpFolderRefusal::UnsupportedCapture { shape } => {
                write!(f, "{code}: unsupported capture representation: {shape}")
            }
            DumpFolderRefusal::KernelCapture { evidence } => write!(
                f,
                "{code}: a kernel-driver capture, not a process ({evidence}); not served (deferred to ARCH-KERNEL)"
            ),
            DumpFolderRefusal::Pieces(pieces) => write!(f, "{pieces}"),
            DumpFolderRefusal::Snapshot(snapshot) => write!(f, "{snapshot}"),
            DumpFolderRefusal::Cancelled(cancelled) => write!(f, "{cancelled}"),
        }
    }
}

impl std::error::Error for DumpFolderRefusal {}

impl From<Cancelled> for DumpFolderRefusal {
    fn from(cancelled: Cancelled) -> Self {
        DumpFolderRefusal::Cancelled(cancelled)
    }
}

/// A dumper folder, loaded: its passport, its findings, and the plan of
/// the snapshot's parts (no piece is opened yet).
pub struct DumpFolder {
    passport: FolderPassport,
    diagnostics: Diagnostics,
    plan: plan::Plan,
    key_inputs: KeyInputs,
    bytes_read: u64,
}

impl std::fmt::Debug for DumpFolder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DumpFolder")
            .field("folder", &self.passport.folder)
            .field("dialect", &self.passport.dialect)
            .field("pieces", &self.plan.pieces.len())
            .field("modules", &self.plan.modules.len())
            .finish()
    }
}

impl DumpFolder {
    /// Load the folder at `path` (the folder, or its `dump_manifest.json` /
    /// `regions_manifest.json`): read the manifest(s), each module file's
    /// header page and debug record, and the producer's appendices; open no
    /// region file (that is [`into_parts`](Self::into_parts)'s
    /// `PieceMemory::map`). Refuses the folder as a whole with `PE0280` /
    /// `PE0281`; every per-entry finding is in [`diagnostics`](Self::diagnostics).
    pub fn load(path: &Path, options: &ReadOptions) -> Result<DumpFolder, DumpFolderRefusal> {
        Self::load_with_diagnostics(path, options).0
    }

    /// Load a folder and retain every finding reached before success or refusal.
    /// On success these are also available through [`Self::diagnostics`].
    /// A failed parse reports unknown fields encountered before its failure;
    /// it makes no claim about fields beyond that point.
    pub fn load_with_diagnostics(
        path: &Path,
        options: &ReadOptions,
    ) -> (Result<DumpFolder, DumpFolderRefusal>, Diagnostics) {
        let mut diagnostics = Diagnostics::new();
        let result = (|| {
            let folder = folder_of(path)?;
            if let Some(path) = link_inside(&folder) {
                return Err(DumpFolderRefusal::LinkInside { path });
            }
            let manifest_path = folder.join(MANIFEST);
            if !manifest_path.is_file() {
                return Err(no_manifest(&folder));
            }
            Self::load_with(&folder, None, options, &mut diagnostics)
        })();
        (result, diagnostics)
    }

    /// [`load`](Self::load) of `folder` with the dump manifest's bytes
    /// handed in instead of read from its file: **a test hook** for the
    /// `dump_folder_manifest` fuzz target and the reader's tests (the fixed
    /// folder, a manifest per input), `#[doc(hidden)]`, not in `rdex::facts`.
    #[doc(hidden)]
    pub fn load_with_manifest_bytes(
        folder: &Path,
        manifest: &[u8],
        options: &ReadOptions,
    ) -> Result<DumpFolder, DumpFolderRefusal> {
        Self::load_with(folder, Some(manifest), options, &mut Diagnostics::new())
    }

    fn load_with(
        folder: &Path,
        bytes: Option<&[u8]>,
        options: &ReadOptions,
        diagnostics: &mut Diagnostics,
    ) -> Result<DumpFolder, DumpFolderRefusal> {
        let cx = Cx::default();
        let result = Self::load_inner(folder, bytes, options, &cx, diagnostics);
        let mut unknown = findings::Findings::default();
        for (path, count) in cx.unknown.borrow().iter() {
            unknown.note(
                DUMP_FOLDER_FIELD_UNKNOWN,
                "a manifest field neither read, refused nor ignored by name",
                format!("{path} ({count})"),
            );
        }
        for note in unknown.into_diagnostics().iter() {
            diagnostics.push(note.clone());
        }
        result.map(|mut loaded| {
            loaded.diagnostics = diagnostics.clone();
            loaded
        })
    }

    fn load_inner(
        folder: &Path,
        bytes: Option<&[u8]>,
        options: &ReadOptions,
        cx: &Cx,
        diagnostics: &mut Diagnostics,
    ) -> Result<DumpFolder, DumpFolderRefusal> {
        let checkpoint = options.checkpoint();
        let folder = folder.to_path_buf();
        let manifest_path = folder.join(MANIFEST);
        let manifest: DumpManifest = match bytes {
            Some(bytes) => manifest::read_bytes(bytes, "", cx),
            None => manifest::read_file(&manifest_path, "", cx),
        }
        .map_err(|f| refusal(&manifest_path, f))?;
        checkpoint.check()?;
        let mut bytes_read = match bytes {
            Some(bytes) => bytes.len() as u64,
            None => std::fs::metadata(&manifest_path).map_or(0, |m| m.len()),
        };
        let schema = match manifest.schema_version {
            Some(Ok(0)) | None | Some(Err(_)) => {
                return Err(DumpFolderRefusal::SchemaMissing {
                    path: manifest_path,
                });
            }
            Some(Ok(version)) if version > 2 => {
                return Err(DumpFolderRefusal::SchemaUnsupported { version });
            }
            Some(Ok(version)) => version as u32,
        };
        let bitness = match manifest.process.as_ref().and_then(|p| p.bitness.clone()) {
            Some(Ok(b @ (32 | 64))) => b as u32,
            _ => 0,
        };
        let mut loader = plan::Loader::new(&folder, bitness, &checkpoint);
        producer_findings(&mut loader, &manifest, cx);
        let result = (|| {
            if let Some(evidence) = kernel_evidence(&folder, &manifest) {
                return Err(DumpFolderRefusal::KernelCapture { evidence });
            }
            if schema == 2 {
                check_release(&folder, &manifest)?;
            }
            if bitness == 0 {
                return Err(DumpFolderRefusal::BitnessUnknown);
            }
            if schema == 1 && !manifest.memory64_ranges.is_empty() {
                return Err(DumpFolderRefusal::UnsupportedCapture {
                    shape: "schema 1 with memory64_ranges (requires schema 2)".into(),
                });
            }
            let container_without_ranges = manifest.memory64_ranges.is_empty()
                && manifest
                    .artifacts
                    .iter()
                    .any(|a| a.role.as_deref() == Some("minidump"));
            let declared_sources = !manifest.memory64_ranges.is_empty()
                || manifest
                    .modules
                    .iter()
                    .flatten()
                    .any(|m| m.capture_file.is_some() || m.file.is_some())
                || manifest.main.as_ref().is_some_and(|m| m.file.is_some())
                || manifest.sidecars.iter().any(|m| m.file.is_some())
                || manifest
                    .regions
                    .iter()
                    .flatten()
                    .any(|r| r.file.is_some() || !r.capture_segments.is_empty());
            // The builders take the manifest by value and move its rows into
            // what they keep, so the parsed manifest is gone before the snapshot
            // is built (review I4).
            let built = if schema == 1 {
                v1::build(&mut loader, manifest, cx)?
            } else {
                v2::build(&mut loader, manifest)?
            };
            checkpoint.check()?;
            bytes_read += loader.bytes_read + built.extra_bytes_read;
            if built.plan.pieces.is_empty() {
                if container_without_ranges {
                    return Err(DumpFolderRefusal::UnsupportedCapture {
                        shape: "a minidump artifact without Memory64 ranges".into(),
                    });
                }
                if declared_sources || loader.had_bytes {
                    return Err(DumpFolderRefusal::UnsupportedCapture {
                        shape: "declared capture sources yielding no usable pieces after file, row and hole rules".into(),
                    });
                }
                return Err(DumpFolderRefusal::NothingCaptured);
            }
            let legacy_input = Arc::new(built.legacy);
            let key_inputs = KeyInputs {
                folder: folder.clone(),
                v1: Arc::new(move || legacy::plan(&legacy_input)),
                v2: built.plan.key_v2.clone(),
                layout: built.plan.key_layout.clone(),
            };
            Ok(DumpFolder {
                passport: built.passport,
                diagnostics: Diagnostics::new(),
                plan: built.plan,
                key_inputs,
                bytes_read,
            })
        })();
        *diagnostics = std::mem::take(&mut loader.findings).into_diagnostics();
        result
    }

    /// What the producer said of the capture.
    pub fn passport(&self) -> &FolderPassport {
        &self.passport
    }

    /// Every per-entry finding, aggregated: one entry per (code, reason).
    pub fn diagnostics(&self) -> &Diagnostics {
        &self.diagnostics
    }

    /// How many bytes `load` read from the folder's files: the manifests,
    /// the module header pages, debug records and appendices. **A test hook**
    /// for the bytes-read bound (VectRE's A2), `#[doc(hidden)]`.
    #[doc(hidden)]
    pub fn bytes_read_for_oracle(&self) -> u64 {
        self.bytes_read
    }

    /// The pieces the snapshot will map, `(base, len, file, offset)`, sorted
    /// by base. **A test hook** for the parity oracle's piece coverage,
    /// `#[doc(hidden)]`.
    #[doc(hidden)]
    pub fn pieces_for_oracle(&self) -> Vec<(u64, u64, PathBuf, u64)> {
        self.plan
            .pieces
            .iter()
            .map(|p| (p.base, p.len, p.file.clone(), p.offset))
            .collect()
    }

    /// The parts, producer `DumpFolder`, with the passport and the key's
    /// inputs inside (so the snapshot answers `key()` and
    /// `folder_passport()`): maps the pieces (`PieceMemory::map`, which
    /// opens every file and reads none). Add `.files(..)` before
    /// `from_parts`.
    pub fn into_parts(self) -> Result<SnapshotParts, DumpFolderRefusal> {
        let plan = self.plan;
        let memory =
            PieceMemory::map(plan.pieces, plan.width).map_err(DumpFolderRefusal::Pieces)?;
        let mut parts = SnapshotParts::new(plan.architecture, plan.width)
            .worlds(plan.worlds)
            .memory(memory)
            .declared_environment_blocks(plan.declared_peb.0, plan.declared_peb.1)
            .diagnostics(self.diagnostics)
            .folder(self.passport, self.key_inputs);
        if let Some(regions) = plan.regions {
            parts = parts.regions(regions);
        }
        for module in plan.modules {
            parts = parts.module(module);
        }
        for thread in plan.threads {
            parts = parts.thread(thread);
        }
        Ok(parts)
    }

    /// [`into_parts`](Self::into_parts), then `ProcessSnapshot::from_parts`
    /// with `files` as the disk-image search.
    pub fn into_snapshot(
        self,
        files: &DiskImageOptions,
    ) -> Result<ProcessSnapshot, DumpFolderRefusal> {
        let parts = self.into_parts()?.files(files.clone());
        ProcessSnapshot::from_parts(parts).map_err(DumpFolderRefusal::Snapshot)
    }
}

/// The folder `path` names: itself, or the folder of a manifest in it.
fn folder_of(path: &Path) -> Result<PathBuf, DumpFolderRefusal> {
    if path.is_dir() {
        return Ok(path.to_path_buf());
    }
    let named = path
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase());
    match (named.as_deref(), path.parent()) {
        (Some(MANIFEST | REGIONS_MANIFEST), Some(parent)) if path.is_file() => {
            Ok(parent.to_path_buf())
        }
        _ => Err(DumpFolderRefusal::NotAFolder {
            path: path.to_path_buf(),
        }),
    }
}

/// The first link in `folder`, at any depth, found without following one; or
/// the subfolder that cannot be listed, which nothing can be said about.
fn link_inside(folder: &Path) -> Option<PathBuf> {
    let mut pending = vec![folder.to_path_buf()];
    while let Some(directory) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&directory) else {
            return Some(directory);
        };
        for entry in entries {
            let Ok((entry, kind)) = entry.and_then(|e| e.file_type().map(|kind| (e, kind))) else {
                return Some(directory);
            };
            if kind.is_symlink() {
                return Some(entry.path());
            }
            if kind.is_dir() {
                pending.push(entry.path());
            }
        }
    }
    None
}

/// `NoManifest`, naming a `.tmp` manifest and the published sibling.
fn no_manifest(folder: &Path) -> DumpFolderRefusal {
    let temp_manifest = folder.join(format!("{MANIFEST}.tmp")).is_file();
    DumpFolderRefusal::NoManifest {
        folder: folder.to_path_buf(),
        staged_sibling: staged_sibling(folder),
        temp_manifest,
    }
}

/// The sibling `X_<generation>` of the empty `X`: its `.capture-owner` is
/// its suffix, and its manifest's `capture.generation_id` is too.
fn staged_sibling(folder: &Path) -> Option<PathBuf> {
    let name = folder.file_name()?.to_string_lossy().into_owned();
    let parent = folder.parent()?;
    let prefix = format!("{name}_");
    let mut candidates: Vec<PathBuf> = std::fs::read_dir(parent)
        .ok()?
        .flatten()
        .filter(|entry| entry.file_name().to_string_lossy().starts_with(&prefix))
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .map(|entry| entry.path())
        .filter(|path| link_inside(path).is_none())
        .collect();
    candidates.sort();
    candidates.into_iter().find(|sibling| {
        let suffix = sibling
            .file_name()
            .map(|n| n.to_string_lossy()[prefix.len()..].to_string())
            .unwrap_or_default();
        let owner = std::fs::read_to_string(sibling.join(".capture-owner")).unwrap_or_default();
        if owner.trim() != suffix {
            return false;
        }
        let cx = Cx::default();
        manifest::read_file::<manifest::GenerationOnly>(&sibling.join(MANIFEST), "", &cx)
            .ok()
            .and_then(|m| m.generation_id)
            .is_some_and(|generation| generation == suffix)
    })
}

/// A manifest read's failure as the folder's refusal.
fn refusal(path: &Path, failure: ReadFailure) -> DumpFolderRefusal {
    let path = path.to_path_buf();
    match failure {
        ReadFailure::Unreadable(error) => DumpFolderRefusal::ManifestUnreadable { path, error },
        ReadFailure::TooLarge { bytes, limit } => {
            DumpFolderRefusal::ManifestTooLarge { path, bytes, limit }
        }
        ReadFailure::Syntax {
            line,
            column,
            error,
        } => DumpFolderRefusal::ManifestSyntax {
            path,
            line,
            column,
            error,
        },
        ReadFailure::Structure {
            failure,
            line,
            column,
        } => match failure {
            json::Failure::DuplicateKey { field } => DumpFolderRefusal::DuplicateKey {
                path,
                field,
                line,
                column,
            },
            json::Failure::Shape { field, expected } => DumpFolderRefusal::ManifestShape {
                path,
                field,
                expected,
                line,
            },
            json::Failure::TooMany { what, count, limit } => DumpFolderRefusal::TooMany {
                what: what.to_string(),
                count,
                limit,
            },
            json::Failure::TooDeep { field } => DumpFolderRefusal::ManifestShape {
                path,
                field,
                expected: format!("nested at most {} levels deep", json::MAX_DEPTH),
                line,
            },
        },
    }
}

/// What says the folder is a kernel capture, if anything does.
fn kernel_evidence(folder: &Path, manifest: &DumpManifest) -> Option<String> {
    let kernel_module = manifest.modules.iter().flatten().find(|m| {
        m.is_kernel == Some(true) || matches!(m.base, Some(Ok(base)) if base >= KERNEL_HALF)
    });
    if let Some(module) = kernel_module {
        return Some(format!(
            "the module {} is a kernel module (is_kernel, or a base in the kernel half)",
            module.name.as_deref().unwrap_or("?")
        ));
    }
    let kernel_observation = manifest.module_observations.iter().find(|o| {
        o.is_kernel == Some(true) || matches!(o.base, Some(Ok(base)) if base >= KERNEL_HALF)
    });
    if let Some(observation) = kernel_observation {
        return Some(format!(
            "the module observation {} is a kernel module",
            observation.name.as_deref().unwrap_or("?")
        ));
    }
    if let Some(process) = &manifest.process
        && matches!(process.pid, Some(Ok(4)))
        && process.bitness.is_none()
    {
        return Some("process.pid is 4 (System) with no bitness".into());
    }
    let kernel_json = std::fs::read_dir(folder).ok()?.flatten().find(|entry| {
        entry
            .file_name()
            .to_string_lossy()
            .to_ascii_lowercase()
            .ends_with(".kernel.json")
    });
    kernel_json.map(|entry| {
        format!(
            "the folder holds {}, a kernel capture's record",
            entry.file_name().to_string_lossy()
        )
    })
}

/// v2's release and generation rules (design §3).
fn check_release(folder: &Path, manifest: &DumpManifest) -> Result<(), DumpFolderRefusal> {
    let Some(capture) = &manifest.capture else {
        // The passport dialect has no `capture{}`: nothing to hold it to.
        return Ok(());
    };
    if let Some(state) = &capture.release_state
        && state != "confirmed"
    {
        return Err(DumpFolderRefusal::NotReleased {
            state: state.clone(),
        });
    }
    if let Some(generation) = &capture.generation_id {
        if let Ok(owner) = std::fs::read_to_string(folder.join(".capture-owner"))
            && owner.trim() != generation
        {
            return Err(DumpFolderRefusal::GenerationMismatch {
                owner: owner.trim().to_string(),
                manifest: generation.clone(),
            });
        }
        if let Some(artifact) = manifest.artifacts.iter().find(|a| {
            a.generation_id
                .as_deref()
                .is_some_and(|other| other != generation)
        }) {
            return Err(DumpFolderRefusal::MixedGenerations {
                file: artifact.file.clone().unwrap_or_default(),
                generation: artifact.generation_id.clone().unwrap_or_default(),
            });
        }
    }
    Ok(())
}

/// The producer's own statements (`PE0287`).
fn producer_findings(loader: &mut plan::Loader<'_, '_>, manifest: &DumpManifest, cx: &Cx) {
    let f = &mut loader.findings;
    if let Some(status) = manifest.dump_status.as_deref().filter(|s| *s != "ok") {
        f.note(
            DUMP_FOLDER_PRODUCER_FINDING,
            "the dumper's dump_status is not ok",
            status,
        );
    }
    if let Some(capture) = &manifest.capture {
        for (part, claim) in &capture.claims {
            if claim != "complete" {
                f.note(
                    DUMP_FOLDER_PRODUCER_FINDING,
                    "the dumper says its capture is partial",
                    format!("capture.{part} = {claim}"),
                );
            }
        }
    }
    if manifest.dumper.as_ref().and_then(|d| d.process_suspended) == Some(false) {
        f.degraded(
            DUMP_FOLDER_PRODUCER_FINDING,
            "the process was not suspended while captured: its bytes are of different moments",
            "dumper.process_suspended = false",
        );
    }
    let tally = cx.warnings.borrow();
    for (code, (count, examples)) in &tally.by_code {
        f.note(
            DUMP_FOLDER_PRODUCER_FINDING,
            format!("the dumper's warning {code} ({count} in all)"),
            examples.join("; "),
        );
    }
    if tally.other > 0 {
        f.note(
            DUMP_FOLDER_PRODUCER_FINDING,
            "the dumper's warnings of further codes, past MAX_DUMP_PRODUCER_WARNING_CODES",
            format!("{}", tally.other),
        );
    }
}
