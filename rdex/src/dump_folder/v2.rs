//! A v2 folder as vex0r 0.1.0 writes it, and the passport dialect (task
//! ARCH-AUDIT-2a2, design §5): modules with their captured files, a full
//! memory map (`regions[]`), threads, observations, artifacts.
//!
//! * A module maps its **captured** file (`capture_file`, else `file`, its
//!   role `captured` by `artifacts[]` or `file_role`), `[0, min(size,
//!   file length))` minus its `capture_holes`, cut by the map's rows: each
//!   committed row's own protection, and no byte under a row that is not
//!   committed (`PE0284`). The analysis file is a path; its tail past
//!   `size` (`derived_image_size`) is the producer's appendix.
//! * A module of no role (the passport dialect) maps its `file` like v1,
//!   its `header_changes` declared as edits, its tail past `size` the
//!   appendix.
//! * A row's file maps minus its holes (a hole past its row is clipped, one
//!   that overflows drops the row's file); a `capture_segments` entry is a
//!   piece of its own.
//! * The 64-bit world of a WoW64 process (modules above 4 GiB, `wow64cpu`
//!   below it) is in the snapshot when it was captured: `Wow64Both`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::PathBuf;

use remu64::Permission;

use super::json::Num;
use super::manifest::{DumpManifest, Hole, Observation, Region, Thread, V2Module};
use super::pe::Headers;
use super::plan::{
    Built, Extents, Loader, Plan, Source, disjoint, emit, guid_bytes, minus, place, protect_rights,
    protection_rights, section_spans,
};
use super::{DumpFolderRefusal, legacy};
use crate::diagnostics::{
    DUMP_FOLDER_FIELD_UNKNOWN, DUMP_FOLDER_FILE_UNUSABLE, DUMP_FOLDER_PRODUCER_EDITS,
    DUMP_FOLDER_PRODUCER_FINDING,
};
use crate::limits::MAX_PRODUCER_APPENDIX_BYTES;
use crate::origin::{ProducerEdit, ProducerEditKind};
use crate::piece_memory::{AddressWidth, Piece};
use crate::process_snapshot::folder::{
    DumperInfo, FolderDialect, FolderModule, FolderPassport, FolderRegion, FolderRegionKind,
    ProcessInfo, SkippedModule,
};
use crate::process_snapshot::{
    ContextGroups, KeyFile, ModulePart, PieceRef, ProcessWorlds, RegionKind, RegionState,
    SnapshotRegion, ThreadPart,
};
use crate::teb_worlds::TebWidth;
use crate::thread_context::{ProcessArchitecture, ThreadContext};

#[path = "memory64.rs"]
mod memory64;

fn num(value: &Num) -> Option<u64> {
    value.clone().and_then(Result::ok)
}

/// A `header_changes` name's edit kind (design §4.3).
pub(crate) fn change_kind(name: &str) -> Option<ProducerEditKind> {
    Some(match name {
        "image_base" => ProducerEditKind::ImageBase,
        "size_of_image" => ProducerEditKind::SizeOfImage,
        "section_count" => ProducerEditKind::AppendedSectionHeader,
        "section_headers" => ProducerEditKind::SectionRawOffsets,
        "import_table" => ProducerEditKind::ImportDirectory,
        "iat_directory" => ProducerEditKind::IatDirectory,
        "checksum" => ProducerEditKind::Checksum,
        "security_table" => ProducerEditKind::SecurityDirectory,
        "entry_point" => ProducerEditKind::EntryPoint,
        _ => return None,
    })
}

/// The header ranges a passport-dialect module's `header_changes` name.
fn change_edits(h: &Headers, kind: ProducerEditKind) -> Vec<ProducerEdit> {
    let one = |field: (u32, u32)| vec![ProducerEdit::new(field.0, field.1, kind)];
    let directory = |index: usize| {
        h.directory_field(index)
            .map(|f| vec![ProducerEdit::new(f.0, f.1, kind)])
            .unwrap_or_default()
    };
    match kind {
        ProducerEditKind::ImageBase => one(h.image_base_field()),
        ProducerEditKind::SizeOfImage => one(h.size_of_image_field()),
        ProducerEditKind::Checksum => one(h.checksum_field()),
        ProducerEditKind::EntryPoint => one(h.entry_point_field()),
        ProducerEditKind::AppendedSectionHeader => {
            let mut out = vec![ProducerEdit::new(h.section_count_at, 2, kind)];
            if let Some(last) = h.sections.last() {
                out.push(ProducerEdit::new(last.header_at, 40, kind));
            }
            out
        }
        ProducerEditKind::SectionRawOffsets => h
            .sections
            .iter()
            .map(|s| ProducerEdit::new(s.header_at + 16, 8, kind))
            .collect(),
        ProducerEditKind::ImportDirectory => directory(1),
        ProducerEditKind::IatDirectory => directory(12),
        ProducerEditKind::SecurityDirectory => directory(4),
        ProducerEditKind::DelayImportDirectory => directory(13),
    }
}

/// One memory-map row, read.
struct Row {
    base: u64,
    end: u64,
    state: RegionState,
    rights: Option<Permission>,
}

fn region_kind(text: Option<&str>) -> Option<FolderRegionKind> {
    let text = text?;
    Some(match text.to_ascii_lowercase().as_str() {
        "image" => FolderRegionKind::Image,
        "mapped" => FolderRegionKind::Mapped,
        "private" => FolderRegionKind::Private,
        _ => FolderRegionKind::Other(text.to_string()),
    })
}

/// The absolute holes of an entry at `base`, `size` long: clipped to it;
/// `Err` when one overflows `u64` or starts past the entry.
fn holes_of(holes: &[Hole], base: u64, size: u64) -> Result<Vec<(u64, u64)>, String> {
    let mut out = Vec::new();
    for hole in holes {
        let (Some(offset), Some(len)) = (num(&hole.offset), num(&hole.size)) else {
            return Err(format!("{:?}+{:?}", hole.offset, hole.size));
        };
        let Some(end) = offset.checked_add(len) else {
            return Err(format!("+{offset:#x} size {len:#x} overflows"));
        };
        // A hole that runs past the entry is clipped to it ([`runs_past`]
        // names it); one wholly past it excludes nothing.
        if offset < size {
            // A hostile entry near the top of the address space: refused,
            // never wrapped (review C1).
            let (Some(start), Some(stop)) =
                (base.checked_add(offset), base.checked_add(end.min(size)))
            else {
                return Err(format!(
                    "+{offset:#x} size {len:#x} past the address space from {base:#x}"
                ));
            };
            out.push((start, stop));
        }
    }
    Ok(super::plan::merged(out))
}

/// A module's part with what the manifest declares of it: its recorded
/// path, and its identity (read from the header before any edit:
/// `time_date_stamp`, `size`, `codeview` in `RSDS` byte order).
fn declared_part(e: &V2Module, base: u64, size: u64, name: &str) -> ModulePart {
    let mut part = ModulePart::new(base, size, name);
    if let Some(path) = &e.disk_path {
        part = part.recorded_path(path.clone());
    }
    if let Some(tds) = num(&e.time_date_stamp).and_then(|t| u32::try_from(t).ok()) {
        let rsds = e.codeview.as_ref().and_then(|cv| {
            Some((
                guid_bytes(cv.guid.as_deref()?)?,
                u32::try_from(num(&cv.age)?).ok()?,
            ))
        });
        part = part.identity(tds, Some(size as u32), rsds);
    }
    match num(&e.bitness) {
        Some(32) => part.world(TebWidth::Bits32),
        Some(64) => part.world(TebWidth::Bits64),
        _ => part,
    }
}

/// Whether a hole of `holes` runs past the entry's `size` bytes (clipped by
/// [`holes_of`], and named: `PE0284`).
fn runs_past(holes: &[Hole], size: u64) -> bool {
    holes
        .iter()
        .any(|hole| match (num(&hole.offset), num(&hole.size)) {
            (Some(offset), Some(len)) => offset.checked_add(len).is_some_and(|end| end > size),
            _ => false,
        })
}

/// A module candidate after the first pass.
struct Cand {
    index: usize,
    name: String,
    base: u64,
    size: u64,
    world: Option<TebWidth>,
    /// The file of bytes it maps, and how many.
    file: Option<(PathBuf, u64)>,
    headers: Option<Headers>,
    passport_dialect: bool,
}

/// The v2 folder's plan.
pub(crate) fn build(
    loader: &mut Loader<'_, '_>,
    mut m: DumpManifest,
) -> Result<Built, DumpFolderRefusal> {
    let manifest_path = loader.folder.join(super::MANIFEST);
    let Some(entries) = &m.modules else {
        return Err(DumpFolderRefusal::ManifestShape {
            path: manifest_path,
            field: "modules".into(),
            expected: "an array of modules (schema 2)".into(),
            line: 0,
        });
    };
    let vex0r = entries
        .iter()
        .any(|e| e.file_role.is_some() || e.capture_file.is_some())
        || !m.artifacts.is_empty();
    let dialect = if vex0r {
        FolderDialect::V2Vex0r
    } else {
        FolderDialect::V2Passport
    };
    let roles: HashMap<&str, (&str, Option<&str>)> = m
        .artifacts
        .iter()
        .filter_map(|a| {
            Some((
                a.file.as_deref()?,
                (a.role.as_deref().unwrap_or(""), a.sha256.as_deref()),
            ))
        })
        .collect();
    let bitness = loader.bitness;
    let process = m.process.as_ref();
    let wow64 = process.and_then(|p| p.wow64) == Some(true);

    // ---- the memory map ----
    let mut rows: Vec<Row> = Vec::new();
    let mut map: Vec<SnapshotRegion> = Vec::new();
    let raw_rows: &[Region] = m.regions.as_deref().unwrap_or(&[]);
    for r in raw_rows {
        let (Some(base), Some(size)) = (num(&r.base), num(&r.size)) else {
            loader.unsettled(
                "a memory-map row whose base or size is not one: skipped",
                format!("{:?}+{:?}", r.base, r.size),
            );
            continue;
        };
        if size == 0 {
            continue;
        }
        let state = match r.state.as_deref() {
            Some("commit") => RegionState::Committed,
            Some("reserve") => RegionState::Reserved,
            Some("free") => RegionState::Free,
            // The passport dialect (VectRE's synthetic folders) lists
            // captured regions without a state: not a map row, and its
            // file, which proves its bytes, is used.
            None => continue,
            Some(other) => {
                loader.unsettled(
                    "a memory-map row of unknown state: left out of the map, its file not used",
                    format!("{base:#x}: {other:?}"),
                );
                if !m.memory64_ranges.is_empty() {
                    rows.push(Row {
                        base,
                        end: base.saturating_add(size),
                        state: RegionState::Free,
                        rights: None,
                    });
                }
                continue;
            }
        };
        let mut row = SnapshotRegion::new(base, size, state);
        match r.kind.as_deref() {
            Some("image") => row = row.kind(RegionKind::Image),
            Some("mapped") => row = row.kind(RegionKind::Mapped),
            Some("private") => row = row.kind(RegionKind::Private),
            None => {}
            Some(other) => loader.unsettled_note(
                "a memory-map row of unknown type: kept, its kind unknown (FolderRegionKind::Other)",
                format!("{base:#x}: {other:?}"),
            ),
        }
        let protect = num(&r.protect);
        if state != RegionState::Free {
            if let Some(protect) = protect.and_then(|p| u32::try_from(p).ok()) {
                row = row.protect(protect);
            }
            if let Some(allocation) = num(&r.allocation_base) {
                row = row.allocation_base(allocation);
            }
        }
        rows.push(Row {
            base,
            end: base.saturating_add(size),
            state,
            rights: protect
                .and_then(protect_rights)
                .or_else(|| r.protection.as_deref().and_then(protection_rights)),
        });
        map.push(row);
    }
    rows.sort_by_key(|row| row.base);
    map.sort_by_key(|row| row.base);
    if let Some(pair) = rows.windows(2).find(|pair| pair[1].base < pair[0].end) {
        return Err(DumpFolderRefusal::RegionsOverlap {
            first: pair[0].base,
            second: pair[1].base,
        });
    }
    let has_map = !rows.is_empty();
    let (memory64_pieces, memory64_keys) = memory64::build(loader, &m, &rows)?;

    // ---- modules, first pass ----
    let mut cands: Vec<Cand> = Vec::new();
    let mut skipped: Vec<SkippedModule> = Vec::new();
    let mut skipped_parts: Vec<(u64, u64, String, usize)> = Vec::new();
    let mut unsupported_shape = None;
    for (index, e) in entries.iter().enumerate() {
        loader.checkpoint.check()?;
        let name = e
            .name
            .clone()
            .or_else(|| e.file.clone())
            .unwrap_or_else(|| "?".into());
        let base = match &e.base {
            Some(Ok(base)) => Some(*base),
            Some(Err(raw)) => {
                loader.unsettled(
                    "a module whose base is not an address: skipped",
                    format!("{name}: {raw}"),
                );
                continue;
            }
            None => None,
        };
        let size = match &e.size {
            Some(Ok(size)) if *size > 0 && *size <= u64::from(u32::MAX) => Some(*size),
            None => None,
            Some(other) => {
                loader.unsettled(
                    "a module whose size is not one: skipped",
                    format!("{name}: {other:?}"),
                );
                continue;
            }
        };
        let status = e.status.as_deref().unwrap_or("ok");
        let file_name = e.capture_file.clone().or_else(|| e.file.clone());
        let embedded = base.and_then(|base| {
            let at = memory64_pieces
                .partition_point(|p| p.base <= base)
                .checked_sub(1)?;
            memory64_pieces.get(at).filter(|p| base - p.base < p.len)
        });
        if status == "skipped" && embedded.is_some() {
            loader.findings.note(
                DUMP_FOLDER_PRODUCER_FINDING,
                "a producer-skipped module is served from captured container bytes",
                name.clone(),
            );
        }
        if (status == "skipped" || file_name.is_none()) && embedded.is_none() {
            let reason = e
                .skip_reason
                .clone()
                .unwrap_or_else(|| format!("status {status}, no file"));
            // The producer's text goes in the example, never the reason:
            // distinct hostile reasons would each make an entry (review m6).
            loader.findings.note(
                DUMP_FOLDER_PRODUCER_FINDING,
                "a module the dumper skipped",
                format!("{name}: {reason}"),
            );
            skipped.push(SkippedModule {
                name: name.clone(),
                reason: Some(reason),
                base,
            });
            if let (Some(base), Some(size)) = (base, size) {
                skipped_parts.push((base, size, name, index));
            }
            continue;
        }
        let (Some(base), Some(size)) = (base, size) else {
            loader.unsettled("a module with a file and no base or size: skipped", name);
            continue;
        };
        let no_file = file_name.is_none();
        let file_name = file_name.as_deref().unwrap_or("");
        let role = roles
            .get(file_name)
            .map(|(role, _)| *role)
            .or(e.file_role.as_deref());
        let passport_dialect = role.is_none();
        let mut file = None;
        let mut headers = None;
        if no_file || status == "skipped" {
            // No separate captured module file; use the container below.
        } else if e.layout.as_deref().is_some_and(|l| l != "memory") {
            if loader.paths.file(file_name).is_ok_and(|file| file.len > 0) {
                unsupported_shape = Some("module files in file layout");
            }
            loader.findings.degraded(
                DUMP_FOLDER_FILE_UNUSABLE,
                "a module written in file layout: listed with no bytes (remapping it by its section table would present the dumper's transform as memory)",
                name.clone(),
            );
        } else if vex0r && role != Some("captured") {
            if loader.paths.file(file_name).is_ok_and(|file| file.len > 0) {
                unsupported_shape = Some("module files whose role is not captured");
            }
            loader.findings.degraded(
                DUMP_FOLDER_FILE_UNUSABLE,
                "a module whose file's role is not `captured`: listed with no bytes",
                format!("{name}: {role:?}"),
            );
        } else if let Some(resolved) = loader.file(file_name, "a module") {
            if let Some((_, h)) = loader.head(&resolved.path) {
                headers = h;
            }
            // The header's extent is the witness between `file_size` and
            // the file (task R42).
            let (len, _) = loader.governed_by_header(
                "a module",
                file_name,
                &resolved.path,
                num(&e.file_size),
                resolved.len,
                headers.as_ref().and_then(Headers::mapped_extent),
            )?;
            file = Some((resolved.path, len));
        }
        if file.is_none()
            && let Some(piece) = embedded
        {
            let relative = base - piece.base;
            if let Some((_, parsed)) =
                loader.head_at(&piece.file, piece.offset + relative, piece.len - relative)
            {
                headers = parsed;
            }
        }
        let header_world = headers
            .as_ref()
            .and_then(Headers::bitness)
            .map(|b| match b {
                32 => TebWidth::Bits32,
                _ => TebWidth::Bits64,
            });
        let manifest_world = match num(&e.bitness) {
            Some(32) => Some(TebWidth::Bits32),
            Some(64) => Some(TebWidth::Bits64),
            _ => None,
        };
        if let (Some(h), Some(declared)) = (header_world, manifest_world)
            && h != declared
        {
            loader.unsettled(
                "a module whose manifest bitness disagrees with its header's Machine: the header wins",
                format!("{name}: manifest {}, header {}", declared.bits(), h.bits()),
            );
        }
        cands.push(Cand {
            index,
            name,
            base,
            size,
            world: header_world.or(manifest_world),
            file,
            headers,
            passport_dialect,
        });
    }

    // ---- the worlds ----
    let native_context = m
        .capture
        .as_ref()
        .and_then(|c| c.context_arch.as_deref())
        .is_some_and(|arch| matches!(arch, "x64" | "amd64"));
    let captured_64 = native_context
        || memory64_pieces.iter().any(|p| p.base + p.len > 1 << 32)
        || cands.iter().any(|c| {
            let at = memory64_pieces.partition_point(|p| p.base <= c.base);
            let embedded = at
                .checked_sub(1)
                .and_then(|i| memory64_pieces.get(i))
                .is_some_and(|p| c.base - p.base < p.len);
            (c.file.is_some() || embedded) && c.world == Some(TebWidth::Bits64)
        });
    let (mut architecture, width, worlds) = match (bitness, wow64, captured_64) {
        (32, true, true) => (
            ProcessArchitecture::X86,
            AddressWidth::Bits64,
            ProcessWorlds::Wow64Both,
        ),
        (32, true, false) => (
            ProcessArchitecture::X86,
            AddressWidth::Bits32,
            ProcessWorlds::Wow64GuestOnly,
        ),
        (32, false, _) => (
            ProcessArchitecture::X86,
            AddressWidth::Bits32,
            ProcessWorlds::Native,
        ),
        _ => (
            ProcessArchitecture::X64,
            AddressWidth::Bits64,
            ProcessWorlds::Native,
        ),
    };
    if let Some(arch) = m.capture.as_ref().and_then(|c| c.context_arch.as_deref()) {
        architecture = match arch {
            "x86" | "i386" if bitness == 32 => ProcessArchitecture::X86,
            "x64" | "amd64" if width == AddressWidth::Bits64 => ProcessArchitecture::X64,
            _ => {
                return Err(DumpFolderRefusal::UnsupportedCapture {
                    shape: format!("capture.context_arch {arch:?} for {bitness}-bit process"),
                });
            }
        };
    }
    let limit = width.limit();
    if memory64_pieces
        .iter()
        .any(|p| u128::from(p.base) + u128::from(p.len) > limit)
    {
        return Err(DumpFolderRefusal::UnsupportedCapture {
            shape: "Memory64 ranges outside the process address width".into(),
        });
    }

    // ---- observations ----
    let mut observed: BTreeMap<u64, Vec<&Observation>> = BTreeMap::new();
    for o in &m.module_observations {
        match num(&o.base) {
            Some(base) => observed.entry(base).or_default().push(o),
            None => loader.unsettled_note(
                "a module observation whose base is not an address: skipped",
                format!("{:?}", o.name),
            ),
        }
    }

    // ---- modules, second pass ----
    let has_memory64 = !memory64_pieces.is_empty();
    let memory64_extents: Vec<_> = memory64_pieces
        .iter()
        .map(|p| (p.base, p.base + p.len))
        .collect();
    let mut pieces: Vec<Piece> = Vec::new();
    let mut modules: Vec<ModulePart> = Vec::new();
    let mut folder_modules: Vec<FolderModule> = Vec::new();
    let mut extents = Extents::default();
    let mut module_files: Vec<(u64, u64, PathBuf, Option<String>)> = Vec::new();
    let mut dropped_under_rows = 0u64;
    let mut changes: BTreeMap<String, u64> = BTreeMap::new();
    let mut appendices = 0u64;
    let mut module_bases: BTreeSet<u64> = BTreeSet::new();
    // A5 (review I1): the modules in `(base, name, file, size)` order, so
    // which of two overlapping modules is kept never depends on the
    // manifest's order.
    cands.sort_by(|a, b| {
        let file = |c: &Cand| c.file.as_ref().map(|(p, _)| p.clone());
        (a.base, &a.name, file(a), a.size).cmp(&(b.base, &b.name, file(b), b.size))
    });
    for cand in &cands {
        loader.checkpoint.check()?;
        let e: &V2Module = &entries[cand.index];
        let (base, size, name) = (cand.base, cand.size, cand.name.clone());
        let mut folder_module = FolderModule {
            base,
            size,
            name: name.clone(),
            bitness: cand.world.map(TebWidth::bits),
            captured_file: cand.file.as_ref().map(|(p, _)| p.clone()),
            analysis_file: None,
            disk_path: e.disk_path.clone(),
            status: e.status.clone(),
            analysis_edits: Vec::new(),
            appendix: None,
            iat_repair: e.iat_repair.as_ref().and_then(|r| r.status.clone()),
            in_snapshot: false,
        };
        for change in &e.header_changes {
            match change_kind(change) {
                Some(kind) => folder_module.analysis_edits.push(kind),
                None => loader.findings.note(
                    DUMP_FOLDER_FIELD_UNKNOWN,
                    "a header_changes value the reader does not know",
                    format!("{name}: {change:?}"),
                ),
            }
            *changes.entry(change.clone()).or_insert(0) += 1;
        }
        if u128::from(base) + u128::from(size) > limit {
            if worlds == ProcessWorlds::Wow64GuestOnly && cand.world == Some(TebWidth::Bits64) {
                loader.unsettled_note(
                    "a module of the 64-bit world, which this snapshot does not hold: listed in the passport only",
                    format!("{name} at {base:#x}"),
                );
            } else {
                loader.unsettled(
                    "a module past the snapshot's address width: dropped",
                    format!("{name} at {base:#x}"),
                );
            }
            folder_modules.push(folder_module);
            continue;
        }
        if !extents.claim(base, base + size) {
            loader.overlap(
                "a module whose original extent overlaps an earlier one's (by base, then name): the later is dropped",
                format!("{name} at {base:#x}"),
            );
            folder_modules.push(folder_module);
            continue;
        }
        folder_module.in_snapshot = true;
        let mut part = declared_part(e, base, size, &name);
        if let Some(world) = cand.world {
            part = part.world(world);
        }
        // The loader's entry point (amendment 1), never the header's.
        if let Some(list) = observed.get(&base) {
            let points: Vec<Option<u64>> = list.iter().map(|o| num(&o.entry_point)).collect();
            let first = points[0];
            if points.iter().all(|p| *p == first) {
                if let Some(point) = first {
                    part = part.entry_point(point);
                }
            } else {
                loader.overlap(
                    "observations at one base disagree on the entry point: none is kept",
                    name.clone(),
                );
            }
            if list.iter().any(|o| num(&o.size).is_some_and(|s| s != size)) {
                loader.unsettled_note(
                    "an observation's size differs from the module's: the manifest's size is kept",
                    name.clone(),
                );
            }
        }
        if has_map {
            let row = map.partition_point(|r| r.base <= base);
            let image_row = row
                .checked_sub(1)
                .map(|i| &map[i])
                .filter(|r| r.base == base);
            let holds = image_row.is_some_and(|r| {
                r.kind == Some(RegionKind::Image) && r.allocation_base == Some(base)
            });
            if !holds {
                loader.unsettled_note(
                    "a module base without its MEM_IMAGE row (allocation_base = base)",
                    format!("{name} at {base:#x}"),
                );
            }
        }
        if let Some(h) = &cand.headers {
            // Task R42 review M4: the header decides a passport module's
            // file length, never its `size`, which stays the manifest's; a
            // `size` its header does not restore to is named.
            if cand.passport_dialect && h.restored_size() != size {
                loader.unsettled_note(
                    "a passport-dialect module's size differs from its header's restored SizeOfImage: the manifest's size is kept",
                    format!("{name}: size {size:#x}, header {:#x}", h.restored_size()),
                );
            }
            if let Some(preferred) = num(&e.preferred_base)
                && preferred != h.image_base
            {
                loader.unsettled_note(
                    "a module's preferred_base differs from its captured header's ImageBase",
                    format!("{name}: {preferred:#x}, header {:#x}", h.image_base),
                );
            }
            if let Some(checksum) = num(&e.checksum)
                && checksum != u64::from(h.checksum)
                && !cand.passport_dialect
            {
                loader.unsettled_note(
                    "a module's checksum differs from its captured header's CheckSum",
                    name.clone(),
                );
            }
        }
        if let Some(original) = num(&e.original_header_size)
            && original != size
        {
            loader.unsettled_note(
                "a module's original_header_size differs from its size",
                format!("{name}: {original:#x}, size {size:#x}"),
            );
        }
        if let Some((path, len)) = &cand.file {
            let mapped_len = (*len).min(size);
            if runs_past(&e.capture_holes, size) {
                loader.unsettled(
                    "a hole runs past its entry: clipped to it (its bytes stay excluded)",
                    name.clone(),
                );
            }
            let holes = match holes_of(&e.capture_holes, base, size) {
                Ok(holes) => holes,
                Err(why) => {
                    loader.unsettled(
                        "a module hole that is not one: the module's bytes are dropped",
                        format!("{name}: {why}"),
                    );
                    vec![(base, base + size)]
                }
            };
            let spans: Vec<(u64, u64, Permission)> = if has_map && !cand.passport_dialect {
                let mut spans = Vec::new();
                let first = rows.partition_point(|r| r.end <= base);
                for r in rows[first..]
                    .iter()
                    .take_while(|r| r.base < base + mapped_len)
                {
                    let s = r.base.max(base) - base;
                    let e = r.end.min(base + mapped_len) - base;
                    if r.state != RegionState::Committed {
                        let held: u64 = minus(base + s, base + e, &holes)
                            .iter()
                            .map(|(a, b)| b - a)
                            .sum();
                        dropped_under_rows += held;
                        continue;
                    }
                    let rights = r.rights.unwrap_or(Permission::READ) | Permission::READ;
                    spans.push((s, e, rights));
                }
                spans
            } else {
                section_spans(cand.headers.as_ref(), mapped_len)
            };
            let mapped = emit(&mut pieces, base, path, &spans, &holes);
            if mapped > 0 {
                let declared = roles
                    .get(
                        e.capture_file
                            .as_deref()
                            .or(e.file.as_deref())
                            .unwrap_or(""),
                    )
                    .and_then(|(_, sha)| *sha)
                    .or(e.sha256.as_deref())
                    .map(str::to_string);
                module_files.push((base, size, path.clone(), declared));
            }
            if cand.passport_dialect {
                if let Some(h) = &cand.headers {
                    let mut edits: Vec<ProducerEdit> = folder_module
                        .analysis_edits
                        .iter()
                        .flat_map(|kind| change_edits(h, *kind))
                        .filter(|edit| u64::from(edit.rva) + u64::from(edit.len) <= size)
                        .collect();
                    edits.sort_by_key(|edit| edit.rva);
                    let mut end = 0u64;
                    for edit in edits {
                        if u64::from(edit.rva) >= end {
                            end = u64::from(edit.rva) + u64::from(edit.len);
                            part = part.edit(edit);
                        }
                    }
                }
                if *len > size {
                    let tail = (*len - size) as usize;
                    if tail <= MAX_PRODUCER_APPENDIX_BYTES
                        && let Some(bytes) = loader.read_range(path, size, tail)
                    {
                        appendices += 1;
                        folder_module.appendix = Some((size as u32, bytes.len() as u32));
                        part = part.appendix(size as u32, PieceRef::bytes(bytes));
                    }
                }
            }
        }
        // The analysis file: a path, and its tail the appendix.
        if !cand.passport_dialect
            && let Some(analysis) = e.analysis_file.as_deref()
        {
            match loader.paths.file(analysis) {
                Ok(resolved) => {
                    let derived = num(&e.derived_image_size).unwrap_or(size);
                    if derived > size && resolved.len >= derived {
                        let tail = (derived - size) as usize;
                        if tail > MAX_PRODUCER_APPENDIX_BYTES {
                            loader.unsettled(
                                "a producer appendix past MAX_PRODUCER_APPENDIX_BYTES: not kept",
                                format!("{name}: {tail} bytes"),
                            );
                        } else if let Some(bytes) = loader.read_range(&resolved.path, size, tail) {
                            appendices += 1;
                            folder_module.appendix = Some((size as u32, bytes.len() as u32));
                            part = part.appendix(size as u32, PieceRef::bytes(bytes));
                        }
                    }
                    folder_module.analysis_file = Some(resolved.path);
                }
                Err(why) => loader.findings.degraded(
                    DUMP_FOLDER_FILE_UNUSABLE,
                    "a module's analysis file is not there",
                    why,
                ),
            }
        }
        module_bases.insert(base);
        modules.push(part);
        folder_modules.push(folder_module);
    }
    // A skipped module with a base is a module of the process: listed, its
    // bytes not captured (VectRE drops it). In `(base, name)` order (A5).
    skipped_parts.sort_by(|a, b| (a.0, &a.2, a.1).cmp(&(b.0, &b.2, b.1)));
    for (base, size, name, index) in skipped_parts {
        if u128::from(base) + u128::from(size) > limit {
            continue;
        }
        if !extents.claim(base, base + size) {
            continue;
        }
        module_bases.insert(base);
        modules.push(declared_part(&entries[index], base, size, &name));
    }
    for (base, list) in &observed {
        if !module_bases.contains(base) {
            loader.unsettled_note(
                "a module observation at a base no module has",
                format!("{:?} at {base:#x}", list[0].name),
            );
        }
    }
    if dropped_under_rows > 0 {
        loader.unsettled(
            "a module's captured bytes under a memory-map row that is not committed: dropped",
            format!("{dropped_under_rows} bytes"),
        );
    }

    // ---- regions ----
    let mut folder_regions: Vec<FolderRegion> = Vec::new();
    // What each row would map; `place` orders and emits it (review N3).
    let mut sources: Vec<Source> = Vec::new();
    // A5 (review I1): by base, then file name (the findings' order; the
    // bytes' order is `place`'s).
    // Captured module files keep their established precedence. Memory64
    // fills their gaps before ordinary region files, so the module header
    // used above describes the bytes served at that module's base.
    pieces.extend(memory64_pieces);
    let mut ordered: Vec<&Region> = raw_rows.iter().collect();
    ordered.sort_by(|a, b| (num(&a.base), &a.file).cmp(&(num(&b.base), &b.file)));
    for r in ordered {
        loader.checkpoint.check()?;
        let Some(base) = num(&r.base) else { continue };
        let size = num(&r.size).unwrap_or(0);
        let state = r.state.as_deref();
        let mut folder_region = FolderRegion {
            base,
            size,
            file: None,
            protection: r
                .protection
                .clone()
                .or_else(|| num(&r.protect).map(|p| format!("{p:#x}"))),
            kind: region_kind(r.kind.as_deref()).or_else(|| {
                r.category
                    .as_deref()
                    .filter(|c| c.eq_ignore_ascii_case("MappedSection"))
                    .map(|_| FolderRegionKind::Mapped)
            }),
            category: r.category.clone(),
            hints: r.hints.clone(),
            holes: r
                .holes
                .iter()
                .filter_map(|h| Some((num(&h.offset)?, num(&h.size)?)))
                .collect(),
            mapped: 0,
        };
        let has_bytes = r.file.is_some() || !r.capture_segments.is_empty();
        if !has_bytes {
            let at = memory64_extents.partition_point(|p| p.1 <= base);
            let embedded = memory64_extents
                .get(at)
                .is_some_and(|p| p.0 < base.saturating_add(size));
            if state == Some("commit") && !(has_memory64 && embedded) {
                let reason = r.skip_reason.as_deref().unwrap_or("(no reason)");
                // One finding, counting the rows (findings aggregate),
                // the producer's skip_reason in each example, never in the
                // reason (review m6): served by origin, `NotCaptured`.
                loader.findings.note(
                    DUMP_FOLDER_PRODUCER_FINDING,
                    "committed rows the dumper listed and did not capture",
                    format!("{base:#x}: skip_reason {reason}"),
                );
            }
            folder_regions.push(folder_region);
            continue;
        }
        if state.is_some_and(|s| s != "commit") {
            loader.unsettled(
                "a region file under a memory-map row that is not committed: not used",
                format!("{base:#x}: {state:?}"),
            );
            folder_regions.push(folder_region);
            continue;
        }
        if num(&r.non_resident_bytes).unwrap_or(0) > 0 {
            loader.findings.degraded(
                DUMP_FOLDER_FILE_UNUSABLE,
                "a region with non-resident bytes at unknown positions: dropped",
                format!("{base:#x}"),
            );
            folder_regions.push(folder_region);
            continue;
        }
        let rights = match num(&r.protect)
            .and_then(protect_rights)
            .or_else(|| r.protection.as_deref().and_then(protection_rights))
        {
            Some(rights) => rights | Permission::READ,
            None => {
                loader.unsettled_note(
                    "a region of unknown protection is read as R, the floor the capture proves",
                    format!("{base:#x}: {:?} {:?}", r.protect, r.protection),
                );
                Permission::READ
            }
        };
        if runs_past(&r.holes, size) {
            loader.unsettled(
                "a hole runs past its entry: clipped to it (its bytes stay excluded)",
                format!("region {base:#x}"),
            );
        }
        if let Some(file_name) = &r.file {
            'file: {
                let holes = match holes_of(&r.holes, base, size) {
                    Ok(holes) => holes,
                    Err(why) => {
                        loader.unsettled(
                            "a region hole that overflows: the region's file is dropped",
                            format!("{base:#x}: {why}"),
                        );
                        break 'file;
                    }
                };
                let Some(file) = loader.file(file_name, "a region") else {
                    break 'file;
                };
                folder_region.file = Some(file.path.clone());
                let len = loader
                    .governed("a region", file_name, num(&r.file_size), file.len)
                    .min(size);
                if u128::from(base) + u128::from(len) > limit {
                    loader.unsettled(
                        "a region past the snapshot's address width: dropped",
                        file_name.clone(),
                    );
                    break 'file;
                }
                let declared = roles
                    .get(file_name.as_str())
                    .and_then(|(_, sha)| *sha)
                    .or(r.sha256.as_deref())
                    .map(str::to_string);
                sources.push(Source {
                    base,
                    name: file_name.clone(),
                    path: file.path.clone(),
                    len,
                    rights,
                    holes,
                    size,
                    declared,
                });
            }
        }
        for segment in &r.capture_segments {
            let (Some(seg_base), Some(seg_size)) = (num(&segment.base), num(&segment.size)) else {
                loader.unsettled(
                    "a capture segment whose base or size is not one: skipped",
                    format!("{base:#x}"),
                );
                continue;
            };
            if seg_base < base || seg_base.saturating_add(seg_size) > base.saturating_add(size) {
                loader.unsettled(
                    "a capture segment outside its region: skipped",
                    format!("{seg_base:#x} in {base:#x}"),
                );
                continue;
            }
            let Some(seg_file) = segment.file.as_deref() else {
                continue;
            };
            let holes = match holes_of(&segment.holes, seg_base, seg_size) {
                Ok(holes) => holes,
                Err(why) => {
                    loader.unsettled("a segment hole that overflows: the segment is dropped", why);
                    continue;
                }
            };
            let Some(file) = loader.file(seg_file, "a capture segment") else {
                continue;
            };
            let len = loader
                .governed(
                    "a capture segment",
                    seg_file,
                    num(&segment.file_size),
                    file.len,
                )
                .min(seg_size);
            if u128::from(seg_base) + u128::from(len) > limit {
                loader.unsettled(
                    "a capture segment past the snapshot's address width: dropped",
                    seg_file.to_string(),
                );
                continue;
            }
            let declared = roles
                .get(seg_file)
                .and_then(|(_, sha)| *sha)
                .or(segment.sha256.as_deref())
                .map(str::to_string);
            sources.push(Source {
                base: seg_base,
                name: seg_file.to_string(),
                path: file.path.clone(),
                len,
                rights,
                holes,
                size: seg_size,
                declared,
            });
            if folder_region.file.is_none() {
                folder_region.file = Some(file.path.clone());
            }
        }
        folder_regions.push(folder_region);
    }
    // Every row's file and segments in one order, a tie no rule decides
    // refused (review N3).
    let region_files = place(loader, &mut pieces, sources);
    let pieces = disjoint(loader, pieces);
    if pieces.is_empty()
        && let Some(shape) = unsupported_shape
    {
        return Err(DumpFolderRefusal::UnsupportedCapture {
            shape: shape.into(),
        });
    }
    // Keyed by the pieces' own paths, not a copy per piece (review I4).
    let mut mapped_of: HashMap<&std::path::Path, u64> = HashMap::new();
    for piece in &pieces {
        *mapped_of.entry(piece.file.as_path()).or_insert(0) += piece.len;
    }
    let mut total = 0;
    let mut prefix = vec![0u64];
    for piece in &pieces {
        total += piece.len;
        prefix.push(total);
    }
    let before = |address: u64| {
        let at = pieces.partition_point(|p| p.base + p.len <= address);
        prefix[at]
            + pieces
                .get(at)
                .map_or(0, |p| address.saturating_sub(p.base).min(p.len))
    };
    for region in &mut folder_regions {
        let mut mapped = 0;
        if has_memory64 {
            let end = region.base.saturating_add(region.size);
            mapped = before(end) - before(region.base);
        } else if let Some(file) = &region.file {
            mapped += mapped_of.get(file.as_path()).copied().unwrap_or(0);
        }
        region.mapped = mapped;
    }
    let mut key_v2: Vec<_> = memory64_keys
        .into_iter()
        .filter(|file| mapped_of.get(file.path.as_path()).copied().unwrap_or(0) > 0)
        .collect();
    let has_final_memory64 = !key_v2.is_empty();
    for (base, size, path, declared) in module_files.into_iter().chain(region_files) {
        if mapped_of.get(path.as_path()).copied().unwrap_or(0) > 0 {
            key_v2.push(KeyFile {
                base,
                size,
                path,
                declared,
            });
        }
    }
    if !changes.is_empty() || appendices > 0 {
        let list: Vec<String> = changes.iter().map(|(k, n)| format!("{k} {n}")).collect();
        loader.findings.note(
            DUMP_FOLDER_PRODUCER_EDITS,
            if vex0r {
                "the producer's header edits are in the analysis files only (header_changes), none in the captured bytes"
            } else {
                "the producer's header edits, declared by header_changes"
            },
            format!(
                "{}; {appendices} appendices kept off the address space",
                list.join(", ")
            ),
        );
    }

    // ---- threads ----
    let threads = threads_of(loader, &m.threads, architecture, limit);

    // ---- the environment blocks ----
    let declared = |value: &Num, world_limit: u128| {
        num(value).filter(|&peb| peb != 0 && u128::from(peb) < world_limit)
    };
    let declared_peb = match (architecture, worlds) {
        (ProcessArchitecture::X64, _) => (
            None,
            process.and_then(|p| declared(&p.peb64, 1 << 57).or_else(|| declared(&p.peb, 1 << 57))),
        ),
        (_, ProcessWorlds::Native) => (process.and_then(|p| declared(&p.peb, 1 << 32)), None),
        _ => (
            process.and_then(|p| declared(&p.peb, 1 << 32)),
            process.and_then(|p| declared(&p.peb64, 1 << 57)),
        ),
    };

    // ---- the legacy input (VectRE's plan) ----
    // The manifest's module and region rows are moved into VectRE's input,
    // not copied (review I4): the parsed manifest is not held beside them.
    let main_base = num(&m.image_base_main);
    let main_name = process.and_then(|p| p.name.clone());
    let mut seen_main = false;
    let legacy_entries = std::mem::take(&mut m.modules)
        .unwrap_or_default()
        .into_iter()
        .map(|e| {
            let by_base = main_base.is_some() && num(&e.base) == main_base;
            let by_name = main_base.is_none()
                && e.name.is_some()
                && e.name.as_deref() == main_name.as_deref();
            let is_main = !seen_main && (by_base || by_name);
            seen_main |= is_main;
            legacy::Entry {
                name: e.name,
                file: e.file,
                bytes: None,
                status: e.status,
                base: e.base,
                size: num(&e.size),
                layout: e.layout,
                is_main,
            }
        })
        .collect();
    let mut early = Vec::new();
    if m.dump_status.as_deref().is_some_and(|s| s != "ok") {
        early.push("RGN0027");
    }
    if m.dumper.as_ref().and_then(|d| d.process_suspended) == Some(false) {
        early.push("RGN0028");
    }
    let legacy = legacy::Input {
        folder: loader.folder.clone(),
        entries: legacy_entries,
        main_base,
        regions: std::mem::take(&mut m.regions)
            .unwrap_or_default()
            .into_iter()
            .map(|r| legacy::RegionEntry {
                size: num(&r.size),
                non_resident_bytes: num(&r.non_resident_bytes),
                holes: r
                    .holes
                    .iter()
                    .map(|h| (num(&h.offset).unwrap_or(0), num(&h.size).unwrap_or(0)))
                    .collect(),
                base: r.base,
                protection: r.protection,
                category: r.category,
                kind: r.kind,
                file: r.file,
            })
            .collect(),
        declared_bits: Some(u64::from(bitness)),
        early,
    };

    folder_modules.sort_by_key(|module| module.base);
    folder_regions.sort_by_key(|region| region.base);
    let passport = FolderPassport {
        folder: loader.folder.clone(),
        schema_version: 2,
        dialect,
        dumper: m.dumper.as_ref().map(|d| DumperInfo {
            name: d.name.clone(),
            version: d.version.clone(),
            captured_utc: d.captured_utc.clone(),
            capture_ms: num(&d.capture_ms),
            process_suspended: d.process_suspended,
        }),
        process: ProcessInfo {
            pid: process
                .and_then(|p| num(&p.pid))
                .and_then(|p| u32::try_from(p).ok()),
            name: process.and_then(|p| p.name.clone()),
            bitness,
            wow64: process.and_then(|p| p.wow64),
            os: process.and_then(|p| p.os.as_ref()).and_then(|os| {
                Some((
                    u32::try_from(num(&os.major)?).ok()?,
                    u32::try_from(num(&os.minor)?).ok()?,
                    u32::try_from(num(&os.build)?).ok()?,
                ))
            }),
            command_line: process.and_then(|p| p.command_line.clone()),
            created_at_filetime: process.and_then(|p| num(&p.created_at_ftime)),
        },
        dump_status: m.dump_status.clone(),
        generation_id: m.capture.as_ref().and_then(|c| c.generation_id.clone()),
        main_base,
        modules: folder_modules,
        skipped_modules: skipped,
        regions: folder_regions,
    };
    let key_layout = if has_final_memory64 {
        pieces.clone()
    } else {
        Vec::new()
    };
    Ok(Built {
        plan: Plan {
            architecture,
            width,
            worlds,
            pieces,
            modules,
            threads,
            regions: has_map.then_some(map),
            declared_peb,
            key_v2,
            key_layout,
        },
        passport,
        legacy,
        extra_bytes_read: 0,
    })
}

/// The general-purpose registers in x86-64 encoding order, by name.
const GPR32: [&str; 8] = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"];
const GPR64: [&str; 16] = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13",
    "r14", "r15",
];
const DEBUG: [&str; 6] = ["dr0", "dr1", "dr2", "dr3", "dr6", "dr7"];

/// One `ThreadPart` per `tid`: a duplicate keeps the first (`PE0285`).
fn threads_of(
    loader: &mut Loader<'_, '_>,
    threads: &[Thread],
    architecture: ProcessArchitecture,
    limit: u128,
) -> Vec<ThreadPart> {
    // A set (review I2): `Vec::contains` made 2^16 threads quadratic.
    let mut seen: HashSet<u32> = HashSet::new();
    let mut out = Vec::new();
    for t in threads {
        let Some(tid) = num(&t.tid).and_then(|t| u32::try_from(t).ok()) else {
            loader.unsettled(
                "a thread whose tid is not one: skipped",
                format!("{:?}", t.tid),
            );
            continue;
        };
        if !seen.insert(tid) {
            loader.overlap(
                "a thread listed twice: the first is kept",
                format!("thread {tid}"),
            );
            continue;
        }
        let within = |addr: u64| u128::from(addr) < limit;
        let teb = num(&t.teb).filter(|&a| a != 0 && within(a));
        let teb64 = num(&t.teb64).filter(|&a| a != 0 && within(a));
        let mut part = ThreadPart::new(tid);
        match (architecture, teb, teb64) {
            (ProcessArchitecture::X64, None, Some(teb64)) => part = part.teb(teb64),
            (_, Some(teb), _) => part = part.teb(teb),
            _ => {}
        }
        if architecture != ProcessArchitecture::X64
            && let Some(teb64) = teb64
        {
            part = part.teb64(teb64);
        }
        if let Some(start) = num(&t.start_address) {
            part = part.start_address(start);
        }
        match (num(&t.stack_limit), num(&t.stack_base)) {
            (Some(low), Some(high)) if low < high && u128::from(high) <= limit => {
                part = part.stack(low, high);
            }
            (None, None) => {}
            (low, high) => loader.unsettled(
                "a thread's stack is empty, inverted or past the width: no stack",
                format!("thread {tid}: {low:?}..{high:?}"),
            ),
        }
        if let Some(context) = &t.context {
            let arch = context.arch.as_deref().map(str::to_ascii_lowercase);
            let ours = match architecture {
                ProcessArchitecture::X86 => matches!(arch.as_deref(), Some("x86" | "i386")),
                ProcessArchitecture::X64 => matches!(arch.as_deref(), Some("x64" | "amd64")),
                _ => false,
            };
            if ours {
                let value = |name: &str| {
                    context
                        .registers
                        .iter()
                        .find(|(n, _)| n == name)
                        .and_then(|(_, v)| num(v))
                };
                let wide = architecture == ProcessArchitecture::X64;
                let mut ctx = if wide {
                    ThreadContext::new_x64(tid, teb.or(teb64).unwrap_or(0))
                } else {
                    ThreadContext::new_x86(tid, teb.unwrap_or(0))
                };
                let names: &[&str] = if wide { &GPR64 } else { &GPR32 };
                let mut integer = true;
                for (index, name) in names.iter().enumerate() {
                    match value(name) {
                        Some(v) => ctx.gpr[index] = v,
                        None => integer = false,
                    }
                }
                let ip = value(if wide { "rip" } else { "eip" });
                let flags = value(if wide { "rflags" } else { "eflags" });
                if let Some(ip) = ip {
                    ctx.rip = ip;
                }
                if let Some(flags) = flags {
                    ctx.rflags = flags;
                }
                let groups = ContextGroups {
                    control: ip.is_some() && flags.is_some(),
                    integer,
                    segments: context
                        .segs
                        .as_ref()
                        .is_some_and(|s| s.values.len() == super::fields::CONTEXT_SEGMENTS.len()),
                    debug: DEBUG.iter().all(|d| value(d).is_some()),
                    floating_point: false,
                };
                if context.valid_groups.iter().any(|g| g == "floating_point") {
                    loader.findings.note(
                        DUMP_FOLDER_PRODUCER_FINDING,
                        "a context group the dumper claims (valid_groups) and does not write: floating_point; ContextGroups says false",
                        format!("thread {tid}"),
                    );
                }
                part = part.context(ctx).context_groups(groups);
            }
        }
        out.push(part);
    }
    out
}
