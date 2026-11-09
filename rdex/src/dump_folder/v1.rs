//! A vex0r v1 folder (task ARCH-AUDIT-2a2, design §5.1–§5.3): `main` +
//! `sidecars` module files whose headers the dumper rewrote, and captured
//! regions in `regions_manifest.json`; no memory map, no threads.
//!
//! # The v1 edit profile
//!
//! What vex0r v1 writes into a module's header, each row measured on the
//! local corpus's largest v1 folder against the disk files of equal
//! `TimeDateStamp` (2026-10-19, 116 matched of 154; re-measured by
//! `tests/dump_folder_corpus.rs`):
//!
//! | field | when | served as |
//! |---|---|---|
//! | `SizeOfImage` | `.idata2` last, raw = VA, at the previous section's aligned end (152/152) | `Restored(SizeOfImage)`: `.idata2`'s RVA (114/114 = disk) |
//! | `NumberOfSections` | the same | `Restored(AppendedSectionHeader)`: n − 1 (114/114) |
//! | the `.idata2` section header | the same | `ProducerEdit(AppendedSectionHeader)`, past the restored count |
//! | `ImageBase` | `DYNAMIC_BASE` clear | `ProducerEdit(ImageBase)`; set: `Captured`, the loader wrote the same value (116/116 were set) |
//! | `CheckSum` | every module (116/116 changed, ntdll and USP10 too) | `ProducerEdit(Checksum)` |
//! | directory 1 (imports) | it points into `.idata2` (114/114) | `ProducerEdit(ImportDirectory)` |
//! | directory 12 (IAT) | `.idata2` module, the slot zero or into `.idata2` (114/114 zeroed) | `ProducerEdit(IatDirectory)` |
//! | directory 13 (delay) | `.idata2` module, zero (94 changed, 20 were zero on disk) | `ProducerEdit(DelayImportDirectory)` |
//! | directory 4 (security) | any module, zero (90 changed, 26 were zero on disk) | `ProducerEdit(SecurityDirectory)` |
//! | each section's raw size and offset | `.idata2` module, raw = VA | `ProducerEdit(SectionRawOffsets)` |
//!
//! A zeroed directory cannot be told from one that was zero, so the delay
//! and security rows declare an edit that is sometimes over unchanged bytes
//! (20 and 26 of 116): over-declared, never under-declared, and the corpus
//! test counts both. A module that looks edited without the `.idata2`
//! evidence (its file runs past its last section's aligned end) gets the
//! `SizeOfImage` edit declared with no original, so the identity check
//! answers `RsdsMatchedSizeOfImageEdited` or `IdentityUndecidable` by name.

use std::collections::HashMap;

use remu64::Permission;

use super::json::{Cx, Num};
use super::manifest::{self, DumpManifest, RegionsManifest, V1Module};
use super::pe::{DYNAMIC_BASE, Headers};
use super::plan::{
    Built, Extents, Governs, Loader, Plan, Source, disjoint, emit, place, protection_rights,
    section_spans,
};
use super::{DumpFolderRefusal, REGIONS_MANIFEST, legacy};
use crate::diagnostics::{
    DUMP_FOLDER_FILE_UNUSABLE, DUMP_FOLDER_PRODUCER_EDITS, DUMP_FOLDER_PRODUCER_FINDING,
};
use crate::limits::MAX_PRODUCER_APPENDIX_BYTES;
use crate::origin::{ProducerEdit, ProducerEditKind};
use crate::piece_memory::{AddressWidth, Piece};
use crate::process_snapshot::folder::{
    FolderDialect, FolderModule, FolderPassport, FolderRegion, FolderRegionKind, ProcessInfo,
    SkippedModule,
};
use crate::process_snapshot::{KeyFile, ModulePart, PieceRef, ProcessWorlds};
use crate::thread_context::ProcessArchitecture;

/// What the profile makes of one module's headers.
#[derive(Debug, Default)]
pub(crate) struct Profile {
    /// The module's original `SizeOfImage`.
    pub(crate) size: u64,
    pub(crate) edits: Vec<ProducerEdit>,
    pub(crate) restores: Vec<(u32, Vec<u8>, ProducerEditKind)>,
    /// `.idata2`'s RVA: the appendix starts there.
    pub(crate) appendix_rva: Option<u32>,
    /// `.idata2` evidence held.
    pub(crate) idata2: bool,
    /// Edited by the look of it, without the evidence: `SizeOfImage`
    /// declared with no original.
    pub(crate) unproven_size: bool,
    /// `.idata2` last and raw = VA, but not at the aligned end: not
    /// restored (`PE0286`).
    pub(crate) misplaced_idata2: bool,
}

fn edit(edits: &mut Vec<ProducerEdit>, field: (u32, u32), kind: ProducerEditKind) {
    edits.push(ProducerEdit::new(field.0, field.1, kind));
}

/// The v1 edit profile of one module (the table in the module docs).
pub(crate) fn profile(h: &Headers, file_len: u64) -> Profile {
    let mut p = Profile {
        size: u64::from(h.size_of_image),
        ..Profile::default()
    };
    let count = h.sections.len();
    // The one definition of the `.idata2` evidence (review M1), shared
    // with `Headers::mapped_extent`.
    let found = h.appended_idata2();
    let appended = found.map(|(s, _)| s);
    let at_aligned_end = found.is_some_and(|(_, placed)| placed);
    edit(&mut p.edits, h.checksum_field(), ProducerEditKind::Checksum);
    if let Some(field) = h.directory_field(4)
        && h.directories[4] == (0, 0)
    {
        edit(&mut p.edits, field, ProducerEditKind::SecurityDirectory);
    }
    match appended {
        Some(idata2) if at_aligned_end => {
            p.idata2 = true;
            p.size = u64::from(idata2.va);
            p.appendix_rva = Some(idata2.va);
            let size_field = h.size_of_image_field();
            edit(&mut p.edits, size_field, ProducerEditKind::SizeOfImage);
            p.restores.push((
                size_field.0,
                idata2.va.to_le_bytes().to_vec(),
                ProducerEditKind::SizeOfImage,
            ));
            p.edits.push(ProducerEdit::new(
                h.section_count_at,
                2,
                ProducerEditKind::AppendedSectionHeader,
            ));
            p.restores.push((
                h.section_count_at,
                ((count - 1) as u16).to_le_bytes().to_vec(),
                ProducerEditKind::AppendedSectionHeader,
            ));
            p.edits.push(ProducerEdit::new(
                idata2.header_at,
                40,
                ProducerEditKind::AppendedSectionHeader,
            ));
            if h.dll_characteristics & DYNAMIC_BASE == 0 {
                edit(
                    &mut p.edits,
                    h.image_base_field(),
                    ProducerEditKind::ImageBase,
                );
            }
            let end = u64::from(idata2.va) + u64::from(idata2.virtual_size.max(idata2.raw_size));
            let into = |index: usize| {
                h.directories.get(index).is_some_and(|&(rva, _)| {
                    u64::from(rva) >= u64::from(idata2.va) && u64::from(rva) < end
                })
            };
            let zero = |index: usize| h.directories.get(index) == Some(&(0, 0));
            for (index, kind, also_zero) in [
                (1usize, ProducerEditKind::ImportDirectory, false),
                (12, ProducerEditKind::IatDirectory, true),
                (13, ProducerEditKind::DelayImportDirectory, true),
            ] {
                if (into(index) || (also_zero && zero(index)))
                    && let Some(field) = h.directory_field(index)
                {
                    edit(&mut p.edits, field, kind);
                }
            }
            for section in &h.sections[..count - 1] {
                if section.raw_ptr == section.va {
                    p.edits.push(ProducerEdit::new(
                        section.header_at + 16,
                        8,
                        ProducerEditKind::SectionRawOffsets,
                    ));
                }
            }
        }
        _ => {
            p.misplaced_idata2 = appended.is_some();
            let aligned_end = h
                .sections
                .iter()
                .map(|s| s.aligned_end(h.section_alignment))
                .max()
                .unwrap_or(0);
            if file_len > aligned_end || p.misplaced_idata2 {
                p.unproven_size = true;
                edit(
                    &mut p.edits,
                    h.size_of_image_field(),
                    ProducerEditKind::SizeOfImage,
                );
            }
        }
    }
    p.edits.sort_by_key(|e| e.rva);
    p.edits.dedup_by_key(|e| e.rva);
    p
}

/// The `RSDS` GUID and age of a module file in memory layout, from its
/// debug directory (raw = VA in v1), reading at most 16 entries and one
/// record.
fn rsds(
    loader: &mut Loader<'_, '_>,
    path: &std::path::Path,
    h: &Headers,
    len: u64,
) -> Option<([u8; 16], u32)> {
    let &(rva, size) = h.directories.get(6)?;
    if rva == 0 || size == 0 || u64::from(rva) >= len {
        return None;
    }
    let entries = loader.read_range(path, u64::from(rva), (size as usize).min(16 * 28))?;
    for entry in entries.as_chunks::<28>().0 {
        let kind = u32::from_le_bytes(entry[12..16].try_into().ok()?);
        if kind != 2 {
            continue;
        }
        let at = u32::from_le_bytes(entry[20..24].try_into().ok()?);
        let record = loader.read_range(path, u64::from(at), 24)?;
        if record.len() == 24 && &record[..4] == b"RSDS" {
            let mut guid = [0u8; 16];
            guid.copy_from_slice(&record[4..20]);
            let age = u32::from_le_bytes(record[20..24].try_into().ok()?);
            return Some((guid, age));
        }
    }
    None
}

fn num(value: &Num) -> Option<u64> {
    value.clone().and_then(Result::ok)
}

/// A v1 module entry whose file and header are read: its base is the
/// header's.
struct V1Cand<'m> {
    entry: &'m V1Module,
    is_main: bool,
    name: String,
    file_name: String,
    file: super::paths::Resolved,
    h: Headers,
    /// The governed length (`PE0283`), and by which rule.
    len: u64,
    governs: Governs,
}

/// The v1 folder's plan.
pub(crate) fn build(
    loader: &mut Loader<'_, '_>,
    m: DumpManifest,
    cx: &Cx,
) -> Result<Built, DumpFolderRefusal> {
    let bitness = loader.bitness;
    let (architecture, width) = match bitness {
        32 => (ProcessArchitecture::X86, AddressWidth::Bits32),
        _ => (ProcessArchitecture::X64, AddressWidth::Bits64),
    };
    let wow64_skips = m.sidecars.iter().any(|s| {
        s.skip_reason
            .as_deref()
            .is_some_and(|r| r.to_ascii_uppercase().contains("WOW64"))
    });
    // The WoW64 evidence of a 32-bit v1 folder: the dumper's "WOW64 64-bit
    // module omitted" skips, or (an older vex0r v1, one folder of the local
    // corpus) a captured module whose header is AMD64. A v1 folder holds
    // the guest only: the 64-bit world's modules above 4 GiB are the
    // passport's.
    let mut saw_64_bit_module = false;
    let main_base = num(&m.image_base_main);
    let process_name = m.process.as_ref().and_then(|p| p.name.clone());
    let entries: Vec<(&V1Module, bool)> = m
        .main
        .iter()
        .map(|e| (e, true))
        .chain(m.sidecars.iter().map(|e| (e, false)))
        .collect();

    let mut pieces: Vec<Piece> = Vec::new();
    let mut modules: Vec<ModulePart> = Vec::new();
    let mut folder_modules: Vec<FolderModule> = Vec::new();
    let mut skipped: Vec<SkippedModule> = Vec::new();
    let mut extents = Extents::default();
    let mut key_v2: Vec<KeyFile> = Vec::new();
    let mut edit_kinds: HashMap<ProducerEditKind, u64> = HashMap::new();
    let (mut restored, mut unrestored, mut appendices) = (0u64, 0u64, 0u64);

    let mut cands: Vec<V1Cand<'_>> = Vec::new();
    for (entry, is_main) in &entries {
        loader.checkpoint.check()?;
        let name = entry
            .name
            .clone()
            .or_else(|| is_main.then(|| process_name.clone()).flatten())
            .or_else(|| entry.file.clone())
            .unwrap_or_else(|| "?".into());
        let status = entry.status.as_deref().unwrap_or("ok");
        let Some(file_name) = entry.file.clone().filter(|_| status == "ok") else {
            let reason = entry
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
                name,
                reason: Some(reason),
                base: None,
            });
            continue;
        };
        let Some(file) = loader.file(&file_name, "a module") else {
            continue;
        };
        let Some((_, headers)) = loader.head(&file.path) else {
            loader.findings.degraded(
                DUMP_FOLDER_FILE_UNUSABLE,
                "a module's file cannot be read",
                file_name.clone(),
            );
            continue;
        };
        let Some(h) = headers else {
            loader.unsettled(
                "a v1 module's file has no PE header, and v1 has no other base: the module is dropped",
                file_name.clone(),
            );
            continue;
        };
        // The header's extent is the witness between `bytes` and the file
        // (task R42): `SizeOfImage` as written, the appendix included.
        let (len, governs) = loader.governed_by_header(
            "a module",
            &file_name,
            &file.path,
            num(&entry.bytes),
            file.len,
            h.mapped_extent(),
        )?;
        cands.push(V1Cand {
            entry,
            is_main: *is_main,
            name,
            file_name,
            file,
            h,
            len,
            governs,
        });
    }
    // A5 (review I1): the modules in `(base, name, file, length, declared
    // bytes, status)` order, so
    // which of two overlapping modules is kept never depends on the
    // manifest's order. A v1 module's base is its header's, so the order
    // is known only once every head is read.
    // Task R42 review M5: two entries of one file can now govern to one
    // length, so the manifest's own `bytes` and `status` are the final
    // keys, and a full tie is two identical entries.
    cands.sort_by(|a, b| {
        (
            a.h.image_base,
            &a.name,
            &a.file_name,
            a.len,
            num(&a.entry.bytes),
            &a.entry.status,
        )
            .cmp(&(
                b.h.image_base,
                &b.name,
                &b.file_name,
                b.len,
                num(&b.entry.bytes),
                &b.entry.status,
            ))
    });
    for V1Cand {
        entry,
        is_main,
        name,
        file_name: _,
        file,
        h,
        len,
        governs,
    } in cands
    {
        loader.checkpoint.check()?;
        let base = h.image_base;
        if is_main
            && let Some(main) = main_base
            && main != base
        {
            loader.unsettled_note(
                "the main module's header ImageBase differs from image_base_main: the header's is used",
                format!("{name}: header {base:#x}, image_base_main {main:#x}"),
            );
        }
        let p = profile(&h, file.len);
        let size = p.size;
        if size == 0 || size > u64::from(u32::MAX) {
            loader.unsettled(
                "a module's SizeOfImage is 0 or past 4 GiB: dropped",
                name.clone(),
            );
            continue;
        }
        let world_64 = bitness == 32 && h.bitness() == Some(64);
        saw_64_bit_module |= world_64;
        if u128::from(base) + u128::from(size) > width.limit() {
            if world_64 {
                loader.unsettled_note(
                    "a module of the 64-bit world, which this snapshot does not hold: listed in the passport only",
                    format!("{name} at {base:#x}"),
                );
                folder_modules.push(FolderModule {
                    base,
                    size,
                    name,
                    bitness: Some(64),
                    captured_file: Some(file.path.clone()),
                    analysis_file: None,
                    disk_path: None,
                    status: entry.status.clone(),
                    analysis_edits: Vec::new(),
                    appendix: None,
                    iat_repair: None,
                    in_snapshot: false,
                });
            } else {
                loader.unsettled(
                    "a module past the snapshot's address width: dropped",
                    format!("{name} at {base:#x}"),
                );
            }
            continue;
        }
        // Of two modules whose original extents overlap, the later in
        // `(base, name, file, length)` order is dropped.
        if !extents.claim(base, base + size) {
            loader.overlap(
                "a module whose original extent overlaps an earlier one's (by base, then name): the later is dropped",
                format!("{name} at {base:#x}"),
            );
            continue;
        }
        let mapped_len = len.min(size);
        let spans = section_spans(Some(&h), mapped_len);
        let mapped = emit(&mut pieces, base, &file.path, &spans, &[]);
        let rsds = rsds(loader, &file.path, &h, len);
        let mut part = ModulePart::new(base, size, name.clone()).identity(
            h.time_date_stamp,
            (!p.unproven_size).then_some(size as u32),
            rsds,
        );
        for e in &p.edits {
            *edit_kinds.entry(e.kind).or_insert(0) += 1;
            part = part.edit(e.clone());
        }
        for (rva, bytes, kind) in &p.restores {
            restored += 1;
            part = part.restore(*rva, PieceRef::bytes(bytes.clone()), *kind);
        }
        if p.unproven_size || p.misplaced_idata2 {
            unrestored += 1;
        }
        if p.misplaced_idata2 {
            loader.findings.note(
                DUMP_FOLDER_PRODUCER_EDITS,
                "not restored: .idata2 is not at the aligned end of the section before it",
                name.clone(),
            );
        }
        let mut appendix = None;
        // The appendix runs to the file's end, except where the header and
        // the manifest agree on an end before it (task R42): those bytes are
        // nobody's. Under the other rules it is as before.
        let held = if governs == Governs::Declared {
            len
        } else {
            file.len
        };
        if let Some(rva) = p.appendix_rva
            && u64::from(rva) < held
        {
            let tail = (held - u64::from(rva)) as usize;
            if tail > MAX_PRODUCER_APPENDIX_BYTES {
                loader.unsettled(
                    "a producer appendix past MAX_PRODUCER_APPENDIX_BYTES: not kept",
                    format!("{name}: {tail} bytes"),
                );
            } else if let Some(bytes) = loader.read_range(&file.path, u64::from(rva), tail) {
                appendices += 1;
                appendix = Some((rva, bytes.len() as u32));
                part = part.appendix(rva, PieceRef::bytes(bytes));
            }
        }
        if mapped > 0 {
            key_v2.push(KeyFile {
                base,
                size: file.len,
                path: file.path.clone(),
                declared: None,
            });
        }
        modules.push(part);
        folder_modules.push(FolderModule {
            base,
            size,
            name,
            bitness: h.bitness(),
            captured_file: Some(file.path.clone()),
            analysis_file: p.idata2.then(|| file.path.clone()),
            disk_path: None,
            status: entry.status.clone(),
            analysis_edits: Vec::new(),
            appendix,
            iat_repair: None,
            in_snapshot: true,
        });
    }

    let worlds = if bitness == 32 && (wow64_skips || saw_64_bit_module) {
        ProcessWorlds::Wow64GuestOnly
    } else {
        ProcessWorlds::Native
    };

    // The regions manifest.
    let named = m.loose_regions_manifest.clone();
    let regions_name = named
        .clone()
        .unwrap_or_else(|| REGIONS_MANIFEST.to_string());
    let mut extra_bytes_read = 0;
    let mut region_entries = Vec::new();
    let mut regions_bitness = None;
    match loader.paths.file(&regions_name) {
        Ok(resolved) => {
            extra_bytes_read += resolved.len;
            let rm: RegionsManifest = manifest::read_file(&resolved.path, "regions_manifest", cx)
                .map_err(|f| super::refusal(&resolved.path, f))?;
            if let Some(Ok(b)) = rm.bitness {
                regions_bitness = Some(b);
                if b != u64::from(bitness) {
                    return Err(DumpFolderRefusal::ManifestShape {
                        path: resolved.path,
                        field: "regions_manifest.bitness".into(),
                        expected: format!("the dump manifest's process.bitness ({bitness})"),
                        line: 0,
                    });
                }
            }
            if let Some(Ok(schema)) = rm.schema_version
                && schema != 1
            {
                return Err(DumpFolderRefusal::ManifestShape {
                    path: resolved.path,
                    field: "regions_manifest.schema_version".into(),
                    expected: "1, the dump manifest's schema".into(),
                    line: 0,
                });
            }
            region_entries = rm.regions;
        }
        Err(why) if named.is_some() => {
            loader.findings.degraded(
                DUMP_FOLDER_FILE_UNUSABLE,
                "the regions manifest the dump manifest names is not used: half the capture is gone",
                why,
            );
        }
        Err(_) => {}
    }
    let mut folder_regions: Vec<FolderRegion> = Vec::new();
    // A5 (review I1): by base, then file name, so of two region files over
    // one byte the first by name is kept whatever the manifest's order.
    let mut sorted: Vec<_> = region_entries.iter().collect();
    sorted.sort_by(|a, b| (num(&a.base), &a.file).cmp(&(num(&b.base), &b.file)));
    let mut sources: Vec<Source> = Vec::new();
    for r in sorted {
        loader.checkpoint.check()?;
        let Some(base) = num(&r.base) else {
            loader.unsettled(
                "a region whose base is not an address: skipped",
                format!("{:?}", r.base),
            );
            continue;
        };
        let size = num(&r.size).unwrap_or(0);
        let kind = r
            .category
            .as_deref()
            .filter(|c| c.eq_ignore_ascii_case("MappedSection"))
            .map(|_| FolderRegionKind::Mapped);
        let mut row = FolderRegion {
            base,
            size,
            file: None,
            protection: r.protection.clone(),
            kind,
            category: r.category.clone(),
            hints: r.hints.clone(),
            holes: Vec::new(),
            mapped: 0,
        };
        'file: {
            let Some(file_name) = r.file.clone() else {
                break 'file;
            };
            let Some(file) = loader.file(&file_name, "a region") else {
                break 'file;
            };
            row.file = Some(file.path.clone());
            if num(&r.non_resident_bytes).unwrap_or(0) > 0 {
                loader.findings.degraded(
                    DUMP_FOLDER_FILE_UNUSABLE,
                    "a v1 region with non-resident bytes at unknown positions: its filler cannot be told from its bytes, so it is dropped",
                    file_name,
                );
                break 'file;
            }
            let len = loader.governed("a region", &file_name, Some(size), file.len);
            if len == 0 {
                break 'file;
            }
            if u128::from(base) + u128::from(len) > width.limit() {
                loader.unsettled(
                    "a region past the snapshot's address width: dropped",
                    file_name,
                );
                break 'file;
            }
            let rights = match r.protection.as_deref().and_then(protection_rights) {
                Some(rights) => rights | Permission::READ,
                None => {
                    loader.unsettled_note(
                        "a region of unknown protection is read as R, the floor the capture proves",
                        format!("{file_name}: {:?}", r.protection),
                    );
                    Permission::READ
                }
            };
            sources.push(Source {
                base,
                name: file_name,
                path: file.path.clone(),
                len,
                rights,
                holes: Vec::new(),
                size,
                declared: None,
            });
        }
        folder_regions.push(row);
    }
    // One order for every region file, a tie no rule decides refused
    // (review N3).
    let region_files = place(loader, &mut pieces, sources);
    let pieces = disjoint(loader, pieces);
    // What each region file maps, after the cuts.
    // Keyed by the pieces' own paths, not a copy per piece (review I4).
    let mut mapped_of: HashMap<&std::path::Path, u64> = HashMap::new();
    for piece in &pieces {
        *mapped_of.entry(piece.file.as_path()).or_insert(0) += piece.len;
    }
    for row in &mut folder_regions {
        if let Some(file) = &row.file {
            row.mapped = mapped_of.get(file.as_path()).copied().unwrap_or(0);
        }
    }
    for (base, size, path, _) in region_files {
        if mapped_of.get(path.as_path()).copied().unwrap_or(0) > 0 {
            key_v2.push(KeyFile {
                base,
                size,
                path,
                declared: None,
            });
        }
    }
    if !edit_kinds.is_empty() {
        let mut kinds: Vec<String> = edit_kinds
            .iter()
            .map(|(k, n)| format!("{k:?} {n}"))
            .collect();
        kinds.sort();
        loader.findings.note(
            DUMP_FOLDER_PRODUCER_EDITS,
            "the producer's header edits, declared by the v1 edit profile",
            format!(
                "{}; restored {restored} fields, {unrestored} modules' SizeOfImage not restorable; {appendices} appendices kept off the address space",
                kinds.join(", ")
            ),
        );
    }
    folder_modules.sort_by_key(|module| module.base);
    folder_regions.sort_by_key(|region| region.base);

    let legacy = legacy::Input {
        folder: loader.folder.clone(),
        entries: entries
            .iter()
            .map(|(e, is_main)| legacy::Entry {
                name: e.name.clone(),
                file: e.file.clone(),
                bytes: num(&e.bytes),
                status: e.status.clone(),
                base: None,
                size: None,
                layout: None,
                is_main: *is_main,
            })
            .collect(),
        main_base,
        // The regions manifest's rows are moved, not copied (review I4).
        regions: region_entries
            .into_iter()
            .map(|r| legacy::RegionEntry {
                size: num(&r.size),
                non_resident_bytes: num(&r.non_resident_bytes),
                base: r.base,
                protection: r.protection,
                category: r.category,
                kind: r.kind,
                file: r.file,
                holes: Vec::new(),
            })
            .collect(),
        declared_bits: Some(u64::from(bitness)).or(regions_bitness),
        early: m
            .dump_status
            .as_deref()
            .filter(|s| *s != "ok")
            .map(|_| "RGN0027")
            .into_iter()
            .collect(),
    };
    let passport = FolderPassport {
        folder: loader.folder.clone(),
        schema_version: 1,
        dialect: FolderDialect::V1,
        dumper: None,
        process: ProcessInfo {
            pid: m
                .process
                .as_ref()
                .and_then(|p| num(&p.pid))
                .and_then(|p| u32::try_from(p).ok()),
            name: process_name,
            bitness,
            wow64: None,
            os: None,
            command_line: None,
            created_at_filetime: None,
        },
        dump_status: m.dump_status.clone(),
        generation_id: None,
        main_base,
        modules: folder_modules,
        skipped_modules: skipped,
        regions: folder_regions,
    };
    Ok(Built {
        plan: Plan {
            architecture,
            width,
            worlds,
            pieces,
            modules,
            threads: Vec::new(),
            regions: None,
            declared_peb: (None, None),
            key_v2,
            key_layout: Vec::new(),
        },
        passport,
        legacy,
        extra_bytes_read,
    })
}
