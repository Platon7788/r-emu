//! Validated offsets into a shared Memory64 container. No dump parser is
//! involved: the manifest supplies offsets; the independent oracle reads MDMP.

use std::collections::BTreeMap;

use remu64::Permission;

use super::{Row, holes_of, num, runs_past};
use crate::dump_folder::DumpFolderRefusal;
use crate::dump_folder::json::Num;
use crate::dump_folder::manifest::DumpManifest;
use crate::dump_folder::manifest::Hole;
use crate::dump_folder::plan::{Loader, merged, minus};
use crate::piece_memory::{AddressWidth, Piece};
use crate::process_snapshot::{KeyFile, RegionState};

// A malformed entry must not erase its exclusions. With a known base,
// offsets still locate holes even if the entry's size is missing. Without
// a base, an exclusion cannot be located safely, so exclude all bytes.
fn entry_exclusions(
    loader: &mut Loader<'_, '_>,
    source: &str,
    base: &Num,
    size: &Num,
    holes: &[Hole],
    nonresident: bool,
    entry: impl Fn() -> String,
) -> Vec<(u64, u64)> {
    let Some(base) = num(base) else {
        if holes.is_empty() && !nonresident {
            return Vec::new();
        }
        loader.unsettled(
            "container exclusions without an entry base: all bytes dropped",
            entry(),
        );
        return vec![(0, u64::MAX)];
    };
    let size = num(size).unwrap_or_else(|| {
        if !holes.is_empty() || nonresident {
            loader.unsettled(
                if nonresident {
                    "container exclusions on a non-resident entry of unknown size: bytes from its base to the address-space end dropped"
                } else {
                    "container exclusions on an entry of unknown size: offsets kept"
                },
                entry(),
            );
        }
        u64::MAX - base
    });
    if runs_past(holes, size) {
        loader.unsettled(
            "a container hole runs past its entry: clipped to it (the part past the entry is not excluded)",
            entry(),
        );
    }
    let mut excluded = holes_of(holes, base, size).unwrap_or_else(|why| {
        loader.unsettled(
            format!("a container {source} hole that is not one: the entry's bytes are dropped"),
            format!("{}: {why}", entry()),
        );
        vec![(base, base.saturating_add(size))]
    });
    if nonresident {
        excluded.push((base, base.saturating_add(size)));
        loader.unsettled(
            "a container row with non-resident bytes at unknown positions: dropped",
            format!("{base:#x}"),
        );
    }
    excluded
}

pub(super) fn build(
    loader: &mut Loader<'_, '_>,
    manifest: &DumpManifest,
    rows: &[Row],
) -> Result<(Vec<Piece>, Vec<KeyFile>), DumpFolderRefusal> {
    if manifest.memory64_ranges.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let no_map = manifest.regions.is_none();
    if no_map {
        loader.unsettled(
            "Memory64 bytes with no memory map: read as R; row exclusions and protections are unavailable",
            "memory64_ranges without regions",
        );
    }
    let manifest_path = loader.folder.join("dump_manifest.json");
    let invalid = |field: &str, expected: &str| DumpFolderRefusal::ManifestShape {
        path: manifest_path.clone(),
        field: format!("memory64_ranges[].{field}"),
        expected: expected.into(),
        line: 0,
    };
    let mut ordered = Vec::new();
    let mut file_extents = Vec::new();
    for range in &manifest.memory64_ranges {
        let (Some(base), Some(size), Some(offset)) =
            (num(&range.base), num(&range.size), num(&range.file_offset))
        else {
            return Err(invalid(
                "base/size/file_offset",
                "non-negative integers fitting u64",
            ));
        };
        let end = base
            .checked_add(size)
            .filter(|&end| u128::from(end) <= AddressWidth::Bits64.limit())
            .ok_or_else(|| invalid("base/size", "a non-overflowing user-mode extent"))?;
        offset
            .checked_add(size)
            .ok_or_else(|| invalid("file_offset", "an offset whose end fits u64"))?;
        for hole in &range.holes {
            let (Some(start), Some(len)) = (num(&hole.offset), num(&hole.size)) else {
                return Err(invalid("holes", "non-negative offsets and sizes"));
            };
            if start.checked_add(len).is_none_or(|stop| stop > size) {
                return Err(invalid("holes", "holes wholly inside their range"));
            }
        }
        let holes = holes_of(&range.holes, base, size)
            .map_err(|_| invalid("holes", "non-overflowing holes"))?;
        let name = range
            .file
            .as_deref()
            .ok_or_else(|| invalid("file", "a relative container filename"))?;
        if offset < 32 {
            return Err(invalid("file_offset", "past the minidump's 32-byte header"));
        }
        file_extents.push((name, offset, offset + size));
        ordered.push((base, end, offset, name, holes));
    }
    file_extents.sort_unstable();
    for pair in file_extents.windows(2) {
        if pair[0].0 == pair[1].0 && pair[1].1 < pair[0].2 {
            return Err(invalid(
                "file_offset/size",
                "disjoint extents in each container",
            ));
        }
    }
    ordered.sort_by_key(|r| (r.0, r.1));
    let mut previous_end = 0;
    let mut previous_base = 0;
    for &(base, end, ..) in &ordered {
        if base == end {
            continue;
        }
        if base < previous_end {
            return Err(DumpFolderRefusal::RegionsOverlap {
                first: previous_base,
                second: base,
            });
        }
        previous_base = base;
        previous_end = end;
    }
    let mut pieces = Vec::new();
    let mut members: BTreeMap<std::path::PathBuf, KeyFile> = BTreeMap::new();
    let artifacts: BTreeMap<_, _> = manifest
        .artifacts
        .iter()
        .filter_map(|a| Some((a.file.as_deref()?, a)))
        .collect();
    let mut files = BTreeMap::new();
    let mut canonical_names = BTreeMap::new();
    // Merge exclusions once for the folder. Each range visits only cuts
    // intersecting it; neither row nor module holes are copied per range.
    let mut excluded = Vec::new();
    for (index, row) in manifest.regions.iter().flatten().enumerate() {
        excluded.extend(entry_exclusions(
            loader,
            "region",
            &row.base,
            &row.size,
            &row.holes,
            num(&row.non_resident_bytes).unwrap_or(0) > 0,
            || format!("regions[{index}] base {:?}", row.base),
        ));
    }
    for (index, module) in manifest.modules.iter().flatten().enumerate() {
        excluded.extend(entry_exclusions(
            loader,
            "module",
            &module.base,
            &module.size,
            &module.capture_holes,
            false,
            || {
                format!(
                    "modules[{index}] {}",
                    module.name.as_deref().unwrap_or("(unnamed)")
                )
            },
        ));
    }
    let excluded = merged(excluded);
    for (base, end, offset, name, holes) in ordered {
        loader.checkpoint.check()?;
        let artifact = artifacts
            .get(name)
            .filter(|a| a.role.as_deref() == Some("minidump"))
            .ok_or_else(|| invalid("file", "a listed artifact with role minidump"))?;
        // Missing or unsafe paths refuse this representation explicitly. A
        // row's length is never clipped into a plausible-looking capture.
        if !files.contains_key(name) {
            let mut file =
                loader
                    .paths
                    .file(name)
                    .map_err(|why| DumpFolderRefusal::ManifestShape {
                        path: loader.folder.join("dump_manifest.json"),
                        field: "memory64_ranges[].file".into(),
                        expected: why,
                        line: 0,
                    })?;
            let canonical = std::fs::canonicalize(&file.path)
                .map_err(|_| invalid("file", "a canonical container filename"))?;
            if canonical_names.insert(canonical, name).is_some() {
                return Err(invalid("file", "one spelling per container"));
            }
            file.len = loader.governed("container", name, num(&artifact.file_size), file.len);
            files.insert(name, file);
        }
        let file = &files[name];
        if offset + (end - base) > file.len {
            return Err(DumpFolderRefusal::ManifestShape {
                path: loader.folder.join("dump_manifest.json"),
                field: "memory64_ranges[].file_offset/size".into(),
                expected: "a range wholly inside its container file".into(),
                line: 0,
            });
        }
        let before = pieces.len();
        let mut at = base;
        let mut index = rows.partition_point(|r| r.end <= base);
        while at < end {
            let row = rows.get(index).filter(|r| r.base < end);
            let (stop, rights, captured) = match row {
                Some(row) if row.base <= at => {
                    index += 1;
                    if row.state == RegionState::Committed && row.rights.is_none() {
                        loader.unsettled_note(
                            "a container row of unknown protection is read as R, the floor the capture proves",
                            format!("{at:#x}"),
                        );
                    }
                    (
                        end.min(row.end),
                        row.rights.unwrap_or(Permission::READ) | Permission::READ,
                        row.state == RegionState::Committed,
                    )
                }
                Some(row) => (end.min(row.base), Permission::READ, false),
                None => (end, Permission::READ, no_map),
            };
            if captured {
                for (start, stop) in minus(at, stop, &holes)
                    .into_iter()
                    .flat_map(|(start, stop)| minus(start, stop, &excluded))
                {
                    pieces.push(Piece::new(
                        start,
                        stop - start,
                        &file.path,
                        offset + (start - base),
                        rights,
                    ));
                }
            } else {
                loader.unsettled(
                    "Memory64 bytes without a committed map row: excluded",
                    format!("{at:#x}..{stop:#x}"),
                );
            }
            at = stop;
        }
        if pieces.len() != before {
            // A shared file is hashed once, whole. Its member covers the
            // address envelope of its contributing ranges, holes included.
            members
                .entry(file.path.clone())
                .and_modify(|member| {
                    member.size = end - member.base;
                })
                .or_insert_with(|| KeyFile {
                    base,
                    size: end - base,
                    path: file.path.clone(),
                    declared: artifact.sha256.clone(),
                });
        }
    }
    Ok((pieces, members.into_values().collect()))
}
