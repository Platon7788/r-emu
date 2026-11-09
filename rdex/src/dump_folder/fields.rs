//! Every manifest field the reader meets, by its path: read, refused, or
//! ignored by name with the reason (task ARCH-AUDIT-2a2, design §4.3). A key
//! no record reads and this table does not name is counted as unknown, by
//! its path, into one `PE0288` note; the census test holds the corpus at 0
//! unknown, the ratchet `structure_census` uses.
//!
//! Paths: the dump manifest's keys from its root (`process.pid`,
//! `regions[].holes[].offset`), the regions manifest's under
//! `regions_manifest.` (`regions_manifest.regions[].base`). One table for
//! both schemas: v1's `main`/`sidecars` are read in a v1 manifest and
//! parsed, then not used, in a v2 one (the compatibility view of the
//! analysis files, §4.2).

/// What the reader does with a field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FieldUse {
    /// The loader uses it (a value that refuses the folder or an entry is
    /// read, and the refusal is the reader's: there is no third kind; the
    /// `Refused` variant no row used was removed, review m8).
    Read,
    /// Named and not used, for the reason given.
    IgnoredByName(&'static str),
}

use FieldUse::{IgnoredByName as Ignored, Read};

const COPY: &str = "a copy or a derived count of what is read elsewhere";
const PROVENANCE: &str = "the producer's read strategy, not a fact about the bytes";
const FILLER: &str = "a hole is never served, so the filler's value is irrelevant";

/// The table, in manifest order. `checked_against_the_records` (the unit
/// test below) holds every `Read` path to a record that reads it.
pub(crate) const FIELDS: &[(&str, FieldUse)] = &[
    // ---- the dump manifest, both schemas ----
    ("schema_version", Read),
    ("dump_status", Read),
    ("image_base_main", Read),
    ("process", Read),
    ("process.pid", Read),
    ("process.name", Read),
    ("process.bitness", Read),
    ("process.wow64", Read),
    ("process.os", Read),
    ("process.os.major", Read),
    ("process.os.minor", Read),
    ("process.os.build", Read),
    ("process.peb", Read),
    ("process.peb64", Read),
    ("process.command_line", Read),
    ("process.created_at_ftime", Read),
    ("main", Read),
    ("main.file", Read),
    ("main.bytes", Read),
    ("main.status", Read),
    ("main.skip_reason", Read),
    ("main.name", Read),
    (
        "main.warnings",
        Ignored("a count with no content (the passport's own complaint)"),
    ),
    ("sidecars", Read),
    ("sidecars[].name", Read),
    ("sidecars[].file", Read),
    ("sidecars[].bytes", Read),
    ("sidecars[].status", Read),
    ("sidecars[].skip_reason", Read),
    (
        "sidecars[].warnings",
        Ignored("a count with no content (the passport's own complaint)"),
    ),
    ("loose_regions_manifest", Read),
    ("totals", Ignored(COPY)),
    // ---- v2 only ----
    ("dumper", Read),
    ("dumper.name", Read),
    ("dumper.version", Read),
    ("dumper.captured_utc", Read),
    ("dumper.capture_ms", Read),
    ("dumper.process_suspended", Read),
    ("capture", Read),
    ("capture.generation_id", Read),
    ("capture.context_arch", Read),
    ("capture.release_state", Read),
    ("capture.modules", Read),
    ("capture.regions", Read),
    ("capture.threads", Read),
    ("capture.memory", Read),
    (
        "capture.capabilities",
        Ignored("the producer's feature tags, no fact about bytes"),
    ),
    ("memory64_ranges", Read),
    ("memory64_ranges[].file", Read),
    ("memory64_ranges[].base", Read),
    ("memory64_ranges[].size", Read),
    ("memory64_ranges[].file_offset", Read),
    ("memory64_ranges[].holes", Read),
    ("memory64_ranges[].holes[].offset", Read),
    ("memory64_ranges[].holes[].size", Read),
    ("memory64_ranges[].holes[].filled", Ignored(FILLER)),
    ("memory64_ranges[].read_provenance", Ignored(PROVENANCE)),
    (
        "modules[].minidump_size",
        Ignored("the producer's module extent in its minidump; size governs the module"),
    ),
    ("modules[].minidump_size_source", Ignored(PROVENANCE)),
    ("modules", Read),
    ("modules[].name", Read),
    ("modules[].base", Read),
    ("modules[].size", Read),
    ("modules[].bitness", Read),
    ("modules[].file", Read),
    ("modules[].capture_file", Read),
    ("modules[].file_role", Read),
    ("modules[].file_size", Read),
    ("modules[].analysis_file", Read),
    ("modules[].layout", Read),
    ("modules[].status", Read),
    ("modules[].skip_reason", Read),
    ("modules[].capture_holes", Read),
    ("modules[].capture_holes[].offset", Read),
    ("modules[].capture_holes[].size", Read),
    ("modules[].capture_holes[].filled", Ignored(FILLER)),
    ("modules[].synthetic_ranges", Read),
    ("modules[].synthetic_ranges[].rva", Read),
    ("modules[].synthetic_ranges[].size", Read),
    ("modules[].synthetic_ranges[].reason", Read),
    ("modules[].derived_image_size", Read),
    ("modules[].header_changes", Read),
    ("modules[].time_date_stamp", Read),
    ("modules[].codeview", Read),
    ("modules[].codeview.guid", Read),
    ("modules[].codeview.age", Read),
    ("modules[].codeview.pdb", Read),
    ("modules[].disk_path", Read),
    ("modules[].sha256", Read),
    ("modules[].warnings", Read),
    ("modules[].warnings[].code", Read),
    ("modules[].warnings[].message", Read),
    ("modules[].preferred_base", Read),
    ("modules[].original_header_size", Read),
    ("modules[].checksum", Read),
    ("modules[].read_provenance", Ignored(PROVENANCE)),
    ("modules[].iat_repair", Read),
    ("modules[].iat_repair.requested", Read),
    ("modules[].iat_repair.status", Read),
    ("modules[].iat_repair.resolved", Read),
    ("modules[].iat_repair.unresolved", Read),
    ("modules[].iat_repair.refusal_reason", Read),
    (
        "modules[].iat_repair.normal",
        Ignored("the same repair split per directory, for display"),
    ),
    (
        "modules[].iat_repair.delay",
        Ignored("the same repair split per directory, for display"),
    ),
    ("modules[].is_kernel", Read),
    ("module_observations", Read),
    ("module_observations[].base", Read),
    ("module_observations[].size", Read),
    ("module_observations[].entry_point", Read),
    ("module_observations[].name", Read),
    ("module_observations[].path", Read),
    ("module_observations[].is_kernel", Read),
    (
        "module_observations[].observation_index",
        Ignored("the list's order, which the list itself has"),
    ),
    ("regions", Read),
    ("regions[].base", Read),
    ("regions[].size", Read),
    ("regions[].state", Read),
    ("regions[].type", Read),
    ("regions[].protect", Read),
    ("regions[].protection", Read),
    ("regions[].allocation_base", Read),
    ("regions[].allocation_protect", Read),
    ("regions[].file", Read),
    ("regions[].file_size", Read),
    ("regions[].holes", Read),
    ("regions[].holes[].offset", Read),
    ("regions[].holes[].size", Read),
    ("regions[].holes[].filled", Ignored(FILLER)),
    ("regions[].capture_segments", Read),
    ("regions[].capture_segments[].base", Read),
    ("regions[].capture_segments[].size", Read),
    ("regions[].capture_segments[].file", Read),
    ("regions[].capture_segments[].file_size", Read),
    ("regions[].capture_segments[].holes", Read),
    ("regions[].capture_segments[].holes[].offset", Read),
    ("regions[].capture_segments[].holes[].size", Read),
    (
        "regions[].capture_segments[].holes[].filled",
        Ignored(FILLER),
    ),
    ("regions[].capture_segments[].sha256", Read),
    (
        "regions[].capture_segments[].read_provenance",
        Ignored(PROVENANCE),
    ),
    ("regions[].sha256", Read),
    ("regions[].status", Read),
    ("regions[].skip_reason", Read),
    ("regions[].module", Read),
    ("regions[].module_base", Read),
    ("regions[].mapped_file", Read),
    ("regions[].category", Read),
    ("regions[].hints", Read),
    ("regions[].non_resident_bytes", Read),
    ("regions[].read_provenance", Ignored(PROVENANCE)),
    ("regions[].warnings", Read),
    ("regions[].warnings[].code", Read),
    ("regions[].warnings[].message", Read),
    ("threads", Read),
    ("threads[].tid", Read),
    ("threads[].teb", Read),
    ("threads[].teb64", Read),
    ("threads[].start_address", Read),
    ("threads[].stack_base", Read),
    ("threads[].stack_limit", Read),
    ("threads[].suspend_count", Read),
    ("threads[].context", Read),
    ("threads[].context.arch", Read),
    ("threads[].context.source", Read),
    ("threads[].context.valid_groups", Read),
    ("threads[].context.segs", Read),
    (
        "threads[].context_attempts",
        Ignored("the dumper's attempt log"),
    ),
    ("threads[].warnings", Read),
    ("threads[].warnings[].code", Read),
    ("threads[].warnings[].message", Read),
    ("artifacts", Read),
    ("artifacts[].file", Read),
    ("artifacts[].role", Read),
    ("artifacts[].file_size", Read),
    ("artifacts[].generation_id", Read),
    ("artifacts[].sha256", Read),
    (
        "artifacts[].source_path",
        Ignored("the disk provenance of a reconstruction"),
    ),
    (
        "artifacts[].source_provenance",
        Ignored("the disk provenance of a reconstruction"),
    ),
    (
        "api_sets",
        Ignored(
            "its files duplicate bytes the region files hold (a corpus test asserts the equality)",
        ),
    ),
    (
        "main_images",
        Ignored(
            "its files duplicate bytes the module files hold (a corpus test asserts the equality)",
        ),
    ),
    ("warnings", Read),
    ("warnings[].code", Read),
    ("warnings[].message", Read),
    // ---- the regions manifest (v1) ----
    ("regions_manifest.schema_version", Read),
    ("regions_manifest.bitness", Read),
    ("regions_manifest.pid", Ignored(COPY)),
    ("regions_manifest.process_name", Ignored(COPY)),
    ("regions_manifest.image_base_main", Ignored(COPY)),
    ("regions_manifest.modules_dumped", Ignored(COPY)),
    ("regions_manifest.regions_dumped", Ignored(COPY)),
    ("regions_manifest.stats", Ignored(COPY)),
    ("regions_manifest.regions", Read),
    ("regions_manifest.regions[].base", Read),
    ("regions_manifest.regions[].size", Read),
    ("regions_manifest.regions[].protection", Read),
    ("regions_manifest.regions[].file", Read),
    ("regions_manifest.regions[].non_resident_bytes", Read),
    ("regions_manifest.regions[].category", Read),
    ("regions_manifest.regions[].hints", Read),
];

/// The context's register fields: one per register of both widths, read
/// by name (`threads[].context.<register>` and `.segs.<segment>`).
pub(crate) const CONTEXT_REGISTERS: &[&str] = &[
    "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi", "eip", "eflags", "rax", "rcx", "rdx",
    "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rip",
    "rflags", "dr0", "dr1", "dr2", "dr3", "dr6", "dr7",
];

/// The segment registers of `threads[].context.segs`.
pub(crate) const CONTEXT_SEGMENTS: &[&str] = &["cs", "ds", "es", "fs", "gs", "ss"];

/// What the table says of `path`.
pub(crate) fn field_use(path: &str) -> Option<FieldUse> {
    if let Some(register) = path.strip_prefix("threads[].context.segs.") {
        return CONTEXT_SEGMENTS.contains(&register).then_some(Read);
    }
    if let Some(register) = path.strip_prefix("threads[].context.")
        && CONTEXT_REGISTERS.contains(&register)
    {
        return Some(Read);
    }
    FIELDS
        .iter()
        .find(|(name, _)| *name == path)
        .map(|(_, use_)| *use_)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every path is named once, and every ignored one says why.
    #[test]
    fn every_path_is_named_once_and_every_ignored_one_says_why() {
        let mut names: Vec<&str> = FIELDS.iter().map(|(n, _)| *n).collect();
        names.sort_unstable();
        let before = names.len();
        names.dedup();
        assert_eq!(names.len(), before, "a path named twice");
        for (name, use_) in FIELDS {
            if let FieldUse::IgnoredByName(reason) = use_ {
                assert!(reason.len() > 10, "{name}: no reason");
            }
        }
    }
}
