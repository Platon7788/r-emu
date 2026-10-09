//! `cargo run -p rdex --release --example module_sources -- <corpus dir | dump.dmp>... [--no-rtti] [--limit N]`
//!
//! Task MODSRC, part 1: **where a dump's module identity comes from**, counted
//! per dump. Two doors answer "what images are in this process" and they do not
//! agree: [`MinidumpLoader::list_modules`] is the `ModuleListStream` and nothing
//! else, and `hidden_modules` is `PEB.Ldr` plus a `MEM_IMAGE` sweep plus a PE
//! header sweep. This measures the gap, and for every image outside the module
//! list it asks where a name could still come from and what the K2 census loses
//! by not analysing it.
//!
//! Counts and classifications only — no address and no byte of a real target's
//! dump is printed, so the output can be pasted into a report.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use rdex::MinidumpLoader;
use rdex::minidump_memory::MinidumpMemory;
use rdex::minidump_modules::HiddenEvidence;
use rdex::pe_debug::{DebugPayload, read_pe_debug_directory_from_memory};
use rdex::pe_image::PeImage;
use rdex::peb::{LdrEntry, LdrList, ldr_pointer, walk_ldr_list};
use rdex::process_trait::ProcessArchitecture;
use rdex::rtti::recover_types_from_memory;
use remu64::memory::MemoryTrait;

/// How a listed module's recorded name reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum NameShape {
    /// A directory and a file name: `C:\Windows\System32\ntdll.dll`.
    FullPath,
    /// A file name with an extension and no directory: `ntdll.dll`.
    BareName,
    /// Something with no directory and no extension.
    NoExtension,
    /// A path that ends on its separator, so it names no file.
    NoFileName,
    /// Empty, or whitespace only.
    Empty,
}

impl NameShape {
    fn of(name: &str) -> Self {
        let name = name.trim();
        if name.is_empty() {
            return Self::Empty;
        }
        let Some((_, file)) = name.rsplit_once(['/', '\\']) else {
            return if name.contains('.') {
                Self::BareName
            } else {
                Self::NoExtension
            };
        };
        if file.trim().is_empty() {
            Self::NoFileName
        } else {
            Self::FullPath
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::FullPath => "full-path",
            Self::BareName => "bare-name",
            Self::NoExtension => "no-extension",
            Self::NoFileName => "no-file-name",
            Self::Empty => "empty",
        }
    }
}

/// Where a name for an image outside the module list could come from. Each is
/// counted on its own — an image usually has several — plus `Any` and `None`
/// so the totals say how many images are nameable at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum NameSource {
    LdrFullName,
    LdrBaseName,
    ExportDirectory,
    DebugPdbPath,
    DiskFileByIdentity,
    Any,
    None,
}

impl NameSource {
    fn label(self) -> &'static str {
        match self {
            Self::LdrFullName => "peb-ldr-FullDllName",
            Self::LdrBaseName => "peb-ldr-BaseDllName",
            Self::ExportDirectory => "export-directory-Name",
            Self::DebugPdbPath => "debug-directory-pdb",
            Self::DiskFileByIdentity => "disk-file-by-identity",
            Self::Any => "any-of-the-above",
            Self::None => "none",
        }
    }
}

/// One dump's measurement.
struct Row {
    leg: String,
    dump: String,
    listed: usize,
    shapes: BTreeMap<NameShape, usize>,
    /// Listed bases that repeat.
    duplicate_bases: usize,
    /// Listed modules whose header page the dump captured and which parse as a
    /// mapped PE, and the ones that do not.
    listed_parsed: usize,
    /// Listed modules by how much of `[base, base + SizeOfImage)` the dump
    /// captured: `no-bytes`, `header-only`, `part`, `whole`. A module the dump
    /// has no bytes for is an entry nothing can be read out of — the shape a
    /// consumer renders as an address.
    listed_capture: BTreeMap<&'static str, usize>,
    hidden: usize,
    evidence: BTreeMap<&'static str, usize>,
    /// Page-aligned `MZ`/`PE` headers in captured memory that no listed module
    /// covers, found **without** the memory-info list — the sweep the
    /// hidden-module door cannot run on a dump that carries no
    /// `MemoryInfoListStream` (`PE0075`).
    swept_outside_list: usize,
    /// Those findings by layout, and how the memory-info list judges each —
    /// `mapped+MEM_IMAGE`, `mapped+not-MEM_IMAGE`, `mapped+no-memory-info`, and
    /// the same three for `file-layout` and `layout-undecided`. The first three
    /// columns of the calibration: where the dump carries a memory-info list,
    /// the layout test can be checked against what the memory manager says.
    swept_shapes: BTreeMap<String, usize>,
    /// Distinct bases the hidden check proves and the module list does not hold.
    outside_list: usize,
    /// The union of [`Self::outside_list`] and [`Self::swept_outside_list`] by
    /// base — the images this measurement calls mapped and unlisted.
    outside_union: usize,
    /// Of those, the ones no `Ldr` list holds either — proven by bytes alone.
    outside_list_and_ldr: usize,
    /// Per outside-the-list image, the best name source available.
    sources: BTreeMap<(&'static str, NameSource), usize>,
    /// Outside-the-list images `recover_types_from_memory` ran on, and the
    /// vftables it recovered from them.
    rtti_images: usize,
    rtti_ok: usize,
    rtti_vtables: usize,
    rtti_rttiless: usize,
    /// The hidden check's refusal codes, by name.
    refusals: BTreeMap<String, usize>,
    /// The witness truth's modules: total, found by base in the module list,
    /// found by base in the union of the module list and the proven images.
    truth: Option<(usize, usize, usize)>,
    /// What `MinidumpLoader::module_set` — the door task MODSRC added — answers
    /// on the same dump: its size, its modules by provenance, how many it could
    /// not name, and its diagnostic codes. Printed beside the hand-rolled
    /// measurement so the door is checked against what the measurement decided
    /// rather than against itself.
    set_modules: usize,
    set_provenance: BTreeMap<&'static str, usize>,
    set_unnamed: usize,
    set_name_sources: BTreeMap<&'static str, usize>,
    set_codes: BTreeMap<&'static str, usize>,
    /// The truth's modules the set holds, over the truth's total.
    set_truth: Option<(usize, usize)>,
}

fn main() {
    let mut rtti = true;
    let mut limit = usize::MAX;
    let mut inputs: Vec<String> = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--no-rtti" => rtti = false,
            "--limit" => {
                limit = args
                    .next()
                    .and_then(|n| n.parse().ok())
                    .unwrap_or(usize::MAX)
            }
            other => inputs.push(other.to_string()),
        }
    }
    if inputs.is_empty() {
        inputs.push("D:/rdex-corpus".to_string());
    }
    let mut dumps: Vec<(String, PathBuf)> = Vec::new();
    for input in &inputs {
        collect(Path::new(input), Path::new(input), &mut dumps);
    }
    dumps.sort();
    dumps.truncate(limit);
    println!(
        "# module_sources over {} dumps ({})",
        dumps.len(),
        if rtti { "with RTTI" } else { "no RTTI" }
    );
    println!(
        "leg\tdump\tlisted\tname-shapes\tdup-bases\tlisted-parsed\thidden\tswept-outside\toutside-list\toutside+no-ldr\tname-sources\trtti\trefusals\ttruth\tset\tset-provenance\tset-names\tset-codes\tset-truth"
    );
    let mut rows = Vec::new();
    for (leg, path) in &dumps {
        match measure(leg, path, rtti) {
            Ok(row) => {
                print_row(&row);
                rows.push(row);
            }
            Err(error) => println!(
                "{leg}\t{}\tREFUSED\t{error:#}",
                path.file_name().unwrap_or_default().to_string_lossy()
            ),
        }
    }
    totals(&rows);
}

fn collect(root: &Path, at: &Path, into: &mut Vec<(String, PathBuf)>) {
    if at.is_file() {
        if at
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("dmp"))
        {
            into.push((leg_of(root, at), at.to_path_buf()));
        }
        return;
    }
    let Ok(entries) = std::fs::read_dir(at) else {
        return;
    };
    for entry in entries.flatten() {
        collect(root, &entry.path(), into);
    }
}

fn leg_of(root: &Path, dump: &Path) -> String {
    let parent = dump.parent().unwrap_or(root);
    let relative = parent.strip_prefix(root).unwrap_or(parent);
    let text = relative.to_string_lossy().replace('\\', "/");
    if text.is_empty() {
        ".".to_string()
    } else {
        text
    }
}

fn measure(leg: &str, path: &Path, rtti: bool) -> anyhow::Result<Row> {
    let mut dump = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    // A WoW64 process dumped by a 64-bit writer has no 32-bit view, and the
    // presented-world door refuses it. The native view is where its module
    // list — which holds both worlds and the image twice — can be measured.
    let loader = match MinidumpLoader::load(path) {
        Ok(loader) => loader,
        Err(refused) => {
            let native = MinidumpLoader::load_native_view_of_wow64(path).map_err(|_| refused)?;
            dump.push_str(" [native view]");
            native
        }
    };
    let listed = loader.list_modules();
    let mut shapes: BTreeMap<NameShape, usize> = BTreeMap::new();
    for (name, _, _) in &listed {
        *shapes.entry(NameShape::of(name)).or_default() += 1;
    }
    let mut seen_bases: BTreeSet<u64> = BTreeSet::new();
    let mut duplicate_bases = 0usize;
    for (_, base, _) in &listed {
        if !seen_bases.insert(*base) {
            duplicate_bases += 1;
        }
    }

    let memory = MinidumpMemory::new(loader.get_dump());
    let architecture = architecture_of(&loader);
    let ldr: Vec<LdrEntry> = match (architecture, loader.peb_address()) {
        (Some(architecture), Ok(peb)) => ldr_pointer(&memory, peb, architecture)
            .and_then(|ldr| {
                let mut all = Vec::new();
                for list in LdrList::ALL {
                    for entry in walk_ldr_list(&memory, ldr, architecture, list)? {
                        if !all.iter().any(|e: &LdrEntry| e.base == entry.base) {
                            all.push(entry);
                        }
                    }
                }
                Ok(all)
            })
            .unwrap_or_default(),
        _ => Vec::new(),
    };

    let (hidden, diagnostics) = loader.hidden_modules_with_diagnostics()?;
    let mut evidence: BTreeMap<&'static str, usize> = BTreeMap::new();
    for module in &hidden {
        *evidence
            .entry(evidence_label(&module.evidence))
            .or_default() += 1;
    }
    // Each code the hidden check said, with how many times (PE0073 is its
    // per-finding note, counted in the evidence column instead).
    let mut refusals: BTreeMap<String, usize> = BTreeMap::new();
    for entry in diagnostics.iter() {
        if entry.code != "PE0073" {
            *refusals.entry(entry.code.to_string()).or_default() += 1;
        }
    }

    // Every base the hidden check proves is an image and the module list does
    // not hold. `UnlinkedFromLdrList` and `InListNotInLdr` are about a listed
    // module's links, not about an image the list is missing.
    let mut outside: BTreeMap<u64, u64> = BTreeMap::new();
    // What each outside-the-list base actually is: an `image` (the memory
    // manager or the loader says so, or the bytes lie the way a loader maps
    // one), a `file` (a PE file read into memory — not a module), or
    // `undecided`.
    let mut classes: BTreeMap<u64, &'static str> = BTreeMap::new();
    for module in &hidden {
        let counts = matches!(
            module.evidence,
            HiddenEvidence::InLdrNotInList { .. }
                | HiddenEvidence::PeHeaderInRegionNotInList { .. }
                | HiddenEvidence::ImageRegionNotInList { .. }
        );
        if counts && !seen_bases.contains(&module.base) {
            let entry = outside.entry(module.base).or_insert(module.size);
            *entry = (*entry).max(module.size);
            // The door's own evidence is the memory manager's or the loader's,
            // so these are images and not PE files lying in memory.
            classes.insert(module.base, "image");
        }
    }
    let outside_list = outside.len();

    // The sweep the hidden-module door cannot run without a memory-info list:
    // every captured page start, `MZ` + `PE\0\0`, not covered by a listed
    // module and not inside an image already found this way.
    let swept = header_sweep(&loader, &memory, &listed);
    let swept_outside_list = swept.len();
    let mut swept_shapes: BTreeMap<String, usize> = BTreeMap::new();
    for (&base, finding) in &swept {
        let judged = match finding.mem_image {
            Some(true) => "MEM_IMAGE",
            Some(false) => "not-MEM_IMAGE",
            None => "no-memory-info",
        };
        *swept_shapes
            .entry(format!("{}+{judged}", finding.shape.label()))
            .or_default() += 1;
        let entry = outside.entry(base).or_insert(finding.size_of_image);
        *entry = (*entry).max(finding.size_of_image);
        let class = match (finding.mem_image, finding.shape) {
            (Some(true), _) => "image",
            (Some(false), HeaderShape::Mapped) => "undecided",
            (_, HeaderShape::Mapped) => "image",
            (_, HeaderShape::FileLayout) => "file",
            (_, HeaderShape::Undecided) => "undecided",
        };
        classes.entry(base).or_insert(class);
    }

    let outside_union = outside.len();
    let outside_list_and_ldr = outside
        .keys()
        .filter(|base| !ldr.iter().any(|entry| entry.base == **base))
        .count();

    let listed_parsed = listed
        .iter()
        .filter(|(_, base, _)| PeImage::from_mapped_memory(&memory, *base).is_ok())
        .count();

    let mut captured: Vec<(u64, u64)> = loader
        .get_memory_regions()
        .values()
        .map(|&(base, size)| (base, base.saturating_add(size as u64)))
        .collect();
    captured.sort_unstable();
    let mut listed_capture: BTreeMap<&'static str, usize> = BTreeMap::new();
    for (_, base, size) in &listed {
        let end = base.saturating_add(*size);
        let held: u64 = captured
            .iter()
            .filter(|(start, stop)| *stop > *base && *start < end)
            .map(|(start, stop)| stop.min(&end) - start.max(base))
            .sum();
        let label = if held == 0 {
            "no-bytes"
        } else if *size > 0 && held >= *size {
            "whole"
        } else if held <= 0x1000 {
            "header-only"
        } else {
            "part"
        };
        *listed_capture.entry(label).or_default() += 1;
    }

    let mut sources: BTreeMap<(&'static str, NameSource), usize> = BTreeMap::new();
    let mut rtti_images = 0usize;
    let mut rtti_ok = 0usize;
    let mut rtti_vtables = 0usize;
    let mut rtti_rttiless = 0usize;
    for &base in outside.keys() {
        let class = classes.get(&base).copied().unwrap_or("undecided");
        for source in name_sources(&memory, base, &ldr) {
            *sources.entry((class, source)).or_default() += 1;
        }
        // Only what the evidence calls an image: running the type recovery over
        // a PE file lying in a heap buffer would measure the wrong thing.
        if rtti && class == "image" {
            rtti_images += 1;
            if let Ok(types) = recover_types_from_memory(&memory, base, None) {
                rtti_ok += 1;
                rtti_vtables += types.vtables.len();
                rtti_rttiless += types.rttiless.len();
            }
        }
    }

    let truth = truth_of(path).map(|truth_bases| {
        let union: BTreeSet<u64> = seen_bases
            .iter()
            .copied()
            .chain(outside.keys().copied())
            .collect();
        let in_list = truth_bases
            .iter()
            .filter(|base| seen_bases.contains(base))
            .count();
        let in_union = truth_bases
            .iter()
            .filter(|base| union.contains(base))
            .count();
        (truth_bases.len(), in_list, in_union)
    });

    let set = loader.module_set()?;
    // `MODULE_SOURCES_SHOW=PE0233,PE0226` prints those entries of both doors to
    // stderr, one per line, for a reader who wants the why behind a count.
    if let Ok(show) = std::env::var("MODULE_SOURCES_SHOW") {
        let codes: Vec<&str> = show.split(',').collect();
        for (door, entries) in [("set", &set.diagnostics), ("hidden", &diagnostics)] {
            for entry in entries.iter().filter(|entry| codes.contains(&entry.code)) {
                eprintln!(
                    "{leg}\t{}\t{door}\t{}\t{}\t{}",
                    path.display(),
                    entry.code,
                    entry.subject,
                    entry.message
                );
            }
        }
    }
    let mut set_provenance: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut set_name_sources: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut set_unnamed = 0usize;
    for module in &set.modules {
        *set_provenance
            .entry(module.provenance.source())
            .or_default() += 1;
        match &module.name {
            Some(name) => *set_name_sources.entry(name.source.label()).or_default() += 1,
            None => set_unnamed += 1,
        }
    }
    let mut set_codes: BTreeMap<&'static str, usize> = BTreeMap::new();
    for entry in set.diagnostics.iter() {
        *set_codes.entry(entry.code).or_default() += 1;
    }
    let set_truth = truth_of(path).map(|bases| {
        (
            bases
                .iter()
                .filter(|base| set.by_base(**base).is_some())
                .count(),
            bases.len(),
        )
    });

    Ok(Row {
        leg: leg.to_string(),
        dump,
        listed: listed.len(),
        shapes,
        duplicate_bases,
        listed_parsed,
        listed_capture,
        hidden: hidden.len(),
        evidence,
        swept_outside_list,
        swept_shapes,
        outside_list,
        outside_union,
        outside_list_and_ldr,
        sources,
        rtti_images,
        rtti_ok,
        rtti_vtables,
        rtti_rttiless,
        refusals,
        truth,
        set_modules: set.modules.len(),
        set_provenance,
        set_unnamed,
        set_name_sources,
        set_codes,
        set_truth,
    })
}

/// How the bytes behind a page-aligned PE header lie.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum HeaderShape {
    /// The gap between `SizeOfHeaders` and the first section's
    /// `VirtualAddress` is zero — what the loader leaves when it maps an image
    /// by sections.
    Mapped,
    /// That gap holds bytes — a PE **file** read into memory, whose first
    /// section's raw data starts right after the headers.
    FileLayout,
    /// No gap to read: `SizeOfHeaders` is not below the first section's
    /// `VirtualAddress`, or the section table is not in the header page.
    Undecided,
}

impl HeaderShape {
    fn label(self) -> &'static str {
        match self {
            Self::Mapped => "mapped-layout",
            Self::FileLayout => "file-layout",
            Self::Undecided => "layout-undecided",
        }
    }
}

/// One finding of the memory-info-free header sweep.
#[derive(Debug, Clone, Copy)]
struct Swept {
    size_of_image: u64,
    shape: HeaderShape,
    /// The memory-info list says this base is in a `MEM_IMAGE` region. `None`
    /// when the dump carries no memory-info list, so the question has no answer
    /// — not a `false`.
    mem_image: Option<bool>,
}

/// Every page-aligned PE header in captured memory that no listed module
/// covers, each found image's own extent absorbed so a second header inside one
/// image is not a second finding. This is the hidden-module door's header sweep
/// **without** its memory-info gate: it does not need a page's allocation base,
/// protection or type, which is why it still runs on the dumps that carry no
/// `MemoryInfoListStream` — and it classifies each finding instead, so a PE
/// file lying in the heap is not counted as a mapped image.
fn header_sweep(
    loader: &MinidumpLoader<'_>,
    memory: &MinidumpMemory<'_>,
    listed: &[(String, u64, u64)],
) -> BTreeMap<u64, Swept> {
    const PAGE: u64 = 0x1000;
    const MEM_IMAGE: u32 = 0x0100_0000;
    let covered = |address: u64| {
        listed
            .iter()
            .any(|(_, base, size)| address >= *base && address < base.saturating_add(*size))
    };
    let image_rows: Option<Vec<(u64, u64)>> = loader
        .get_dump()
        .get_stream::<minidump::MinidumpMemoryInfoList>()
        .ok()
        .map(|infos| {
            infos
                .iter()
                .filter(|info| info.raw._type == MEM_IMAGE)
                .map(|info| (info.raw.base_address, info.raw.region_size))
                .collect()
        });
    let mut ranges: Vec<(u64, u64)> = loader
        .get_memory_regions()
        .values()
        .map(|&(base, size)| (base, size as u64))
        .collect();
    ranges.sort_unstable();
    let mut found: BTreeMap<u64, Swept> = BTreeMap::new();
    let mut absorbed_until = 0u64;
    for (base, size) in ranges {
        let end = base.saturating_add(size);
        let mut at = base.next_multiple_of(PAGE);
        while at.saturating_add(PAGE) <= end {
            if at >= absorbed_until && !covered(at) {
                let mut page = [0u8; PAGE as usize];
                if memory.read(at, &mut page).is_ok()
                    && let Some((size_of_image, shape)) = pe_header_shape(&page)
                {
                    found.insert(
                        at,
                        Swept {
                            size_of_image: u64::from(size_of_image),
                            shape,
                            mem_image: image_rows.as_ref().map(|rows| {
                                rows.iter().any(|&(row_base, row_size)| {
                                    at >= row_base && at < row_base.saturating_add(row_size)
                                })
                            }),
                        },
                    );
                    absorbed_until = at.saturating_add(u64::from(size_of_image).max(PAGE));
                }
            }
            at = at.saturating_add(PAGE);
        }
    }
    found
}

/// `SizeOfImage` and the layout of a PE header at the start of `page`, or
/// `None` when `page` does not start with `MZ` or its `e_lfanew` does not name
/// `PE\0\0` inside it — the same test `minidump_modules::pe_header_at` makes,
/// plus the layout classification.
fn pe_header_shape(page: &[u8]) -> Option<(u32, HeaderShape)> {
    if page.get(0..2)? != b"MZ" {
        return None;
    }
    let word = |at: usize| -> Option<u32> {
        Some(u32::from_le_bytes(
            page.get(at..at.checked_add(4)?)?.try_into().ok()?,
        ))
    };
    let half = |at: usize| -> Option<u16> {
        Some(u16::from_le_bytes(
            page.get(at..at.checked_add(2)?)?.try_into().ok()?,
        ))
    };
    let lfanew = word(0x3c)? as usize;
    if page.get(lfanew..lfanew.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    let size_of_image = word(lfanew.checked_add(24 + 56)?)?;
    let sections = half(lfanew.checked_add(6)?)? as usize;
    let optional = half(lfanew.checked_add(20)?)? as usize;
    let size_of_headers = word(lfanew.checked_add(24 + 60)?)? as usize;
    let table = lfanew.checked_add(24)?.checked_add(optional)?;
    let first_va = (0..sections)
        .filter_map(|index| word(table.checked_add(index * 40)?.checked_add(12)?))
        .filter(|&va| va != 0)
        .min()
        .map(|va| va as usize);
    let shape = match first_va {
        Some(first_va) if size_of_headers < first_va && size_of_headers < page.len() => {
            let gap_end = first_va.min(page.len());
            if page[size_of_headers..gap_end].iter().all(|&b| b == 0) {
                HeaderShape::Mapped
            } else {
                HeaderShape::FileLayout
            }
        }
        _ => HeaderShape::Undecided,
    };
    Some((size_of_image, shape))
}

fn evidence_label(evidence: &HiddenEvidence) -> &'static str {
    match evidence {
        HiddenEvidence::InLdrNotInList { .. } => "InLdrNotInList",
        HiddenEvidence::InListNotInLdr { .. } => "InListNotInLdr",
        HiddenEvidence::UnlinkedFromLdrList { .. } => "UnlinkedFromLdrList",
        HiddenEvidence::PeHeaderInRegionNotInList { .. } => "PeHeaderInRegionNotInList",
        HiddenEvidence::ImageRegionNotInList { .. } => "ImageRegionNotInList",
        _ => "other",
    }
}

/// The dump's architecture, out of the system-info stream — the loader's own
/// accessor is `pub(crate)`, which is itself worth a note.
fn architecture_of(loader: &MinidumpLoader<'_>) -> Option<ProcessArchitecture> {
    use minidump::MinidumpSystemInfo;
    let info = loader.get_dump().get_stream::<MinidumpSystemInfo>().ok()?;
    match info.raw.processor_architecture {
        0 => Some(ProcessArchitecture::X86),
        9 => Some(ProcessArchitecture::X64),
        _ => None,
    }
}

/// Every name source available for the image mapped at `base`, plus
/// [`NameSource::Any`] or [`NameSource::None`].
fn name_sources(memory: &MinidumpMemory<'_>, base: u64, ldr: &[LdrEntry]) -> Vec<NameSource> {
    let mut found = Vec::new();
    let mut candidates: Vec<String> = Vec::new();
    if let Some(entry) = ldr.iter().find(|entry| entry.base == base) {
        if !entry.full_name.trim().is_empty() {
            found.push(NameSource::LdrFullName);
            candidates.push(entry.full_name.trim().to_string());
        }
        if !entry.name.trim().is_empty() {
            found.push(NameSource::LdrBaseName);
            candidates.push(entry.name.trim().to_string());
        }
    }
    let image = PeImage::from_mapped_memory(memory, base).ok();
    if let Some(image) = &image
        && let Some(name) = export_directory_name(memory, image)
    {
        found.push(NameSource::ExportDirectory);
        candidates.push(name);
    }
    if let Ok(entries) = read_pe_debug_directory_from_memory(memory, base) {
        for entry in &entries {
            if let DebugPayload::CodeView(info) = &entry.payload
                && !info.filename.trim().is_empty()
            {
                found.push(NameSource::DebugPdbPath);
                break;
            }
        }
    }
    if let Some(image) = &image
        && disk_file_matches(image, &candidates)
    {
        found.push(NameSource::DiskFileByIdentity);
    }
    found.push(if found.is_empty() {
        NameSource::None
    } else {
        NameSource::Any
    });
    found
}

/// `IMAGE_EXPORT_DIRECTORY.Name`, read out of the mapped image.
fn export_directory_name(memory: &MinidumpMemory<'_>, image: &PeImage) -> Option<String> {
    let (rva, size) = image.data_directory(0)?;
    if rva == 0 || size < 40 {
        return None;
    }
    let base = image.base();
    let mut word = [0u8; 4];
    memory
        .read(
            base.checked_add(u64::from(rva))?.checked_add(12)?,
            &mut word,
        )
        .ok()?;
    let name_rva = u32::from_le_bytes(word);
    if name_rva == 0 {
        return None;
    }
    let name = read_c_string(memory, base.checked_add(u64::from(name_rva))?)?;
    if name.is_empty() { None } else { Some(name) }
}

/// A NUL-terminated ASCII string at `address`, read in small pieces so one
/// uncaptured page does not lose a string that ends before it.
fn read_c_string(memory: &MinidumpMemory<'_>, address: u64) -> Option<String> {
    let mut text = Vec::new();
    for step in 0..8u64 {
        let mut chunk = [0u8; 32];
        if memory
            .read(address.checked_add(step * 32)?, &mut chunk)
            .is_err()
        {
            break;
        }
        if let Some(end) = chunk.iter().position(|&b| b == 0) {
            text.extend_from_slice(&chunk[..end]);
            return Some(String::from_utf8_lossy(&text).trim().to_string());
        }
        text.extend_from_slice(&chunk);
    }
    None
}

/// Whether a file of one of `candidates`' names sits on disk with the same
/// `TimeDateStamp` and `SizeOfImage` as the mapped image — a confirmation
/// source rather than a name source, and the only one that needs the host.
fn disk_file_matches(image: &PeImage, candidates: &[String]) -> bool {
    for candidate in candidates {
        let file = candidate
            .rsplit_once(['/', '\\'])
            .map_or(candidate.as_str(), |(_, name)| name);
        let paths = [
            PathBuf::from(candidate),
            PathBuf::from(r"C:\Windows\System32").join(file),
            PathBuf::from(r"C:\Windows\SysWOW64").join(file),
        ];
        for path in paths {
            let Ok(bytes) = std::fs::read(&path) else {
                continue;
            };
            let Ok(disk) = PeImage::load(&bytes) else {
                continue;
            };
            if disk.time_date_stamp() == image.time_date_stamp()
                && disk.size_of_image() == image.size_of_image()
            {
                return true;
            }
        }
    }
    false
}

/// The witness leg's `truth.json` module bases, when this dump has one beside it.
fn truth_of(dump: &Path) -> Option<Vec<u64>> {
    let truth = dump.parent()?.join("truth.json");
    let text = std::fs::read_to_string(truth).ok()?;
    let value: serde_json::Value = serde_json::from_str(&text).ok()?;
    let modules = value.get("modules")?.as_array()?;
    Some(
        modules
            .iter()
            .filter_map(|module| {
                let base = module.get("base")?.as_str()?;
                u64::from_str_radix(base.trim_start_matches("0x"), 16).ok()
            })
            .collect(),
    )
}

fn print_row(row: &Row) {
    let shapes = row
        .shapes
        .iter()
        .map(|(shape, count)| format!("{}={count}", shape.label()))
        .collect::<Vec<_>>()
        .join(",");
    let evidence = row
        .evidence
        .iter()
        .map(|(kind, count)| format!("{kind}={count}"))
        .collect::<Vec<_>>()
        .join(",");
    let sources = row
        .sources
        .iter()
        .map(|((class, source), count)| format!("{class}/{}={count}", source.label()))
        .collect::<Vec<_>>()
        .join(",");
    let capture = row
        .listed_capture
        .iter()
        .map(|(label, count)| format!("{label}={count}"))
        .collect::<Vec<_>>()
        .join(",");
    let refusals = if row.refusals.is_empty() {
        "-".to_string()
    } else {
        row.refusals
            .iter()
            .map(|(code, count)| {
                if *count == 1 {
                    code.clone()
                } else {
                    format!("{code}={count}")
                }
            })
            .collect::<Vec<_>>()
            .join(",")
    };
    let truth = match row.truth {
        Some((total, in_list, in_union)) => {
            format!("{in_list}/{total} listed, {in_union}/{total} union")
        }
        None => "-".to_string(),
    };
    let or_dash = |text: String| {
        if text.is_empty() {
            "-".to_string()
        } else {
            text
        }
    };
    let shapes = or_dash(shapes);
    let evidence = or_dash(evidence);
    let sources = or_dash(sources);
    let capture = or_dash(capture);
    let swept_shapes = or_dash(
        row.swept_shapes
            .iter()
            .map(|(shape, count)| format!("{shape}={count}"))
            .collect::<Vec<_>>()
            .join(","),
    );
    let listed_parsed = row.listed_parsed;
    let swept = row.swept_outside_list;
    let rtti = format!(
        "{} images, {} parsed, {} vtables, {} rttiless",
        row.rtti_images, row.rtti_ok, row.rtti_vtables, row.rtti_rttiless
    );
    let join = |map: &BTreeMap<&'static str, usize>| -> String {
        or_dash(
            map.iter()
                .map(|(key, count)| format!("{key}={count}"))
                .collect::<Vec<_>>()
                .join(","),
        )
    };
    let set_provenance = join(&row.set_provenance);
    let set_names = format!("{} [{}]", row.set_unnamed, join(&row.set_name_sources));
    let set_codes = join(&row.set_codes);
    let set_truth = match row.set_truth {
        Some((held, total)) => format!("{held}/{total}"),
        None => "-".to_string(),
    };
    let set_modules = row.set_modules;
    println!(
        "{}\t{}\t{}\t{shapes}\t{}\t{listed_parsed} [{capture}]\t{} [{evidence}]\t{swept} [{swept_shapes}]\t{}\t{}\t{sources}\t{rtti}\t{refusals}\t{truth}\t{set_modules}\t{set_provenance}\tunnamed {set_names}\t{set_codes}\t{set_truth}",
        row.leg,
        row.dump,
        row.listed,
        row.duplicate_bases,
        row.hidden,
        row.outside_list,
        row.outside_list_and_ldr,
    );
}

fn totals(rows: &[Row]) {
    println!("\n# totals over {} dumps measured", rows.len());
    let mut shapes: BTreeMap<NameShape, usize> = BTreeMap::new();
    let mut evidence: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut sources: BTreeMap<(&'static str, NameSource), usize> = BTreeMap::new();
    let mut refusals: BTreeMap<String, usize> = BTreeMap::new();
    let mut listed = 0usize;
    let mut listed_parsed = 0usize;
    let mut swept = 0usize;
    let mut hidden = 0usize;
    let mut outside = 0usize;
    let mut outside_ldr = 0usize;
    let mut duplicate = 0usize;
    let mut rtti_images = 0usize;
    let mut rtti_ok = 0usize;
    let mut rtti_vtables = 0usize;
    let mut rtti_rttiless = 0usize;
    let mut truth_total = 0usize;
    let mut truth_in_list = 0usize;
    let mut truth_in_union = 0usize;
    let mut dumps_with_outside = 0usize;
    for row in rows {
        listed += row.listed;
        listed_parsed += row.listed_parsed;
        swept += row.swept_outside_list;
        hidden += row.hidden;
        outside += row.outside_union;
        outside_ldr += row.outside_list_and_ldr;
        duplicate += row.duplicate_bases;
        rtti_images += row.rtti_images;
        rtti_ok += row.rtti_ok;
        rtti_vtables += row.rtti_vtables;
        rtti_rttiless += row.rtti_rttiless;
        if row.outside_union > 0 {
            dumps_with_outside += 1;
        }
        for (shape, count) in &row.shapes {
            *shapes.entry(*shape).or_default() += count;
        }
        for (kind, count) in &row.evidence {
            *evidence.entry(kind).or_default() += count;
        }
        for (source, count) in &row.sources {
            *sources.entry(*source).or_default() += count;
        }
        for code in row.refusals.keys() {
            *refusals.entry(code.clone()).or_default() += 1;
        }
        if let Some((total, in_list, in_union)) = row.truth {
            truth_total += total;
            truth_in_list += in_list;
            truth_in_union += in_union;
        }
    }
    println!("listed modules: {listed} (duplicate bases {duplicate})");
    for (shape, count) in &shapes {
        println!("  name shape {}: {count}", shape.label());
    }
    println!(
        "listed modules whose mapped header the dump captured and which parse as a PE: {listed_parsed} of {listed}"
    );
    let mut capture: BTreeMap<&'static str, usize> = BTreeMap::new();
    for row in rows {
        for (label, count) in &row.listed_capture {
            *capture.entry(label).or_default() += count;
        }
    }
    for (label, count) in &capture {
        println!("  listed module bytes captured {label}: {count}");
    }
    println!("hidden-module findings: {hidden}");
    for (kind, count) in &evidence {
        println!("  evidence {kind}: {count}");
    }
    println!(
        "page-aligned PE headers in captured memory no listed module covers (the memory-info-free sweep): {swept}"
    );
    let mut swept_shapes: BTreeMap<String, usize> = BTreeMap::new();
    for row in rows {
        for (shape, count) in &row.swept_shapes {
            *swept_shapes.entry(shape.clone()).or_default() += count;
        }
    }
    for (shape, count) in &swept_shapes {
        println!("  sweep finding {shape}: {count}");
    }
    println!(
        "images outside the module list (hidden-module door and the sweep together): {outside} over {dumps_with_outside} of {} dumps; of those, {outside_ldr} are in no Ldr list either",
        rows.len()
    );
    for (source, count) in &sources {
        println!("  name source {}/{}: {count}", source.0, source.1.label());
    }
    println!(
        "RTTI over the images outside the list: {rtti_images} tried, {rtti_ok} parsed, {rtti_vtables} vtables, {rtti_rttiless} rttiless vtables"
    );
    for (code, count) in &refusals {
        println!("hidden-check refusal {code}: {count} dumps");
    }
    if truth_total > 0 {
        println!(
            "witness truth modules: {truth_total}; in the module list {truth_in_list}; in the union {truth_in_union}"
        );
    }

    // What the door itself answered, over the same dumps.
    let mut set_total = 0usize;
    let mut set_unnamed = 0usize;
    let mut set_provenance: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut set_name_sources: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut set_codes: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut set_truth = (0usize, 0usize);
    for row in rows {
        set_total += row.set_modules;
        set_unnamed += row.set_unnamed;
        for (key, count) in &row.set_provenance {
            *set_provenance.entry(key).or_default() += count;
        }
        for (key, count) in &row.set_name_sources {
            *set_name_sources.entry(key).or_default() += count;
        }
        for (key, count) in &row.set_codes {
            *set_codes.entry(key).or_default() += count;
        }
        if let Some((held, total)) = row.set_truth {
            set_truth.0 += held;
            set_truth.1 += total;
        }
    }
    println!("\n# MinidumpLoader::module_set over the same dumps");
    println!("modules in the sets: {set_total} ({set_unnamed} named by no source)");
    for (key, count) in &set_provenance {
        println!("  provenance {key}: {count}");
    }
    for (key, count) in &set_name_sources {
        println!("  name source {key}: {count}");
    }
    for (key, count) in &set_codes {
        println!("  diagnostic {key}: {count}");
    }
    if set_truth.1 > 0 {
        println!(
            "witness truth modules the sets hold: {}/{}",
            set_truth.0, set_truth.1
        );
    }
}
