//! The real-target baselines of `class_eval` (task CLASS-EVAL, plan P0,
//! the controller's addenda of 2026-09-29): counts only, read-only, nothing
//! copied. The owner's targets are Unreal Engine 2.5-era x86 modules built
//! with /GR- (Lineage II, AdenLand client). There is no PDB for them, so
//! there is no precision or recall here: the exported mangled names are a
//! partial truth for the class names and member counts, and are used as
//! that.
//!
//! * `--modules <dir> [--only a,b,c]`: per-module PE files a process dumper
//!   wrote with every section at its RVA (`PointerToRawData ==
//!   VirtualAddress`), relocations stripped, imports rebuilt. Each is mapped
//!   at its header's `ImageBase` in an `OwnedMemory` and read back with
//!   `PeImage::from_mapped_memory` — the loader's page-file path, which
//!   applies no relocation — and every reader runs on that image.
//! * `--dump <file.dmp> [--only a,b,c]`: a process minidump. The dump kind
//!   and flags, the focus modules read out of the dump's memory
//!   (`PeImage::from_mapped_memory` over `MinidumpMemory`, and
//!   `recover_types_from_memory`), whether Core.dll exports `GNames`,
//!   `GObjObjects`, `GNatives`, and a vptr census over the committed private
//!   memory. The dump is mapped once and dropped when the counts are taken.

use rdex::demangle::msvc_signature::{MemberKind, MsvcSymbol};
use rdex::function_map::FunctionMap;
use rdex::minidump_memory::MinidumpMemory;
use rdex::pe_exports::read_pe_exports;
use rdex::pe_image::PeImage;
use rdex::pe_load_config::{
    IMAGE_GUARD_FLAG_FID_XFG, read_guard_cf_function_table, read_pe_load_config,
};
use rdex::pointer_tables::{TableShape, pointer_tables, pointer_tables_from_memory};
use rdex::rtti::{self, RecoverOptions, TypeInfo};
use remu64::memory::{MemoryTrait, OwnedMemory, Permission};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::path::Path;
use std::time::Instant;

/// `IMAGE_SCN_MEM_EXECUTE`.
const SCN_EXECUTE: u32 = 0x2000_0000;
/// `IMAGE_SCN_MEM_WRITE`.
const SCN_WRITE: u32 = 0x8000_0000;
/// `IMAGE_GUARD_CF_INSTRUMENTED`.
const GUARD_CF_INSTRUMENTED: u32 = 0x100;
/// `MEM_COMMIT`, `MEM_PRIVATE`.
const MEM_COMMIT: u32 = 0x1000;
const MEM_PRIVATE: u32 = 0x20000;
/// The largest element count a `_CatchableTypeArray` is believed to hold.
const MAX_CATCHABLE: u32 = 64;

/// What today's readers find in one module, counts only.
#[derive(Default)]
struct ModuleCounts {
    load: String,
    sections: usize,
    exec_sections: Vec<String>,
    relocations: usize,
    reloc_dir: bool,
    cfg: String,
    rtti_classes: usize,
    rtti_vtables: usize,
    /// Task P2: vtables `recover_types` finds without RTTI; of them, installed
    /// by a store, and bound to a class.
    rttiless: usize,
    rttiless_stored: usize,
    rttiless_bound: usize,
    rtti_code_classes: usize,
    rtti_code_vtables: usize,
    type_descriptors: usize,
    catchable_types: usize,
    catchable_arrays: usize,
    throw_infos: usize,
    exports: usize,
    mangled_exports: usize,
    member_functions: usize,
    virtual_members: usize,
    static_members: usize,
    member_classes: BTreeSet<String>,
    /// Of `member_classes`, how many RTTI names (display names squeezed).
    member_classes_in_rtti: usize,
    /// Of `member_classes`, those with at least one exported virtual
    /// member: polymorphic by the export table's own word.
    virtual_classes: BTreeSet<String>,
    /// Of `virtual_classes`, how many RTTI does not name: the polymorphic
    /// classes RTTI misses, on a denominator RTTI does not choose.
    virtual_classes_outside_rtti: usize,
    vftable_exports: usize,
    /// Of the `??_7` exports, how many are vftables RTTI found.
    vftable_exports_in_rtti: usize,
    ue_exports: BTreeMap<&'static str, Vec<u32>>,
    functions: usize,
    fn_candidates: usize,
    map_vtables: usize,
    com_tables: usize,
    fn_slices: usize,
    unknown_runs: usize,
    notes: Vec<String>,
    seconds: f64,
}

/// The UE2 globals whose export the dump baseline records (P1b decodes
/// them; P0 only asks whether they are exported).
const UE_GLOBALS: &[&str] = &["GNames", "GObjObjects", "GNatives", "?Names@FName@@"];

fn counts_of(
    image: &PeImage,
    memory: Option<(&dyn MemoryTrait, u64)>,
    types_out: &mut Option<TypeInfo>,
) -> ModuleCounts {
    let start = Instant::now();
    let mut c = ModuleCounts {
        sections: image.sections().len(),
        exec_sections: image
            .sections()
            .iter()
            .filter(|s| s.characteristics & SCN_EXECUTE != 0)
            .map(|s| s.name.clone())
            .collect(),
        relocations: image.relocations().len(),
        reloc_dir: image
            .data_directory(5)
            .is_some_and(|(rva, size)| rva != 0 && size != 0),
        ..ModuleCounts::default()
    };
    let flags = read_pe_load_config(image)
        .ok()
        .flatten()
        .and_then(|l| l.guard_flags)
        .unwrap_or(0);
    let entries = read_guard_cf_function_table(image).unwrap_or_default();
    let xfg = entries
        .iter()
        .filter(|e| e.flags & IMAGE_GUARD_FLAG_FID_XFG != 0)
        .count();
    c.cfg = if flags & GUARD_CF_INSTRUMENTED != 0 {
        format!("yes ({} entries, {xfg} XFG)", entries.len())
    } else {
        "no".to_string()
    };
    let recovered = match memory {
        Some((m, base)) => {
            rtti::recover_types_from_memory(m, base, None).map_err(|e| e.to_string())
        }
        None => rtti::recover_types(image, None).map_err(|e| e.to_string()),
    };
    let types = match recovered {
        Ok(t) => Some(t),
        Err(e) => {
            c.notes.push(format!("recover_types: {e}"));
            None
        }
    };
    if let Some(t) = &types {
        c.rtti_classes = t.classes.iter().filter(|k| !k.vtables.is_empty()).count();
        c.rtti_vtables = t.vtables.len();
        c.rttiless = t.rttiless.len();
        c.rttiless_stored = t.rttiless.iter().filter(|v| !v.writes.is_empty()).count();
        c.rttiless_bound = t.rttiless.iter().filter(|v| !v.classes.is_empty()).count();
        c.type_descriptors = t.type_descriptors.len();
        let (cts, ctas, tis) = eh_counts(image, t);
        c.catchable_types = cts;
        c.catchable_arrays = ctas;
        c.throw_infos = tis;
    }
    // The same recovery with the executable sections scanned too: a
    // protector that merges `.rdata` into one executable section hides
    // every locator from the default scan.
    if !c.exec_sections.is_empty() {
        let mut options = RecoverOptions::new();
        options.scan_code_sections = true;
        match rtti::recover_types_with(image, None, &options) {
            Ok(t) => {
                c.rtti_code_classes = t.classes.iter().filter(|k| !k.vtables.is_empty()).count();
                c.rtti_code_vtables = t.vtables.len();
            }
            Err(e) => c
                .notes
                .push(format!("recover_types (code sections too): {e}")),
        }
    }
    let mut vftable_rvas: Vec<u32> = Vec::new();
    match read_pe_exports(image) {
        Ok(exports) => {
            c.exports = exports.len();
            for export in &exports {
                for name in export.names() {
                    for global in UE_GLOBALS {
                        if name.contains(global) {
                            if let rdex::pe_exports::PeExportTarget::Address { rva } = export.target
                            {
                                c.ue_exports.entry(global).or_default().push(rva);
                            } else {
                                c.ue_exports.entry(global).or_default();
                            }
                        }
                    }
                    if !name.starts_with('?') {
                        continue;
                    }
                    c.mangled_exports += 1;
                    if name.starts_with("??_7") {
                        c.vftable_exports += 1;
                        if let rdex::pe_exports::PeExportTarget::Address { rva } = export.target {
                            vftable_rvas.push(rva);
                        }
                    }
                    let Ok(answer) = rdex::demangle::msvc_structured(name) else {
                        continue;
                    };
                    let Ok(MsvcSymbol::Function(f)) = &answer.structure else {
                        continue;
                    };
                    let Some(member) = f.class.member else {
                        continue;
                    };
                    c.member_functions += 1;
                    match member.kind {
                        MemberKind::Virtual => c.virtual_members += 1,
                        MemberKind::Static => c.static_members += 1,
                        _ => {}
                    }
                    // A static member has no `this` class; its scope is its
                    // qualified name less the last component.
                    let class = f.this_class().map(|c| c.to_string()).or_else(|| {
                        f.name
                            .to_string()
                            .rsplit_once("::")
                            .map(|(scope, _)| scope.to_string())
                    });
                    if let Some(class) = class {
                        if member.kind == MemberKind::Virtual {
                            c.virtual_classes.insert(class.clone());
                        }
                        c.member_classes.insert(class);
                    }
                }
            }
        }
        Err(e) => c.notes.push(format!("exports: {e}")),
    }
    let map = FunctionMap::of(image, types.as_ref());
    c.functions = map.functions().len();
    c.fn_candidates = map.candidates().len();
    if let Some(t) = &types {
        let names: BTreeSet<String> = t
            .classes
            .iter()
            .map(|k| crate::eval::squeeze(&k.name))
            .collect();
        c.member_classes_in_rtti = c
            .member_classes
            .iter()
            .filter(|m| names.contains(&crate::eval::squeeze(m)))
            .count();
        c.virtual_classes_outside_rtti = c
            .virtual_classes
            .iter()
            .filter(|m| !names.contains(&crate::eval::squeeze(m)))
            .count();
        let found: HashSet<u64> = t.vtables.iter().map(|v| v.va).collect();
        c.vftable_exports_in_rtti = vftable_rvas
            .iter()
            .filter(|r| found.contains(&(image.base() + u64::from(**r))))
            .count();
    }
    c.map_vtables = map
        .data()
        .iter()
        .filter(|d| d.kind == rdex::function_map::DataKind::VTable)
        .count();
    let tables = match memory {
        Some((m, base)) => pointer_tables_from_memory(m, base, types.as_ref(), &[]),
        None => pointer_tables(image, types.as_ref(), &[]),
    };
    match tables {
        Ok(tables) => {
            for t in tables {
                match t.shape {
                    TableShape::ComVTable { .. } => c.com_tables += 1,
                    TableShape::FnSlice { .. } => c.fn_slices += 1,
                    TableShape::Unknown { .. } => c.unknown_runs += 1,
                    _ => {}
                }
            }
        }
        Err(e) => c.notes.push(format!("pointer_tables: {e}")),
    }
    c.seconds = start.elapsed().as_secs_f64();
    *types_out = types;
    c
}

/// MSVC EH objects, found structurally around the type descriptors RTTI
/// recovery read (/GR- keeps a descriptor for every thrown or caught type):
/// a `_ThrowInfo` is `attributes`, two code-or-null pointers, then a
/// `_CatchableTypeArray`, which is a count and that many `_CatchableType`s;
/// a `_CatchableType` is `properties`, the descriptor, a PMD (`pdisp` -1
/// unless the base is virtual), the size, and a code-or-null copy
/// function. x86 holds absolute addresses, x64 image-relative ones. The
/// count is anchored: a catchable type is counted only when an array that
/// meets the shape names it, and an array only when its every element meets
/// it. A harness count for P0, not a reader: P1 is where rdex reads these.
///
/// Returns (catchable types named by an array, arrays, throw infos).
fn eh_counts(image: &PeImage, types: &TypeInfo) -> (usize, usize, usize) {
    let base = image.base();
    let x64 = image.is_64_bit();
    let tds: HashSet<u64> = types.type_descriptors.iter().map(|t| t.va).collect();
    let target = |word: u32| -> u64 {
        if x64 {
            base + u64::from(word)
        } else {
            u64::from(word)
        }
    };
    let code_or_null = |word: u32| -> bool {
        word == 0 || {
            let va = target(word);
            va >= base && image.is_code_rva(u32::try_from(va - base).unwrap_or(u32::MAX))
        }
    };
    let words: Vec<(u64, Vec<u32>)> = image
        .sections()
        .iter()
        .filter_map(|s| {
            let bytes = image
                .image()
                .get(s.rva as usize..(s.rva as usize + s.virtual_size as usize))?;
            let words = bytes
                .as_chunks::<4>()
                .0
                .iter()
                .map(|w| u32::from_le_bytes(*w))
                .collect();
            Some((base + u64::from(s.rva), words))
        })
        .collect();
    let mut cts: HashSet<u64> = HashSet::new();
    for (start, w) in &words {
        for i in 0..w.len().saturating_sub(7) {
            let pmd_ok = w[i + 3] == u32::MAX || (w[i + 3] < 0x1000 && w[i + 4] < 0x1000);
            if w[i] <= 0x1f
                && tds.contains(&target(w[i + 1]))
                && w[i + 2] < 0x10_0000
                && pmd_ok
                && w[i + 5] > 0
                && w[i + 5] < 0x10_0000
                && code_or_null(w[i + 6])
            {
                cts.insert(start + 4 * i as u64);
            }
        }
    }
    let mut ctas: HashSet<u64> = HashSet::new();
    let mut named: HashSet<u64> = HashSet::new();
    for (start, w) in &words {
        for i in 0..w.len().saturating_sub(1) {
            let n = w[i];
            if n == 0 || n > MAX_CATCHABLE || i + 1 + n as usize > w.len() {
                continue;
            }
            let elements = &w[i + 1..i + 1 + n as usize];
            if elements.iter().all(|e| cts.contains(&target(*e))) {
                ctas.insert(start + 4 * i as u64);
                named.extend(elements.iter().map(|e| target(*e)));
            }
        }
    }
    let mut tis = 0usize;
    for (_, w) in &words {
        for i in 0..w.len().saturating_sub(3) {
            if w[i] <= 0x1f
                && ctas.contains(&target(w[i + 3]))
                && code_or_null(w[i + 1])
                && code_or_null(w[i + 2])
            {
                tis += 1;
            }
        }
    }
    (named.len(), ctas.len(), tis)
}

fn counts_table(rows: &[(String, ModuleCounts)]) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "| module | load | sections (exec) | relocs | CFG | RTTI classes / vftables | vtables without RTTI (stored, bound) | same, code sections scanned | type descriptors | EH CatchableType / CTArray / ThrowInfo | exports (mangled) | C++ members (virtual, static) | classes named by exports (RTTI names them); with a virtual member export (RTTI does not name them) | `??_7` exports (RTTI found them) | fn map: functions / candidates / vtables | pointer tables: COM / fn slices / unknown runs | s | notes |\n|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|"
    );
    for (name, c) in rows {
        let _ = writeln!(
            out,
            "| {name} | {} | {} ({}) | {} (dir {}) | {} | {} / {} | {} ({}, {}) | {} | {} | {} / {} / {} | {} ({}) | {} ({}, {}) | {} ({}); {} ({}) | {} ({}) | {} / {} / {} | {} / {} / {} | {:.1} | {} |",
            c.load,
            c.sections,
            c.exec_sections.join(" "),
            c.relocations,
            if c.reloc_dir { "yes" } else { "no" },
            c.cfg,
            c.rtti_classes,
            c.rtti_vtables,
            c.rttiless,
            c.rttiless_stored,
            c.rttiless_bound,
            if c.exec_sections.is_empty() {
                "-".to_string()
            } else {
                format!("{} / {}", c.rtti_code_classes, c.rtti_code_vtables)
            },
            c.type_descriptors,
            c.catchable_types,
            c.catchable_arrays,
            c.throw_infos,
            c.exports,
            c.mangled_exports,
            c.member_functions,
            c.virtual_members,
            c.static_members,
            c.member_classes.len(),
            c.member_classes_in_rtti,
            c.virtual_classes.len(),
            c.virtual_classes_outside_rtti,
            c.vftable_exports,
            c.vftable_exports_in_rtti,
            c.functions,
            c.fn_candidates,
            c.map_vtables,
            c.com_tables,
            c.fn_slices,
            c.unknown_runs,
            c.seconds,
            if c.notes.is_empty() {
                "-".to_string()
            } else {
                c.notes.join("; ")
            }
        );
    }
    out
}

/// Map a memory-layout module file at its header's `ImageBase` and read it
/// back as the loader reads a mapped image.
fn mapped_module(bytes: &[u8]) -> Result<(PeImage, OwnedMemory, u64), String> {
    let probe = PeImage::load_lenient(bytes)
        .map(|(i, _)| i)
        .map_err(|e| format!("headers: {e}"))?;
    let base = probe.preferred_base();
    let size = probe.size_of_image() as usize;
    drop(probe);
    let mut memory = OwnedMemory::new();
    let len = size.max(bytes.len()).div_ceil(0x1000) * 0x1000;
    memory
        .map(base, len, Permission::READ)
        .map_err(|e| format!("map: {e}"))?;
    memory
        .write_code(base, bytes)
        .map_err(|e| format!("write: {e}"))?;
    let image = PeImage::from_mapped_memory(&memory, base).map_err(|e| e.to_string())?;
    Ok((image, memory, base))
}

/// `--modules <dir>`: the per-module baseline of a process dumper's output.
pub fn modules_baseline(dir: &Path, only: &[String], local: &mut String) -> String {
    // Only the modules named: a dumper's directory also holds other tools'
    // files (an analyser's database beside a module), which this harness
    // must not open.
    if only.is_empty() {
        return format!(
            "
## Real-target baseline: {}

not measured: name the modules with --only
",
            dir.display()
        );
    }
    let mut rows = Vec::new();
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .map(|e| {
            e.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    for name in names {
        if !only.iter().any(|o| o.eq_ignore_ascii_case(&name)) {
            continue;
        }
        let path = dir.join(&name);
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        if !bytes.starts_with(b"MZ") {
            continue;
        }
        let mut types = None;
        let counts = match mapped_module(&bytes) {
            Ok((image, memory, base)) => {
                let mut c = counts_of(&image, Some((&memory, base)), &mut types);
                c.load = "mapped at its ImageBase".to_string();
                let _ = writeln!(local, "- {name}: mapped at {base:#x}");
                c
            }
            Err(e) => ModuleCounts {
                load: format!("refused: {e}"),
                ..ModuleCounts::default()
            },
        };
        eprintln!("{name}: {:.1} s", counts.seconds);
        rows.push((name, counts));
    }
    format!(
        "\n## Real-target baseline: {} (module files, counts only)\n\nEach module file has every section at its RVA and no relocation directory; it is mapped at its header's ImageBase and read with `PeImage::from_mapped_memory` (the loader's page-file path, no relocation applied). No PDB: the exported names are the only truth, and only for class names and member counts.\n\n{}",
        dir.display(),
        counts_table(&rows)
    )
}

/// `--dump <file>`: the dump baseline.
pub fn dump_baseline(path: &Path, only: &[String], local: &mut String) -> String {
    let started = Instant::now();
    let dump = match minidump::Minidump::read_path(path) {
        Ok(d) => d,
        Err(e) => return format!("\n## Dump baseline: {}\n\nnot read: {e}\n", path.display()),
    };
    let mut out = String::new();
    let flags = dump.header.flags;
    let _ = writeln!(
        out,
        "\n## Dump baseline: {} (counts only)\n\n- header: {} streams, flags {flags:#x} ({})",
        path.display(),
        dump.header.stream_count,
        if flags & 0x2 != 0 {
            "MiniDumpWithFullMemory"
        } else {
            "no full memory"
        }
    );
    let modules: Vec<(String, u64, u64)> = match dump.get_stream::<minidump::MinidumpModuleList>() {
        Ok(list) => {
            use minidump::Module;
            list.iter()
                .map(|m| {
                    (
                        m.code_file()
                            .rsplit(['\\', '/'])
                            .next()
                            .unwrap_or("")
                            .to_string(),
                        m.base_address(),
                        m.size(),
                    )
                })
                .collect()
        }
        Err(e) => {
            let _ = writeln!(out, "- module list: not read: {e}");
            Vec::new()
        }
    };
    let _ = writeln!(out, "- modules: {}", modules.len());
    let infos = dump.get_stream::<minidump::MinidumpMemoryInfoList>().ok();
    let _ = writeln!(
        out,
        "- memory info list: {}",
        infos.as_ref().map_or("absent".to_string(), |i| format!(
            "{} rows",
            i.iter().count()
        ))
    );
    let memory = MinidumpMemory::new(&dump);
    let _ = writeln!(
        out,
        "- captured regions: {}; mapped in {:.1} s",
        memory.region_count(),
        started.elapsed().as_secs_f64()
    );

    // The focus modules, read out of the dump's memory.
    let mut rows = Vec::new();
    let mut heads: HashMap<u64, (String, u8)> = HashMap::new();
    let mut rdata: Vec<(u64, u64, String)> = Vec::new();
    // Task P2: what type recovery says about each head, to classify the
    // census's runs no RTTI or export vouches for.
    let mut run_len: HashMap<u64, usize> = HashMap::new();
    let mut section_spans: Vec<(u64, u64, String)> = Vec::new();
    let mut stored: HashMap<u64, Stored> = HashMap::new();
    let mut rtti_runs: Vec<(u64, u64)> = Vec::new();
    for (name, base, size) in &modules {
        let focus = only.iter().any(|o| o.eq_ignore_ascii_case(name));
        let image = PeImage::from_mapped_memory(&memory, *base);
        if let Ok(image) = &image {
            for s in image.sections() {
                let start = base + u64::from(s.rva);
                section_spans.push((
                    start,
                    start + u64::from(s.mapped_size),
                    format!(
                        "{}{}",
                        s.name,
                        if s.characteristics & SCN_WRITE != 0 {
                            " (writable)"
                        } else {
                            ""
                        }
                    ),
                ));
                if s.characteristics & SCN_EXECUTE == 0 {
                    let start = base + u64::from(s.rva);
                    rdata.push((start, start + u64::from(s.mapped_size), name.clone()));
                }
            }
        }
        if !focus {
            continue;
        }
        let mut types = None;
        let counts = match &image {
            Ok(image) => {
                let mut c = counts_of(image, Some((&memory, *base)), &mut types);
                c.load = "from dump memory".to_string();
                let _ = writeln!(local, "- {name}: in the dump at {base:#x}, size {size:#x}");
                c
            }
            Err(e) => ModuleCounts {
                load: format!("refused: {e}"),
                ..ModuleCounts::default()
            },
        };
        // Known heads: RTTI vftables and `??_7` exports; candidate heads:
        // the pointer tables' runs of code pointers.
        if let Some(t) = &types {
            for v in &t.vtables {
                heads.insert(v.va, (name.clone(), KNOWN));
            }
            let w = if t.is_64_bit { 8 } else { 4 };
            for v in &t.vtables {
                rtti_runs.push((v.va, v.va + v.slots.len() as u64 * w));
            }
            for v in &t.rttiless {
                stored.insert(
                    v.va,
                    Stored {
                        writes: v.writes.len(),
                        functions: v.writes.iter().filter_map(|w| w.function).collect(),
                        this_relative: v.writes.iter().filter(|w| w.this_offset.is_some()).count(),
                        offsets: v.subobject_offsets(),
                        slots: v.slots.len(),
                        classes: v.classes.clone(),
                        base: *base,
                    },
                );
            }
        }
        if let Ok(image) = &image {
            if let Ok(exports) = read_pe_exports(image) {
                for e in exports {
                    if e.names().any(|n| n.starts_with("??_7"))
                        && let rdex::pe_exports::PeExportTarget::Address { rva } = e.target
                    {
                        heads.insert(base + u64::from(rva), (name.clone(), KNOWN));
                    }
                }
            }
            if let Ok(tables) = pointer_tables_from_memory(&memory, *base, types.as_ref(), &[]) {
                for t in tables {
                    if matches!(
                        t.shape,
                        TableShape::Unknown { .. }
                            | TableShape::FnSlice { .. }
                            | TableShape::ComVTable { .. }
                    ) {
                        heads.entry(t.va).or_insert((name.clone(), TABLE));
                    }
                }
            }
            for (head, len) in code_runs(image) {
                heads.entry(head).or_insert((name.clone(), RUN));
                run_len.insert(head, len);
            }
        }
        eprintln!("{name}: {:.1} s", counts.seconds);
        rows.push((name.clone(), counts));
    }
    let _ = writeln!(
        out,
        "\n### The focus modules, from the dump's memory (`MinidumpMemory`, no disk image)\n\n{}",
        counts_table(&rows)
    );
    // Counts only in the record; the addresses go to the caller's local
    // file (CLASS_EVAL_LOCAL), never into the repository.
    for (name, c) in &rows {
        let exported: Vec<String> = UE_GLOBALS
            .iter()
            .map(|g| match c.ue_exports.get(g) {
                Some(rvas) => format!("{g}: yes ({} export(s))", rvas.len()),
                None => format!("{g}: no"),
            })
            .collect();
        let _ = writeln!(out, "- {name} exports: {}", exported.join("; "));
        for (g, rvas) in &c.ue_exports {
            let _ = writeln!(
                local,
                "- {name} exports {g} at {}",
                rvas.iter()
                    .map(|r| format!("{r:#x}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
    }

    // The vptr census over committed private memory.
    rdata.sort();
    let census = Instant::now();
    let (mut scanned, mut into_rdata, mut known, mut candidate, mut run) =
        (0u64, 0u64, 0u64, 0u64, 0u64);
    // Task P2: words at a head type recovery found without RTTI.
    let (mut at_stored, mut at_stored_run) = (0u64, 0u64);
    let mut per_head: HashMap<u64, u64> = HashMap::new();
    let lo = rdata.first().map_or(u64::MAX, |r| r.0);
    let hi = rdata.iter().map(|r| r.1).max().unwrap_or(0);
    // Committed private memory by the memory-info list; a dump without
    // one (this kind of full-memory dump has none) gets the next best
    // proxy: every captured byte outside every module's image.
    let (private, scope): (Vec<(u64, u64)>, &str) = match infos.as_ref() {
        Some(i) => (
            i.iter()
                .filter(|m| m.raw.state == MEM_COMMIT && m.raw._type == MEM_PRIVATE)
                .map(|m| (m.raw.base_address, m.raw.base_address + m.raw.region_size))
                .collect(),
            "committed private rows of the memory-info list",
        ),
        None => {
            let mut images: Vec<(u64, u64)> = modules.iter().map(|(_, b, s)| (*b, b + s)).collect();
            images.sort_unstable();
            let mut out = Vec::new();
            for region in memory.regions() {
                let (mut from, to) = (region.address, region.address + region.data.len() as u64);
                for &(ib, ie) in &images {
                    if ie <= from || ib >= to {
                        continue;
                    }
                    if ib > from {
                        out.push((from, ib));
                    }
                    from = from.max(ie);
                }
                if from < to {
                    out.push((from, to));
                }
            }
            (
                out,
                "no memory-info list: every captured range outside every module image",
            )
        }
    };
    for region in memory.regions() {
        let (start, bytes) = (region.address, region.data);
        for &(p_start, p_end) in &private {
            let from = start.max(p_start);
            let to = (start + bytes.len() as u64).min(p_end);
            if from >= to {
                continue;
            }
            let slice = &bytes[(from - start) as usize..(to - start) as usize];
            for w in slice.as_chunks::<4>().0 {
                scanned += 1;
                let v = u64::from(u32::from_le_bytes(*w));
                if v < lo || v >= hi {
                    continue;
                }
                let i = rdata.partition_point(|r| r.0 <= v);
                if i > 0 && v < rdata[i - 1].1 {
                    into_rdata += 1;
                }
                if stored.get(&v).is_some_and(|s| s.writes > 0) {
                    at_stored += 1;
                    if heads.get(&v).is_some_and(|(_, k)| *k == RUN) {
                        at_stored_run += 1;
                    }
                }
                if let Some((_, kind)) = heads.get(&v) {
                    match *kind {
                        KNOWN => known += 1,
                        TABLE => candidate += 1,
                        _ => run += 1,
                    }
                    *per_head.entry(v).or_default() += 1;
                }
            }
        }
    }
    let seconds = census.elapsed().as_secs_f64();
    let runs = heads.values().filter(|(_, k)| *k == RUN).count();
    let _ = writeln!(
        out,
        "\n### vptr census\n\n- scanned: {scope}; ranges: {}; words scanned: {scanned} ({} MiB) in {seconds:.2} s (one pass, a binary search per word that lands in a module's range)\n- words pointing into a module's non-executable sections: {into_rdata}\n- words at a known vftable head (RTTI or a `??_7` export of a focus module): {known}\n- words at a candidate head that is not a known one: a pointer-table run of a focus module {candidate}; a code-pointer run (3 or more consecutive words that are code addresses of the same module, in any section, no CFG filter; {runs} such run heads in the focus modules) {run}\n- distinct heads hit: {}",
        private.len(),
        scanned * 4 / (1024 * 1024),
        per_head.len()
    );
    let _ = writeln!(
        out,
        "- words at a vtable head type recovery finds without RTTI, by a store (task P2): {at_stored}, of them at a code-pointer run head above: {at_stored_run}; such heads in the focus modules: {}",
        stored.values().filter(|s| s.writes > 0).count()
    );
    let mut top: Vec<(u64, u64)> = per_head.into_iter().collect();
    top.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let _ = writeln!(
        out,
        "\nThe 20 heads with the most objects, by module and kind (the addresses are in the local file, not here):\n\n| rank | module | kind | objects |\n|---|---|---|---|"
    );
    let kind = |k: u8| match k {
        KNOWN => "known",
        TABLE => "pointer-table run",
        _ => "code-pointer run",
    };
    for (rank, (va, n)) in top.iter().take(20).enumerate() {
        let (module, k) = &heads[va];
        let base = modules
            .iter()
            .find(|(m, _, _)| m == module)
            .map_or(0, |m| m.1);
        let _ = writeln!(out, "| {} | {module} | {} | {n} |", rank + 1, kind(*k));
        let _ = writeln!(
            local,
            "- head {}: {module}+{:#x} ({}), {n} objects",
            rank + 1,
            va - base,
            kind(*k)
        );
    }
    // Task P2: the ten code-pointer runs with the most objects, classified
    // by what `recover_types` now says about their heads.
    rtti_runs.sort_unstable();
    let _ = writeln!(
        out,
        "\nThe 10 code-pointer runs (no RTTI, no `??_7` export) with the most objects, classified by type recovery's constructor-write evidence (task P2):\n\n| rank | module | section | objects | run (words) | rdex slots | stores (functions; to `this + k`) | classification |\n|---|---|---|---|---|---|---|---|"
    );
    let runs: Vec<&(u64, u64)> = top
        .iter()
        .filter(|(va, _)| heads[va].1 == RUN)
        .take(10)
        .collect();
    for (rank, (va, n)) in runs.iter().enumerate() {
        let (module, _) = &heads[va];
        let len = run_len.get(va).copied().unwrap_or(0);
        let section = section_spans
            .iter()
            .find(|(from, to, _)| (*from..*to).contains(va))
            .map_or("-", |(_, _, s)| s.as_str());
        let inside = {
            let i = rtti_runs.partition_point(|r| r.0 <= *va);
            (i > 0 && *va < rtti_runs[i - 1].1).then(|| rtti_runs[i - 1].0)
        };
        let (slots, stores, class) = match stored.get(va) {
            Some(s) if s.writes > 0 => (
                s.slots.to_string(),
                format!(
                    "{} ({}; {} to this + k, k in {:?})",
                    s.writes,
                    s.functions.len(),
                    s.this_relative,
                    s.offsets
                ),
                if s.classes.is_empty() {
                    "a vtable: code stores it into objects (no function names its class)"
                        .to_string()
                } else {
                    format!(
                        "a vtable: code stores it into objects, bound to {} class(es) by a named constructor",
                        s.classes.len()
                    )
                },
            ),
            Some(s) => (
                s.slots.to_string(),
                "0".to_string(),
                "a vtable by name only".to_string(),
            ),
            None => (
                "-".to_string(),
                "0".to_string(),
                match inside {
                    Some(_) => "inside an RTTI vftable's slot run: not a head".to_string(),
                    None => "no store names it: not a vtable by this evidence".to_string(),
                },
            ),
        };
        let _ = writeln!(
            out,
            "| {} | {module} | {section} | {n} | {len} | {slots} | {stores} | {class} |",
            rank + 1
        );
        let base = stored
            .get(va)
            .map(|s| s.base)
            .or_else(|| modules.iter().find(|(m, _, _)| m == module).map(|m| m.1))
            .unwrap_or(0);
        let _ = writeln!(
            local,
            "- run {}: {module}+{:#x}, {n} objects; stored by functions {:?}; classes {:?}; inside RTTI run at {:?}",
            rank + 1,
            va - base,
            stored.get(va).map(|s| s
                .functions
                .iter()
                .map(|f| format!("{:#x}", f - base))
                .collect::<Vec<_>>()),
            stored.get(va).map(|s| &s.classes),
            inside.map(|at| format!("{module}+{:#x}", at - base)),
        );
    }
    drop(memory);
    drop(dump);
    let _ = writeln!(
        out,
        "\nThe dump was mapped for {:.1} s in all and dropped.",
        started.elapsed().as_secs_f64()
    );
    out
}

/// What type recovery says about a head it found without RTTI (task P2).
struct Stored {
    writes: usize,
    functions: BTreeSet<u64>,
    this_relative: usize,
    offsets: Vec<i64>,
    slots: usize,
    classes: Vec<String>,
    base: u64,
}

/// A head of the census: a vftable RTTI or an export names, a pointer-table
/// run, or a run of code pointers.
const KNOWN: u8 = 0;
const TABLE: u8 = 1;
const RUN: u8 = 2;

/// The first word of every run of three or more consecutive pointer-sized
/// words, in any section of `image`, that are code addresses of `image`: a
/// vftable candidate no header, export or CFG table vouches for.
fn code_runs(image: &PeImage) -> Vec<(u64, usize)> {
    let base = image.base();
    let ptr = if image.is_64_bit() { 8usize } else { 4 };
    let mut out = Vec::new();
    for s in image.sections() {
        let Some(bytes) = image
            .image()
            .get(s.rva as usize..(s.rva as usize + s.virtual_size as usize))
        else {
            continue;
        };
        let is_code = |i: usize| -> bool {
            let w = &bytes[i * ptr..(i + 1) * ptr];
            let v = if ptr == 8 {
                u64::from_le_bytes(w.try_into().unwrap_or([0; 8]))
            } else {
                u64::from(u32::from_le_bytes(w.try_into().unwrap_or([0; 4])))
            };
            v >= base && u32::try_from(v - base).is_ok_and(|r| image.is_code_rva(r))
        };
        let words = bytes.len() / ptr;
        let mut i = 0;
        while i < words {
            if !is_code(i) {
                i += 1;
                continue;
            }
            let start = i;
            while i < words && is_code(i) {
                i += 1;
            }
            if i - start >= 3 {
                out.push((base + u64::from(s.rva) + (start * ptr) as u64, i - start));
            }
        }
    }
    out
}
