//! Itanium C++ ABI RTTI — MinGW and clang-gnu images (wave 6 task 6,
//! Step 3).
//!
//! # The structures, as the bytes say them (ABI §2.9.5, §2.5.2, §2.6)
//!
//! ```text
//! std::type_info                 { vptr, __type_name }                       — the name without `_ZTS`
//! __class_type_info              the same two words
//! __si_class_type_info           { …, __base_type }                          — one public non-virtual base at 0
//! __vmi_class_type_info          { …, __flags u32, __base_count u32, __base_info[] }
//!   __base_class_type_info       { __base_type, __offset_flags long }        — long is 4 bytes on every Windows
//!                                                                              target; x64 pads the entry to 16
//!   __offset_flags               offset << 8 | __virtual_mask 1 | __public_mask 2; a virtual base's offset is the
//!                                (negative) position of its vbase-offset word in the class's primary vtable
//! __pbase_type_info              { …, __flags u32, __pointee }                — __pointer_type_info and
//!                                                                              __pointer_to_member_type_info
//! vtable group (_ZTV)            [vbase offsets…][vcall offsets…][offset_to_top][typeinfo][slots…] per vtable;
//!                                the symbol is at the group's FIRST word; every vtable of a group names the
//!                                complete class; a vptr holds the address point (the first slot)
//! construction vtable (_ZTC)     the same shape, typeinfo = the base under construction
//! VTT (_ZTT)                     an array of address points the class's constructors install
//! ```
//!
//! # How the kind of a typeinfo is decided
//!
//! By **which** `__cxxabiv1` vtable its `vptr` names — never by field
//! count. The eleven vtables (the eight typeinfo kinds, `__pbase`, and
//! `std::type_info`'s own) are resolved, in this order, by: the image's
//! **exports** (`libstdc++-6.dll` itself, or a statically linked runtime
//! that exports them); its **imports** — on disk an auto-imported
//! reference leaves `IAT slot + 16` in the field (the pseudo-relocation
//! runs at startup), in a dump the slot holds the vtable's real address
//! and the field is `*slot + 16`; both are accepted, and the i386 spelling
//! (`__ZTV…`) with them; the caller's [`RecoverOptions::known_cxxabi_vtables`];
//! and the **static chain** — the `N10__cxxabiv117__class_type_infoE`
//! string, the typeinfo whose `__type_name` points at it, the vtable whose
//! header names that typeinfo, and its address point. A typeinfo-shaped
//! word whose `vptr` names none of them (the blind fixture's two decoys: a
//! user class's own vtable, an unrelated import's slot) is counted, not
//! reported.
//!
//! # Groups, construction vtables and the VTT
//!
//! A class's vtables are grouped by contiguity: the primary's prelude is
//! one vbase offset per virtual base in the class's closure, and every
//! later vtable's prelude is the small-integer words between the previous
//! vtable's last slot and its own `offset_to_top` — split into the vbase
//! offsets of the subobject's class and the vcall offsets that remain. A
//! construction vtable wears the **base's** typeinfo, so it is told from
//! the base's own only by the VTT of the class being constructed (the
//! controller's adjudication (d)): every VTT entry whose typeinfo is not
//! the VTT owner's is `Construction { subobject, in_class }`; a second
//! group claiming a `(class, subobject_offset)` a VTT does not explain is
//! `Ambiguous` (`PE0045`), never silently `Complete`.

use std::collections::{BTreeMap, HashMap, HashSet};

use remu64::memory::MemoryTrait;

use super::scan::{Found, Module, Scope, Sink, SlotBudget, Stops, find_all, over_sections, words};
use super::{
    Abi, BaseOffset, BaseRef, Class, ClassId, HierarchyStatus, ItaniumHeader, RecoverOptions,
    RttiKind, RttiObject, SlotKind, SymbolLookup, SymbolSource, TypeDescriptor, TypeDescriptorId,
    TypeKind, VTable, VTableEnd, VTableHeader, VTableId, VTableKind, Vtt,
};
use crate::cancel::{self, Checkpoint};
use crate::demangle::itanium_symbols::{self as names, CxxabiKind};
use crate::diagnostics;
use crate::limits::{
    MAX_DEMANGLED_LEN, MAX_ITANIUM_PRELUDE_WORDS, MAX_RTTI_BASES_PER_CLASS, MAX_RTTI_CANDIDATES,
    MAX_RTTI_CLASSES, MAX_RTTI_TREE_DEPTH, MAX_VTT_ENTRIES,
};

const VIRTUAL_MASK: u32 = 1;
const PUBLIC_MASK: u32 = 2;
const NON_DIAMOND_REPEAT_MASK: u32 = 1;
const DIAMOND_SHAPED_MASK: u32 = 2;
/// A prelude word is a small signed offset; anything larger is a pointer
/// or garbage and ends the prelude.
const PRELUDE_WORD_MAGNITUDE: i64 = 1 << 24;

/// One base as a typeinfo lists it.
#[derive(Clone, Debug)]
struct RawBase {
    typeinfo_va: u64,
    offset: i64,
    flags: u32,
    entry_va: u64,
}

/// A validated typeinfo.
struct Ti {
    va: u64,
    kind: CxxabiKind,
    vptr: u64,
    name_va: u64,
    /// The `__type_name` bytes, `*` stripped.
    encoding: String,
    internal: bool,
    flags: u32,
    bases: Vec<RawBase>,
    pointee_va: Option<u64>,
    /// Index into `classes` for the class kinds.
    class: Option<usize>,
    len: u32,
}

/// One vtable before grouping.
#[derive(Clone)]
struct Vt {
    ap: u64,
    typeinfo: usize,
    offset_to_top: i64,
    slots: usize,
    /// The words between the previous vtable's end and `offset_to_top`,
    /// once the group is settled.
    prelude: Vec<i64>,
    group_start: u64,
    group_index: usize,
    /// (VTT owner class, VTT va) when a VTT of another class lists it.
    construction: Option<(usize, u64)>,
}

pub(crate) fn scan(
    module: &Module<'_>,
    symbols: Option<&dyn SymbolLookup>,
    options: &RecoverOptions,
    memory: Option<&dyn MemoryTrait>,
    budget: &SlotBudget,
    sink: &mut Sink,
    checkpoint: &Checkpoint<'_>,
) -> Found {
    let width = module.width();
    let w = width as u64;

    // ---- 1. the __cxxabiv1 address points ---------------------------------
    let mut abi: HashMap<u64, CxxabiKind> = HashMap::new();
    let mut how: Vec<String> = Vec::new();
    for (name, &va) in &module.exports {
        if let Some(kind) = names::cxxabi_kind_of(name) {
            abi.insert(va + 2 * w, kind);
            how.push(format!("{name} exported"));
        }
    }
    let mut unresolved_imports = 0usize;
    for import in &module.imports {
        let Some(kind) = names::cxxabi_kind_of(&import.name) else {
            continue;
        };
        abi.insert(import.slot_va + 2 * w, kind);
        if import.value != 0 && !module.contains_va(import.value) {
            abi.insert(import.value.wrapping_add(2 * w), kind);
        } else if module.source == "memory" && import.value == 0 {
            unresolved_imports += 1;
        }
        how.push(format!("{} imported from {}", import.name, import.library));
    }
    for (name, ap) in &options.known_cxxabi_vtables {
        if let Some(kind) = names::cxxabi_kind_of(name) {
            abi.insert(*ap, kind);
            how.push(format!("{name} given by the caller"));
        }
    }
    let statically = static_chain(module, &abi, checkpoint);
    for (ap, kind, name) in statically {
        if abi.insert(ap, kind).is_none() {
            how.push(format!("{name} statically linked (string chain)"));
        }
    }
    if unresolved_imports > 0 {
        sink.degraded(
            diagnostics::TYPEINFO_VPTR_OUTSIDE_MODULE,
            "import unresolved",
            "Itanium typeinfos",
            format!(
                "{unresolved_imports} `__cxxabiv1` vtable import(s) whose IAT slot reads zero in this memory: a typeinfo whose vptr points into the exporting module cannot be matched; pass the address points through RecoverOptions::known_cxxabi_vtables"
            ),
        );
    }
    if abi.is_empty() {
        return Found::empty(
            "Itanium: no `__cxxabiv1` typeinfo vtable resolvable by export, import, caller or static chain — no Itanium RTTI".into(),
        );
    }

    // ---- 2. typeinfos ---------------------------------------------------------
    struct Hit {
        va: u64,
        kind: CxxabiKind,
        vptr: u64,
    }
    let mut hits: Vec<Hit> = over_sections(module, Scope::Data, |section| {
        let mut out = Vec::new();
        for (offset, value) in words(&section.bytes, width, checkpoint) {
            if let Some(&kind) = abi.get(&value) {
                out.push(Hit {
                    va: module.base + u64::from(section.rva) + offset as u64,
                    kind,
                    vptr: value,
                });
                if out.len() >= MAX_RTTI_CANDIDATES {
                    break;
                }
            }
        }
        out
    });
    hits.sort_by_key(|h| h.va);
    let examined = hits.len();
    let mut tis: Vec<Ti> = Vec::new();
    for hit in hits {
        let Some(name_ptr) = module.read_ptr(hit.va + w) else {
            continue;
        };
        let raw = match module.read_name(name_ptr) {
            Ok(raw) if !raw.is_empty() => raw,
            Ok(_) => continue,
            Err(error) => {
                sink.note(
                    diagnostics::RTTI_CANDIDATE_REJECTED,
                    "typeinfo name",
                    format!("typeinfo candidate at {:#x}", hit.va),
                    format!(
                        "the word at {:#x} names a `__cxxabiv1` vtable but its __type_name ({name_ptr:#x}) is not a readable string: {error}",
                        hit.va
                    ),
                );
                continue;
            }
        };
        let (internal, encoding) = match raw.strip_prefix('*') {
            Some(rest) => (true, rest.to_string()),
            None => (false, raw),
        };
        let mut ti = Ti {
            va: hit.va,
            kind: hit.kind,
            vptr: hit.vptr,
            name_va: name_ptr,
            encoding,
            internal,
            flags: 0,
            bases: Vec::new(),
            pointee_va: None,
            class: None,
            len: (2 * width) as u32,
        };
        match hit.kind {
            CxxabiKind::SiClass => {
                let Some(base) = module.read_ptr(hit.va + 2 * w) else {
                    continue;
                };
                ti.bases.push(RawBase {
                    typeinfo_va: base,
                    offset: 0,
                    flags: PUBLIC_MASK,
                    entry_va: hit.va + 2 * w,
                });
                ti.len = (3 * width) as u32;
            }
            CxxabiKind::VmiClass => {
                let Some(flags) = module.read_u32(hit.va + 2 * w) else {
                    continue;
                };
                let Some(count) = module.read_u32(hit.va + 2 * w + 4) else {
                    continue;
                };
                ti.flags = flags;
                let read = (count as usize).min(MAX_RTTI_BASES_PER_CLASS);
                if count as usize > MAX_RTTI_BASES_PER_CLASS {
                    sink.degraded(
                        diagnostics::RTTI_CEILING,
                        "bases per class",
                        format!("typeinfo at {:#x}", hit.va),
                        format!(
                            "`{}` declares __base_count {count}, above MAX_RTTI_BASES_PER_CLASS ({MAX_RTTI_BASES_PER_CLASS}): the first {MAX_RTTI_BASES_PER_CLASS} were read",
                            ti.encoding
                        ),
                    );
                }
                let entries = hit.va + 2 * w + 8;
                let mut ok = true;
                for index in 0..read as u64 {
                    let entry = entries + index * 2 * w;
                    let (Some(base), Some(offset_flags)) =
                        (module.read_ptr(entry), module.read_i32(entry + w))
                    else {
                        ok = false;
                        break;
                    };
                    // `long` is 4 bytes; the shift is arithmetic on the i32.
                    ti.bases.push(RawBase {
                        typeinfo_va: base,
                        offset: i64::from(offset_flags >> 8),
                        flags: (offset_flags as u32) & 0xff,
                        entry_va: entry,
                    });
                }
                if !ok {
                    continue;
                }
                ti.len = (2 * width + 8 + read * 2 * width) as u32;
            }
            CxxabiKind::Pbase | CxxabiKind::Pointer | CxxabiKind::PointerToMember => {
                ti.flags = module.read_u32(hit.va + 2 * w).unwrap_or(0);
                ti.pointee_va = module.read_ptr(hit.va + 3 * w);
                ti.len = (4 * width) as u32;
            }
            _ => {}
        }
        tis.push(ti);
    }
    if tis.is_empty() {
        return Found::empty(format!(
            "Itanium: {} `__cxxabiv1` vtable(s) resolved ({}), {examined} typeinfo-shaped word(s), none validated",
            abi.len(),
            how.join(", ")
        ));
    }
    let ti_by_va: HashMap<u64, usize> = tis.iter().enumerate().map(|(i, t)| (t.va, i)).collect();

    // ---- 3. classes -----------------------------------------------------------
    let is_class_kind = |k: CxxabiKind| {
        matches!(
            k,
            CxxabiKind::Class | CxxabiKind::SiClass | CxxabiKind::VmiClass
        )
    };
    let mut class_of_ti: Vec<Option<usize>> = vec![None; tis.len()];
    let mut class_tis: Vec<usize> = Vec::new();
    for (index, ti) in tis.iter().enumerate() {
        if is_class_kind(ti.kind) {
            class_of_ti[index] = Some(class_tis.len());
            class_tis.push(index);
        }
    }
    for (index, class) in class_of_ti.iter().enumerate() {
        tis[index].class = *class;
    }
    // The whole-image class ceiling, before the per-class closures (review M7).
    if class_tis.len() > MAX_RTTI_CLASSES {
        sink.degraded(
            diagnostics::RTTI_CEILING,
            "classes",
            "Itanium classes",
            format!(
                "the image carries {} class typeinfos, above MAX_RTTI_CLASSES ({MAX_RTTI_CLASSES}): the first {MAX_RTTI_CLASSES} by address are modelled and the rest are counted only",
                class_tis.len()
            ),
        );
        class_tis.truncate(MAX_RTTI_CLASSES);
        for (index, class) in class_of_ti.iter_mut().enumerate() {
            if class.is_some_and(|c| c >= MAX_RTTI_CLASSES) {
                *class = None;
                tis[index].class = None;
            }
        }
    }
    let n = class_tis.len();
    let class_of_va = |va: u64| ti_by_va.get(&va).and_then(|&i| class_of_ti[i]);

    // Direct bases, status, flags.
    let mut bases_direct: Vec<Vec<BaseRef>> = vec![Vec::new(); n];
    let mut status: Vec<HierarchyStatus> = vec![HierarchyStatus::Complete; n];
    for (ci, &ti_index) in class_tis.iter().enumerate() {
        let ti = &tis[ti_index];
        for raw in &ti.bases {
            let Some(base) = class_of_va(raw.typeinfo_va) else {
                status[ci] = HierarchyStatus::Degraded;
                sink.degraded(
                    diagnostics::BASE_CLASS_ARRAY_INCONSISTENT,
                    "base typeinfo",
                    format!("class `{}`", ti.encoding),
                    format!(
                        "`{}` (typeinfo {:#x}) lists a base at {:#x} that is not a class typeinfo of this image; the entry is dropped",
                        ti.encoding, ti.va, raw.typeinfo_va
                    ),
                );
                continue;
            };
            let is_virtual = raw.flags & VIRTUAL_MASK != 0;
            bases_direct[ci].push(BaseRef {
                base: ClassId(base as u32),
                offset: if is_virtual {
                    BaseOffset::ThroughVtable {
                        vtable_offset: raw.offset,
                        resolved_in_complete_object: None,
                    }
                } else {
                    BaseOffset::Fixed(raw.offset)
                },
                is_virtual,
                is_public: Some(raw.flags & PUBLIC_MASK != 0),
                is_ambiguous: false,
                is_visible: true,
                priv_or_prot_in_complete_object: false,
                virtual_base_of_contained_object: false,
                raw_attributes: raw.flags,
                depth: 1,
                descriptor_va: Some(raw.entry_va),
            });
        }
    }
    // The inheritance-graph traversal of each class: every transitive base
    // with its non-virtual offset (`None` under a virtual hop), and the
    // virtual bases in first-seen order — the vbase-offset order.
    let closures: Vec<Closure> = (0..n)
        .map(|ci| closure_of(ci, &bases_direct, &mut HashSet::new(), 0))
        .collect();
    for (ci, closure) in closures.iter().enumerate() {
        if !closure.truncated {
            continue;
        }
        sink.degraded(
            diagnostics::RTTI_CEILING,
            "base closure",
            format!("class `{}`", tis[class_tis[ci]].encoding),
            format!(
                "the transitive bases of `{}` reach MAX_RTTI_BASES_PER_CLASS ({MAX_RTTI_BASES_PER_CLASS}) subobjects: the first {MAX_RTTI_BASES_PER_CLASS} are reported and the walk stops there",
                tis[class_tis[ci]].encoding
            ),
        );
    }

    // ---- 4. vtables by the typeinfo back-reference ------------------------------
    let class_ti_vas: HashMap<u64, usize> = class_tis.iter().map(|&i| (tis[i].va, i)).collect();
    let mut vts: Vec<Vt> = over_sections(module, Scope::Data, |section| {
        let mut out = Vec::new();
        for (offset, value) in words(&section.bytes, width, checkpoint) {
            let Some(&ti_index) = class_ti_vas.get(&value) else {
                continue;
            };
            let at = module.base + u64::from(section.rva) + offset as u64;
            if offset < width {
                continue;
            }
            let Some(offset_to_top) = module.read_iptr(at - w) else {
                continue;
            };
            if !(-PRELUDE_WORD_MAGNITUDE..=0).contains(&offset_to_top) {
                continue;
            }
            let ap = at + w;
            if !code_after_nulls(module, ap) {
                continue;
            }
            out.push(Vt {
                ap,
                typeinfo: ti_index,
                offset_to_top,
                slots: 0,
                prelude: Vec::new(),
                group_start: at - w,
                group_index: 0,
                construction: None,
            });
            if out.len() >= MAX_RTTI_CANDIDATES {
                break;
            }
        }
        out
    });
    vts.sort_by_key(|v| v.ap);
    vts.dedup_by_key(|v| v.ap);
    // Provisional slot counts, with this ABI's own headers as the stop set.
    let own_headers: HashSet<u64> = vts.iter().map(|v| v.ap - 2 * w).collect();
    let accept = |at: u64, value: u64| vacant_slot(module, &own_headers, at, value);
    for vt in &mut vts {
        let (slots, _) = module.walk_slots(
            vt.ap,
            Stops {
                headers: &own_headers,
                referenced: &HashSet::new(),
            },
            &accept,
            None,
            memory,
            budget,
        );
        vt.slots = slots.len();
    }
    // Groups: per class, sorted address points; contiguity decides.
    let mut groups: Vec<Vec<usize>> = Vec::new(); // vt indices per group
    {
        let mut by_class: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for (index, vt) in vts.iter().enumerate() {
            by_class.entry(vt.typeinfo).or_default().push(index);
        }
        for (ti_index, members) in by_class {
            // Every index here comes from a vector this function built, so
            // these cannot fire today — but they are fed by file bytes, and
            // the crate's rule on that path is the fallible lane (review L2).
            let Some(class) = class_of_ti.get(ti_index).copied().flatten() else {
                continue;
            };
            let nvb = closures[class].virtual_bases.len();
            let mut current: Vec<usize> = Vec::new();
            let mut prev_end: Option<u64> = None;
            for &index in &members {
                let vt = &vts[index];
                let header_start = vt.ap - 2 * w;
                let joins = prev_end.is_some_and(|end| {
                    end <= header_start
                        && (header_start - end) / w <= MAX_ITANIUM_PRELUDE_WORDS as u64
                        && prelude_words(module, end, header_start).is_some()
                });
                if let (true, Some(end)) = (joins, prev_end) {
                    let prelude = prelude_words(module, end, header_start).unwrap_or_default();
                    let group_start = vts[current[0]].group_start;
                    let vt = &mut vts[index];
                    vt.prelude = prelude;
                    vt.group_start = group_start;
                    vt.group_index = current.len();
                    current.push(index);
                } else {
                    if !current.is_empty() {
                        groups.push(std::mem::take(&mut current));
                    }
                    // A group's first vtable: one vbase offset per virtual
                    // base in the closure, read backward.
                    let prelude_start = header_start.saturating_sub(nvb as u64 * w);
                    let prelude =
                        prelude_words(module, prelude_start, header_start).unwrap_or_default();
                    let vt = &mut vts[index];
                    vt.prelude = prelude;
                    vt.group_start = prelude_start;
                    vt.group_index = 0;
                    current.push(index);
                }
                let vt = &vts[index];
                prev_end = Some(vt.ap + vt.slots as u64 * w);
            }
            if !current.is_empty() {
                groups.push(current);
            }
        }
    }
    let ap_to_vt: HashMap<u64, usize> = vts.iter().enumerate().map(|(i, v)| (v.ap, i)).collect();

    // ---- 5. VTTs, construction vtables --------------------------------------------
    let ap_set: HashSet<u64> = ap_to_vt.keys().copied().collect();
    let runs: Vec<(u64, Vec<u64>)> = over_sections(module, Scope::Data, |section| {
        let mut out = Vec::new();
        let mut run: Vec<u64> = Vec::new();
        let mut run_start = 0u64;
        for (offset, value) in words(&section.bytes, width, checkpoint) {
            let at = module.base + u64::from(section.rva) + offset as u64;
            if ap_set.contains(&value) {
                if run.is_empty() {
                    run_start = at;
                }
                run.push(value);
                if run.len() >= MAX_VTT_ENTRIES {
                    out.push((run_start, std::mem::take(&mut run)));
                }
            } else if !run.is_empty() {
                out.push((run_start, std::mem::take(&mut run)));
            }
        }
        if !run.is_empty() {
            out.push((run_start, run));
        }
        out
    });
    let mut vtts: Vec<(u64, usize, Vec<u64>)> = Vec::new(); // (va, owner class, entries)
    for (va, entries) in runs {
        if entries.len() < 2 {
            continue;
        }
        let Some(first) = entries
            .first()
            .and_then(|ap| ap_to_vt.get(ap))
            .map(|&i| &vts[i])
        else {
            continue;
        };
        if first.offset_to_top != 0 {
            continue;
        }
        let Some(owner) = class_of_ti.get(first.typeinfo).copied().flatten() else {
            continue;
        };
        if closures[owner].virtual_bases.is_empty() {
            continue;
        }
        let distinct: HashSet<u64> = entries.iter().copied().collect();
        if distinct.len() != entries.len() {
            continue;
        }
        let in_closure = |ti_index: usize| {
            let Some(class) = class_of_ti.get(ti_index).copied().flatten() else {
                return false;
            };
            class == owner || closures[owner].all.iter().any(|(c, _, _)| *c == class)
        };
        if !entries
            .iter()
            .all(|ap| in_closure(vts[ap_to_vt[ap]].typeinfo))
        {
            continue;
        }
        for ap in &entries {
            let vt = &mut vts[ap_to_vt[ap]];
            if vt.typeinfo != class_tis[owner] {
                vt.construction = Some((owner, va));
            }
        }
        vtts.push((va, owner, entries));
    }
    // Propagate construction to the whole group: a group is one object.
    let mut group_construction: Vec<Option<(usize, u64)>> = vec![None; groups.len()];
    for (gi, members) in groups.iter().enumerate() {
        group_construction[gi] = members.iter().find_map(|&m| vts[m].construction);
        if let Some(c) = group_construction[gi] {
            for &m in members {
                vts[m].construction = Some(c);
            }
        }
    }
    // Ambiguity: two non-construction groups for one class claiming one
    // subobject offset; a group is one object, so the whole of each group
    // is ambiguous.
    let mut ambiguous: HashSet<usize> = HashSet::new();
    {
        let mut seen: HashMap<(usize, i64), usize> = HashMap::new();
        for (index, vt) in vts.iter().enumerate() {
            if vt.construction.is_some() {
                continue;
            }
            let key = (vt.typeinfo, vt.offset_to_top);
            if let Some(&other) = seen.get(&key) {
                ambiguous.insert(index);
                ambiguous.insert(other);
                sink.note(
                    diagnostics::VTABLE_KIND_AMBIGUOUS,
                    "duplicate",
                    format!("vtable at {:#x}", vt.ap),
                    format!(
                        "two vtables ({:#x} and {:#x}) name `{}` at offset {}, and no VTT lists either as a construction vtable: both are VTableKind::Ambiguous",
                        vts[other].ap,
                        vt.ap,
                        tis[vt.typeinfo].encoding,
                        -vt.offset_to_top
                    ),
                );
            } else {
                seen.insert(key, index);
            }
        }
    }
    for members in &groups {
        if members.iter().any(|m| ambiguous.contains(m)) {
            ambiguous.extend(members.iter().copied());
        }
    }

    // ---- 6. resolve virtual-base offsets from the primary vtables ------------------
    // Each class's primary vtable (offset_to_top 0, not a construction
    // vtable): the vbase offset for the k-th virtual base of the traversal
    // is the word at `ap - (3 + k) * w`.
    let mut primary_of: Vec<Option<usize>> = vec![None; n];
    for (index, vt) in vts.iter().enumerate() {
        if vt.offset_to_top == 0
            && vt.construction.is_none()
            && !ambiguous.contains(&index)
            && let Some(class) = class_of_ti.get(vt.typeinfo).copied().flatten()
        {
            primary_of[class].get_or_insert(index);
        }
    }
    let mut vbase_offset_of: Vec<HashMap<usize, i64>> = vec![HashMap::new(); n];
    for ci in 0..n {
        let Some(primary) = primary_of[ci] else {
            continue;
        };
        let ap = vts[primary].ap;
        let mut consistent = true;
        for (k, &vb) in closures[ci].virtual_bases.iter().enumerate() {
            let position = -((3 + k as i64) * w as i64);
            // A direct virtual base states its position: cross-check.
            if let Some(direct) = bases_direct[ci]
                .iter()
                .find(|b| b.base.0 as usize == vb && b.is_virtual)
                && let BaseOffset::ThroughVtable { vtable_offset, .. } = direct.offset
                && vtable_offset != position
            {
                consistent = false;
                sink.note(
                    diagnostics::VIRTUAL_BASE_OFFSET_UNRESOLVED,
                    "vbase order",
                    format!("class `{}`", tis[class_tis[ci]].encoding),
                    format!(
                        "`{}` places its virtual base `{}` at vtable offset {vtable_offset} where the inheritance-graph order predicts {position}: the vbase-offset words are not resolved by position",
                        tis[class_tis[ci]].encoding, tis[class_tis[vb]].encoding
                    ),
                );
            }
        }
        for (k, &vb) in closures[ci].virtual_bases.iter().enumerate() {
            let position = -((3 + k as i64) * w as i64);
            let direct_position = bases_direct[ci]
                .iter()
                .find(|b| b.base.0 as usize == vb && b.is_virtual)
                .and_then(|b| match b.offset {
                    BaseOffset::ThroughVtable { vtable_offset, .. } => Some(vtable_offset),
                    _ => None,
                });
            let position = direct_position.unwrap_or(position);
            if !consistent && direct_position.is_none() {
                continue;
            }
            if let Some(word) = module.read_iptr(ap.wrapping_add(position as u64)) {
                vbase_offset_of[ci].insert(vb, word);
            }
        }
    }
    for ci in 0..n {
        for base in &mut bases_direct[ci] {
            if let BaseOffset::ThroughVtable {
                resolved_in_complete_object,
                ..
            } = &mut base.offset
            {
                *resolved_in_complete_object =
                    vbase_offset_of[ci].get(&(base.base.0 as usize)).copied();
                if resolved_in_complete_object.is_none() {
                    sink.note(
                        diagnostics::VIRTUAL_BASE_OFFSET_UNRESOLVED,
                        "no primary vtable",
                        format!("class `{}`", tis[class_tis[ci]].encoding),
                        format!(
                            "`{}` has a virtual base `{}` but no primary vtable was found to read its vbase offset from",
                            tis[class_tis[ci]].encoding,
                            tis[class_tis[base.base.0 as usize]].encoding
                        ),
                    );
                }
            }
        }
    }
    // The transitive list with complete-object offsets.
    let mut bases_all: Vec<Vec<BaseRef>> = vec![Vec::new(); n];
    for ci in 0..n {
        let mut out = Vec::new();
        for (base, offset, depth) in &closures[ci].all {
            let direct = bases_direct[ci].iter().find(|b| b.base.0 as usize == *base);
            let entry = match (offset, direct) {
                (_, Some(direct)) if *depth == 1 => direct.clone(),
                (Some(fixed), _) => BaseRef {
                    base: ClassId(*base as u32),
                    offset: BaseOffset::Fixed(*fixed),
                    is_virtual: false,
                    is_public: None,
                    is_ambiguous: false,
                    is_visible: true,
                    priv_or_prot_in_complete_object: false,
                    virtual_base_of_contained_object: false,
                    raw_attributes: 0,
                    depth: *depth,
                    descriptor_va: None,
                },
                (None, _) => {
                    let resolved = vbase_offset_of[ci].get(base).copied().or_else(|| {
                        // A non-virtual base inside a virtual base: the
                        // containing virtual base's offset plus its own.
                        closures[ci]
                            .inside_virtual
                            .get(base)
                            .and_then(|(vb, inner)| vbase_offset_of[ci].get(vb).map(|o| o + inner))
                    });
                    let k = closures[ci].virtual_bases.iter().position(|v| v == base);
                    BaseRef {
                        base: ClassId(*base as u32),
                        offset: BaseOffset::ThroughVtable {
                            vtable_offset: k
                                .map(|k| -((3 + k as i64) * w as i64))
                                .or_else(|| {
                                    closures[ci].inside_virtual.get(base).and_then(|(vb, _)| {
                                        closures[ci]
                                            .virtual_bases
                                            .iter()
                                            .position(|v| v == vb)
                                            .map(|k| -((3 + k as i64) * w as i64))
                                    })
                                })
                                .unwrap_or(0),
                            resolved_in_complete_object: resolved,
                        },
                        is_virtual: k.is_some(),
                        is_public: None,
                        is_ambiguous: false,
                        is_visible: true,
                        priv_or_prot_in_complete_object: false,
                        virtual_base_of_contained_object: false,
                        raw_attributes: 0,
                        depth: *depth,
                        descriptor_va: None,
                    }
                }
            };
            out.push(entry);
        }
        bases_all[ci] = out;
    }

    // ---- 7. assemble ---------------------------------------------------------------
    let mut descriptors: Vec<TypeDescriptor> = Vec::new();
    for (index, ti) in tis.iter().enumerate() {
        let raw_name = format!("_ZTS{}{}", if ti.internal { "*" } else { "" }, ti.encoding);
        let name = match names::class_name(&names::type_name(&ti.encoding)) {
            Some(name) if name.len() > MAX_DEMANGLED_LEN => {
                // The length is rdex's to bound (review M8).
                sink.note(
                    diagnostics::RTTI_CANDIDATE_REJECTED,
                    "demangle length",
                    format!("typeinfo at {:#x}", ti.va),
                    format!(
                        "the demangled form of the typeinfo at {:#x} is {} bytes, above MAX_DEMANGLED_LEN ({MAX_DEMANGLED_LEN}): it is dropped and the raw name stands",
                        ti.va,
                        name.len()
                    ),
                );
                None
            }
            Some(name) => Some(name),
            None => {
                sink.note(
                    diagnostics::RTTI_CANDIDATE_REJECTED,
                    "demangle",
                    format!("typeinfo `{}`", ti.encoding),
                    format!(
                        "cpp_demangle refused `_ZTS{}` at {:#x}; the raw name stands",
                        ti.encoding, ti.va
                    ),
                );
                None
            }
        };
        let kind = match ti.kind {
            CxxabiKind::Class | CxxabiKind::SiClass | CxxabiKind::VmiClass => TypeKind::Class,
            CxxabiKind::Fundamental => TypeKind::Builtin,
            CxxabiKind::Enum => TypeKind::Enum,
            CxxabiKind::Array => TypeKind::Array,
            CxxabiKind::Function => TypeKind::Function,
            CxxabiKind::Pointer => TypeKind::Pointer {
                pointee: ti
                    .pointee_va
                    .and_then(|va| ti_by_va.get(&va))
                    .map(|&i| TypeDescriptorId(i as u32)),
                flags: ti.flags,
            },
            CxxabiKind::PointerToMember => TypeKind::PointerToMember,
            _ => TypeKind::Other,
        };
        descriptors.push(TypeDescriptor {
            id: TypeDescriptorId(index as u32),
            abi: Abi::Itanium,
            va: ti.va,
            raw_name,
            name,
            kind,
            symbol: names::typeinfo(&ti.encoding),
            class: ti.class.map(|c| ClassId(c as u32)),
            is_internal_linkage: ti.internal,
            type_name_va: Some(ti.name_va),
            vftable: ti.vptr,
            spare: 0,
        });
    }

    // VTables, in address order.
    let mut vtables: Vec<VTable> = Vec::new();
    let mut class_vtables: Vec<Vec<VTableId>> = vec![Vec::new(); n];
    let mut headers = HashSet::new();
    let vt_to_id: HashMap<usize, VTableId> = vts
        .iter()
        .enumerate()
        .map(|(i, _)| (i, VTableId(i as u32)))
        .collect();
    let mut group_symbol: Vec<(String, u64, u32)> = Vec::new(); // per group: symbol, start, len
    for members in &groups {
        let (Some(first), Some(last)) = (
            members.first().map(|&i| &vts[i]),
            members.last().map(|&i| &vts[i]),
        ) else {
            group_symbol.push((String::new(), 0, 0));
            continue;
        };
        let Some(class) = class_of_ti.get(first.typeinfo).copied().flatten() else {
            group_symbol.push((String::new(), 0, 0));
            continue;
        };
        let start = first.group_start;
        let len = (last.ap + last.slots as u64 * w - start) as u32;
        let symbol = match first.construction {
            Some((owner, _)) => {
                let offset = subobject_offset_in(&closures[owner], class, &vbase_offset_of[owner])
                    .unwrap_or(0);
                names::construction_vtable(
                    &tis[class_tis[owner]].encoding,
                    offset,
                    &tis[class_tis[class]].encoding,
                )
            }
            None => names::vtable(&tis[class_tis[class]].encoding),
        };
        group_symbol.push((symbol, start, len));
    }
    let group_of_vt: HashMap<usize, usize> = groups
        .iter()
        .enumerate()
        .flat_map(|(gi, members)| members.iter().map(move |&m| (m, gi)))
        .collect();
    for (index, vt) in vts.iter().enumerate() {
        let (Some(class), Some(&gi)) = (
            class_of_ti.get(vt.typeinfo).copied().flatten(),
            group_of_vt.get(&index),
        ) else {
            continue;
        };
        let (computed, group_start, _) = &group_symbol[gi];
        let pdb = symbols.and_then(|s| s.symbol_at(*group_start));
        let (symbol, source) = match pdb {
            Some(pdb) => (pdb, SymbolSource::Pdb),
            None => (computed.clone(), SymbolSource::Computed),
        };
        let demangled = match vt.construction {
            Some((owner, _)) => Some(names::construction_vtable_display(
                descriptors[vt.typeinfo]
                    .name
                    .as_deref()
                    .unwrap_or(&tis[vt.typeinfo].encoding),
                descriptors[class_tis[owner]]
                    .name
                    .as_deref()
                    .unwrap_or(&tis[class_tis[owner]].encoding),
            )),
            None => crate::demangle::itanium(&symbol).ok(),
        };
        let nvb_sub = if vt.group_index == 0 {
            vt.prelude.len()
        } else {
            subobject_class_at(&closures[class], -vt.offset_to_top, &vbase_offset_of[class])
                .map(|sub| closures[sub].virtual_bases.len())
                .unwrap_or(0)
                .min(vt.prelude.len())
        };
        let (vcall, vbase) = vt.prelude.split_at(vt.prelude.len() - nvb_sub);
        let for_base = if vt.offset_to_top == 0 {
            None
        } else {
            subobject_class_at(&closures[class], -vt.offset_to_top, &vbase_offset_of[class])
                .map(|c| ClassId(c as u32))
        };
        let kind = match vt.construction {
            Some((owner, vtt_va)) => VTableKind::Construction {
                subobject: ClassId(class as u32),
                in_class: ClassId(owner as u32),
                vtt_va,
            },
            None if ambiguous.contains(&index) => VTableKind::Ambiguous,
            None => VTableKind::Complete,
        };
        headers.insert(vt.ap - 2 * w);
        let id = vt_to_id[&index];
        if vt.construction.is_none() {
            class_vtables[class].push(id);
        }
        vtables.push(VTable {
            id,
            va: vt.ap,
            abi: Abi::Itanium,
            class: Some(ClassId(class as u32)),
            for_base,
            subobject_offset: -vt.offset_to_top,
            constructor_displacement: None,
            kind,
            slots: Vec::new(),
            ended_by: VTableEnd::SectionEnd,
            header: VTableHeader::Itanium(ItaniumHeader {
                vcall_offsets: vcall.to_vec(),
                vbase_offsets: vbase.to_vec(),
                offset_to_top: vt.offset_to_top,
                typeinfo_va: tis[vt.typeinfo].va,
                group_start: *group_start,
            }),
            symbol: Some(symbol),
            symbol_source: source,
            symbol_va: *group_start,
            demangled,
            section: module
                .section_of(vt.ap)
                .map(|s| s.name.clone())
                .unwrap_or_default(),
        });
    }

    // Classes.
    let mut classes: Vec<Class> = Vec::new();
    for (ci, &ti_index) in class_tis.iter().enumerate() {
        let ti = &tis[ti_index];
        let id = ClassId(ci as u32);
        let mut objects = vec![
            RttiObject {
                va: ti.va,
                len: ti.len,
                kind: RttiKind::TypeDescriptor,
                symbol: names::typeinfo(&ti.encoding),
                class: Some(id),
            },
            RttiObject {
                va: ti.name_va,
                len: (ti.encoding.len() + usize::from(ti.internal) + 1) as u32,
                kind: RttiKind::TypeName,
                symbol: names::type_name(&ti.encoding),
                class: Some(id),
            },
        ];
        for (gi, members) in groups.iter().enumerate() {
            let first = &vts[members[0]];
            let (symbol, start, len) = &group_symbol[gi];
            match first.construction {
                None if class_of_ti[first.typeinfo] == Some(ci) => objects.push(RttiObject {
                    va: *start,
                    len: *len,
                    kind: RttiKind::VTableGroup,
                    symbol: symbol.clone(),
                    class: Some(id),
                }),
                Some((owner, _)) if owner == ci => objects.push(RttiObject {
                    va: *start,
                    len: *len,
                    kind: RttiKind::ConstructionVTable,
                    symbol: symbol.clone(),
                    class: Some(id),
                }),
                _ => {}
            }
        }
        for (va, owner, entries) in &vtts {
            if *owner == ci {
                objects.push(RttiObject {
                    va: *va,
                    len: (entries.len() * width) as u32,
                    kind: RttiKind::Vtt,
                    symbol: names::vtt(&ti.encoding),
                    class: Some(id),
                });
            }
        }
        let direct = &bases_direct[ci];
        classes.push(Class {
            id,
            abi: Abi::Itanium,
            name: descriptors[ti_index]
                .name
                .clone()
                .unwrap_or_else(|| ti.encoding.clone()),
            raw_name: descriptors[ti_index].raw_name.clone(),
            type_descriptor: TypeDescriptorId(ti_index as u32),
            type_descriptor_va: ti.va,
            bases: direct.clone(),
            is_multiple_inheritance: direct.len() > 1,
            // Over the direct bases, as the typeinfo states them (the closure's
            // virtual bases are `ClassHierarchy::all_bases`); MSVC's
            // `CHD_VIRTINH` is transitive — the field doc says so.
            is_virtual_inheritance: direct.iter().any(|b| b.is_virtual),
            is_ambiguous_hierarchy: false,
            is_diamond: ti.flags & DIAMOND_SHAPED_MASK != 0,
            has_repeated_base: ti.flags & NON_DIAMOND_REPEAT_MASK != 0,
            raw_hierarchy_flags: (ti.kind == CxxabiKind::VmiClass).then_some(ti.flags),
            hierarchy_status: status[ci],
            vtables: class_vtables[ci].clone(),
            rtti_objects: objects,
        });
    }
    let vtt_list: Vec<Vtt> = vtts
        .iter()
        .map(|(va, owner, entries)| Vtt {
            va: *va,
            class: ClassId(*owner as u32),
            entries: entries.iter().map(|ap| vt_to_id[&ap_to_vt[ap]]).collect(),
            symbol: names::vtt(&tis[class_tis[*owner]].encoding),
        })
        .collect();

    // Typeinfo-shaped words with an unknown vptr: a user class's own
    // address point, or a libstdc++ import that is not a typeinfo vtable,
    // followed by a pointer to a readable name.
    let vtt_vas: Vec<u64> = vtts.iter().map(|(va, _, _)| *va).collect();
    let unknown_vptrs = count_unknown_vptrs(module, &ap_set, &abi, &vtt_vas, checkpoint);
    let summary = format!(
        "Itanium: {} `__cxxabiv1` vtable address point(s) resolved ({}); {examined} typeinfo-shaped word(s), {} typeinfo(s) ({} class-like), {} vtable(s) in {} group(s), {} VTT(s), {} construction vtable(s); {unknown_vptrs} typeinfo-shaped word(s) with an unknown vptr not reported",
        abi.len(),
        how.join(", "),
        tis.len(),
        n,
        vts.len(),
        groups.len(),
        vtt_list.len(),
        vts.iter().filter(|v| v.construction.is_some()).count()
    );
    Found {
        type_descriptors: descriptors,
        classes,
        all_bases: bases_all,
        vtables,
        vtts: vtt_list,
        headers,
        summary,
    }
}

/// Phase 2: the slot walk for every Itanium vtable.
pub(crate) fn walk(
    module: &Module<'_>,
    found: &mut Found,
    stops: Stops<'_>,
    symbols: Option<&dyn SymbolLookup>,
    memory: Option<&dyn MemoryTrait>,
    budget: &SlotBudget,
    checkpoint: &Checkpoint<'_>,
) {
    let accept = |at: u64, value: u64| vacant_slot(module, stops.headers, at, value);
    // One vtable's slot walk per iteration (task R8).
    let mut stride = checkpoint.stride(cancel::PER_READ);
    for vtable in &mut found.vtables {
        if stride.tick() {
            return;
        }
        let (slots, ended_by) =
            module.walk_slots(vtable.va, stops, &accept, symbols, memory, budget);
        vtable.slots = slots;
        vtable.ended_by = ended_by;
    }
}

// ===========================================================================
// Pieces
// ===========================================================================

/// The `__cxxabiv1` address points a statically linked runtime carries:
/// string → typeinfo → vtable → address point, for every name in
/// [`names::CXXABI_VTABLES`] not already resolved.
fn static_chain(
    module: &Module<'_>,
    known: &HashMap<u64, CxxabiKind>,
    checkpoint: &Checkpoint<'_>,
) -> Vec<(u64, CxxabiKind, String)> {
    let width = module.width();
    let w = width as u64;
    let mut out = Vec::new();
    for (name, kind) in names::CXXABI_VTABLES {
        if known.values().any(|k| k == kind) {
            continue;
        }
        let Some(encoding) = names::cxxabi_type_encoding(name) else {
            continue;
        };
        let mut needle = encoding.as_bytes().to_vec();
        needle.push(0);
        let strings: Vec<u64> = over_sections(module, Scope::Data, |section| {
            let finder = memchr::memmem::Finder::new(&needle);
            find_all(&finder, &section.bytes, checkpoint)
                .filter(|&at| {
                    at == 0
                        || section.bytes[at - 1] == 0
                        || !section.bytes[at - 1].is_ascii_graphic()
                })
                .map(|at| module.base + u64::from(section.rva) + at as u64)
                .collect()
        });
        if strings.is_empty() {
            continue;
        }
        let string_set: HashSet<u64> = strings.into_iter().collect();
        // Typeinfos whose __type_name is one of the strings: the word at
        // +w of the object.
        let typeinfos: Vec<u64> = over_sections(module, Scope::Data, |section| {
            words(&section.bytes, width, checkpoint)
                .filter(|(offset, value)| *offset >= width && string_set.contains(value))
                .map(|(offset, _)| module.base + u64::from(section.rva) + offset as u64 - w)
                .collect()
        });
        if typeinfos.is_empty() {
            continue;
        }
        let ti_set: HashSet<u64> = typeinfos.into_iter().collect();
        // Vtables whose header names such a typeinfo with offset_to_top 0.
        let aps: Vec<u64> = over_sections(module, Scope::Data, |section| {
            words(&section.bytes, width, checkpoint)
                .filter(|(offset, value)| *offset >= width && ti_set.contains(value))
                .map(|(offset, _)| module.base + u64::from(section.rva) + offset as u64)
                .filter(|&at| module.read_iptr(at - w) == Some(0))
                .map(|at| at + w)
                .filter(|&ap| module.read_ptr(ap).is_some_and(|p| module.is_code_va(p)))
                .collect()
        });
        for ap in aps {
            out.push((ap, *kind, name.to_string()));
        }
    }
    out
}

/// The small signed words in `[from, to)`, or `None` when any is not one.
fn prelude_words(module: &Module<'_>, from: u64, to: u64) -> Option<Vec<i64>> {
    let w = module.width() as u64;
    let mut out = Vec::new();
    let mut at = from;
    while at < to {
        let word = module.read_iptr(at)?;
        if word.abs() > PRELUDE_WORD_MAGNITUDE {
            return None;
        }
        out.push(word);
        at += w;
    }
    Some(out)
}

/// The inheritance-graph traversal of one class.
///
/// `all` is a list of **subobjects**, not a set of classes: a base reached
/// by two paths is two entries, because it is two subobjects at two
/// offsets when the repetition is non-virtual, and because that is the
/// shape MSVC's own base-class array has and the shape `all_bases` is
/// documented to carry. The answer is therefore exponential in the graph
/// by nature (24 stacked diamonds is 2^24 subobjects), which no
/// memoisation flattens — so it is bounded by its length, at
/// [`MAX_RTTI_BASES_PER_CLASS`], the same ceiling the MSVC array is read
/// under (re-review R2).
#[derive(Default, Clone)]
struct Closure {
    /// `(class, non-virtual offset or None under a virtual hop, depth)` in
    /// pre-order.
    all: Vec<(usize, Option<i64>, u32)>,
    /// The virtual bases in first-seen order — the vbase-offset order.
    virtual_bases: Vec<usize>,
    /// For a base reached through a virtual base: (the virtual base, the
    /// offset inside it).
    inside_virtual: HashMap<usize, (usize, i64)>,
    /// Whether the walk stopped at [`MAX_RTTI_BASES_PER_CLASS`] with more
    /// subobjects to visit.
    truncated: bool,
}

fn closure_of(
    ci: usize,
    bases: &[Vec<BaseRef>],
    on_path: &mut HashSet<usize>,
    depth: u32,
) -> Closure {
    let mut closure = Closure::default();
    if depth as usize > MAX_RTTI_TREE_DEPTH || !on_path.insert(ci) {
        return closure;
    }
    walk_closure(ci, bases, on_path, 1, Some(0), None, &mut closure);
    on_path.remove(&ci);
    closure
}

fn walk_closure(
    ci: usize,
    bases: &[Vec<BaseRef>],
    on_path: &mut HashSet<usize>,
    depth: u32,
    offset: Option<i64>,
    within_virtual: Option<(usize, i64)>,
    closure: &mut Closure,
) {
    if depth as usize > MAX_RTTI_TREE_DEPTH {
        return;
    }
    for base in &bases[ci] {
        // The length is the work bound: every step below pushes exactly one
        // subobject, so stopping the list stops the walk (re-review R2).
        if closure.all.len() >= MAX_RTTI_BASES_PER_CLASS {
            closure.truncated = true;
            return;
        }
        let b = base.base.0 as usize;
        if on_path.contains(&b) {
            continue;
        }
        let (child_offset, child_within) = if base.is_virtual {
            if !closure.virtual_bases.contains(&b) {
                closure.virtual_bases.push(b);
            }
            (None, Some((b, 0)))
        } else {
            let o = match base.offset {
                BaseOffset::Fixed(o) => o,
                _ => 0,
            };
            (
                offset.map(|parent| parent + o),
                within_virtual.map(|(vb, inner)| (vb, inner + o)),
            )
        };
        closure.all.push((b, child_offset, depth));
        if let Some(within) = child_within
            && child_offset.is_none()
            && !base.is_virtual
        {
            closure.inside_virtual.entry(b).or_insert(within);
        }
        on_path.insert(b);
        walk_closure(
            b,
            bases,
            on_path,
            depth + 1,
            child_offset,
            child_within,
            closure,
        );
        on_path.remove(&b);
    }
}

/// The offset of `sub`'s subobject in a complete object of the class whose
/// closure this is: a non-virtual chain's sum, or a resolved vbase offset.
fn subobject_offset_in(
    closure: &Closure,
    sub: usize,
    vbase_offsets: &HashMap<usize, i64>,
) -> Option<i64> {
    if let Some(&resolved) = vbase_offsets.get(&sub) {
        return Some(resolved);
    }
    closure
        .all
        .iter()
        .find(|(c, o, _)| *c == sub && o.is_some())
        .and_then(|(_, o, _)| *o)
        .or_else(|| {
            closure
                .inside_virtual
                .get(&sub)
                .and_then(|(vb, inner)| vbase_offsets.get(vb).map(|o| o + inner))
        })
}

/// The shallowest class of the closure whose subobject lies at `offset`.
fn subobject_class_at(
    closure: &Closure,
    offset: i64,
    vbase_offsets: &HashMap<usize, i64>,
) -> Option<usize> {
    closure
        .all
        .iter()
        .filter(|(c, _, _)| subobject_offset_in(closure, *c, vbase_offsets) == Some(offset))
        .min_by_key(|(_, _, depth)| *depth)
        .map(|(c, _, _)| *c)
}

/// Words that look like a typeinfo's vptr but name no `__cxxabiv1` vtable:
/// a user class's address point, or a runtime import that is not one of
/// the eleven, followed by a pointer to a readable name.
fn count_unknown_vptrs(
    module: &Module<'_>,
    class_aps: &HashSet<u64>,
    abi: &HashMap<u64, CxxabiKind>,
    vtts: &[u64],
    checkpoint: &Checkpoint<'_>,
) -> usize {
    let width = module.width();
    let w = width as u64;
    let mut suspects: HashSet<u64> = class_aps
        .iter()
        .copied()
        .filter(|ap| !abi.contains_key(ap))
        .collect();
    for vtt in vtts {
        suspects.insert(vtt + 2 * w);
    }
    for import in &module.imports {
        let library = import.library.to_ascii_lowercase();
        if (library.contains("libstdc++")
            || library.contains("libc++")
            || library.contains("libsupc++"))
            && !abi.contains_key(&(import.slot_va + 2 * w))
        {
            suspects.insert(import.slot_va + 2 * w);
        }
    }
    let count: Vec<usize> = over_sections(module, Scope::Data, |section| {
        let mut n = 0;
        for (offset, value) in words(&section.bytes, width, checkpoint) {
            if !suspects.contains(&value) {
                continue;
            }
            let at = module.base + u64::from(section.rva) + offset as u64;
            let Some(name_ptr) = module.read_ptr(at + w) else {
                continue;
            };
            if module
                .read_name(name_ptr)
                .is_ok_and(|s| !s.is_empty() && s.len() < 256)
            {
                n += 1;
            }
        }
        vec![n]
    });
    count.into_iter().sum()
}

/// How many null slots the walk will look past for a code slot: a
/// pure-virtual destructor pair, a deleted virtual — `libstdc++-6.dll`'s
/// abstract classes (`std::error_category`, `__cxxabiv1::__forced_unwind`)
/// begin `[0, 0, code…]`.
const LEADING_NULL_SLOTS: usize = 8;

/// Whether the words from `ap` are nulls (at most [`LEADING_NULL_SLOTS`])
/// followed by a code address — the address-point test.
fn code_after_nulls(module: &Module<'_>, ap: u64) -> bool {
    let w = module.width() as u64;
    for index in 0..=LEADING_NULL_SLOTS as u64 {
        let Some(word) = module.read_ptr(ap + index * w) else {
            return false;
        };
        if word == 0 {
            continue;
        }
        return module.is_code_va(word);
    }
    false
}

/// A null word inside an Itanium vtable is a vacant slot — a pure virtual
/// destructor entry, a deleted virtual — **only** when the next non-null
/// word ahead is code at a position that is not another header; otherwise
/// the null is the padding or the prelude after the last slot and ends the
/// run.
fn vacant_slot(
    module: &Module<'_>,
    headers: &HashSet<u64>,
    at: u64,
    value: u64,
) -> Option<SlotKind> {
    if value != 0 {
        return None;
    }
    let w = module.width() as u64;
    for index in 1..=LEADING_NULL_SLOTS as u64 {
        let next = at + index * w;
        if headers.contains(&next) {
            return None;
        }
        let word = module.read_ptr(next)?;
        if word == 0 {
            continue;
        }
        return module.is_code_va(word).then_some(SlotKind::Vacant);
    }
    None
}
