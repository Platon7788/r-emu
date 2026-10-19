//! MSVC RTTI, both bitnesses (wave 6 task 6, Step 2).
//!
//! # The structures, as the bytes say them
//!
//! ```text
//! TypeDescriptor (??_R0, in .data)      { pVFTable ptr; spare ptr; name[] }
//! RTTICompleteObjectLocator (??_R4)     x64: { signature=1, offset, cdOffset, pTypeDescriptor RVA,
//!                                              pClassDescriptor RVA, pSelf RVA }         (24 bytes)
//!                                       x86: { signature=0, offset, cdOffset, pTypeDescriptor VA,
//!                                              pClassDescriptor VA }                      (20 bytes)
//! RTTIClassHierarchyDescriptor (??_R3)  { signature=0, attributes, numBaseClasses, pBaseClassArray }
//! RTTIBaseClassArray (??_R2)            numBaseClasses × (RVA | VA) of BCDs — no terminator
//! RTTIBaseClassDescriptor (??_R1)       { pTypeDescriptor, numContainedBases, PMD { mdisp, pdisp, vdisp },
//!                                         attributes, [pClassDescriptor if BCD_HASPCHD] }
//! ```
//!
//! # How they are found
//!
//! 1. **Descriptors** by the `.?A` byte pattern (`memchr`) in every scanned
//!    section — `.data` first of all, since `type_info` objects are
//!    writable — validated by `pVFTable == type_info's vftable`, which is
//!    the vftable whose own COL names the `.?AVtype_info@@` descriptor
//!    (every image with RTTI carries one). That check applies on **both**
//!    widths: a `TypeDescriptor` is a `type_info` object, the CRT's
//!    `__RTtypeid` compares the vftable, and the blind fixture's x64 decoy
//!    (a COL passing `pSelf` that names a descriptor with another
//!    vftable) is refused, by name, under `PE0040`.
//! 2. **References** to every descriptor — the descriptor's RVA (x64) or
//!    VA (x86) as a 4-byte word — in one pass over the scanned sections.
//!    A hit is a COL when the 24/20 bytes ending 12 past it pass the
//!    self-check (`signature`, and on x64 `pSelf == own RVA`) and name a
//!    CHD; a BCD when the bytes at the hit have `BCD_HASPCHD` and its
//!    `pClassDescriptor` is a CHD whose first array entry is a BCD naming
//!    the same descriptor (the loop every real BCD closes). A BCD without
//!    `BCD_HASPCHD` (pre-2005 images) is accepted only when a CHD's array
//!    names it.
//! 3. **CHDs** from every COL and BCD, each parsed once: the array as a
//!    pre-order tree from `numContainedBases`, refused by name (`PE0041`)
//!    when the counts do not fit the array.
//! 4. **vftables** by the pointer-sized word that holds a COL's address:
//!    the address point is the next word.
//! 5. **Names** by the compiler's rule for vfptr paths (below), held to
//!    the fixture PDB's `??_7` names; every other `??_R*` from its fields.
//!
//! # The vfptr-path rule (`??_7C@@6B<path>@`)
//!
//! `MicrosoftVTableContext::computeVTablePaths` (clang's
//! `VTableBuilder.cpp`), reproduced over the base-class-array tree: a
//! class with its own vfptr contributes a path with an empty mangled
//! name; each dynamic direct base contributes its own paths, each marked
//! "extend with this base if ambiguous" unless its mangled path already
//! ends with the base; a virtual base seen twice (the diamond) is skipped
//! the second time, as is any path whose containing virtual bases were
//! already seen; then paths whose mangled names collide are extended, one
//! base at a time, until every name is unique. A path is extended only at
//! the levels where a collision occurs, which is why `Multi : Base,
//! IWidget` names its second vftable `??_7Multi@@6BIWidget@@@` and `Left :
//! virtual Base` names its only one `??_7Left@@6B@`.
//!
//! "Own vfptr" is evidence from the COLs: a COL at offset `m` of class `D`
//! whose base-class array has non-virtual entries at `m` is served by the
//! **deepest** of them (MSVC places a polymorphic base at offset 0 of its
//! derived class only when it is the primary base, so the deepest class
//! at that offset introduced the vfptr); a COL at 0 with no entry at 0 is
//! `D`'s own. That is how a `__declspec(novtable)` interface, which has no
//! COL of its own, is still known to introduce a vfptr.

use std::collections::{BTreeMap, HashMap, HashSet};

use remu64::memory::MemoryTrait;

use super::scan::{
    Found, Module, NameError, Scope, Sink, SlotBudget, Stops, find_all, over_sections, words,
};
use super::{
    Abi, BaseOffset, BaseRef, Class, ClassId, HierarchyStatus, MsvcHeader, RttiKind, RttiObject,
    SymbolLookup, SymbolSource, TypeDescriptor, TypeDescriptorId, TypeKind, VTable, VTableEnd,
    VTableHeader, VTableId, VTableKind,
};
use crate::cancel::{self, Checkpoint};
use crate::demangle::msvc_symbols as names;
use crate::diagnostics;
use crate::limits::{
    MAX_DEMANGLED_LEN, MAX_RTTI_BASES_PER_CLASS, MAX_RTTI_CANDIDATES, MAX_RTTI_CLASSES,
    MAX_RTTI_TREE_DEPTH,
};

const BCD_NOTVISIBLE: u32 = 0x01;
const BCD_AMBIGUOUS: u32 = 0x02;
const BCD_PRIVORPROTINCOMPOBJ: u32 = 0x04;
const BCD_PRIVORPROTBASE: u32 = 0x08;
const BCD_VBOFCONTOBJ: u32 = 0x10;
const BCD_HASPCHD: u32 = 0x40;
const CHD_MULTINH: u32 = 0x01;
const CHD_VIRTINH: u32 = 0x02;
const CHD_AMBIGUOUS: u32 = 0x04;

/// A validated descriptor.
struct Td {
    va: u64,
    vftable: u64,
    spare: u64,
    name: String,
    kind: TypeKind,
    /// The `Class` built from it (index into `classes`), for class-like
    /// kinds; a duplicate name maps to the first descriptor's class.
    class: Option<usize>,
}

/// A parsed base-class descriptor.
#[derive(Clone)]
struct Bcd {
    va: u64,
    /// Index into `tds`, when the descriptor is a validated one.
    td: Option<usize>,
    td_pointer: u64,
    contained: u32,
    mdisp: i32,
    pdisp: i32,
    vdisp: i32,
    attributes: u32,
    chd_va: Option<u64>,
}

/// A parsed class hierarchy descriptor.
struct Chd {
    va: u64,
    attributes: u32,
    num: u32,
    bca_va: u64,
    entries: Vec<Bcd>,
    /// The pre-order tree over `entries`, or why it could not be built.
    tree: Result<Vec<Node>, String>,
}

/// One node of the base-class-array tree.
#[derive(Clone, Debug)]
struct Node {
    entry: usize,
    depth: u32,
    children: Vec<usize>,
}

/// A validated complete object locator.
struct Col {
    va: u64,
    signature: u32,
    offset: u32,
    cd_offset: u32,
    td: usize,
    chd_va: u64,
    /// The address points of the vftables that name this COL.
    vftables: Vec<u64>,
}

/// One vfptr path of a class (the compiler's `VPtrInfo`).
#[derive(Clone, Debug)]
struct Path {
    /// The mangled path so far, outermost first (class indices).
    mangled: Vec<usize>,
    next: Option<usize>,
    containing_vbases: Vec<usize>,
    /// The tree node of the class that introduced the vfptr (`None` for
    /// the class's own).
    introducer: Option<usize>,
}

/// The class-local view built before ids are final.
struct Local {
    td: usize,
    chd: Option<u64>,
    cols: Vec<usize>,
}

pub(crate) fn scan(
    module: &Module<'_>,
    symbols: Option<&dyn SymbolLookup>,
    sink: &mut Sink,
    checkpoint: &Checkpoint<'_>,
) -> Found {
    let width = module.width();
    let w = width as u64;

    // ---- 1. descriptors ------------------------------------------------
    let mut candidates: Vec<Candidate> = over_sections(module, Scope::DataAndCode, |section| {
        let mut out = Vec::new();
        let finder = memchr::memmem::Finder::new(b".?A");
        for at in find_all(&finder, &section.bytes, checkpoint) {
            if at < 2 * width || !at.is_multiple_of(width) {
                continue;
            }
            let va = module.base + u64::from(section.rva) + at as u64 - 2 * w;
            let Some(vftable) = module.read_ptr(va) else {
                continue;
            };
            let spare = module.read_ptr(va + w).unwrap_or(0);
            out.push(Candidate {
                va,
                vftable,
                spare,
                name: module.read_name(va + 2 * w),
            });
            if out.len() >= MAX_RTTI_CANDIDATES {
                break;
            }
        }
        out
    });
    // A scan stopped by the checkpoint answered in part: nothing after it
    // runs on that (task R8), and the caller refuses the call.
    if checkpoint.was_cancelled() {
        return Found::empty("MSVC: cancelled".into());
    }
    candidates.sort_by_key(|c| c.va);
    let examined = candidates.len();
    if candidates.is_empty() {
        return Found::empty("MSVC: no `.?A` descriptor candidate in any scanned section (no RTTI: not C++, or built /GR-)".into());
    }

    // ---- 2. type_info's vftable -----------------------------------------
    let type_info_vftable = find_type_info_vftable(module, &candidates, sink);
    let Some(type_info_vftable) = type_info_vftable else {
        sink.note(
            diagnostics::RTTI_CANDIDATE_REJECTED,
            "type_info vftable",
            "MSVC descriptors",
            format!(
                "{examined} `.?A` candidate(s) but no `.?AVtype_info@@` descriptor whose vftable's own locator names it, and no majority vftable among them: nothing can be validated, so no MSVC descriptor is reported"
            ),
        );
        return Found::empty(format!(
            "MSVC: {examined} descriptor candidate(s), none validated (no type_info vftable)"
        ));
    };

    // Every descriptor, class-like or not, is `[type_info vftable][spare]
    // [name]`: the `.?A` candidates found the vftable, and the vftable's
    // word now finds every descriptor — `.H`, `.PEAVFoo@@`, `.$$BY0A@H`
    // carry no `.?A`. The two lists are merged by address.
    let by_vftable: Vec<Candidate> = over_sections(module, Scope::DataAndCode, |section| {
        let mut out = Vec::new();
        for (offset, value) in words(&section.bytes, width, checkpoint) {
            if value != type_info_vftable {
                continue;
            }
            let va = module.base + u64::from(section.rva) + offset as u64;
            let name = module.read_name(va + 2 * w);
            if !name.as_ref().is_ok_and(|n| n.starts_with('.')) {
                continue;
            }
            out.push(Candidate {
                va,
                vftable: type_info_vftable,
                spare: module.read_ptr(va + w).unwrap_or(0),
                name,
            });
            if out.len() >= MAX_RTTI_CANDIDATES {
                break;
            }
        }
        out
    });
    if checkpoint.was_cancelled() {
        return Found::empty("MSVC: cancelled".into());
    }
    let known: HashSet<u64> = candidates.iter().map(|c| c.va).collect();
    candidates.extend(by_vftable.into_iter().filter(|c| !known.contains(&c.va)));
    candidates.sort_by_key(|c| c.va);
    let examined = candidates.len();

    let mut tds: Vec<Td> = Vec::new();
    let mut by_name: HashMap<String, usize> = HashMap::new();
    for candidate in candidates {
        let name = match candidate.name {
            Ok(name) => name,
            Err(error) => {
                sink.note(
                    diagnostics::RTTI_CANDIDATE_REJECTED,
                    "descriptor name",
                    format!("descriptor candidate at {:#x}", candidate.va),
                    format!(
                        "the `.?A` at {:#x} is not a readable descriptor name: {error}",
                        candidate.va + 2 * w
                    ),
                );
                continue;
            }
        };
        if candidate.vftable != type_info_vftable {
            sink.note(
                diagnostics::RTTI_CANDIDATE_REJECTED,
                "descriptor vftable",
                format!("descriptor candidate at {:#x}", candidate.va),
                format!(
                    "`{name}` at {:#x} has pVFTable {:#x}, not type_info's vftable {type_info_vftable:#x}: a TypeDescriptor is a type_info object on both widths, so this is not one",
                    candidate.va, candidate.vftable
                ),
            );
            continue;
        }
        if let Some(&first) = by_name.get(&name) {
            sink.note(
                diagnostics::TYPE_DESCRIPTOR_DUPLICATE_NAME,
                "duplicate",
                format!("descriptor at {:#x}", candidate.va),
                format!(
                    "`{name}` has a second TypeDescriptor at {:#x}; the first, at {:#x}, is the class (/OPT:NOICF or a hand-crafted image)",
                    candidate.va, tds[first].va
                ),
            );
        } else {
            by_name.insert(name.clone(), tds.len());
        }
        tds.push(Td {
            va: candidate.va,
            vftable: candidate.vftable,
            spare: candidate.spare,
            kind: descriptor_kind(&name),
            name,
            class: None,
        });
    }
    if tds.is_empty() {
        return Found::empty(format!(
            "MSVC: {examined} descriptor candidate(s), none validated"
        ));
    }

    // ---- 3. references: COLs and BCDs ----------------------------------
    let td_by_va: HashMap<u64, usize> = tds.iter().enumerate().map(|(i, t)| (t.va, i)).collect();
    let td_by_key: HashMap<u32, usize> = tds
        .iter()
        .enumerate()
        .filter_map(|(i, t)| module.rtti_pointer_value(t.va).map(|k| (k, i)))
        .collect();
    // Every 4-byte word of every scanned section, code included, is looked
    // up here: a word outside the keys' span cannot be one, and the range
    // test spares the hash of nearly all of them (task R39).
    let (key_lo, key_hi) = span_of(td_by_key.keys().copied()).unwrap_or((u32::MAX, 0));
    let hits: Vec<(u64, usize)> = over_sections(module, Scope::DataAndCode, |section| {
        let mut out = Vec::new();
        for (offset, value) in words(&section.bytes, 4, checkpoint) {
            let key = value as u32;
            if key < key_lo || key > key_hi {
                continue;
            }
            if let Some(&td) = td_by_key.get(&key) {
                out.push((module.base + u64::from(section.rva) + offset as u64, td));
                if out.len() >= MAX_RTTI_CANDIDATES {
                    break;
                }
            }
        }
        out
    });

    if checkpoint.was_cancelled() {
        return Found::empty("MSVC: cancelled".into());
    }
    let mut cols: Vec<Col> = Vec::new();
    let mut chds: BTreeMap<u64, Chd> = BTreeMap::new();
    let mut bcds_seen: HashMap<u64, Bcd> = HashMap::new();
    for &(hit, td) in &hits {
        // A COL: pTypeDescriptor is 12 bytes in.
        if hit >= 12
            && let Some(col) = parse_col(module, hit - 12, td, &mut chds, &td_by_va, sink)
        {
            cols.push(col);
        }
        // A BCD: pTypeDescriptor is the first field.
        if let Some(bcd) = parse_bcd(module, hit, &td_by_va)
            && bcd.attributes & BCD_HASPCHD != 0
            && let Some(chd_va) = bcd.chd_va
            && let Some(chd) = chd_at(module, chd_va, &mut chds, &td_by_va, sink)
            && chd
                .entries
                .first()
                .is_some_and(|first| first.td_pointer == bcd.td_pointer)
        {
            bcds_seen.entry(bcd.va).or_insert(bcd);
        }
    }
    cols.sort_by_key(|c| c.va);
    cols.dedup_by_key(|c| c.va);

    // ---- 4. classes ----------------------------------------------------
    // Which CHD is each class-like descriptor's own: its COLs' first; else
    // a self BCD's.
    let mut own_chd: HashMap<usize, u64> = HashMap::new();
    for col in &cols {
        match own_chd.get(&col.td) {
            None => {
                own_chd.insert(col.td, col.chd_va);
            }
            Some(&first) if first != col.chd_va => sink.note(
                diagnostics::RTTI_CANDIDATE_REJECTED,
                "COL CHD disagreement",
                format!("descriptor `{}`", tds[col.td].name),
                format!(
                    "the locator at {:#x} names CHD {:#x} but an earlier locator of the same class names {first:#x}; the earlier one is the class's hierarchy",
                    col.va, col.chd_va
                ),
            ),
            _ => {}
        }
    }
    for bcd in bcds_seen.values() {
        if let (Some(td), Some(chd_va)) = (bcd.td, bcd.chd_va)
            && bcd.mdisp == 0
            && bcd.pdisp == -1
            && bcd.vdisp == 0
        {
            own_chd.entry(td).or_insert(chd_va);
        }
    }
    // Every class-like descriptor is a class; duplicates by name share one.
    let mut classes_local: Vec<Local> = Vec::new();
    for index in 0..tds.len() {
        if !matches!(
            tds[index].kind,
            TypeKind::Class | TypeKind::Struct | TypeKind::Union
        ) {
            continue;
        }
        let first = by_name[&tds[index].name];
        if first != index {
            tds[index].class = tds[first].class;
            continue;
        }
        tds[index].class = Some(classes_local.len());
        classes_local.push(Local {
            td: index,
            chd: own_chd.get(&index).copied(),
            cols: Vec::new(),
        });
    }
    for (ci, col) in cols.iter().enumerate() {
        if let Some(class) = tds[col.td].class {
            classes_local[class].cols.push(ci);
        }
    }
    // Make sure every CHD a class owns is parsed, and every base entry's
    // descriptor is class-like.
    let mut all_chd_vas: Vec<u64> = classes_local.iter().filter_map(|c| c.chd).collect();
    all_chd_vas.sort_unstable();
    all_chd_vas.dedup();
    for chd_va in all_chd_vas {
        chd_at(module, chd_va, &mut chds, &td_by_va, sink);
    }

    // ---- 5. the per-class hierarchy ------------------------------------
    // The whole-image class ceiling, applied **before** the per-class work
    // (paths, names, base trees) rather than after the join, so it bounds
    // the work and not only the report (review M7).
    if classes_local.len() > MAX_RTTI_CLASSES {
        sink.degraded(
            diagnostics::RTTI_CEILING,
            "classes",
            "MSVC classes",
            format!(
                "the image names {} class-like type descriptors, above MAX_RTTI_CLASSES ({MAX_RTTI_CLASSES}): the first {MAX_RTTI_CLASSES} by descriptor address are modelled and the rest are counted only",
                classes_local.len()
            ),
        );
        classes_local.truncate(MAX_RTTI_CLASSES);
        for td in tds.iter_mut() {
            if td.class.is_some_and(|c| c >= MAX_RTTI_CLASSES) {
                td.class = None;
            }
        }
    }
    let n = classes_local.len();
    let class_of_td = |td: usize| tds[td].class;
    let mut bases_direct: Vec<Vec<BaseRef>> = vec![Vec::new(); n];
    let mut bases_all: Vec<Vec<BaseRef>> = vec![Vec::new(); n];
    let mut status: Vec<HierarchyStatus> = vec![HierarchyStatus::Unknown; n];
    let mut chd_attrs: Vec<Option<u32>> = vec![None; n];
    let mut diamond: Vec<bool> = vec![false; n];
    let mut repeated: Vec<bool> = vec![false; n];
    // The tree of each class, for the path computation.
    let mut trees: Vec<Option<(Vec<Node>, Vec<Bcd>)>> = (0..n).map(|_| None).collect();
    for (ci, local) in classes_local.iter().enumerate() {
        let Some(chd_va) = local.chd else {
            continue;
        };
        let Some(chd) = chds.get(&chd_va) else {
            continue;
        };
        chd_attrs[ci] = Some(chd.attributes);
        let name = &tds[local.td].name;
        let tree = match &chd.tree {
            Ok(tree) => tree,
            Err(why) => {
                status[ci] = HierarchyStatus::Degraded;
                sink.degraded(
                    diagnostics::BASE_CLASS_ARRAY_INCONSISTENT,
                    "array",
                    format!("class `{name}`"),
                    format!(
                        "the base-class array of `{name}` at {:#x} ({} entries) is not a pre-order tree: {why}; the class is reported with no bases",
                        chd.bca_va, chd.num
                    ),
                );
                continue;
            }
        };
        let mut ok = true;
        let mut direct = Vec::new();
        let mut all = Vec::new();
        for node in tree.iter().skip(1) {
            let entry = &chd.entries[node.entry];
            let Some(base) = entry.td.and_then(class_of_td) else {
                ok = false;
                sink.degraded(
                    diagnostics::BASE_CLASS_ARRAY_INCONSISTENT,
                    "base descriptor",
                    format!("class `{name}`"),
                    format!(
                        "entry {} of `{name}`'s base-class array (BCD at {:#x}) names {:#x}, which is not a class-like validated TypeDescriptor; the entry is dropped",
                        node.entry, entry.va, entry.td_pointer
                    ),
                );
                continue;
            };
            let base_ref = base_ref(entry, ClassId(base as u32), node.depth);
            if node.depth == 1 {
                direct.push(base_ref.clone());
            }
            all.push(base_ref);
        }
        status[ci] = if ok {
            HierarchyStatus::Complete
        } else {
            HierarchyStatus::Degraded
        };
        // Diamond: a base repeated with pdisp != -1. Repeated: with
        // pdisp == -1 at distinct mdisps.
        let mut virtual_seen: HashSet<u64> = HashSet::new();
        let mut fixed_seen: HashMap<u64, i32> = HashMap::new();
        for entry in chd.entries.iter().skip(1) {
            if entry.pdisp != -1 {
                if !virtual_seen.insert(entry.td_pointer) {
                    diamond[ci] = true;
                }
            } else if let Some(&other) = fixed_seen.get(&entry.td_pointer) {
                if other != entry.mdisp {
                    repeated[ci] = true;
                }
            } else {
                fixed_seen.insert(entry.td_pointer, entry.mdisp);
            }
        }
        bases_direct[ci] = direct;
        bases_all[ci] = all;
        trees[ci] = Some((tree.clone(), chd.entries.clone()));
    }

    // ---- 6. vftables: the word holding a COL's address --------------------
    let col_by_va: HashMap<u64, usize> = cols.iter().enumerate().map(|(i, c)| (c.va, i)).collect();
    // As for the descriptors' keys above: the span first (task R39).
    let (col_lo, col_hi) = span_of(col_by_va.keys().copied()).unwrap_or((u64::MAX, 0));
    let col_refs: Vec<(u64, usize)> = over_sections(module, Scope::DataAndCode, |section| {
        let mut out = Vec::new();
        for (offset, value) in words(&section.bytes, width, checkpoint) {
            if value < col_lo || value > col_hi {
                continue;
            }
            if let Some(&col) = col_by_va.get(&value) {
                out.push((
                    module.base + u64::from(section.rva) + offset as u64 + w,
                    col,
                ));
            }
        }
        out
    });
    if checkpoint.was_cancelled() {
        return Found::empty("MSVC: cancelled".into());
    }
    for &(address_point, col) in &col_refs {
        cols[col].vftables.push(address_point);
    }
    for col in &mut cols {
        col.vftables.sort_unstable();
        if col.vftables.is_empty() {
            sink.note(
                diagnostics::RTTI_SCAN_SUMMARY,
                "COL without vftable",
                format!("locator at {:#x}", col.va),
                format!(
                    "the complete object locator at {:#x} (`{}`, offset {:#x}) is named by no pointer-sized word in any scanned section: its vftable is in an unscanned section (code, with /MERGE) or the image is hand-crafted",
                    col.va, tds[col.td].name, col.offset
                ),
            );
        } else if col.vftables.len() > 1 {
            sink.note(
                diagnostics::RTTI_SCAN_SUMMARY,
                "COL with several vftables",
                format!("locator at {:#x}", col.va),
                format!(
                    "the complete object locator at {:#x} (`{}`) is named by {} words: every one is reported as a vftable",
                    col.va, tds[col.td].name, col.vftables.len()
                ),
            );
        }
    }

    // ---- 7. own-vfptr evidence, paths, names -----------------------------
    let mut has_own: Vec<bool> = vec![false; n];
    for (ci, local) in classes_local.iter().enumerate() {
        let tree = trees[ci].as_ref();
        for &col_index in &local.cols {
            let col = &cols[col_index];
            let offset = i64::from(col.offset);
            let deepest = tree.and_then(|(nodes, entries)| {
                nodes
                    .iter()
                    .skip(1)
                    .filter(|node| {
                        let e = &entries[node.entry];
                        e.pdisp == -1 && i64::from(e.mdisp) == offset
                    })
                    .max_by_key(|node| node.depth)
                    .and_then(|node| entries[node.entry].td.and_then(class_of_td))
            });
            match deepest {
                Some(introducer) => has_own[introducer] = true,
                None if col.offset == 0 => has_own[ci] = true,
                None => {} // inside a virtual base: its own COL says so
            }
        }
    }
    // Per class: paths, matched to COLs; names for vftables and COLs;
    // resolved virtual-base offsets.
    let mut col_path_name: Vec<Option<Vec<usize>>> = vec![None; cols.len()];
    let mut col_named: Vec<bool> = vec![false; cols.len()];
    let mut vbase_resolved: Vec<HashMap<(i32, i32), i64>> = vec![HashMap::new(); n];
    // From here to the end the work is per class, per descriptor and per
    // locator — paths, a demangle each, the vftables, the class records —
    // asked every `PER_READ` of them (fix round 2: 40 ms between two asks
    // on `msedge.dll` from the last word scan to the end of this pass, 30 of
    // them the demangling of every descriptor; 66 ms on a loaded host).
    let mut stride = checkpoint.stride(cancel::PER_READ);
    for ci in 0..n {
        if stride.tick() {
            return Found::empty("MSVC: cancelled".into());
        }
        let Some((nodes, entries)) = trees[ci].as_ref() else {
            // No hierarchy: a single COL at offset 0 is the class's own,
            // unqualified.
            for &col_index in &classes_local[ci].cols {
                if cols[col_index].offset == 0 && classes_local[ci].cols.len() == 1 {
                    col_path_name[col_index] = Some(Vec::new());
                    col_named[col_index] = true;
                }
            }
            continue;
        };
        let paths = vfptr_paths(nodes, entries, 0, &has_own, &class_of_td, 0);
        let class_cols: Vec<usize> = classes_local[ci].cols.clone();
        // Non-virtual paths match a COL by offset.
        let mut remaining_cols: Vec<usize> = class_cols.clone();
        let mut virtual_paths: Vec<(Path, i32, (i32, i32))> = Vec::new();
        for path in &paths {
            let (mdisp, pdisp, vdisp) = match path.introducer {
                None => (0, -1, 0),
                Some(node) => {
                    let e = &entries[nodes[node].entry];
                    (e.mdisp, e.pdisp, e.vdisp)
                }
            };
            if path.containing_vbases.is_empty() && pdisp == -1 {
                if let Some(pos) = remaining_cols
                    .iter()
                    .position(|&c| i64::from(cols[c].offset) == i64::from(mdisp))
                {
                    let col_index = remaining_cols.remove(pos);
                    col_path_name[col_index] = Some(path.mangled.clone());
                    col_named[col_index] = true;
                }
            } else {
                virtual_paths.push((path.clone(), mdisp, (pdisp, vdisp)));
            }
        }
        // Virtual paths: pair with the remaining COLs by the class's own
        // vbtable order (ascending vdisp at the vbptr with the most
        // entries) then mdisp, against ascending COL offset.
        if !virtual_paths.is_empty() {
            let own_vbptr = own_vbptr_offset(entries);
            let rank = |pdisp: i32, vdisp: i32| -> (i32, i32) {
                if pdisp == own_vbptr {
                    (0, vdisp)
                } else {
                    (1, pdisp * 4096 + vdisp)
                }
            };
            virtual_paths.sort_by_key(|(_, mdisp, (pdisp, vdisp))| (rank(*pdisp, *vdisp), *mdisp));
            remaining_cols.sort_by_key(|&c| cols[c].offset);
            if virtual_paths.len() == remaining_cols.len() {
                for ((path, mdisp, (pdisp, vdisp)), col_index) in
                    virtual_paths.iter().zip(remaining_cols.iter())
                {
                    col_path_name[*col_index] = Some(path.mangled.clone());
                    col_named[*col_index] = true;
                    let vbase_offset = i64::from(cols[*col_index].offset) - i64::from(*mdisp);
                    vbase_resolved[ci]
                        .entry((*pdisp, *vdisp))
                        .or_insert(vbase_offset);
                }
            } else {
                for (path, _, _) in &virtual_paths {
                    let _ = path;
                }
                sink.note(
                    diagnostics::VIRTUAL_BASE_OFFSET_UNRESOLVED,
                    "pairing",
                    format!("class `{}`", tds[classes_local[ci].td].name),
                    format!(
                        "`{}` has {} vfptr path(s) through virtual bases and {} unmatched locator(s): the pairing is ambiguous, so those vftables are unnamed and the virtual-base offsets unresolved",
                        tds[classes_local[ci].td].name,
                        virtual_paths.len(),
                        remaining_cols.len()
                    ),
                );
            }
        }
        // Every virtual entry that names a resolved (pdisp, vdisp): its
        // offset is the vbase offset plus mdisp. Entries through another
        // vbptr of the same vbase resolve the same way when the vbase is
        // identified: the (pdisp, vdisp) group's shallowest mdisp-0 entry.
        let resolved = &vbase_resolved[ci];
        if !resolved.is_empty() {
            // Identify each (pdisp, vdisp) group's virtual base class by
            // its shallowest mdisp-0 entry, and propagate a resolution to
            // groups naming the same class.
            let mut group_class: HashMap<(i32, i32), usize> = HashMap::new();
            for node in nodes.iter().skip(1) {
                let e = &entries[node.entry];
                if e.pdisp == -1 || e.mdisp != 0 {
                    continue;
                }
                let Some(class) = e.td.and_then(class_of_td) else {
                    continue;
                };
                let key = (e.pdisp, e.vdisp);
                let current = group_class.get(&key).copied();
                let depth_of = |c: usize| {
                    nodes
                        .iter()
                        .skip(1)
                        .filter(|nd| {
                            let ee = &entries[nd.entry];
                            (ee.pdisp, ee.vdisp) == key
                                && ee.mdisp == 0
                                && ee.td.and_then(class_of_td) == Some(c)
                        })
                        .map(|nd| nd.depth)
                        .min()
                        .unwrap_or(u32::MAX)
                };
                if current.is_none_or(|c| depth_of(class) < depth_of(c)) {
                    group_class.insert(key, class);
                }
            }
            let mut by_class: HashMap<usize, i64> = HashMap::new();
            for (key, offset) in resolved {
                if let Some(&class) = group_class.get(key) {
                    by_class.entry(class).or_insert(*offset);
                }
            }
            let fill = |bases: &mut Vec<BaseRef>| {
                for base in bases.iter_mut() {
                    if let BaseOffset::ThroughVbtable {
                        vbtable_offset_in_object,
                        index_in_vbtable,
                        mdisp,
                        resolved_in_complete_object,
                    } = &mut base.offset
                    {
                        let key = (*vbtable_offset_in_object, *index_in_vbtable);
                        let vbase = resolved.get(&key).copied().or_else(|| {
                            group_class.get(&key).and_then(|c| by_class.get(c)).copied()
                        });
                        if let Some(vbase) = vbase {
                            *resolved_in_complete_object = Some(vbase + i64::from(*mdisp));
                        }
                    }
                }
            };
            fill(&mut bases_direct[ci]);
            fill(&mut bases_all[ci]);
        }
        let unresolved = bases_all[ci]
            .iter()
            .filter(|b| {
                matches!(
                    b.offset,
                    BaseOffset::ThroughVbtable {
                        resolved_in_complete_object: None,
                        ..
                    }
                )
            })
            .count();
        if unresolved > 0 {
            sink.note(
                diagnostics::VIRTUAL_BASE_OFFSET_UNRESOLVED,
                "no vftable in the virtual base",
                format!("class `{}`", tds[classes_local[ci].td].name),
                format!(
                    "{unresolved} base entr{} of `{}` lie in a virtual base no vftable of the class serves (a virtual base without virtual functions): resolved_in_complete_object is None",
                    if unresolved == 1 { "y" } else { "ies" },
                    tds[classes_local[ci].td].name
                ),
            );
        }
    }

    // ---- 8. assemble ----------------------------------------------------
    let mut descriptors: Vec<TypeDescriptor> = Vec::new();
    for (index, td) in tds.iter().enumerate() {
        if stride.tick() {
            return Found::empty("MSVC: cancelled".into());
        }
        let name = match crate::demangle::msvc(&td.name) {
            Ok(name) if name.len() > MAX_DEMANGLED_LEN => {
                // rdex holds the returned String, so its length is rdex's to
                // bound and not the dependency's (review M8).
                sink.note(
                    diagnostics::RTTI_CANDIDATE_REJECTED,
                    "demangle length",
                    format!("descriptor at {:#x}", td.va),
                    format!(
                        "the demangled form of the descriptor at {:#x} is {} bytes, above MAX_DEMANGLED_LEN ({MAX_DEMANGLED_LEN}): it is dropped and the raw name stands",
                        td.va,
                        name.len()
                    ),
                );
                None
            }
            Ok(name) => Some(name),
            Err(error) => {
                sink.note(
                    diagnostics::RTTI_CANDIDATE_REJECTED,
                    "demangle",
                    format!("descriptor `{}`", td.name),
                    format!(
                        "the MSVC demangler refused `{}` at {:#x}: {error}; the raw name stands",
                        td.name, td.va
                    ),
                );
                None
            }
        };
        let pointee = match td.kind {
            TypeKind::Pointer { .. } => pointee_of(&td.name)
                .and_then(|p| by_name.get(&p))
                .map(|&i| TypeDescriptorId(i as u32)),
            _ => None,
        };
        let kind = match td.kind {
            TypeKind::Pointer { flags, .. } => TypeKind::Pointer { pointee, flags },
            ref other => other.clone(),
        };
        descriptors.push(TypeDescriptor {
            id: TypeDescriptorId(index as u32),
            abi: Abi::Msvc,
            va: td.va,
            raw_name: td.name.clone(),
            name,
            kind,
            symbol: names::type_descriptor(&td.name),
            class: td.class.map(|c| ClassId(c as u32)),
            is_internal_linkage: false,
            type_name_va: None,
            vftable: td.vftable,
            spare: td.spare,
        });
    }

    let mut vtables: Vec<VTable> = Vec::new();
    let mut class_vtables: Vec<Vec<VTableId>> = vec![Vec::new(); n];
    let mut col_symbols: Vec<Option<String>> = vec![None; cols.len()];
    let mut headers = HashSet::new();
    for (col_index, col) in cols.iter().enumerate() {
        if stride.tick() {
            return Found::empty("MSVC: cancelled".into());
        }
        let td = &tds[col.td];
        let Some(class) = td.class else {
            continue;
        };
        let path_names: Option<Vec<String>> = col_path_name[col_index].as_ref().map(|path| {
            path.iter()
                .map(|&c| {
                    names::qualified(&tds[classes_local[c].td].name)
                        .unwrap_or("")
                        .to_string()
                })
                .collect()
        });
        let path_refs: Option<Vec<&str>> = path_names
            .as_ref()
            .map(|p| p.iter().map(String::as_str).collect());
        let col_symbol = path_refs
            .as_ref()
            .and_then(|p| names::complete_object_locator(&td.name, p));
        col_symbols[col_index] = col_symbol;
        let for_base = col_path_name[col_index]
            .as_ref()
            .and_then(|p| p.last().copied())
            .map(|c| ClassId(c as u32));
        for &address_point in &col.vftables {
            let computed = path_refs.as_ref().and_then(|p| names::vftable(&td.name, p));
            let pdb = symbols.and_then(|s| s.symbol_at(address_point));
            let (symbol, source) = match (pdb, computed) {
                (Some(pdb), _) => (Some(pdb), SymbolSource::Pdb),
                (None, Some(computed)) => (Some(computed), SymbolSource::Computed),
                (None, None) => (None, SymbolSource::None),
            };
            if source == SymbolSource::None {
                sink.note(
                    diagnostics::VTABLE_NAME_NOT_DERIVED,
                    "vftable",
                    format!("vftable at {address_point:#x}"),
                    format!(
                        "the vftable at {address_point:#x} of `{}` (locator {:#x}, offset {:#x}) has no PDB name and its vfptr path could not be derived from the RTTI",
                        td.name, col.va, col.offset
                    ),
                );
            }
            let demangled = symbol
                .as_deref()
                .and_then(|s| crate::demangle::msvc(s).ok());
            headers.insert(address_point - w);
            let id = VTableId(vtables.len() as u32);
            class_vtables[class].push(id);
            vtables.push(VTable {
                id,
                va: address_point,
                abi: Abi::Msvc,
                class: Some(ClassId(class as u32)),
                for_base,
                subobject_offset: i64::from(col.offset),
                constructor_displacement: (col.cd_offset != 0).then_some(col.cd_offset as i32),
                kind: VTableKind::Complete,
                slots: Vec::new(),
                ended_by: VTableEnd::SectionEnd,
                header: VTableHeader::Msvc(MsvcHeader {
                    col_va: col.va,
                    signature: col.signature,
                    offset: col.offset,
                    cd_offset: col.cd_offset,
                    type_descriptor_va: td.va,
                    class_hierarchy_descriptor_va: col.chd_va,
                }),
                symbol,
                symbol_source: source,
                symbol_va: address_point,
                demangled,
                section: module
                    .section_of(address_point)
                    .map(|s| s.name.clone())
                    .unwrap_or_default(),
            });
        }
    }

    let mut classes: Vec<Class> = Vec::new();
    for (ci, local) in classes_local.iter().enumerate() {
        if stride.tick() {
            return Found::empty("MSVC: cancelled".into());
        }
        let td = &tds[local.td];
        let id = ClassId(ci as u32);
        let mut objects = vec![RttiObject {
            va: td.va,
            len: (2 * width + td.name.len() + 1) as u32,
            kind: RttiKind::TypeDescriptor,
            symbol: names::type_descriptor(&td.name),
            class: Some(id),
        }];
        if let Some(chd) = local.chd.and_then(|va| chds.get(&va)) {
            objects.push(RttiObject {
                va: chd.va,
                len: 16,
                kind: RttiKind::ClassHierarchyDescriptor,
                symbol: names::class_hierarchy_descriptor(&td.name).unwrap_or_default(),
                class: Some(id),
            });
            objects.push(RttiObject {
                va: chd.bca_va,
                len: 4 * chd.num,
                kind: RttiKind::BaseClassArray,
                symbol: names::base_class_array(&td.name).unwrap_or_default(),
                class: Some(id),
            });
            for entry in &chd.entries {
                let base_name = entry.td.map(|t| tds[t].name.as_str()).unwrap_or("");
                objects.push(RttiObject {
                    va: entry.va,
                    len: if entry.attributes & BCD_HASPCHD != 0 {
                        28
                    } else {
                        24
                    },
                    kind: RttiKind::BaseClassDescriptor,
                    symbol: names::base_class_descriptor(
                        base_name,
                        entry.mdisp,
                        entry.pdisp,
                        entry.vdisp,
                        entry.attributes,
                    )
                    .unwrap_or_default(),
                    class: Some(id),
                });
            }
        }
        for &col_index in &local.cols {
            let col = &cols[col_index];
            objects.push(RttiObject {
                va: col.va,
                len: if module.is_64 { 24 } else { 20 },
                kind: RttiKind::CompleteObjectLocator,
                symbol: col_symbols[col_index].clone().unwrap_or_default(),
                class: Some(id),
            });
        }
        let attrs = chd_attrs[ci];
        classes.push(Class {
            id,
            abi: Abi::Msvc,
            name: descriptors[local.td]
                .name
                .clone()
                .unwrap_or_else(|| td.name.clone()),
            raw_name: td.name.clone(),
            type_descriptor: TypeDescriptorId(local.td as u32),
            type_descriptor_va: td.va,
            bases: bases_direct[ci].clone(),
            is_multiple_inheritance: attrs.is_some_and(|a| a & CHD_MULTINH != 0),
            is_virtual_inheritance: attrs.is_some_and(|a| a & CHD_VIRTINH != 0),
            is_ambiguous_hierarchy: attrs.is_some_and(|a| a & CHD_AMBIGUOUS != 0),
            is_diamond: diamond[ci],
            has_repeated_base: repeated[ci],
            raw_hierarchy_flags: attrs,
            hierarchy_status: status[ci],
            vtables: class_vtables[ci].clone(),
            rtti_objects: objects,
        });
    }

    let summary = format!(
        "MSVC: {examined} descriptor candidate(s), {} validated ({} class-like), {} locator(s), {} hierarchy descriptor(s), {} vftable(s); type_info vftable at {type_info_vftable:#x}",
        tds.len(),
        classes.len(),
        cols.len(),
        chds.len(),
        vtables.len()
    );
    Found {
        type_descriptors: descriptors,
        classes,
        all_bases: bases_all,
        vtables,
        vtts: Vec::new(),
        headers,
        summary,
    }
}

/// Phase 2: the slot walk for every MSVC vftable.
pub(crate) fn walk(
    module: &Module<'_>,
    found: &mut Found,
    stops: Stops<'_>,
    symbols: Option<&dyn SymbolLookup>,
    memory: Option<&dyn MemoryTrait>,
    budget: &SlotBudget,
    checkpoint: &Checkpoint<'_>,
) {
    let accept = |_: u64, _: u64| None;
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

/// The least and the greatest of `keys`, `None` when there are none: a word
/// scan that looks each word up in a set of keys tests the span first.
fn span_of<T: Ord + Copy>(keys: impl Iterator<Item = T>) -> Option<(T, T)> {
    keys.fold(None, |span, key| match span {
        None => Some((key, key)),
        Some((lo, hi)) => Some((lo.min(key), hi.max(key))),
    })
}

/// `type_info`'s vftable address point: the vftable whose own COL names
/// the `.?AVtype_info@@` descriptor; failing that, the vftable the most
/// candidates agree on (noted).
fn find_type_info_vftable(
    module: &Module<'_>,
    candidates: &[Candidate],
    sink: &mut Sink,
) -> Option<u64> {
    let w = module.width() as u64;
    let mut votes: HashMap<u64, usize> = HashMap::new();
    for candidate in candidates {
        if module.contains_va(candidate.vftable()) {
            *votes.entry(candidate.vftable()).or_insert(0) += 1;
        }
    }
    let majority = votes
        .iter()
        .max_by_key(|(va, n)| (**n, std::cmp::Reverse(**va)))
        .map(|(va, n)| (*va, *n));
    for candidate in candidates {
        if candidate.name() != Some(".?AVtype_info@@") {
            continue;
        }
        let vftable = candidate.vftable();
        // Its COL names this very descriptor.
        let Some(col_va) = module.read_ptr(vftable.wrapping_sub(w)) else {
            continue;
        };
        let Some(td_pointer) = module.rtti_pointer(col_va + 12) else {
            continue;
        };
        if td_pointer == candidate.va() {
            if let Some((va, n)) = majority
                && va != vftable
            {
                sink.note(
                    diagnostics::RTTI_CANDIDATE_REJECTED,
                    "type_info vftable",
                    "MSVC descriptors",
                    format!(
                        "type_info's descriptor at {:#x} names vftable {vftable:#x}, but {n} candidate(s) name {va:#x}: the descriptor's is the rule and the others are refused by it",
                        candidate.va()
                    ),
                );
            }
            return Some(vftable);
        }
    }
    let (va, n) = majority?;
    sink.note(
        diagnostics::RTTI_CANDIDATE_REJECTED,
        "type_info vftable",
        "MSVC descriptors",
        format!(
            "no `.?AVtype_info@@` descriptor whose vftable's locator names it; type_info's vftable is taken as {va:#x}, which {n} of {} candidate(s) name",
            candidates.len()
        ),
    );
    Some(va)
}

/// The kind a descriptor name encodes.
fn descriptor_kind(name: &str) -> TypeKind {
    let Some(body) = name.strip_prefix('.') else {
        return TypeKind::Other;
    };
    if let Some(rest) = body.strip_prefix("?A") {
        return match rest.as_bytes().first() {
            Some(b'V') => TypeKind::Class,
            Some(b'U') => TypeKind::Struct,
            Some(b'T') => TypeKind::Union,
            Some(b'W') => TypeKind::Enum,
            _ => TypeKind::Other,
        };
    }
    match body.as_bytes().first() {
        Some(b'P' | b'Q' | b'R' | b'S') => {
            if body.as_bytes().get(1) == Some(&b'6') || body.as_bytes().get(2) == Some(&b'6') {
                TypeKind::Function
            } else if body.as_bytes().get(1) == Some(&b'8') || body.as_bytes().get(2) == Some(&b'8')
            {
                TypeKind::PointerToMember
            } else {
                TypeKind::Pointer {
                    pointee: None,
                    flags: 0,
                }
            }
        }
        Some(b'$') => {
            if body.starts_with("$$BY") {
                TypeKind::Array
            } else if body.starts_with("$$A6") {
                TypeKind::Function
            } else {
                TypeKind::Other
            }
        }
        Some(b'A' | b'B') => TypeKind::Other, // reference
        Some(b'_') | Some(b'C'..=b'O') | Some(b'X'..=b'Z') => TypeKind::Builtin,
        _ => TypeKind::Other,
    }
}

/// `.PEAVFoo@ns@@` → `.?AVFoo@ns@@`: the class descriptor name a pointer
/// descriptor's pointee would have, when the pointee is class-like.
fn pointee_of(name: &str) -> Option<String> {
    let body = name.strip_prefix('.')?;
    let mut rest = &body[1..]; // P/Q/R/S
    if rest.starts_with('E') {
        rest = &rest[1..]; // __ptr64
    }
    rest = rest.get(1..)?; // the cv code A/B/C/D
    match rest.as_bytes().first() {
        Some(b'V' | b'U' | b'T') => Some(format!(".?A{rest}")),
        Some(b'W') if rest.starts_with("W4") => Some(format!(".?A{rest}")),
        _ => None,
    }
}

/// A COL whose `pTypeDescriptor` is at `va + 12`, or `None` with the
/// reason noted.
fn parse_col(
    module: &Module<'_>,
    va: u64,
    td: usize,
    chds: &mut BTreeMap<u64, Chd>,
    td_by_va: &HashMap<u64, usize>,
    sink: &mut Sink,
) -> Option<Col> {
    let signature = module.read_u32(va)?;
    let expected = u32::from(module.is_64);
    if signature != expected {
        return None; // a BCD, a CatchableType, anything: not a COL
    }
    let offset = module.read_u32(va + 4)?;
    let cd_offset = module.read_u32(va + 8)?;
    let chd_va = module.rtti_pointer(va + 16)?;
    if module.is_64 {
        let self_rva = module.read_u32(va + 20)?;
        let own = module.rva_of(va)?;
        if self_rva != own {
            // A finding only when the field looks like an RVA of this image:
            // a BCD or a CatchableType whose bytes happen to read as a
            // signature is a shape refused in silence, not a decoy.
            if self_rva != 0 && module.contains_va(module.base + u64::from(self_rva)) {
                sink.note(
                diagnostics::RTTI_CANDIDATE_REJECTED,
                "COL pSelf",
                format!("locator candidate at {va:#x}"),
                format!(
                    "a COL_SIG_REV1 locator at {va:#x} naming a validated descriptor has pSelf {self_rva:#x}, not its own RVA {own:#x}: not a locator"
                ),
            );
            }
            return None;
        }
    }
    if chd_at(module, chd_va, chds, td_by_va, sink).is_none() {
        if module.contains_va(chd_va) {
            sink.note(
            diagnostics::RTTI_CANDIDATE_REJECTED,
            "COL CHD",
            format!("locator candidate at {va:#x}"),
            format!(
                "a locator-shaped object at {va:#x} names {chd_va:#x} as its class hierarchy descriptor, which is not one: not a locator"
            ),
        );
        }
        return None;
    }
    Some(Col {
        va,
        signature,
        offset,
        cd_offset,
        td,
        chd_va,
        vftables: Vec::new(),
    })
}

/// The 24/28 bytes at `va` as a BCD, unvalidated beyond shape.
fn parse_bcd(module: &Module<'_>, va: u64, td_by_va: &HashMap<u64, usize>) -> Option<Bcd> {
    let td_pointer = module.rtti_pointer(va)?;
    let contained = module.read_u32(va + 4)?;
    let mdisp = module.read_i32(va + 8)?;
    let pdisp = module.read_i32(va + 12)?;
    let vdisp = module.read_i32(va + 16)?;
    let attributes = module.read_u32(va + 20)?;
    if pdisp < -1 || attributes >= 0x80 || contained as usize > MAX_RTTI_BASES_PER_CLASS * 4 {
        return None;
    }
    let chd_va = if attributes & BCD_HASPCHD != 0 {
        Some(module.rtti_pointer(va + 24)?)
    } else {
        None
    };
    Some(Bcd {
        va,
        td: td_by_va.get(&td_pointer).copied(),
        td_pointer,
        contained,
        mdisp,
        pdisp,
        vdisp,
        attributes,
        chd_va,
    })
}

/// The CHD at `va`, parsed once (its array and every BCD), or `None` when
/// the bytes are not a CHD.
fn chd_at<'c>(
    module: &Module<'_>,
    va: u64,
    chds: &'c mut BTreeMap<u64, Chd>,
    td_by_va: &HashMap<u64, usize>,
    sink: &mut Sink,
) -> Option<&'c Chd> {
    if let std::collections::btree_map::Entry::Vacant(slot) = chds.entry(va) {
        let parsed = parse_chd(module, va, td_by_va, sink)?;
        slot.insert(parsed);
    }
    chds.get(&va)
}

fn parse_chd(
    module: &Module<'_>,
    va: u64,
    td_by_va: &HashMap<u64, usize>,
    sink: &mut Sink,
) -> Option<Chd> {
    let signature = module.read_u32(va)?;
    if signature != 0 {
        return None;
    }
    let attributes = module.read_u32(va + 4)?;
    let num = module.read_u32(va + 8)?;
    let bca_va = module.rtti_pointer(va + 12)?;
    if num == 0 || attributes >= 0x100 {
        return None;
    }
    let read = num.min(MAX_RTTI_BASES_PER_CLASS as u32);
    let mut entries = Vec::new();
    for index in 0..read {
        let bcd_va = module.rtti_pointer(bca_va + 4 * u64::from(index))?;
        let bcd = parse_bcd(module, bcd_va, td_by_va)?;
        entries.push(bcd);
    }
    // The first entry is the class itself: mdisp 0, pdisp -1, vdisp 0.
    let first = entries.first()?;
    if first.mdisp != 0 || first.pdisp != -1 || first.vdisp != 0 || first.td.is_none() {
        return None;
    }
    let mut tree = build_tree(&entries);
    if num as usize > MAX_RTTI_BASES_PER_CLASS {
        sink.degraded(
            diagnostics::RTTI_CEILING,
            "bases per class",
            format!("hierarchy descriptor at {va:#x}"),
            format!(
                "the base-class array at {bca_va:#x} declares {num} entries, above MAX_RTTI_BASES_PER_CLASS ({MAX_RTTI_BASES_PER_CLASS}): the first {MAX_RTTI_BASES_PER_CLASS} were read"
            ),
        );
        tree = Err(format!(
            "{num} entries declared, above MAX_RTTI_BASES_PER_CLASS ({MAX_RTTI_BASES_PER_CLASS})"
        ));
    }
    Some(Chd {
        va,
        attributes,
        num,
        bca_va,
        entries,
        tree,
    })
}

/// The pre-order tree over the array: entry 0 is the class with
/// `numContainedBases` = everything after it; each entry's subtree is the
/// `numContainedBases` entries that follow it.
fn build_tree(entries: &[Bcd]) -> Result<Vec<Node>, String> {
    let n = entries.len();
    if entries[0].contained as usize != n - 1 {
        return Err(format!(
            "the class's own entry claims numContainedBases {} in an array of numBaseClasses {n}",
            entries[0].contained
        ));
    }
    let mut nodes: Vec<Node> = vec![Node {
        entry: 0,
        depth: 0,
        children: Vec::new(),
    }];
    // (node, entries still to come inside its subtree)
    let mut stack: Vec<(usize, u32)> = vec![(0, entries[0].contained)];
    for (i, entry) in entries.iter().enumerate().skip(1) {
        while stack.last().is_some_and(|&(_, remaining)| remaining == 0) {
            stack.pop();
        }
        let Some(&mut (parent, ref mut remaining)) = stack.last_mut() else {
            return Err(format!(
                "entry {i} follows the last subtree: the counts consumed the array before it"
            ));
        };
        *remaining -= 1;
        if entry.contained > *remaining {
            return Err(format!(
                "entry {i} claims a subtree of {} where only {} entr{} inside its parent's subtree",
                entry.contained,
                *remaining,
                if *remaining == 1 {
                    "y follows it"
                } else {
                    "ies follow it"
                }
            ));
        }
        *remaining -= entry.contained;
        let depth = stack.len() as u32;
        if depth as usize > MAX_RTTI_TREE_DEPTH {
            return Err(format!(
                "the tree is deeper than MAX_RTTI_TREE_DEPTH ({MAX_RTTI_TREE_DEPTH})"
            ));
        }
        let node = nodes.len();
        nodes[parent].children.push(node);
        nodes.push(Node {
            entry: i,
            depth,
            children: Vec::new(),
        });
        stack.push((node, entry.contained));
    }
    if stack.iter().any(|&(_, remaining)| remaining != 0) {
        return Err("a subtree claims more entries than the array holds".to_string());
    }
    Ok(nodes)
}

fn base_ref(entry: &Bcd, base: ClassId, depth: u32) -> BaseRef {
    let attributes = entry.attributes;
    BaseRef {
        base,
        offset: if entry.pdisp == -1 {
            BaseOffset::Fixed(i64::from(entry.mdisp))
        } else {
            BaseOffset::ThroughVbtable {
                vbtable_offset_in_object: entry.pdisp,
                index_in_vbtable: entry.vdisp,
                mdisp: entry.mdisp,
                resolved_in_complete_object: None,
            }
        },
        is_virtual: entry.pdisp != -1,
        is_public: Some(attributes & (BCD_PRIVORPROTINCOMPOBJ | BCD_PRIVORPROTBASE) == 0),
        is_ambiguous: attributes & BCD_AMBIGUOUS != 0,
        is_visible: attributes & BCD_NOTVISIBLE == 0,
        priv_or_prot_in_complete_object: attributes & BCD_PRIVORPROTINCOMPOBJ != 0,
        virtual_base_of_contained_object: attributes & BCD_VBOFCONTOBJ != 0,
        raw_attributes: attributes,
        depth,
        descriptor_va: Some(entry.va),
    }
}

/// The vbptr offset of the class's own vbtable: the `pdisp` with the most
/// distinct `vdisp`s among the virtual entries (ties: the lowest).
fn own_vbptr_offset(entries: &[Bcd]) -> i32 {
    let mut per_pdisp: BTreeMap<i32, HashSet<i32>> = BTreeMap::new();
    for entry in entries.iter().skip(1).filter(|e| e.pdisp != -1) {
        per_pdisp
            .entry(entry.pdisp)
            .or_default()
            .insert(entry.vdisp);
    }
    per_pdisp
        .iter()
        .max_by_key(|(pdisp, set)| (set.len(), std::cmp::Reverse(**pdisp)))
        .map(|(pdisp, _)| *pdisp)
        .unwrap_or(-1)
}

/// The compiler's `computeVTablePaths` over the subtree at `node`.
fn vfptr_paths(
    nodes: &[Node],
    entries: &[Bcd],
    node: usize,
    has_own: &[bool],
    class_of_td: &dyn Fn(usize) -> Option<usize>,
    depth: usize,
) -> Vec<Path> {
    let mut paths: Vec<Path> = Vec::new();
    if depth > MAX_RTTI_TREE_DEPTH {
        return paths;
    }
    let class_of_node = |n: usize| entries[nodes[n].entry].td.and_then(class_of_td);
    let Some(class) = class_of_node(node) else {
        return paths;
    };
    if has_own[class] {
        paths.push(Path {
            mangled: Vec::new(),
            next: None,
            containing_vbases: Vec::new(),
            introducer: (node != 0).then_some(node),
        });
    }
    let mut seen: HashSet<usize> = HashSet::new();
    for &child in &nodes[node].children {
        let Some(base) = class_of_node(child) else {
            continue;
        };
        let is_virtual = entries[nodes[child].entry].pdisp != -1;
        if is_virtual && seen.contains(&base) {
            continue;
        }
        let sub = vfptr_paths(nodes, entries, child, has_own, class_of_td, depth + 1);
        for path in sub {
            if path.containing_vbases.iter().any(|vb| seen.contains(vb)) {
                continue;
            }
            let mut path = path;
            if path.mangled.is_empty() || path.mangled.last() != Some(&base) {
                path.next = Some(base);
            }
            if is_virtual {
                path.containing_vbases.push(base);
            }
            if path.introducer.is_none() {
                path.introducer = Some(child);
            }
            paths.push(path);
        }
        if is_virtual {
            seen.insert(base);
        }
        for vb in subtree_virtual_bases(nodes, entries, child, class_of_td) {
            seen.insert(vb);
        }
    }
    // Extend colliding mangled paths until every one is unique.
    loop {
        let mut changed = false;
        let mut groups: HashMap<Vec<usize>, Vec<usize>> = HashMap::new();
        for (index, path) in paths.iter().enumerate() {
            groups.entry(path.mangled.clone()).or_default().push(index);
        }
        for members in groups.values() {
            if members.len() < 2 {
                continue;
            }
            for &member in members {
                if let Some(next) = paths[member].next.take() {
                    paths[member].mangled.push(next);
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
    paths
}

/// The virtual bases (classes) inside the subtree at `node`.
fn subtree_virtual_bases(
    nodes: &[Node],
    entries: &[Bcd],
    node: usize,
    class_of_td: &dyn Fn(usize) -> Option<usize>,
) -> Vec<usize> {
    let mut out = Vec::new();
    let mut stack = vec![node];
    while let Some(n) = stack.pop() {
        let entry = &entries[nodes[n].entry];
        if entry.pdisp != -1
            && let Some(class) = entry.td.and_then(class_of_td)
        {
            out.push(class);
        }
        stack.extend(nodes[n].children.iter().copied());
    }
    out
}

/// A descriptor candidate, before validation.
struct Candidate {
    va: u64,
    vftable: u64,
    spare: u64,
    name: Result<String, NameError>,
}

impl Candidate {
    fn va(&self) -> u64 {
        self.va
    }
    fn vftable(&self) -> u64 {
        self.vftable
    }
    fn name(&self) -> Option<&str> {
        self.name.as_deref().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bcd(contained: u32) -> Bcd {
        Bcd {
            va: 0,
            td: Some(0),
            td_pointer: 0,
            contained,
            mdisp: 0,
            pdisp: -1,
            vdisp: 0,
            attributes: 0x40,
            chd_va: None,
        }
    }

    /// The rule that decides which `pdisp` is the class's **own** vbptr,
    /// exercised where it has to choose. Review M5: every fixture and every
    /// shipped module has exactly one candidate `pdisp`, so inverting the
    /// rule (`max_by_key` → `min_by_key`) changed nothing anywhere — the
    /// rule that picks between several had never been asked to pick.
    ///
    /// The shape that asks it is a class with two vbptrs: its own, carrying
    /// one entry per virtual base it declares, and a second inherited from
    /// a base that itself has virtual bases. MSVC lays the class's own
    /// vbtable with an entry for every virtual base in the **complete**
    /// object, so the class's own vbptr is the one with the most distinct
    /// `vdisp`s; ties go to the lower offset, which is the one the class
    /// lays first.
    #[test]
    fn the_class_s_own_vbptr_is_the_one_with_the_most_vdisps() {
        let at = |pdisp: i32, vdisp: i32| Bcd {
            pdisp,
            vdisp,
            ..bcd(0)
        };
        // `D : virtual VB`, `VB : virtual X, virtual Base`: D's own vbptr is
        // at 0 with three vbase offsets (VB, X, Base — every virtual base of
        // the complete object); the vbptr D inherits inside the VB subobject
        // sits at 16 and has two.
        let entries = vec![bcd(3), at(0, 4), at(0, 8), at(0, 12), at(16, 4), at(16, 8)];
        assert_eq!(own_vbptr_offset(&entries), 0);
        // The same class laid the other way round — the inherited vbptr
        // first — is still decided by the count, not by the order or the
        // offset.
        let entries = vec![bcd(3), at(8, 4), at(8, 8), at(24, 4), at(24, 8), at(24, 12)];
        assert_eq!(own_vbptr_offset(&entries), 24);
        // A tie goes to the lower offset: two vbptrs with one vdisp each.
        let entries = vec![bcd(2), at(8, 4), at(24, 4)];
        assert_eq!(own_vbptr_offset(&entries), 8);
        // One candidate: the answer whatever the rule.
        assert_eq!(own_vbptr_offset(&[bcd(1), at(0, 4)]), 0);
        // None: no virtual base at all.
        assert_eq!(own_vbptr_offset(&[bcd(1), bcd(0)]), -1);
    }

    #[test]
    fn the_pre_order_tree_follows_num_contained_bases() {
        // Diamond: [D(4), Left(1), Base(0), Right(1), Base(0)]
        let entries = vec![bcd(4), bcd(1), bcd(0), bcd(1), bcd(0)];
        let tree = build_tree(&entries).unwrap();
        let depths: Vec<u32> = tree.iter().map(|n| n.depth).collect();
        assert_eq!(depths, vec![0, 1, 2, 1, 2]);
        assert_eq!(tree[0].children, vec![1, 3]);
        assert_eq!(tree[1].children, vec![2]);
        // Over: self claims 7 in an array of 3.
        assert!(
            build_tree(&[bcd(7), bcd(0), bcd(0)])
                .unwrap_err()
                .contains("numContainedBases 7")
        );
        // Inner: A claims 5 where one follows.
        assert!(
            build_tree(&[bcd(2), bcd(5), bcd(0)])
                .unwrap_err()
                .contains("claims a subtree of 5")
        );
        // A flat read of the diamond would give every entry depth 1; the
        // tree does not.
        assert_ne!(depths.iter().filter(|&&d| d == 1).count(), 4);
    }

    #[test]
    fn descriptor_kinds_follow_the_name_grammar() {
        assert_eq!(descriptor_kind(".?AVFoo@@"), TypeKind::Class);
        assert_eq!(descriptor_kind(".?AUFoo@@"), TypeKind::Struct);
        assert_eq!(descriptor_kind(".?ATFoo@@"), TypeKind::Union);
        assert_eq!(descriptor_kind(".?AW4Foo@@"), TypeKind::Enum);
        assert_eq!(descriptor_kind(".H"), TypeKind::Builtin);
        assert_eq!(descriptor_kind("._N"), TypeKind::Builtin);
        assert!(matches!(
            descriptor_kind(".PEAVFoo@@"),
            TypeKind::Pointer { .. }
        ));
        assert_eq!(
            descriptor_kind(".PEAX"),
            TypeKind::Pointer {
                pointee: None,
                flags: 0
            }
        );
        assert_eq!(descriptor_kind(".P6AXXZ"), TypeKind::Function);
        assert_eq!(descriptor_kind(".$$BY0A@H"), TypeKind::Array);
        assert_eq!(pointee_of(".PEAVFoo@ns@@").as_deref(), Some(".?AVFoo@ns@@"));
        assert_eq!(pointee_of(".PAUBar@@").as_deref(), Some(".?AUBar@@"));
        assert_eq!(pointee_of(".PEAX"), None);
    }
}
