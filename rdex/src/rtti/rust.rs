//! Rust trait-object vtables (wave 6 task 6, Step 4): the shape, and the
//! name when a PDB has one.
//!
//! # The shape, as this host's rustc lays it (1.98.1, measured through
//! real fat pointers in `tests/rtti_host_oracle.rs`)
//!
//! ```text
//! [drop_in_place | null][size][align][methods…]
//! ```
//!
//! * `drop_in_place::<T>` is a code pointer when `T` has drop glue and a
//!   **null** word when it does not (`i32`, `&str`, every `Copy` type, a
//!   ZST without `Drop`) — the brief's `[code, size, align]` misses every
//!   one of those; the rule here is `[null | code, size, align]`.
//! * `size = size_of::<T>()`, below 1 GiB; `align = align_of::<T>()`, a
//!   power of two at most 4096 (`#[repr(align(8192))]` is legal Rust and is
//!   refused by name under `PE0040` rather than silently).
//! * The methods follow in trait order, a supertrait's before the trait's
//!   own; a `where Self: Sized` method has **no** slot (not a null one);
//!   `dyn Trait + Send` is the same object as `dyn Trait`; for a trait with
//!   more than one supertrait, a **pointer to the other supertrait's own
//!   vtable** (trait upcasting) sits after that supertrait's methods — a
//!   data pointer inside the table, [`SlotKind::TraitVPtr`], recognised
//!   because it points at another recognised header.
//! * A header appearing at any slot of a run starts a new table there
//!   (`two_adjacent_vtables`, `fn_slice_then_vtable` in the blind
//!   fixture); a run ends at a null word, a non-code word, a recognised
//!   header of any ABI, or the section end. The bytes alone cannot
//!   separate a vtable's last method from an adjacent `&[fn(); N]`
//!   (`vtable_then_fn_slice`): the slot count is exact only up to the
//!   next recognised header, and the field doc on [`VTable::slots`] says
//!   so for Rust.
//!
//! [`VTable::va`] is what a fat pointer's second word holds: the
//! **header's first word**, not the first method (unlike the C++ ABIs,
//! where a vptr holds the first method slot). The scanner is **x64-only**
//! — the shape rule is width-agnostic but every measurement behind it is
//! `x86_64-pc-windows-msvc`, and a PE32 image is named under `PE0048`
//! rather than scanned with an unmeasured rule.
//!
//! # Names
//!
//! A vtable is a `private unnamed_addr constant`: no public symbol. A PDB
//! carries the pretty debug name `impl$<T, Trait>::vtable$` on the
//! object; [`crate::demangle::rust_trait_path`] turns it into
//! `<T as Trait>` for [`RustHeader::trait_path`]. Without a PDB the header
//! is reported nameless — `SymbolSource::None` — which is the honest
//! answer, not `off_…`.

use std::collections::HashSet;

use remu64::memory::MemoryTrait;

use super::scan::{Found, Module, Scope, Sink, SlotBudget, over_sections, words};
use super::{
    Abi, RustHeader, SlotKind, SymbolLookup, SymbolSource, VTable, VTableEnd, VTableHeader,
    VTableId, VTableKind,
};
use crate::diagnostics;
use crate::limits::MAX_RTTI_CANDIDATES;

/// `size` must be below this.
const RUST_SIZE_BELOW: u64 = 1 << 30;
/// `align` must be a power of two at most this.
const RUST_ALIGN_AT_MOST: u64 = 4096;

/// A header-shaped triple.
struct Candidate {
    va: u64,
    drop_in_place: Option<u64>,
    size: u64,
    align: u64,
}

pub(crate) fn scan(
    module: &Module<'_>,
    _symbols: Option<&dyn SymbolLookup>,
    memory: Option<&dyn MemoryTrait>,
    budget: &SlotBudget,
    sink: &mut Sink,
) -> Found {
    if !module.is_64 {
        sink.note(
            diagnostics::ABI_SCANNER_SKIPPED,
            "rust x86",
            "Rust vtables",
            "the Rust trait-object vtable scanner is x64-only (every shape behind it was measured on x86_64-pc-windows-msvc); this PE32 image was not scanned for Rust vtables",
        );
        return Found::empty(
            "Rust: not scanned (PE32 image; the shape scanner is x64-only)".into(),
        );
    }
    let width = module.width();
    let w = width as u64;
    // Header-shaped triples, and the ones refused by the align/size rule
    // with a code drop slot (the ones worth naming).
    struct Refused {
        va: u64,
        why: String,
    }
    let scanned: Vec<(Vec<Candidate>, Vec<Refused>)> =
        over_sections(module, Scope::Data, |section| {
            let mut accepted = Vec::new();
            let mut refused = Vec::new();
            let bytes = &section.bytes;
            let all: Vec<u64> = words(bytes, width).map(|(_, v)| v).collect();
            for (index, window) in all.windows(3).enumerate() {
                let (w0, size, align) = (window[0], window[1], window[2]);
                let drop = module.rebase(w0);
                let drop_ok = w0 == 0 || module.is_code_va(drop);
                if !drop_ok {
                    continue;
                }
                let va = module.base + u64::from(section.rva) + (index * width) as u64;
                let size_ok = size < RUST_SIZE_BELOW;
                let align_ok = align.is_power_of_two() && align <= RUST_ALIGN_AT_MOST;
                if size_ok && align_ok {
                    accepted.push(Candidate {
                        va,
                        drop_in_place: (w0 != 0).then_some(drop),
                        size,
                        align,
                    });
                } else if w0 != 0
                    && (size_ok || align_ok)
                    && align != 0
                    && align <= RUST_ALIGN_AT_MOST * 16
                {
                    // A code drop slot, one field right and an `align` that is at
                    // least small: a shape refused by one field, worth naming (a
                    // real `#[repr(align(8192))]` type lands here; a code pointer
                    // followed by two arbitrary words does not).
                    // `size` of a 1 GiB-or-more candidate is named only with a
                    // power-of-two align, for the same reason.
                    let why = if !align_ok && align.is_power_of_two() {
                        format!("align {align} exceeds {RUST_ALIGN_AT_MOST}")
                    } else if !align_ok {
                        format!("align {align} is not a power of two")
                    } else {
                        format!("size {size:#x} is not below 1 GiB")
                    };
                    refused.push(Refused { va, why });
                }
                if accepted.len() + refused.len() >= MAX_RTTI_CANDIDATES {
                    break;
                }
            }
            vec![(accepted, refused)]
        });
    let mut candidates: Vec<Candidate> = Vec::new();
    let mut refused_count = 0usize;
    for (accepted, refused) in scanned {
        candidates.extend(accepted);
        for r in refused {
            refused_count += 1;
            sink.note(
                diagnostics::RTTI_CANDIDATE_REJECTED,
                "rust header",
                format!("Rust header candidate at {:#x}", r.va),
                format!(
                    "the Rust-shaped header at {:#x} is refused: {} (the rule is align a power of two at most {RUST_ALIGN_AT_MOST}, size below 1 GiB)",
                    r.va, r.why
                ),
            );
        }
    }
    candidates.sort_by_key(|c| c.va);
    let examined = candidates.len() + refused_count;
    if candidates.is_empty() {
        return Found::empty(format!(
            "Rust: {examined} header-shaped candidate(s), none accepted"
        ));
    }
    // Provisional walk with this ABI's own headers: a candidate with no
    // method slot is not a vtable.
    let starts: HashSet<u64> = candidates.iter().map(|c| c.va).collect();
    let accept = |_: u64, value: u64| starts.contains(&value).then_some(SlotKind::TraitVPtr);
    let mut kept: Vec<Candidate> = Vec::new();
    let mut no_method = 0usize;
    for candidate in candidates {
        let (slots, _) =
            module.walk_slots(candidate.va + 3 * w, &starts, &accept, None, memory, budget);
        if slots.is_empty() {
            no_method += 1;
            continue;
        }
        kept.push(candidate);
    }
    let headers: HashSet<u64> = kept.iter().map(|c| c.va).collect();
    let vtables: Vec<VTable> = kept
        .iter()
        .enumerate()
        .map(|(index, c)| VTable {
            id: VTableId(index as u32),
            va: c.va,
            abi: Abi::Rust,
            class: None,
            for_base: None,
            subobject_offset: 0,
            constructor_displacement: None,
            kind: VTableKind::Complete,
            slots: Vec::new(),
            ended_by: VTableEnd::SectionEnd,
            header: VTableHeader::Rust(RustHeader {
                drop_in_place: c.drop_in_place,
                size: c.size,
                align: c.align,
                trait_path: None,
            }),
            symbol: None,
            symbol_source: SymbolSource::None,
            symbol_va: c.va,
            demangled: None,
            section: module
                .section_of(c.va)
                .map(|s| s.name.clone())
                .unwrap_or_default(),
        })
        .collect();
    let summary = format!(
        "Rust: {examined} header-shaped candidate(s), {refused_count} refused by the align/size rule, {no_method} with no method slot, {} vtable(s)",
        vtables.len()
    );
    Found {
        type_descriptors: Vec::new(),
        classes: Vec::new(),
        all_bases: Vec::new(),
        vtables,
        vtts: Vec::new(),
        headers,
        summary,
    }
}

/// Phase 2: the slot walk with the union of every ABI's headers, and the
/// names from the PDB.
pub(crate) fn walk(
    module: &Module<'_>,
    found: &mut Found,
    headers: &HashSet<u64>,
    symbols: Option<&dyn SymbolLookup>,
    memory: Option<&dyn MemoryTrait>,
    budget: &SlotBudget,
) {
    let w = module.width() as u64;
    let starts: HashSet<u64> = found.vtables.iter().map(|v| v.va).collect();
    let accept = |_: u64, value: u64| starts.contains(&value).then_some(SlotKind::TraitVPtr);
    for vtable in &mut found.vtables {
        let (slots, ended_by) =
            module.walk_slots(vtable.va + 3 * w, headers, &accept, symbols, memory, budget);
        vtable.slots = slots;
        vtable.ended_by = ended_by;
        if let Some(symbol) = symbols.and_then(|s| s.symbol_at(vtable.va)) {
            let trait_path = crate::demangle::rust_trait_path(&symbol);
            vtable.demangled = trait_path.clone();
            if let VTableHeader::Rust(header) = &mut vtable.header {
                header.trait_path = trait_path;
            }
            vtable.symbol = Some(symbol);
            vtable.symbol_source = SymbolSource::Pdb;
        }
    }
}
