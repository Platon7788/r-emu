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
//!   refused by name under `PE0040` rather than silently); and `size` a
//!   multiple of `align` — the Rust Reference's "Type layout": the size of a
//!   value is always a multiple of its alignment.
//! * **Precision** (wave 6 task 6b, review I-6: `libcrypto-3-x64.dll`, which
//!   has no Rust in it, gave 532 "Rust vtables"): a vtable is a constant, so
//!   a writable section is not read (0 of 482 real ones on this host lie in
//!   one); the drop slot and every method slot are a function's first byte,
//!   never a label inside a function; and a zero-size header with a null
//!   drop slot — `{ NULL, 0, 1 }`, the most common prefix of a
//!   zero-initialised C record — and a `{ code, size, 8, code }` descriptor
//!   record (`esent.dll` has five) are indistinguishable from a vtable by
//!   bytes. So provenance decides: an image that **names its producer** (a
//!   Rich block whose key verifies — the Microsoft linker; the MinGW-w64
//!   runtime's strings — GNU ld) and carries **no Rust evidence** (the
//!   standard library's panic-location paths or the core `unwrap`
//!   messages, [`RUST_EVIDENCE`]) has every header refused, the count
//!   named under `PE0040`. An image that names no producer (lld, a
//!   hand-built image such as the blind fixture) is judged by the shape
//!   alone, and the summary says which of the three held. The limit this
//!   states: a Rust image linked by `link.exe` with `panic_immediate_abort`
//!   and remapped paths leaves no such string, and
//!   its vtables are refused by name, not guessed. Held to zero on
//!   `libcrypto`, `libssl`, `coreclr.dll`, `mshtml.dll` and `esent.dll` in
//!   `tests/pointer_tables_host_oracle.rs`, recall held on this crate's own
//!   test binary and on the kernel's Rust driver `win32kbase_rs.sys`.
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

use super::scan::{
    Found, Module, Scope, Sink, SlotBudget, Stops, WORDS_PER_ASK, find_all, over_sections, words,
};
use super::{
    Abi, RustHeader, SlotKind, SymbolLookup, SymbolSource, VTable, VTableEnd, VTableHeader,
    VTableId, VTableKind,
};
use crate::cancel::{self, Checkpoint};
use crate::diagnostics;
use crate::limits::MAX_RTTI_CANDIDATES;

/// `size` must be below this.
const RUST_SIZE_BELOW: u64 = 1 << 30;
/// `align` must be a power of two at most this.
const RUST_ALIGN_AT_MOST: u64 = 4096;

/// Byte strings only a Rust binary carries: the paths of the standard
/// library's panic locations (`/rustc/<commit>/library/…`, remapped or
/// not) and the core panic messages. Measured 2026-09-21: every Rust image
/// on this host has at least one (this crate's test binaries, the kernel's
/// `win32kbase_rs.sys` — `no_std`, only the `unwrap` message), and none of
/// the C/C++ images the precision leg reads has any.
const RUST_EVIDENCE: &[&[u8]] = &[
    b"/rustc/",
    b"library/core/src/",
    b"library/std/src/",
    b"library/alloc/src/",
    b"called `Option::unwrap()` on a `None` value",
    b"called `Result::unwrap()` on an `Err` value",
];

/// Whether the image carries any [`RUST_EVIDENCE`]. Six searches over every
/// section, asking `checkpoint` between 16 MiB pieces (task R8: 2 GB of
/// search on `msedge.dll`, over 100 ms in one piece); a cancelled search
/// answers `false`, and the scan is refused after.
fn rust_evidence(module: &Module<'_>, checkpoint: &Checkpoint<'_>) -> bool {
    module.sections.iter().any(|section| {
        RUST_EVIDENCE.iter().any(|needle| {
            let finder = memchr::memmem::Finder::new(needle);
            find_all(&finder, &section.bytes, checkpoint)
                .next()
                .is_some()
        })
    })
}

/// The string every MinGW-w64-linked image carries: the runtime's
/// pseudo-relocation failure message (`libcrypto-3-x64.dll`,
/// `libssl-3-x64.dll`, `libstdc++-6.dll` on this host).
const MINGW_RUNTIME: &[u8] = b"Mingw-w64 runtime failure";

/// The toolchain the image names as its producer, when it names one: a
/// Rich block whose key verifies (the Microsoft linker), or the MinGW-w64
/// runtime's strings (GNU ld). `None` for an image that names none — lld,
/// or a hand-built image such as the blind fixture.
fn producer(module: &Module<'_>, checkpoint: &Checkpoint<'_>) -> Option<&'static str> {
    let finder = memchr::memmem::Finder::new(MINGW_RUNTIME);
    if module.rich_verified {
        Some("a verified Rich header (the Microsoft linker)")
    } else if module.sections.iter().any(|section| {
        find_all(&finder, &section.bytes, checkpoint)
            .next()
            .is_some()
    }) {
        Some("the MinGW-w64 runtime's strings (GNU ld)")
    } else {
        None
    }
}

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
    checkpoint: &Checkpoint<'_>,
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
    let scanned: Vec<(Vec<Candidate>, Vec<Refused>)> = over_sections(
        module,
        Scope::Data,
        |section| {
            let mut accepted = Vec::new();
            let mut refused = Vec::new();
            // rustc emits every vtable as a constant: a writable section
            // holds none (measured: 0 of 482 on this host's Rust images),
            // and it is where C function-pointer records live (every false
            // header review I-6 found in `coreclr.dll`, and `libcrypto`'s
            // and `mshtml.dll`'s in `.data`).
            if section.writable {
                return vec![(accepted, refused)];
            }
            // The bytes the words are read from: the section's bytes held,
            // and a halo of zero fill around each stretch of them — not its
            // declared extent (task FUZZ-F1). A window of three words that
            // the scan leaves out is three zero words, which no rule takes.
            let bytes = section.bytes.word_spans(width);
            // Sized up front: a scan that can stop early has no exact size
            // hint, and collecting by doubling would allocate a different
            // set of blocks than the word count asks for.
            let mut all: Vec<u64> = Vec::with_capacity(bytes.len() / width);
            all.extend(words(&section.bytes, width, checkpoint).map(|(_, v)| v));
            for (index, window) in all.windows(3).enumerate() {
                // A code-slot classification per window: tens of
                // nanoseconds, 162 ms over `msedge.dll`'s `.rdata` (task
                // R8), so asked every `WORDS_PER_ASK` windows.
                if index % WORDS_PER_ASK == 0 && checkpoint.poll() {
                    break;
                }
                let (w0, size, align) = (window[0], window[1], window[2]);
                let drop = w0;
                // A drop slot is a function's first byte, never a label in
                // one.
                let drop_ok = w0 == 0
                    || (module.is_code_va(drop)
                        && module.slot_kind(drop, None) != SlotKind::MidFunction);
                if !drop_ok {
                    continue;
                }
                let va =
                    module.base + u64::from(section.rva) + bytes.offset_of(index, width) as u64;
                let size_ok = size < RUST_SIZE_BELOW;
                let align_ok = align.is_power_of_two() && align <= RUST_ALIGN_AT_MOST;
                // The Rust Reference, "Type layout": the size of a value is
                // always a multiple of its alignment.
                let multiple = align_ok && size % align == 0;
                if size_ok && align_ok && multiple {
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
                    } else if !size_ok {
                        format!("size {size:#x} is not below 1 GiB")
                    } else {
                        format!(
                            "size {size} is not a multiple of align {align} (the size of a Rust type always is)"
                        )
                    };
                    refused.push(Refused { va, why });
                }
                if accepted.len() + refused.len() >= MAX_RTTI_CANDIDATES {
                    break;
                }
            }
            vec![(accepted, refused)]
        },
    );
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
                    "the Rust-shaped header at {:#x} is refused: {} (the rule is align a power of two at most {RUST_ALIGN_AT_MOST}, size below 1 GiB and a multiple of align)",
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
    // Only rustc emits a Rust vtable, and every Rust image measured here
    // carries [`RUST_EVIDENCE`]. An image that names the toolchain that
    // linked it and carries none of that evidence was not built from Rust
    // the standard library touched: its header-shaped triples are C records
    // — `{ NULL, 0, 1 }` zero-initialised prefixes (530 of review I-6's 532
    // false headers in `libcrypto-3-x64.dll`), `{ code, 0, 2, code }` in the
    // same image, `{ code, size, 8, code }` descriptor records in
    // `esent.dll` — and none is accepted; the count is named below. An image
    // that names no producer (lld, a hand-built image) is judged by the
    // shape alone, and the summary says so. Every slot is a function's
    // first byte: a label in the middle of a function is no method.
    let evidence = rust_evidence(module, checkpoint);
    let refusing_producer = if evidence {
        None
    } else {
        producer(module, checkpoint)
    };
    let mut kept: Vec<Candidate> = Vec::new();
    let mut no_method = 0usize;
    let mut unevidenced = 0usize;
    let mut mid_function = 0usize;
    let mut stride = checkpoint.stride(cancel::PER_READ);
    for candidate in candidates {
        if stride.tick() {
            break;
        }
        if refusing_producer.is_some() {
            unevidenced += 1;
            continue;
        }
        let (slots, _) = module.walk_slots(
            candidate.va + 3 * w,
            Stops {
                headers: &starts,
                referenced: &HashSet::new(),
            },
            &accept,
            None,
            memory,
            budget,
        );
        if slots.is_empty() {
            no_method += 1;
            continue;
        }
        if slots.iter().any(|s| s.kind == SlotKind::MidFunction) {
            mid_function += 1;
            continue;
        }
        kept.push(candidate);
    }
    if let (true, Some(producer)) = (unevidenced > 0, refusing_producer) {
        sink.note(
            diagnostics::RTTI_CANDIDATE_REJECTED,
            "rust header",
            "the image's Rust-shaped headers".to_string(),
            format!(
                "{unevidenced} Rust-shaped header(s) refused: the image names its producer ({producer}) and carries none of the byte strings rustc's standard library and core panics leave (`/rustc/`, `library/core/src/`, the `unwrap` messages), so a `[drop | null][size][align]` triple here is read as a C record, not a vtable"
            ),
        );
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
        "Rust{}: {examined} header-shaped candidate(s) in read-only sections, {refused_count} refused by the align/size rule, {unevidenced} not examined because the image names a non-Rust producer and carries no Rust evidence, {no_method} with no method slot, {mid_function} with a slot inside a function, {} vtable(s)",
        if evidence {
            " (the image carries Rust evidence)"
        } else if refusing_producer.is_some() {
            ""
        } else {
            " (judged by shape alone: the image carries no Rust evidence and names no producer)"
        },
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
    stops: Stops<'_>,
    symbols: Option<&dyn SymbolLookup>,
    memory: Option<&dyn MemoryTrait>,
    budget: &SlotBudget,
    checkpoint: &Checkpoint<'_>,
) {
    let w = module.width() as u64;
    let starts: HashSet<u64> = found.vtables.iter().map(|v| v.va).collect();
    let accept = |_: u64, value: u64| starts.contains(&value).then_some(SlotKind::TraitVPtr);
    // One vtable's slot walk per iteration (task R8).
    let mut stride = checkpoint.stride(cancel::PER_READ);
    for vtable in &mut found.vtables {
        if stride.tick() {
            return;
        }
        let (slots, ended_by) =
            module.walk_slots(vtable.va + 3 * w, stops, &accept, symbols, memory, budget);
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
