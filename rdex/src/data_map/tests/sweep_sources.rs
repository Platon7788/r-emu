//! Task K3h-d: the tests the mutation sweep over the K3 lines of
//! `data_map/sources.rs` asked for. The record is `rdex/tests/mutants.recorded`.

use super::*;
use crate::data_map::sources::{Gathered, Layout, gather};
use crate::pointer_tables::{JumpEntryKind, JumpTableKind, PtrTable, TableEnd, TableShape};
use crate::rtti::{
    Abi, Class, ClassHierarchy, ClassId, HierarchyStatus, MsvcHeader, RttilessVTable, Slot,
    SlotKind, SymbolSource, TypeDescriptor, TypeDescriptorId, TypeInfo, TypeKind, VTable,
    VTableEnd, VTableHeader, VTableId, VTableKind,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

// ===========================================================================
// Builders
// ===========================================================================

/// [`gather`] over `image` with `inputs`, no probe.
fn gathered(image: &PeImage, inputs: &DataMapInputs<'_>, ceilings: &Ceilings) -> Gathered {
    gather(
        &ParsedImage::new(image),
        inputs,
        &DataMapOptions::new(),
        ceilings,
        &Checkpoint::never(),
    )
    .expect("no probe")
}

/// The claims of `gathered` whose kind is `kind`, as `(start, end)`.
fn spans_of(gathered: &Gathered, kind: &ItemKind) -> Vec<(u32, u32)> {
    gathered
        .claims
        .iter()
        .filter(|c| &c.kind == kind)
        .map(|c| (c.start, c.end))
        .collect()
}

/// The one claim of `gathered` starting at `start` whose kind `pick` takes.
fn claim_at(gathered: &Gathered, start: u32, pick: impl Fn(&ItemKind) -> bool) -> Option<&Claim> {
    gathered
        .claims
        .iter()
        .find(|c| c.start == start && pick(&c.kind))
}

/// An x64 image: `.text` at 0x1000 (`ret`s), `.rdata` at 0x2000, `.data`
/// (writable) at 0x3000, and, when `sites` is not empty, `.reloc` at
/// 0x4000 holding one `DIR64` entry per site (every site in one page).
fn reloc_image(rdata: Vec<u8>, data: Vec<u8>, sites: &[u32]) -> PeImage {
    let mut sections = vec![
        (".text", 0x1000, CODE, vec![0xC3; 0x40]),
        (".rdata", 0x2000, RDATA, rdata),
        (".data", 0x3000, DATA, data),
    ];
    let mut directories = Vec::new();
    if let Some(&first) = sites.first() {
        let page = first & !0xFFF;
        let mut block = Vec::new();
        block.extend_from_slice(&page.to_le_bytes());
        let mut entries: Vec<u16> = sites
            .iter()
            .map(|&s| {
                assert_eq!(s & !0xFFF, page, "one page of sites");
                (10u16 << 12) | (s - page) as u16
            })
            .collect();
        if entries.len() % 2 == 1 {
            entries.push(0);
        }
        let size = 8 + 2 * entries.len() as u32;
        block.extend_from_slice(&size.to_le_bytes());
        for e in entries {
            block.extend_from_slice(&e.to_le_bytes());
        }
        directories.push((5usize, 0x4000u32, size));
        sections.push((".reloc", 0x4000, RDATA, block));
    }
    test_image::build(true, &sections, &directories, 0x1000)
}

/// A TypeInfo with nothing in it, for `BASE`.
fn no_types() -> TypeInfo {
    TypeInfo {
        image_base: BASE,
        is_64_bit: true,
        classes: Vec::new(),
        vtables: Vec::new(),
        type_descriptors: Vec::new(),
        vtts: Vec::new(),
        hierarchy: ClassHierarchy::build(&[], Vec::new()),
        abi_seen: Vec::new(),
        sections_scanned: Vec::new(),
        rttiless: Vec::new(),
        diagnostics: crate::diagnostics::Diagnostics::new(),
    }
}

/// `types` with `classes` (each `class <name>`, raw `.?AV<name>@@`).
fn with_classes(mut types: TypeInfo, names: &[&str]) -> TypeInfo {
    types.classes = names
        .iter()
        .zip(0u32..)
        .map(|(name, id)| Class {
            id: ClassId(id),
            abi: Abi::Msvc,
            name: format!("class {name}"),
            raw_name: format!(".?AV{name}@@"),
            type_descriptor: TypeDescriptorId(id),
            type_descriptor_va: 0,
            bases: Vec::new(),
            is_multiple_inheritance: false,
            is_virtual_inheritance: false,
            is_ambiguous_hierarchy: false,
            is_diamond: false,
            has_repeated_base: false,
            raw_hierarchy_flags: Some(0),
            hierarchy_status: HierarchyStatus::Complete,
            vtables: Vec::new(),
            rtti_objects: Vec::new(),
        })
        .collect();
    types.hierarchy = ClassHierarchy::build(&types.classes, vec![Vec::new(); names.len()]);
    types
}

fn slots(count: usize) -> Vec<Slot> {
    (0..count)
        .map(|i| Slot {
            va: BASE + 0x1000 + 0x10 * i as u64,
            kind: SlotKind::FunctionEntry,
            symbol: None,
        })
        .collect()
}

/// An MSVC vftable at `rva` of `count` slots, of class `class`, named
/// `symbol` at `symbol_rva`.
fn msvc_vtable(
    id: u32,
    rva: u32,
    class: Option<u32>,
    count: usize,
    symbol: Option<&str>,
    symbol_rva: u32,
) -> VTable {
    let va = BASE + u64::from(rva);
    VTable {
        id: VTableId(id),
        va,
        abi: Abi::Msvc,
        class: class.map(ClassId),
        for_base: None,
        subobject_offset: 0,
        constructor_displacement: None,
        kind: VTableKind::Complete,
        slots: slots(count),
        ended_by: VTableEnd::SectionEnd,
        header: VTableHeader::Msvc(MsvcHeader {
            col_va: va + 0x100,
            signature: 1,
            offset: 0,
            cd_offset: 0,
            type_descriptor_va: 0,
            class_hierarchy_descriptor_va: 0,
        }),
        symbol: symbol.map(str::to_string),
        symbol_source: SymbolSource::Computed,
        symbol_va: BASE + u64::from(symbol_rva),
        demangled: None,
        section: ".rdata".into(),
    }
}

/// A vtable found without RTTI at `rva`, of `count` slots, bound to
/// `classes` and named `symbols`.
fn rttiless(rva: u32, count: usize, classes: &[&str], symbols: &[&str]) -> RttilessVTable {
    RttilessVTable {
        va: BASE + u64::from(rva),
        classes: classes.iter().map(|c| c.to_string()).collect(),
        for_bases: Vec::new(),
        symbols: symbols.iter().map(|s| s.to_string()).collect(),
        slots: slots(count),
        ended_by: VTableEnd::SectionEnd,
        writes: Vec::new(),
        section: ".rdata".into(),
        tier: Tier::Proven,
        proof: Vec::new(),
    }
}

/// An MSVC type descriptor at `rva` named `raw`, owned by no class.
fn descriptor(id: u32, rva: u32, raw: &str) -> TypeDescriptor {
    TypeDescriptor {
        id: TypeDescriptorId(id),
        abi: Abi::Msvc,
        va: BASE + u64::from(rva),
        raw_name: raw.to_string(),
        name: None,
        kind: TypeKind::Class,
        symbol: format!("??_R0{}@8", &raw[1..]),
        class: None,
        is_internal_linkage: false,
        type_name_va: None,
        vftable: 0,
        spare: 0,
    }
}

/// A pointer table at `rva` of `count` slots shaped `shape`.
fn table(rva: u32, count: usize, shape: TableShape, writable: bool) -> PtrTable {
    let va = BASE + u64::from(rva);
    PtrTable {
        va,
        header_va: va,
        slots: (0..count)
            .map(|i| BASE + 0x1000 + 0x10 * i as u64)
            .collect(),
        shape,
        ended_by: TableEnd::NonPointer { at: va, value: 0 },
        section: ".rdata".into(),
        writable,
    }
}

/// A counting probe that never cancels, and its count.
fn counting() -> (crate::cancel::CancelProbe, Arc<AtomicUsize>) {
    let asked = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&asked);
    (
        Arc::new(move || {
            seen.fetch_add(1, Ordering::Relaxed);
            false
        }),
        asked,
    )
}

// ===========================================================================
// The claim ceiling
// ===========================================================================

/// The claim ceiling keeps exactly its cap of claims: the one that reaches
/// it is dropped, not kept.
#[test]
fn the_claim_ceiling_keeps_exactly_its_cap_and_counts_the_rest() {
    let image = tls_image(Some(XL), 40);
    let all = gathered(&image, &DataMapInputs::new(), &Ceilings::default());
    // Six claims are offered; the `__xl` table then takes the TLS array's.
    assert_eq!(all.claims.len(), 5);
    let offered = 6;
    let capped = gathered(
        &image,
        &DataMapInputs::new(),
        &Ceilings {
            claims: 2,
            ..Ceilings::default()
        },
    );
    assert_eq!(capped.claims.len(), 2, "a cap of 2 keeps 2 claims");
    let found = capped.diagnostics.by_code(DATA_MAP_CEILING);
    assert_eq!(found.len(), 1, "{}", capped.diagnostics);
    let expected = format!("reached {offered}: the {} past the ceiling", offered - 2);
    assert!(
        found[0].message.contains(&expected),
        "expected `{expected}` in: {}",
        found[0].message
    );
}

/// The relocated words share the claim ceiling: each word offered is
/// counted, the words past the ceiling are dropped and counted, and the
/// map names both numbers.
#[test]
fn relocated_words_past_the_claim_ceiling_are_offered_dropped_and_counted() {
    const WORDS: u32 = 64;
    let mut data = Vec::new();
    for i in 0..WORDS {
        put(&mut data, 8 * i as usize, &(BASE + 0x2000).to_le_bytes());
    }
    let sites: Vec<u32> = (0..WORDS).map(|i| 0x3000 + 8 * i).collect();
    let image = reloc_image(vec![0; 0x10], data, &sites);
    let all = gathered(&image, &DataMapInputs::new(), &Ceilings::default());
    assert_eq!(all.words.len(), WORDS as usize, "every site is a word");
    let claims = all.claims.len();
    let cap = claims + 8;
    let capped = gathered(
        &image,
        &DataMapInputs::new(),
        &Ceilings {
            claims: cap,
            ..Ceilings::default()
        },
    );
    assert_eq!(capped.claims.len(), claims, "the claims fit");
    assert_eq!(
        capped.words.len(),
        8,
        "the words fill the ceiling the claims leave"
    );
    let offered = claims + WORDS as usize;
    let dropped = WORDS as usize - 8;
    let found = capped.diagnostics.by_code(DATA_MAP_CEILING);
    assert_eq!(found.len(), 1, "{}", capped.diagnostics);
    let expected = format!("reached {offered}: the {dropped} past the ceiling");
    assert!(
        found[0].message.contains(&expected),
        "expected `{expected}` in: {}",
        found[0].message
    );
    assert!(
        capped.partial.contains(&PartialReason::Ceiling {
            limit: "MAX_DATA_CLAIMS_PER_IMAGE",
            cap: cap as u64,
            reached: offered as u64,
        }),
        "{:?}",
        capped.partial
    );
}

// ===========================================================================
// Names, RVAs, directories
// ===========================================================================

/// A word whose value is the image's end points outside it; the last byte
/// inside is data.
#[test]
fn a_word_pointing_at_the_images_end_points_outside_it() {
    let mut data = Vec::new();
    put(&mut data, 0, &(BASE + 0x5000).to_le_bytes());
    put(&mut data, 8, &(BASE + 0x4FFF).to_le_bytes());
    let image = reloc_image(vec![0; 0x10], data, &[0x3000, 0x3008]);
    assert_eq!(image.size_of_image(), 0x5000);
    let all = gathered(&image, &DataMapInputs::new(), &Ceilings::default());
    let targets: Vec<(u32, PointerTarget)> =
        all.words.iter().map(|w| (w.start, w.target)).collect();
    assert_eq!(
        targets,
        vec![
            (0x3000, PointerTarget::Outside(BASE + 0x5000)),
            (0x3008, PointerTarget::Data(0x4FFF)),
        ]
    );
}

/// The function map's names reach the claims: the SafeSEH table is named
/// as the load config names it.
#[test]
fn a_function_map_symbols_name_is_its_claims_name() {
    const BASE32: u32 = 0x1000_0000;
    let mut rdata = Vec::new();
    put(&mut rdata, 0x00, &0x48u32.to_le_bytes());
    put(&mut rdata, 0x40, &(BASE32 + 0x2100).to_le_bytes());
    put(&mut rdata, 0x44, &2u32.to_le_bytes());
    put(&mut rdata, 0x100, &0x1000u32.to_le_bytes());
    put(&mut rdata, 0x104, &0x1004u32.to_le_bytes());
    rdata.resize(0x200, 0);
    let image = test_image::build(
        false,
        &[
            (".text", 0x1000, CODE, vec![0xC3; 0x10]),
            (".rdata", 0x2000, RDATA, rdata),
        ],
        &[(10, 0x2000, 0x48)],
        0x1000,
    );
    let all = gathered(&image, &DataMapInputs::new(), &Ceilings::default());
    let table = claim_at(&all, 0x2100, |k| {
        matches!(
            k,
            ItemKind::PointerTable {
                shape: PointerTableShape::SafeSehHandlers,
                ..
            }
        )
    })
    .expect("the SafeSEH table's claim");
    assert_eq!(
        table.name,
        Some(ItemName {
            text: "__safe_se_handler_table".to_string(),
            source: NameSource::LoadConfig,
        })
    );
}

/// The debug directory's payloads are claimed where each lies inside the
/// image with a non-zero address and size: the POGO payload is, exactly; a
/// payload with no address (file-only) or one running past the image is
/// not. A data directory that fits the image is claimed whole.
#[test]
fn debug_payloads_and_directories_are_claimed_only_inside_the_image() {
    let mut rdata = Vec::new();
    let payload = pogo(XL);
    let entry = |kind: u32, size: u32, rva: u32| {
        let mut entry = [0u8; 28];
        entry[12..16].copy_from_slice(&kind.to_le_bytes());
        entry[16..20].copy_from_slice(&size.to_le_bytes());
        entry[20..24].copy_from_slice(&rva.to_le_bytes());
        entry
    };
    put(&mut rdata, 0x100, &entry(13, payload.len() as u32, 0x2200));
    put(&mut rdata, 0x100 + 28, &entry(0x77, 0x10, 0));
    put(&mut rdata, 0x100 + 56, &entry(0x78, 0x10_0000, 0x2280));
    put(&mut rdata, 0x200, &payload);
    rdata.resize(0x300, 0);
    let image = test_image::build(
        true,
        &[
            (".text", 0x1000, CODE, vec![0xC3; 0x20]),
            (".rdata", 0x2000, RDATA, rdata),
        ],
        // A resource directory longer than its RVA: its end is a sum.
        &[(6, 0x2100, 3 * 28), (2, 0x1000, 0x1800)],
        0x1000,
    );
    assert_eq!(image.size_of_image(), 0x3000);
    let all = gathered(&image, &DataMapInputs::new(), &Ceilings::default());
    let payloads: Vec<(u32, u32, &ItemKind)> = all
        .claims
        .iter()
        .filter(|c| {
            matches!(
                c.kind,
                ItemKind::Structure(HeaderStructure::DebugPayload { .. })
            )
        })
        .map(|c| (c.start, c.end, &c.kind))
        .collect();
    assert_eq!(
        payloads,
        vec![(
            0x2200,
            0x2200 + payload.len() as u32,
            &ItemKind::Structure(HeaderStructure::DebugPayload { kind: 13 })
        )],
        "only the POGO payload lies inside the image: {}",
        all.diagnostics
    );
    assert_eq!(
        spans_of(
            &all,
            &ItemKind::Structure(HeaderStructure::ResourceDirectory)
        ),
        vec![(0x1000, 0x2800)],
        "a directory that fits the image is claimed whole, however long"
    );
    assert_eq!(
        spans_of(&all, &ItemKind::Structure(HeaderStructure::DebugDirectory)),
        vec![(0x2100, 0x2100 + 3 * 28)],
        "the debug directory itself is"
    );
}

// ===========================================================================
// The TLS callback array inside the `__xl` table
// ===========================================================================

/// The TLS callback array claims of `gathered`, as `(start, end)`.
fn tls_arrays(gathered: &Gathered) -> Vec<(u32, u32)> {
    gathered
        .claims
        .iter()
        .filter(|c| {
            matches!(
                c.kind,
                ItemKind::PointerTable {
                    shape: PointerTableShape::TlsCallbacks,
                    ..
                }
            )
        })
        .map(|c| (c.start, c.end))
        .collect()
}

/// Where the brackets and the directory agree, the `__xl` table holds the
/// directory's array (its body), and the array's own claim is gone; any
/// other claim inside the table's range stays. Without the brackets the
/// array stays, with its one slot.
#[test]
fn the_xl_table_takes_the_tls_array_and_nothing_else_inside_it() {
    let image = tls_image(Some(XL), 40);
    let inside = [table(
        0x2048,
        1,
        TableShape::Unknown {
            code_slots: 1,
            entry_slots: 1,
        },
        true,
    )];
    let all = gathered(
        &image,
        &DataMapInputs::new().pointer_tables(&inside),
        &Ceilings::default(),
    );
    assert_eq!(all.crt_tables.found.len(), 1, "{}", all.diagnostics);
    assert_eq!(tls_arrays(&all), Vec::new(), "the table holds the array");
    assert_eq!(
        spans_of(&all, &ItemKind::CrtTable(CrtTableKind::TlsCallbacks)),
        vec![(0x2040, 0x2058)]
    );
    assert_eq!(
        spans_of(
            &all,
            &ItemKind::PointerTable {
                shape: PointerTableShape::Unknown,
                slots: 1
            }
        ),
        vec![(0x2048, 0x2050)],
        "a claim of another kind inside the table stays"
    );
    // Without the brackets: the directory's array, one callback and its
    // null, one slot.
    let alone = gathered(
        &tls_image(None, 40),
        &DataMapInputs::new(),
        &Ceilings::default(),
    );
    assert_eq!(
        spans_of(
            &alone,
            &ItemKind::PointerTable {
                shape: PointerTableShape::TlsCallbacks,
                slots: 1
            }
        ),
        vec![(0x2048, 0x2058)]
    );
}

/// [`tls_file`] with `.rdata` at `at`: the TLS directory, its array (one
/// callback), its index and the `__xl` brackets' POGO record, all moved.
fn tls_image_at(at: u32) -> PeImage {
    let mut rdata = Vec::new();
    let va = |o: u32| BASE + u64::from(at + o);
    put(&mut rdata, 0x10, &va(0x60).to_le_bytes());
    put(&mut rdata, 0x18, &va(0x48).to_le_bytes());
    put(&mut rdata, 0x48, &(BASE + 0x1000).to_le_bytes());
    let groups = [
        (0x1000, 0x20, ".text$mn"),
        (at + 0x40, 8, ".CRT$XLA"),
        (at + 0x48, 8, ".CRT$XLB"),
        (at + 0x50, 8, ".CRT$XLZ"),
    ];
    let payload = pogo(&groups);
    let mut entry = [0u8; 28];
    entry[12..16].copy_from_slice(&13u32.to_le_bytes());
    entry[16..20].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    entry[20..24].copy_from_slice(&(at + 0x200).to_le_bytes());
    put(&mut rdata, 0x100, &entry);
    put(&mut rdata, 0x200, &payload);
    rdata.resize(0x300, 0);
    test_image::build(
        true,
        &[
            (".text", 0x1000, CODE, vec![0xC3; 0x20]),
            (".rdata", at, RDATA, rdata),
        ],
        &[(9, at, 40), (6, at + 0x100, 28)],
        0x1000,
    )
}

/// An `__xl` table high in a large image: the table's end plus one word is
/// a sum, never a product that overflows.
#[test]
fn an_xl_table_high_in_the_image_takes_its_array_without_overflow() {
    const AT: u32 = 0x2000_0000;
    let image = tls_image_at(AT);
    let all = gathered(&image, &DataMapInputs::new(), &Ceilings::default());
    assert_eq!(all.crt_tables.found.len(), 1, "{}", all.diagnostics);
    assert_eq!(tls_arrays(&all), Vec::new(), "the table holds the array");
    assert_eq!(
        spans_of(&all, &ItemKind::CrtTable(CrtTableKind::TlsCallbacks)),
        vec![(AT + 0x40, AT + 0x58)]
    );
}

// ===========================================================================
// The POGO groups
// ===========================================================================

/// Of two groups that end together, the first stays the one reaching
/// furthest: a third group overlapping both is reported against the
/// first.
#[test]
fn pe0246_an_overlap_is_reported_against_the_first_group_reaching_furthest() {
    let groups: &[(u32, u32, &str)] = &[
        (0x2100, 0x20, ".a"),
        (0x2110, 0x10, ".b"),
        (0x2118, 4, ".c"),
    ];
    let image = tls_image(Some(groups), 40);
    let all = gathered(&image, &DataMapInputs::new(), &Ceilings::default());
    let found: Vec<&str> = all
        .diagnostics
        .by_code(POGO_RANGE_INVALID)
        .iter()
        .map(|f| f.message.as_str())
        .collect();
    let c = "the POGO group `.c` at RVA 0x2118, 0x4 bytes, overlaps `.a` at RVA 0x2100, 0x20 bytes";
    assert!(
        found.iter().any(|m| m.starts_with(c)),
        "expected `{c}` among: {found:#?}"
    );
    assert_eq!(found.len(), 3, "{found:#?}");
}

// ===========================================================================
// The layout
// ===========================================================================

/// A section is executable when it is `MEM_EXECUTE` or `CNT_CODE`, either.
#[test]
fn a_section_is_executable_by_either_flag() {
    let image = test_image::build(
        true,
        &[
            (".x", 0x1000, 0x6000_0000, vec![0xC3; 0x10]),
            (".c", 0x2000, 0x4000_0020, vec![0xC3; 0x10]),
            (".d", 0x3000, RDATA, vec![0; 0x10]),
        ],
        &[],
        0x1000,
    );
    let layout = Layout::of(&image, ValueOrigin::File);
    let executable: Vec<(u32, bool)> = layout.sections.iter().map(|s| (s.0, s.3)).collect();
    assert_eq!(
        executable,
        vec![(0x1000, true), (0x2000, true), (0x3000, false)]
    );
}

// ===========================================================================
// Type recovery's claims
// ===========================================================================

/// Whether any claim of `gathered` stands on an exported name.
fn exported(gathered: &Gathered) -> Vec<(u32, String)> {
    gathered
        .claims
        .iter()
        .flat_map(|c| {
            c.proofs.iter().filter_map(move |p| match p {
                ProofStep::ExportName { name } => Some((c.start, name.clone())),
                _ => None,
            })
        })
        .collect()
}

/// The proven vtable claims of `gathered` at `start` (the pointer-table
/// scan's candidate of the same vtable aside).
fn vtables_at(gathered: &Gathered, start: u32) -> Vec<&Claim> {
    gathered
        .claims
        .iter()
        .filter(|c| {
            c.start == start && c.tier == Tier::Proven && matches!(c.kind, ItemKind::VTable { .. })
        })
        .collect()
}

/// The caller's types are claimed as they state them: a vftable with its
/// class (by its display name, with the caller's id and the RTTI key), named
/// where its symbol resolves at its address point, its meta word for the
/// arbiter; a vftable with no slots is nothing; an MSVC type descriptor
/// owned by no class runs to its name's NUL; a vtable without RTTI bound to
/// one class names it, one shared by two names none. The function map's
/// RTTI symbols are type recovery's: none is claimed as an exported name.
#[test]
fn the_callers_types_are_claimed_with_their_classes_names_and_extents() {
    let image = reloc_image(vec![0; 0x400], vec![0; 0x100], &[]);
    let mut types = with_classes(no_types(), &["ns::Foo"]);
    types.vtables = vec![
        msvc_vtable(0, 0x2100, Some(0), 2, Some("??_7Foo@ns@@6B@"), 0x2100),
        msvc_vtable(
            1,
            0x2140,
            Some(0),
            1,
            Some("??_7Foo@ns@@6B@Other@@@"),
            0x2138,
        ),
        msvc_vtable(2, 0x2180, None, 0, Some("??_7Empty@@6B@"), 0x2180),
    ];
    types.type_descriptors = vec![descriptor(0, 0x3000, ".?AVBar@@")];
    types.rttiless = vec![
        rttiless(0x2200, 2, &["class ns::Bar"], &["??_7Bar@ns@@6B@"]),
        rttiless(0x2240, 1, &["A", "B"], &[]),
    ];
    let all = gathered(
        &image,
        &DataMapInputs::new().types(&types),
        &Ceilings::default(),
    );
    let foo = ClassRef {
        name: "ns::Foo".to_string(),
        id: Some(ClassId(0)),
        key: Some(crate::virtual_calls::ClassKey::RttiName(
            ".?AVns::Foo@@".to_string(),
        )),
    };
    let v0 = vtables_at(&all, 0x2100);
    assert_eq!(v0.len(), 1, "one claim of the vftable at 0x2100");
    assert_eq!(
        (v0[0].end, &v0[0].kind, &v0[0].name, &v0[0].tier),
        (
            0x2110,
            &ItemKind::VTable {
                class: Some(foo.clone())
            },
            &Some(ItemName {
                text: "??_7Foo@ns@@6B@".to_string(),
                source: NameSource::Rtti,
            }),
            &Tier::Proven
        )
    );
    let v1 = vtables_at(&all, 0x2140);
    assert_eq!(v1.len(), 1, "one claim of the vftable at 0x2140");
    assert_eq!(
        (v1[0].end, &v1[0].name),
        (0x2148, &None),
        "a symbol resolving elsewhere names nothing here"
    );
    assert!(
        vtables_at(&all, 0x2180).is_empty(),
        "a vftable with no slots is no claim"
    );
    let metas: Vec<u32> = all.metas.iter().map(|m| m.vftable).collect();
    assert_eq!(
        metas,
        vec![0x2100, 0x2140],
        "one meta word per vftable with slots"
    );
    let td = claim_at(&all, 0x3000, |k| {
        k == &ItemKind::Rtti(RttiObject::TypeDescriptor)
    })
    .expect("the descriptor's claim");
    // pVFTable, spare, then `.?AVBar@@` and its NUL: 8 + 8 + 9 + 1.
    assert_eq!((td.end, &td.extent), (0x3000 + 26, &ItemExtent::Stated));
    let r0 = vtables_at(&all, 0x2200);
    assert_eq!(r0.len(), 1);
    assert_eq!(
        (r0[0].end, &r0[0].kind, &r0[0].name),
        (
            0x2210,
            &ItemKind::VTable {
                class: Some(ClassRef {
                    name: "ns::Bar".to_string(),
                    id: None,
                    key: None,
                })
            },
            &Some(ItemName {
                text: "??_7Bar@ns@@6B@".to_string(),
                source: NameSource::ExportTable,
            })
        )
    );
    let r1 = vtables_at(&all, 0x2240);
    assert_eq!(r1.len(), 1);
    assert_eq!(r1[0].kind, ItemKind::VTable { class: None });
    assert_eq!(
        exported(&all),
        Vec::new(),
        "the image exports nothing: no claim stands on an exported name"
    );
}

/// How many times gathering `image` with `types` asks a probe that never
/// cancels.
fn asks(image: &PeImage, types: &TypeInfo, tables: &[PtrTable]) -> usize {
    let functions = FunctionMap::of(image, None);
    let (probe, asked) = counting();
    let checkpoint = Checkpoint::new(Some(&probe));
    gather(
        &ParsedImage::new(image),
        &DataMapInputs::new()
            .types(types)
            .functions(&functions)
            .pointer_tables(tables),
        &DataMapOptions::new(),
        &Ceilings::default(),
        &checkpoint,
    )
    .expect("the probe never cancels");
    asked.load(Ordering::Relaxed)
}

/// A vtable without RTTI that has no slots is no claim and no unit of the
/// claims' work: a thousand of them in the image ask the probe as often as
/// a thousand outside it.
#[test]
fn rttiless_vtables_without_slots_are_no_work_of_the_claims() {
    let image = reloc_image(vec![0; 0x1000], vec![0; 0x1000], &[]);
    let at = |base: u32| {
        let mut types = no_types();
        types.rttiless = (0..1024u32)
            .map(|i| rttiless(base + 4 * i, 0, &[], &[]))
            .collect();
        types
    };
    let inside = asks(&image, &at(0x2000), &[]);
    let outside = asks(&image, &at(0x10_0000), &[]);
    assert_eq!(
        inside, outside,
        "empty vtables inside the image cost the probe nothing more"
    );
}

/// A pointer table with no slots is no claim and no unit of the claims'
/// work.
#[test]
fn pointer_tables_without_slots_are_no_work_of_the_claims() {
    let image = reloc_image(vec![0; 0x1000], vec![0; 0x1000], &[]);
    let at = |base: u32| -> Vec<PtrTable> {
        (0..1024u32)
            .map(|i| {
                table(
                    base + 4 * i,
                    0,
                    TableShape::Unknown {
                        code_slots: 0,
                        entry_slots: 0,
                    },
                    true,
                )
            })
            .collect()
    };
    let types = no_types();
    let inside = asks(&image, &types, &at(0x2000));
    let outside = asks(&image, &types, &at(0x10_0000));
    assert_eq!(
        inside, outside,
        "empty tables inside the image cost the probe nothing more"
    );
}

/// A cancel while the vptr candidates are held to the code's writes is a
/// cancel: the probe is asked once a stride, and its `true` returns
/// `Cancelled`.
#[test]
fn a_cancel_while_holding_vptr_candidates_to_the_writes_is_returned() {
    let mut claims: Vec<Claim> = (0..2000u32)
        .map(|i| c(0x3000 + 8 * i, 0x3008 + 8 * i, vtable(), Tier::Proven))
        .collect();
    let probe: crate::cancel::CancelProbe = Arc::new(|| true);
    let checkpoint = Checkpoint::new(Some(&probe));
    let result = crate::data_map::sources::vptr_candidates_the_code_rewrites_dropped(
        &mut claims,
        BASE,
        &crate::data_map::references::Found::default(),
        &checkpoint,
    );
    assert_eq!(result, Err(crate::cancel::Cancelled));
    let none = crate::data_map::sources::vptr_candidates_the_code_rewrites_dropped(
        &mut claims,
        BASE,
        &crate::data_map::references::Found::default(),
        &Checkpoint::never(),
    );
    assert_eq!(none, Ok(()), "without a probe the pass runs to the end");
    assert_eq!(claims.len(), 2000, "no claim is a candidate class");
}

/// A candidate class global (a relocated vptr word alone) that another
/// claim holds is that claim's word, and is dropped; one no claim holds is
/// claimed.
#[test]
fn a_vptr_candidate_another_claim_holds_is_dropped_and_one_alone_kept() {
    let mut rdata = vec![0u8; 0x400];
    put(&mut rdata, 0x100, &(BASE + 0x1000).to_le_bytes());
    let mut data = vec![0u8; 0x200];
    // Inside the type descriptor at 0x3000 (its `pVFTable`), and alone.
    put(&mut data, 0x000, &(BASE + 0x2100).to_le_bytes());
    put(&mut data, 0x100, &(BASE + 0x2100).to_le_bytes());
    let image = reloc_image(rdata, data, &[0x3000, 0x3100]);
    let mut types = with_classes(no_types(), &["Foo"]);
    types.vtables = vec![msvc_vtable(0, 0x2100, Some(0), 1, None, 0x2100)];
    types.type_descriptors = vec![descriptor(0, 0x3000, ".?AVFoo@@")];
    let all = gathered(
        &image,
        &DataMapInputs::new().types(&types),
        &Ceilings::default(),
    );
    let candidates: Vec<(u32, u32)> = all
        .claims
        .iter()
        .filter(|c| {
            c.tier == Tier::Candidate
                && matches!(
                    c.kind,
                    ItemKind::Global {
                        ty: GlobalType::Class { .. }
                    }
                )
        })
        .map(|c| (c.start, c.end))
        .collect();
    assert_eq!(
        candidates,
        vec![(0x3100, 0x3108)],
        "the word inside the descriptor is the descriptor's; the one alone is a candidate"
    );
    assert!(
        claim_at(&all, 0x3000, |k| k
            == &ItemKind::Rtti(RttiObject::TypeDescriptor))
        .is_some(),
        "the descriptor holds the first word"
    );
}

// ===========================================================================
// The pointer tables
// ===========================================================================

/// A jump table's entries are as wide as its encoding (a byte-indexed
/// table of absolute 64-bit entries: 8 bytes each); the TLS directory's own
/// array is no table of the scan's; any other function slice is.
#[test]
fn the_scans_tables_are_claimed_at_their_entries_width() {
    let image = reloc_image(vec![0; 0x400], vec![0; 0x100], &[]);
    let tables = [
        table(
            0x2100,
            2,
            TableShape::JumpTable {
                kind: JumpTableKind::ByteIndexed {
                    index_table_va: BASE + 0x2300,
                    index_len: 4,
                    entries: JumpEntryKind::Absolute64,
                },
                sites: Vec::new(),
                holes: Vec::new(),
            },
            false,
        ),
        table(
            0x2200,
            1,
            TableShape::FnSlice {
                len: 1,
                origin: Some(std::borrow::Cow::Borrowed("tls-callbacks")),
            },
            false,
        ),
        table(
            0x2240,
            2,
            TableShape::FnSlice {
                len: 2,
                origin: None,
            },
            false,
        ),
    ];
    let all = gathered(
        &image,
        &DataMapInputs::new().pointer_tables(&tables),
        &Ceilings::default(),
    );
    assert_eq!(
        spans_of(
            &all,
            &ItemKind::PointerTable {
                shape: PointerTableShape::JumpTable,
                slots: 2
            }
        ),
        vec![(0x2100, 0x2110)]
    );
    let slices: Vec<(u32, u32)> = all
        .claims
        .iter()
        .filter(|c| {
            matches!(
                c.kind,
                ItemKind::PointerTable {
                    shape: PointerTableShape::FnSlice,
                    ..
                }
            )
        })
        .map(|c| (c.start, c.end))
        .collect();
    assert_eq!(slices, vec![(0x2240, 0x2250)]);
}

// ===========================================================================
// The function map's data symbols
// ===========================================================================

/// An x64 image exporting each of `names` as data in `.data`, 0x10 apart
/// in sorted order; the export directory at `.rdata` 0x2000.
fn export_image(names: &[&str]) -> (PeImage, Vec<(String, u32)>) {
    let mut sorted: Vec<&str> = names.to_vec();
    sorted.sort_unstable();
    let n = sorted.len() as u32;
    assert!(n <= 32, "the builder's tables hold 32 names");
    let mut rdata = Vec::new();
    put(&mut rdata, 0x0C, &0x2040u32.to_le_bytes());
    put(&mut rdata, 0x10, &1u32.to_le_bytes());
    put(&mut rdata, 0x14, &n.to_le_bytes());
    put(&mut rdata, 0x18, &n.to_le_bytes());
    put(&mut rdata, 0x1C, &0x2080u32.to_le_bytes());
    put(&mut rdata, 0x20, &0x2100u32.to_le_bytes());
    put(&mut rdata, 0x24, &0x2180u32.to_le_bytes());
    put(&mut rdata, 0x40, b"t.dll\0");
    let mut at = 0x200usize;
    let mut placed = Vec::new();
    for (i, name) in sorted.iter().enumerate() {
        let rva = 0x3000 + 0x10 * i as u32;
        put(&mut rdata, 0x80 + 4 * i, &rva.to_le_bytes());
        put(
            &mut rdata,
            0x100 + 4 * i,
            &(0x2000 + at as u32).to_le_bytes(),
        );
        put(&mut rdata, 0x180 + 2 * i, &(i as u16).to_le_bytes());
        put(&mut rdata, at, name.as_bytes());
        put(&mut rdata, at + name.len(), &[0]);
        at += name.len() + 1;
        placed.push((name.to_string(), rva));
    }
    let size = at as u32;
    rdata.resize(at.max(0x400), 0);
    let image = test_image::build(
        true,
        &[
            (".text", 0x1000, CODE, vec![0xC3; 0x10]),
            (".rdata", 0x2000, RDATA, rdata),
            (".data", 0x3000, DATA, vec![0; 0x400]),
        ],
        &[(0, 0x2000, size)],
        0x1000,
    );
    (image, placed)
}

/// What an exported data name states: an RTTI object by its `??_R<n>`
/// prefix (no size), a global of a builtin type with the type's size.
#[test]
fn an_exported_names_kind_and_size_come_from_the_name() {
    let names = [
        ("??_R0?AVFoo@@@8", RttiObject::TypeDescriptor),
        ("??_R1A@?0A@EA@Foo@@8", RttiObject::BaseClassDescriptor),
        ("??_R2Foo@@8", RttiObject::BaseClassArray),
        ("??_R3Foo@@8", RttiObject::ClassHierarchyDescriptor),
        ("??_R4Foo@@6B@", RttiObject::CompleteObjectLocator),
    ];
    let globals = [
        ("?g_bool@@3_NA", "bool", 1),
        ("?g_char@@3DA", "char", 1),
        ("?g_short@@3FA", "short", 2),
        ("?g_int@@3HA", "int", 4),
        ("?g_double@@3NA", "double", 8),
    ];
    let all_names: Vec<&str> = names
        .iter()
        .map(|(n, _)| *n)
        .chain(globals.iter().map(|(n, _, _)| *n))
        .collect();
    let (image, placed) = export_image(&all_names);
    let all = gathered(&image, &DataMapInputs::new(), &Ceilings::default());
    let of = |name: &str| -> &Claim {
        let rva = placed
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, rva)| *rva)
            .expect("placed");
        all.claims
            .iter()
            .find(|c| {
                c.start == rva
                    && c.proofs.contains(&ProofStep::ExportName {
                        name: name.to_string(),
                    })
            })
            .unwrap_or_else(|| panic!("no claim of `{name}` at {rva:#x}"))
    };
    for (name, object) in names {
        let claim = of(name);
        assert_eq!(
            (
                &claim.kind,
                claim.end - claim.start,
                &claim.extent,
                &claim.tier
            ),
            (
                &ItemKind::Rtti(object),
                1,
                &ItemExtent::AtLeast,
                &Tier::Proven
            ),
            "`{name}` is an RTTI object of no stated size"
        );
    }
    for (name, ty, size) in globals {
        let claim = of(name);
        assert_eq!(
            (&claim.kind, claim.end - claim.start, &claim.extent),
            (
                &ItemKind::Global {
                    ty: GlobalType::FromMangledName {
                        type_text: ty.to_string()
                    }
                },
                size,
                &ItemExtent::Stated
            ),
            "`{name}` is a `{ty}` of {size} bytes"
        );
    }
}

/// A Guard table the load config states (not the SafeSEH one) is a header
/// structure, not a table of SafeSEH handlers.
#[test]
fn a_guard_table_other_than_safeseh_is_a_header_structure() {
    let mut rdata = Vec::new();
    put(&mut rdata, 0x00, &0x94u32.to_le_bytes());
    put(&mut rdata, 0x80, &(BASE + 0x2100).to_le_bytes());
    put(&mut rdata, 0x88, &1u64.to_le_bytes());
    put(&mut rdata, 0x90, &0u32.to_le_bytes());
    put(&mut rdata, 0x100, &0x1000u32.to_le_bytes());
    rdata.resize(0x200, 0);
    let image = test_image::build(
        true,
        &[
            (".text", 0x1000, CODE, vec![0xC3; 0x10]),
            (".rdata", 0x2000, RDATA, rdata),
        ],
        &[(10, 0x2000, 0x94)],
        0x1000,
    );
    let all = gathered(&image, &DataMapInputs::new(), &Ceilings::default());
    let at: Vec<(&ItemKind, u32)> = all
        .claims
        .iter()
        .filter(|c| c.start == 0x2100)
        .map(|c| (&c.kind, c.end))
        .collect();
    assert_eq!(
        at,
        vec![(&ItemKind::Structure(HeaderStructure::GuardTable), 0x2104)],
        "{}",
        all.diagnostics
    );
}

// ===========================================================================
// rdex's own type recovery and pointer-table scan
// ===========================================================================

/// An x64 image with MSVC RTTI for `type_info` and `Foo`: `type_info`'s
/// vftable at 0x2008 (one slot), `Foo`'s at 0x2028 (two), their locators
/// at 0x2100 and 0x2120, hierarchy descriptors, base-class arrays and
/// descriptors in `.rdata`, the two type descriptors in `.data` at 0x3000
/// and 0x3040.
fn rtti_image() -> PeImage {
    let mut rdata = vec![0u8; 0x400];
    let w32 = |rdata: &mut Vec<u8>, at: u32, words: &[u32]| {
        for (i, word) in words.iter().enumerate() {
            put(rdata, (at - 0x2000) as usize + 4 * i, &word.to_le_bytes());
        }
    };
    let w64 = |rdata: &mut Vec<u8>, at: u32, words: &[u64]| {
        for (i, word) in words.iter().enumerate() {
            put(rdata, (at - 0x2000) as usize + 8 * i, &word.to_le_bytes());
        }
    };
    // The vftables: the locator's VA, then the slots, then a null.
    w64(&mut rdata, 0x2000, &[BASE + 0x2100, BASE + 0x1000, 0]);
    w64(
        &mut rdata,
        0x2020,
        &[BASE + 0x2120, BASE + 0x1010, BASE + 0x1020, 0],
    );
    // The locators: signature, offset, cdOffset, TD, CHD, self.
    w32(&mut rdata, 0x2100, &[1, 0, 0, 0x3000, 0x2200, 0x2100]);
    w32(&mut rdata, 0x2120, &[1, 0, 0, 0x3040, 0x2220, 0x2120]);
    // The hierarchy descriptors: signature, attributes, count, array.
    w32(&mut rdata, 0x2200, &[0, 0, 1, 0x2240]);
    w32(&mut rdata, 0x2220, &[0, 0, 1, 0x2250]);
    // The arrays, and the base-class descriptors: TD, contained, mdisp,
    // pdisp, vdisp, attributes (BCD_HASPCHD), CHD.
    w32(&mut rdata, 0x2240, &[0x2280]);
    w32(&mut rdata, 0x2250, &[0x22A0]);
    w32(
        &mut rdata,
        0x2280,
        &[0x3000, 0, 0, u32::MAX, 0, 0x40, 0x2200],
    );
    w32(
        &mut rdata,
        0x22A0,
        &[0x3040, 0, 0, u32::MAX, 0, 0x40, 0x2220],
    );
    let mut data = vec![0u8; 0x100];
    for (at, name) in [(0x00usize, ".?AVtype_info@@"), (0x40, ".?AVFoo@@")] {
        put(&mut data, at, &(BASE + 0x2008).to_le_bytes());
        put(&mut data, at + 16, name.as_bytes());
    }
    test_image::build(
        true,
        &[
            (".text", 0x1000, CODE, vec![0xC3; 0x40]),
            (".rdata", 0x2000, RDATA, rdata),
            (".data", 0x3000, DATA, data),
        ],
        &[],
        0x1000,
    )
}

/// Where rdex recovers the types and scans the tables itself, a table's
/// class ids index its own recovery, so the scan's vftable names its class.
#[test]
fn rdexs_own_scan_names_the_class_of_a_vftable_from_rdexs_own_types() {
    let image = rtti_image();
    let all = gathered(&image, &DataMapInputs::new(), &Ceilings::default());
    let scanned: Vec<(u32, &ItemKind)> = all
        .claims
        .iter()
        .filter(|c| c.tier == Tier::Candidate && matches!(c.kind, ItemKind::VTable { .. }))
        .map(|c| (c.start, &c.kind))
        .collect();
    let foo = scanned
        .iter()
        .find(|(start, _)| *start == 0x2028)
        .unwrap_or_else(|| panic!("the scan's vftable of Foo: {scanned:?} {}", all.diagnostics));
    match foo.1 {
        ItemKind::VTable { class: Some(class) } => {
            assert_eq!(class.name, "Foo", "{class:?}");
            assert_eq!(
                class.id, None,
                "rdex's own ids index nothing the caller holds"
            );
        }
        other => panic!("the scan's vftable names no class: {other:?}"),
    }
    assert_eq!(
        exported(&all),
        Vec::new(),
        "the RTTI symbols of the function map are type recovery's, not exported names"
    );
}

// ===========================================================================
// What the dump door reads past the map
// ===========================================================================

/// An x64 image importing `ucrtbase.dll!_crt_atexit` (slot 0x2000) and
/// `_register_onexit_function` (slot 0x2008); the `__xc` table holding an
/// initializer at 0x1300 that hands 0x1040 to the `atexit` wrapper at
/// 0x1340; and two `_register_onexit_function` calls: at 0x1207 (below
/// every certified function) and at 0x1367 (past the wrapper's `ret`,
/// before any other start).
fn onexit_image() -> PeImage {
    let rel = |target: u32, next: u32| ((i64::from(target) - i64::from(next)) as i32).to_le_bytes();
    let mut code = vec![0xC3u8; 0x400];
    let at = |code: &mut Vec<u8>, rva: u32, bytes: &[u8]| put(code, (rva - 0x1000) as usize, bytes);
    // The initializer: lea rcx, [0x1040]; jmp 0x1340.
    let mut init = vec![0x48, 0x8D, 0x0D];
    init.extend_from_slice(&rel(0x1040, 0x1307));
    init.push(0xE9);
    init.extend_from_slice(&rel(0x1340, 0x130C));
    at(&mut code, 0x1300, &init);
    // The wrapper: sub rsp, 28h; call [0x2000]; add rsp, 28h; ret.
    let mut wrapper = vec![0x48, 0x83, 0xEC, 0x28, 0xFF, 0x15];
    wrapper.extend_from_slice(&rel(0x2000, 0x134A));
    wrapper.extend_from_slice(&[0x48, 0x83, 0xC4, 0x28, 0xC3]);
    at(&mut code, 0x1340, &wrapper);
    // lea rcx, [table]; call [0x2008], at each site.
    for (site, table) in [(0x1200u32, 0x2290u32), (0x1360, 0x2280)] {
        let mut call = vec![0x48, 0x8D, 0x0D];
        call.extend_from_slice(&rel(table, site + 7));
        call.extend_from_slice(&[0xFF, 0x15]);
        call.extend_from_slice(&rel(0x2008, site + 13));
        at(&mut code, site, &call);
    }
    let mut rdata = Vec::new();
    for thunks in [0x00usize, 0x20] {
        put(&mut rdata, thunks, &0x2090u64.to_le_bytes());
        put(&mut rdata, thunks + 8, &0x20C0u64.to_le_bytes());
    }
    let mut descriptor = [0u8; 20];
    descriptor[0..4].copy_from_slice(&0x2020u32.to_le_bytes());
    descriptor[12..16].copy_from_slice(&0x2080u32.to_le_bytes());
    descriptor[16..20].copy_from_slice(&0x2000u32.to_le_bytes());
    put(&mut rdata, 0x40, &descriptor);
    put(&mut rdata, 0x80, b"ucrtbase.dll\0");
    put(&mut rdata, 0x92, b"_crt_atexit\0");
    put(&mut rdata, 0xC2, b"_register_onexit_function\0");
    put(&mut rdata, 0x108, &(BASE + 0x1300).to_le_bytes());
    put(&mut rdata, 0x110, &[0; 8]);
    let payload = pogo(&[
        (0x2100, 8, ".CRT$XCA"),
        (0x2108, 8, ".CRT$XCU"),
        (0x2110, 8, ".CRT$XCZ"),
    ]);
    let mut debug = [0u8; 28];
    debug[12..16].copy_from_slice(&13u32.to_le_bytes());
    debug[16..20].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    debug[20..24].copy_from_slice(&0x2200u32.to_le_bytes());
    put(&mut rdata, 0x180, &debug);
    put(&mut rdata, 0x200, &payload);
    rdata.resize(0x300, 0);
    test_image::build(
        true,
        &[
            (".text", 0x1000, CODE, code),
            (".rdata", 0x2000, RDATA, rdata),
        ],
        &[(1, 0x2040, 40), (12, 0x2000, 24), (6, 0x2180, 28)],
        0x1300,
    )
}

/// A `_register_onexit_function` call lies in the `atexit` wrapper when the
/// nearest known start at or below it is the certified wrapper's; one below
/// every certified function does not.
#[test]
fn an_onexit_call_lies_in_the_atexit_wrapper_its_nearest_start_names() {
    let image = onexit_image();
    let all = gather(
        &ParsedImage::new(&image),
        &DataMapInputs::new(),
        &DataMapOptions::new().emulation_certificates(true),
        &Ceilings::default(),
        &Checkpoint::never(),
    )
    .expect("no probe");
    let wrappers: Vec<(u32, CrtWrapperRole)> = all
        .crt_tables
        .wrappers
        .iter()
        .map(|w| (w.function, w.role))
        .collect();
    assert_eq!(
        wrappers,
        vec![(0x1340, CrtWrapperRole::Atexit)],
        "{}",
        all.diagnostics
    );
    let onexit: Vec<(u64, u32, bool)> = all
        .hints
        .onexit
        .iter()
        .map(|(call, atexit)| (call.site, call.table, *atexit))
        .collect();
    assert_eq!(
        onexit,
        vec![
            (BASE + 0x1207, 0x2290, false),
            (BASE + 0x1367, 0x2280, true),
        ],
        "starts {:?}",
        all.hints.function_starts
    );
}

/// A function map read back through `serde` can carry a vtable symbol whose
/// name the export table gave (rdex's own builds give that kind only from
/// type recovery): only type recovery's vtables are left to type recovery,
/// and this one is claimed by its exported name.
#[cfg(feature = "serde")]
#[test]
fn a_vtable_symbol_the_export_table_named_is_claimed_by_its_name() {
    let (image, placed) = export_image(&["??_7Foo@@6B@"]);
    let built = FunctionMap::of(&image, None);
    let mut wire = serde_json::to_value(&built).expect("the map serialises");
    let data = wire["data"].as_array_mut().expect("the data symbols");
    let symbol = data
        .iter_mut()
        .find(|s| s["name"] == "??_7Foo@@6B@")
        .expect("the exported symbol");
    assert_eq!(symbol["source"], "ExportTable");
    symbol["kind"] = serde_json::Value::from("VTable");
    let functions: FunctionMap = serde_json::from_value(wire).expect("the map reads back");
    let all = gathered(
        &image,
        &DataMapInputs::new().functions(&functions),
        &Ceilings::default(),
    );
    assert_eq!(placed[0].1, 0x3000);
    assert_eq!(
        exported(&all),
        vec![(0x3000, "??_7Foo@@6B@".to_string())],
        "the exported vtable symbol is claimed"
    );
}
