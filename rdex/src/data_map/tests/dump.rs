//! The dump door (task K3g): a map laid by hand, a dump faked by hand
//! ([`DumpSource`]), one test per code (`PE0254`, `PE0255`, `PE0261`), the
//! census join both ways, the measured onexit encoding, and the hostile
//! shapes the task names: a module mostly not captured, a census with many
//! objects at one global, an onexit table pointing into itself, an image at
//! the top of the address space.

use super::*;
use crate::data_map::crt::OnexitCall;
use crate::data_map::dump::{DumpCeilings, DumpSource, Facts, Section, apply, decode};
use crate::diagnostics::{
    CRT_ENTRY_NOT_FUNCTION, DATA_MAP_CEILING, DATA_MAP_SOURCE_REFUSED, DATA_NOT_CAPTURED,
    INITIALIZER_CLASS_CONTESTED, ONEXIT_TABLE_FOREIGN, ONEXIT_TABLE_UNDECODABLE,
};
use crate::objects::{
    Census, ClassExactness, ObjectExtent, ObjectLocation, ObjectProof, ObjectState, ObjectTier,
    ReportedObject,
};

const BASE: u64 = 0x7ff6_0000_0000;
/// `.data` (writable), `.rdata` (read-only), `.text`.
const DATA: u32 = 0x1000;
const RDATA: u32 = 0x2000;
const TEXT: u32 = 0x3000;
const END: u32 = 0x4000;
/// The measured x64 key: `ucrtbase.dll`'s `__security_cookie` in the heap
/// witness's dump, which both DLLs' empty tables hold (`encode(null)`).
const COOKIE: u64 = 0x0000_2b05_c879_266d;
const CRT_BASE: u64 = 0x7ff9_1000_0000;

/// A dump laid by hand: captured regions with their bytes, the module's
/// file, and the CRT module's cookie.
struct Fake {
    regions: Vec<(u64, Vec<u8>)>,
    captured: Vec<(u64, u64)>,
    file: Option<Vec<u8>>,
    /// Where the file stands in (task K3h-g); empty unless a test says.
    served: Vec<(u64, u64)>,
    cookie: Result<(u64, u64), String>,
}

impl Fake {
    fn new(file: Option<Vec<u8>>) -> Fake {
        Fake {
            regions: Vec::new(),
            captured: Vec::new(),
            file,
            served: Vec::new(),
            cookie: Ok((CRT_BASE, COOKIE)),
        }
    }

    /// Capture `bytes` at `va`.
    fn capture(mut self, va: u64, bytes: Vec<u8>) -> Fake {
        let end = va
            .checked_add(bytes.len() as u64)
            .expect("a fake region fits");
        self.captured.push((va, end));
        self.captured.sort_unstable();
        self.regions.push((va, bytes));
        self
    }
}

impl DumpSource for Fake {
    fn captured(&self) -> &[(u64, u64)] {
        &self.captured
    }

    fn read_dump(&self, va: u64, buf: &mut [u8]) -> bool {
        for (i, byte) in buf.iter_mut().enumerate() {
            let Some(at) = va.checked_add(i as u64) else {
                return false;
            };
            let Some((start, bytes)) = self
                .regions
                .iter()
                .find(|(s, b)| at >= *s && at - s < b.len() as u64)
            else {
                return false;
            };
            *byte = bytes[(at - start) as usize];
        }
        true
    }

    fn read_file(&self, rva: u32, buf: &mut [u8]) -> bool {
        let Some(file) = &self.file else {
            return false;
        };
        match file.get(rva as usize..rva as usize + buf.len()) {
            Some(bytes) => {
                buf.copy_from_slice(bytes);
                true
            }
            None => false,
        }
    }

    fn served(&self) -> &[(u64, u64)] {
        &self.served
    }

    fn has_file(&self) -> bool {
        self.file.is_some()
    }

    fn cookie_of_module_at(&self, va: u64) -> Result<(u64, u64), String> {
        if va < CRT_BASE {
            return Err(format!("{va:#x} lies in no module the dump lists"));
        }
        self.cookie.clone()
    }
}

fn facts(is_dll: bool) -> Facts {
    Facts {
        width: 8,
        is_dll,
        sections: vec![
            Section {
                name: ".data".into(),
                start: DATA,
                end: RDATA,
                writable: true,
                executable: false,
            },
            Section {
                name: ".rdata".into(),
                start: RDATA,
                end: TEXT,
                writable: false,
                executable: false,
            },
            Section {
                name: ".text".into(),
                start: TEXT,
                end: END,
                writable: false,
                executable: true,
            },
        ],
        crt_atexit_import: true,
    }
}

fn item(start: u32, end: u32, kind: ItemKind, tier: Tier) -> DataItem {
    DataItem {
        start,
        end,
        extent: ItemExtent::Stated,
        kind,
        name: None,
        tier,
        proofs: Vec::new(),
        repeated_proofs: Vec::new(),
        contested: Vec::new(),
        children: Vec::new(),
        value: ValueOrigin::File,
        current: None,
    }
}

fn unknown(start: u32, end: u32) -> DataItem {
    item(
        start,
        end,
        ItemKind::Unknown {
            width: Width::NotAccessed,
        },
        Tier::Proven,
    )
}

fn class(name: &str) -> ClassRef {
    ClassRef {
        name: name.into(),
        id: None,
        key: None,
    }
}

fn class_global(start: u32, name: &str) -> DataItem {
    item(
        start,
        start + 16,
        ItemKind::Global {
            ty: GlobalType::Class {
                class: class(name),
                exactness: ClassExactness::Exact,
            },
        },
        Tier::Inferred,
    )
}

fn vtable(start: u32, name: &str) -> DataItem {
    item(
        start,
        start + 16,
        ItemKind::VTable {
            class: Some(class(name)),
        },
        Tier::Proven,
    )
}

fn map_of(base: u64, items: Vec<DataItem>) -> DataMap {
    DataMap {
        base,
        items,
        crt_tables: CrtTables::default(),
        atexit: Vec::new(),
        diagnostics: Diagnostics::new(),
        status: DataMapStatus::Complete,
    }
}

fn object(start: u64, vftable: u64) -> ReportedObject {
    ReportedObject {
        width: 8,
        start,
        state: ObjectState::Live,
        tier: ObjectTier::Observed,
        location: ObjectLocation::Global,
        class_vftable: vftable,
        exactness: ClassExactness::Exact,
        proofs: vec![ObjectProof::Global],
        lifecycle: None,
        end: start + 8,
        extent: ObjectExtent::Vptrs,
    }
}

fn run(
    map: &mut DataMap,
    hints: &DumpHints,
    facts: &Facts,
    fake: &Fake,
    census: Option<&Census>,
    ceilings: &DumpCeilings,
) {
    apply(
        map,
        hints,
        facts,
        fake,
        census,
        &DataMapOptions::new().dump_identity("test.dmp", "ab12"),
        ceilings,
        &Checkpoint::never(),
    )
    .expect("no probe");
}

fn codes(map: &DataMap) -> Vec<&'static str> {
    map.diagnostics().entries.iter().map(|e| e.code).collect()
}

/// The codes, without the `PE0261`s and `PE0255`s the fakes' partial
/// captures and EXE images give beside what a test is about.
fn findings(map: &DataMap) -> Vec<&'static str> {
    codes(map)
        .into_iter()
        .filter(|c| *c != DATA_NOT_CAPTURED && *c != ONEXIT_TABLE_FOREIGN)
        .collect()
}

fn le(words: &[u64]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}

fn encode(p: u64, cookie: u64) -> u64 {
    p.rotate_left((cookie % 64) as u32) ^ cookie
}

fn file() -> Vec<u8> {
    vec![0u8; END as usize]
}

// ===========================================================================
// The encoding (measured 2026-10-09)
// ===========================================================================

#[test]
fn the_measured_key_decodes_what_the_crt_stored() {
    // Both DLLs' empty tables held the CRT's cookie itself: encode(null).
    assert_eq!(decode(COOKIE, COOKIE, 8), 0);
    // And every value round-trips, on both widths.
    for p in [0x7ff9_0fdd_25c0u64, 0x1000, !7] {
        assert_eq!(decode(encode(p, COOKIE), COOKIE, 8), p);
    }
    let c32 = 0xab77_df4fu64;
    assert_eq!(decode(c32, c32, 4), 0, "x86: the tables held 0xab77df4f");
    let enc32 = u64::from((0x7144_2640u32).rotate_left((c32 as u32) % 32) ^ c32 as u32);
    assert_eq!(decode(enc32, c32, 4), 0x7144_2640);
}

// ===========================================================================
// Values
// ===========================================================================

#[test]
fn values_tell_the_dump_from_the_file_and_the_file_stands_in_for_read_only_bytes() {
    let mut f = file();
    f[DATA as usize] = 1;
    let fake = Fake::new(Some(f)).capture(BASE + u64::from(DATA), {
        let mut b = vec![0u8; 0x20];
        b[0] = 1; // equal to the file at DATA
        b[0x10] = 9; // differs at DATA + 0x10
        b
    });
    let mut map = map_of(
        BASE,
        vec![
            unknown(DATA, DATA + 8),
            unknown(DATA + 0x10, DATA + 0x18),
            unknown(DATA + 0x100, DATA + 0x108),
            unknown(RDATA, RDATA + 8),
        ],
    );
    run(
        &mut map,
        &DumpHints::default(),
        &facts(true),
        &fake,
        None,
        &DumpCeilings::default(),
    );
    let values: Vec<ValueOrigin> = map.items().iter().map(|i| i.value).collect();
    assert_eq!(
        values,
        vec![
            ValueOrigin::DumpEqualsFile,
            ValueOrigin::DumpDiffers,
            ValueOrigin::NotCaptured,
            ValueOrigin::File,
        ]
    );
    let first = map.items()[0].current.as_ref().expect("captured");
    assert_eq!(first.word, Some(1));
    assert!(!first.truncated);
    assert_eq!(map.items()[1].current.as_ref().unwrap().word, Some(9));
    assert!(map.items()[2].current.is_none(), "not captured: no value");
    assert_eq!(map.items()[3].current.as_ref().unwrap().word, Some(0));
}

#[test]
fn pe0261_names_a_writable_section_the_dump_does_not_capture() {
    let fake = Fake::new(Some(file())).capture(BASE + u64::from(DATA), vec![0; 0x100]);
    let mut map = map_of(BASE, vec![unknown(DATA, DATA + 8)]);
    run(
        &mut map,
        &DumpHints::default(),
        &facts(true),
        &fake,
        None,
        &DumpCeilings::default(),
    );
    assert_eq!(codes(&map), vec![DATA_NOT_CAPTURED]);
    let entry = &map.diagnostics().entries[0];
    assert!(
        entry.message.contains("3840 of the 4096 bytes") && entry.message.contains(".data"),
        "{entry}"
    );
}

#[test]
fn hostile_a_module_mostly_not_captured_gives_not_captured_values_and_no_guess() {
    // One page of .data captured out of a 16 MiB section; no file at all.
    let mut f = facts(true);
    f.sections[0].end = DATA + 0x100_0000;
    f.sections[1].start = DATA + 0x100_0000;
    f.sections[1].end = DATA + 0x100_1000;
    f.sections.truncate(2);
    let fake = Fake::new(None).capture(BASE + u64::from(DATA), vec![7; 0x1000]);
    let mut items = Vec::new();
    for i in 0..2048u32 {
        items.push(unknown(DATA + i * 0x2000, DATA + i * 0x2000 + 0x2000));
    }
    let mut map = map_of(BASE, items);
    run(
        &mut map,
        &DumpHints::default(),
        &f,
        &fake,
        None,
        &DumpCeilings::default(),
    );
    let not_captured = map
        .items()
        .iter()
        .filter(|i| i.value == ValueOrigin::NotCaptured)
        .count();
    assert_eq!(not_captured, 2048, "every item misses bytes, the first too");
    assert!(map.items().iter().all(|i| i.current.is_none()));
    // Both sections are reported: no file stands in for the read-only one.
    assert_eq!(
        codes(&map),
        vec![DATA_NOT_CAPTURED, DATA_NOT_CAPTURED],
        "{}",
        map.diagnostics()
    );
}

#[test]
fn the_compare_ceiling_is_charged_before_each_read_and_leaves_the_map_partial() {
    let fake = Fake::new(Some(file())).capture(BASE + u64::from(DATA), vec![0; 0x1000]);
    let mut map = map_of(
        BASE,
        vec![
            unknown(DATA, DATA + 0x800),
            unknown(DATA + 0x800, DATA + 0x1000),
        ],
    );
    run(
        &mut map,
        &DumpHints::default(),
        &facts(true),
        &fake,
        None,
        &DumpCeilings {
            compare_bytes: 0x900,
            ..DumpCeilings::default()
        },
    );
    assert_eq!(map.items()[0].value, ValueOrigin::DumpEqualsFile);
    assert_eq!(
        map.items()[1].value,
        ValueOrigin::Memory,
        "past the ceiling"
    );
    assert!(codes(&map).contains(&DATA_MAP_CEILING));
    assert!(matches!(
        map.status(),
        DataMapStatus::Partial(reasons) if reasons.iter().any(|r| matches!(
            r,
            PartialReason::Ceiling { limit: "MAX_DATA_DUMP_COMPARE_BYTES", reached: 0x800, .. }
        ))
    ));
}

#[test]
fn a_pointer_value_carries_the_edge_to_the_census_object_it_points_into() {
    let heap = 0x0000_01ee_c392_5da0u64;
    let fake = Fake::new(Some(file())).capture(BASE + u64::from(DATA), le(&[heap + 4]));
    let census = Census::of_objects(vec![ReportedObject {
        end: heap + 0x20,
        location: ObjectLocation::Heap,
        ..object(heap, BASE + u64::from(RDATA))
    }]);
    let mut map = map_of(
        BASE,
        vec![item(
            DATA,
            DATA + 8,
            ItemKind::Pointer {
                target: PointerTarget::Outside(0),
            },
            Tier::Proven,
        )],
    );
    run(
        &mut map,
        &DumpHints::default(),
        &facts(true),
        &fake,
        Some(&census),
        &DumpCeilings::default(),
    );
    let value = map.items()[0].current.as_ref().expect("captured");
    assert_eq!(value.word, Some(heap + 4));
    assert_eq!(
        value.points_into,
        Some(ObjectEdge {
            start: heap,
            width: 8
        })
    );
}

// ===========================================================================
// The census join
// ===========================================================================

#[test]
fn a_census_object_of_the_same_class_makes_the_global_observed() {
    let g = BASE + u64::from(DATA);
    let vt = BASE + u64::from(RDATA);
    let fake = Fake::new(Some(file())).capture(g, le(&[vt, 0]));
    let census = Census::of_objects(vec![object(g, vt)]);
    let mut map = map_of(BASE, vec![class_global(DATA, "Foo"), vtable(RDATA, "Foo")]);
    run(
        &mut map,
        &DumpHints::default(),
        &facts(false),
        &fake,
        Some(&census),
        &DumpCeilings::default(),
    );
    let global = &map.items()[0];
    assert_eq!(global.tier.name(), "observed");
    assert!(
        global
            .proofs
            .iter()
            .any(|p| p.rule_id() == "init.census-global")
    );
    assert!(findings(&map).is_empty(), "{}", map.diagnostics());
}

#[test]
fn a_census_object_of_another_class_contests_the_global_with_pe0252_and_picks_neither() {
    let g = BASE + u64::from(DATA);
    let vt_other = BASE + u64::from(RDATA) + 0x40;
    let fake = Fake::new(Some(file())).capture(g, le(&[vt_other, 0]));
    let census = Census::of_objects(vec![object(g, vt_other)]);
    let mut map = map_of(
        BASE,
        vec![
            class_global(DATA, "Foo"),
            vtable(RDATA, "Foo"),
            vtable(RDATA + 0x40, "Bar"),
        ],
    );
    run(
        &mut map,
        &DumpHints::default(),
        &facts(false),
        &fake,
        Some(&census),
        &DumpCeilings::default(),
    );
    let global = &map.items()[0];
    assert!(matches!(global.kind, ItemKind::Unknown { .. }), "no pick");
    assert_eq!(global.contested.len(), 2);
    assert!(
        global
            .contested
            .iter()
            .all(|c| c.code == Some(INITIALIZER_CLASS_CONTESTED))
    );
    let names: Vec<String> = global
        .contested
        .iter()
        .filter_map(|c| match &c.kind {
            ItemKind::Global {
                ty: GlobalType::Class { class, .. },
            } => Some(class.name.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(names, vec!["Foo".to_string(), "Bar".to_string()]);
    assert_eq!(findings(&map), vec![INITIALIZER_CLASS_CONTESTED]);
}

#[test]
fn hostile_a_census_with_many_objects_at_one_global_is_charged_object_by_object() {
    let g = BASE + u64::from(DATA);
    let vt = BASE + u64::from(RDATA);
    let fake = Fake::new(Some(file())).capture(g, le(&[vt, 0]));
    // 10 000 objects at one start: no census makes this, a hostile one can.
    let census = Census::of_objects((0..10_000).map(|_| object(g, vt)).collect());
    let mut map = map_of(BASE, vec![class_global(DATA, "Foo"), vtable(RDATA, "Foo")]);
    run(
        &mut map,
        &DumpHints::default(),
        &facts(false),
        &fake,
        Some(&census),
        &DumpCeilings {
            join_objects: 64,
            ..DumpCeilings::default()
        },
    );
    assert_eq!(
        map.items()[0].tier,
        Tier::Inferred,
        "the ceiling decides nothing"
    );
    assert!(codes(&map).contains(&DATA_MAP_CEILING));
    assert!(matches!(
        map.status(),
        DataMapStatus::Partial(reasons) if reasons.iter().any(|r| matches!(
            r,
            PartialReason::Ceiling { limit: "MAX_DATA_CENSUS_JOIN_OBJECTS", reached: 64, .. }
        ))
    ));
}

// ===========================================================================
// The onexit table
// ===========================================================================

/// A DLL whose table at `.data + 0x100` the call at `.text` locates.
fn onexit_hints(atexit: bool) -> DumpHints {
    DumpHints {
        onexit: vec![(
            OnexitCall {
                site: BASE + u64::from(TEXT) + 0x20,
                table: DATA + 0x100,
                slot: RDATA + 0x800,
            },
            atexit,
        )],
        function_starts: vec![TEXT, TEXT + 0x40, TEXT + 0x80],
    }
}

/// The dump of that DLL: the import slot naming the CRT, the table, and its
/// array at `heap`, encoded with the CRT's cookie.
fn onexit_dump(heap: u64, first: u64, last: u64, end: u64, entries: &[u64]) -> Fake {
    let table = BASE + u64::from(DATA) + 0x100;
    let mut data = vec![0u8; 0x100];
    data.extend(le(&[
        encode(first, COOKIE),
        encode(last, COOKIE),
        encode(end, COOKIE),
    ]));
    let encoded: Vec<u64> = entries.iter().map(|e| encode(*e, COOKIE)).collect();
    let fake = Fake::new(Some(file()))
        .capture(BASE + u64::from(DATA), data)
        .capture(BASE + u64::from(RDATA) + 0x800, le(&[CRT_BASE + 0x1234]));
    let _ = table;
    if encoded.is_empty() {
        fake
    } else {
        fake.capture(heap, le(&encoded))
    }
}

#[test]
fn a_dlls_onexit_table_decodes_to_its_registrations_in_order() {
    let heap = 0x0000_01ee_0000_1000u64;
    let f0 = BASE + u64::from(TEXT) + 0x40;
    let f1 = BASE + u64::from(TEXT) + 0x80;
    let fake = onexit_dump(heap, heap, heap + 16, heap + 32, &[f0, f1]);
    let mut map = map_of(BASE, vec![unknown(DATA + 0x100, DATA + 0x118)]);
    run(
        &mut map,
        &onexit_hints(true),
        &facts(true),
        &fake,
        None,
        &DumpCeilings::default(),
    );
    assert!(findings(&map).is_empty(), "{}", map.diagnostics());
    let decoded: Vec<(u32, AtexitSource)> = map
        .atexit()
        .iter()
        .map(|r| (r.function, r.source))
        .collect();
    assert_eq!(
        decoded,
        vec![
            (
                TEXT + 0x40,
                AtexitSource::DumpTable {
                    slot: 0,
                    table: DATA + 0x100
                }
            ),
            (
                TEXT + 0x80,
                AtexitSource::DumpTable {
                    slot: 1,
                    table: DATA + 0x100
                }
            ),
        ]
    );
    assert!(map.atexit().iter().all(|r| r.tier.name() == "observed"));
    let table = &map.items()[0];
    assert_eq!(
        table.kind,
        ItemKind::Global {
            ty: GlobalType::OnexitTable
        }
    );
    assert_eq!(table.type_text().as_deref(), Some("_onexit_table_t"));
}

#[test]
fn pe0254_refuses_a_table_whose_entry_is_no_function_and_reports_none_of_it() {
    let heap = 0x0000_01ee_0000_1000u64;
    let f0 = BASE + u64::from(TEXT) + 0x40;
    // The second entry decodes into .data: no function by any evidence.
    let fake = onexit_dump(
        heap,
        heap,
        heap + 16,
        heap + 16,
        &[f0, BASE + u64::from(DATA)],
    );
    let mut map = map_of(BASE, vec![unknown(DATA + 0x100, DATA + 0x118)]);
    run(
        &mut map,
        &onexit_hints(true),
        &facts(true),
        &fake,
        None,
        &DumpCeilings::default(),
    );
    assert_eq!(findings(&map), vec![ONEXIT_TABLE_UNDECODABLE]);
    assert!(map.atexit().is_empty(), "never a guessed entry");
    assert!(matches!(map.items()[0].kind, ItemKind::Unknown { .. }));
}

/// Task K3h: a corrupted table whose words decode, under the right key, to
/// addresses inside `.text` that no function starts at. The CRT's contract
/// (it calls every entry) makes them decodable, not functions: each is kept
/// as a `Candidate` with a `PE0249`, never `Observed`, and the table's item
/// is a `Candidate` too. An entry the function map starts, or a static
/// `atexit` registration names, stays `Observed` beside them.
#[test]
fn hostile_a_corrupted_table_decoding_to_code_that_is_no_function_start_gives_candidates() {
    let heap = 0x0000_01ee_0000_1000u64;
    let text = |offset: u32| BASE + u64::from(TEXT + offset);
    // 0x13 and 0x57 lie inside `.text`, between the starts 0x00, 0x40 and
    // 0x80; 0x40 is a start; 0x63 is no start but a static registration
    // names it.
    let entries = [text(0x13), text(0x40), text(0x57), text(0x63)];
    let fake = onexit_dump(heap, heap, heap + 32, heap + 32, &entries);
    let mut map = map_of(BASE, vec![unknown(DATA + 0x100, DATA + 0x118)]);
    map.atexit.push(AtexitRegistration {
        function: TEXT + 0x63,
        source: AtexitSource::Static {
            initializer: TEXT + 0x80,
        },
        destroys: None,
        tier: Tier::Inferred,
        proofs: Vec::new(),
    });
    run(
        &mut map,
        &onexit_hints(true),
        &facts(true),
        &fake,
        None,
        &DumpCeilings::default(),
    );
    assert_eq!(
        findings(&map),
        vec![CRT_ENTRY_NOT_FUNCTION],
        "{}",
        map.diagnostics()
    );
    let message = &map.diagnostics().by_code(CRT_ENTRY_NOT_FUNCTION)[0].message;
    assert!(message.starts_with("2 entr(ies)"), "{message}");
    let decoded: Vec<(u32, &'static str)> = map
        .atexit()
        .iter()
        .filter(|r| matches!(r.source, AtexitSource::DumpTable { .. }))
        .map(|r| (r.function, r.tier.name()))
        .collect();
    assert_eq!(
        decoded,
        vec![
            (TEXT + 0x13, "candidate"),
            (TEXT + 0x40, "observed"),
            (TEXT + 0x57, "candidate"),
            (TEXT + 0x63, "observed"),
        ],
        "an executable-section address alone is never Inferred or better"
    );
    let table = &map.items()[0];
    assert_eq!(
        table.kind,
        ItemKind::Global {
            ty: GlobalType::OnexitTable
        }
    );
    assert_eq!(
        table.tier,
        Tier::Candidate,
        "one weak entry weakens the table"
    );
    // Every entry a function start: the table is Observed, and no PE0249.
    let fake = onexit_dump(heap, heap, heap + 16, heap + 16, &[text(0x40), text(0x80)]);
    let mut map = map_of(BASE, vec![unknown(DATA + 0x100, DATA + 0x118)]);
    run(
        &mut map,
        &onexit_hints(true),
        &facts(true),
        &fake,
        None,
        &DumpCeilings::default(),
    );
    assert!(findings(&map).is_empty(), "{}", map.diagnostics());
    assert_eq!(map.items()[0].tier.name(), "observed");
}

#[test]
fn hostile_an_onexit_table_pointing_into_itself_is_refused() {
    let table = BASE + u64::from(DATA) + 0x100;
    let fake = onexit_dump(0, table, table + 16, table + 24, &[]);
    let mut map = map_of(BASE, vec![unknown(DATA + 0x100, DATA + 0x118)]);
    run(
        &mut map,
        &onexit_hints(true),
        &facts(true),
        &fake,
        None,
        &DumpCeilings::default(),
    );
    assert_eq!(findings(&map), vec![ONEXIT_TABLE_UNDECODABLE]);
    assert!(
        map.diagnostics()
            .entries
            .iter()
            .any(|e| e.message.contains("overlaps the table itself")),
        "{}",
        map.diagnostics()
    );
    assert!(map.atexit().is_empty());
}

#[test]
fn an_onexit_table_declaring_more_than_the_ceiling_is_decoded_up_to_it() {
    let heap = 0x0000_01ee_0000_1000u64;
    let f0 = BASE + u64::from(TEXT) + 0x40;
    let entries = vec![f0; 8];
    let fake = onexit_dump(heap, heap, heap + 64, heap + 64, &entries);
    let mut map = map_of(BASE, vec![unknown(DATA + 0x100, DATA + 0x118)]);
    run(
        &mut map,
        &onexit_hints(true),
        &facts(true),
        &fake,
        None,
        &DumpCeilings {
            onexit_entries: 3,
            ..DumpCeilings::default()
        },
    );
    assert_eq!(map.atexit().len(), 3);
    assert!(matches!(
        map.status(),
        DataMapStatus::Partial(reasons) if reasons.iter().any(|r| matches!(
            r,
            PartialReason::Ceiling { limit: "MAX_ONEXIT_ENTRIES", reached: 8, .. }
        ))
    ));
}

#[test]
fn pe0255_notes_that_an_exes_table_lives_in_the_crt_dll() {
    let fake = Fake::new(Some(file()));
    let mut map = map_of(BASE, Vec::new());
    run(
        &mut map,
        &onexit_hints(true),
        &facts(false),
        &fake,
        None,
        &DumpCeilings::default(),
    );
    assert!(
        codes(&map).contains(&ONEXIT_TABLE_FOREIGN),
        "{}",
        map.diagnostics()
    );
    assert!(map.atexit().is_empty());
}

// ===========================================================================
// The top of the address space
// ===========================================================================

#[test]
fn hostile_an_image_at_the_top_of_the_address_space_is_refused_by_code_never_a_panic() {
    let base = u64::MAX - 0xFFF;
    let fake = Fake::new(Some(file())).capture(base, vec![0; 0xFFF]);
    let census = Census::of_objects(vec![object(base, base)]);
    let mut map = map_of(
        base,
        vec![
            unknown(0, 8),
            class_global(DATA, "Foo"),
            unknown(DATA + 0x100, DATA + 0x118),
        ],
    );
    run(
        &mut map,
        &onexit_hints(true),
        &facts(true),
        &fake,
        Some(&census),
        &DumpCeilings::default(),
    );
    let all = codes(&map);
    assert!(
        all.contains(&DATA_MAP_SOURCE_REFUSED),
        "{}",
        map.diagnostics()
    );
    assert!(
        all.contains(&ONEXIT_TABLE_UNDECODABLE),
        "{}",
        map.diagnostics()
    );
    assert_eq!(map.items()[0].value, ValueOrigin::DumpEqualsFile);
    assert_eq!(map.items()[1].value, ValueOrigin::Memory, "unaddressable");
    assert_eq!(map.items()[1].tier, Tier::Inferred);
    assert!(matches!(map.status(), DataMapStatus::Partial(_)));
}

// ===========================================================================
// The captured image against its file (task K3h-g)
// ===========================================================================

/// Captured bytes that differ from the file where it stands in are counted
/// per section in one `PE0262` note, piece by piece across a range longer
/// than a piece and ending short of one; equal pieces (the headers here)
/// and ranges the file does not stand in for (the writable `.data`) are
/// not listed.
#[test]
fn pe0262_counts_the_captured_bytes_that_differ_from_the_file_per_section() {
    use crate::diagnostics::{DUMP_IMAGE_DIFFERS_FROM_FILE, Severity};
    let file = file();
    let mut image = file.clone();
    image[DATA as usize + 8] = 0x55; // writable: not compared
    image[RDATA as usize + 0x10] = 1;
    image[TEXT as usize + 0x800] = 2;
    image[END as usize - 0x20] = 3; // in the last, short piece
    let last = END - 0x10;
    let fake = Fake {
        served: vec![
            (BASE, BASE + 0x100),
            (BASE + u64::from(RDATA), BASE + u64::from(END)),
        ],
        ..Fake::new(Some(file))
            .capture(BASE, image[..0x100].to_vec())
            .capture(
                BASE + u64::from(DATA),
                image[DATA as usize..last as usize].to_vec(),
            )
    };
    let mut map = map_of(BASE, Vec::new());
    run(
        &mut map,
        &DumpHints::default(),
        &facts(false),
        &fake,
        None,
        &DumpCeilings::default(),
    );
    let notes: Vec<_> = map
        .diagnostics()
        .iter()
        .filter(|d| d.code == DUMP_IMAGE_DIFFERS_FROM_FILE)
        .collect();
    assert_eq!(notes.len(), 1, "{}", map.diagnostics());
    assert_eq!(notes[0].severity, Severity::Note);
    assert!(
        notes[0].message.ends_with(
            "in bytes per section: \".rdata\" 1, \".text\" 2; the captured bytes are the map's"
        ),
        "{}",
        notes[0].message
    );
    // Nothing differs where the file stands in: no note.
    let fake = Fake {
        served: vec![(BASE + u64::from(RDATA), BASE + u64::from(END))],
        ..Fake::new(Some(image.clone())).capture(
            BASE + u64::from(RDATA),
            image[RDATA as usize..END as usize].to_vec(),
        )
    };
    let mut map = map_of(BASE, Vec::new());
    run(
        &mut map,
        &DumpHints::default(),
        &facts(false),
        &fake,
        None,
        &DumpCeilings::default(),
    );
    assert!(
        map.diagnostics()
            .iter()
            .all(|d| d.code != DUMP_IMAGE_DIFFERS_FROM_FILE),
        "{}",
        map.diagnostics()
    );
}

/// One flat region `[start, start + bytes.len())`, read-only, that says
/// what it holds: `Held` inside, `Absent` elsewhere, each up to the next
/// change.
struct Flat {
    start: u64,
    bytes: Vec<u8>,
}

impl remu64::memory::MemoryTrait for Flat {
    fn find_region(&self, addr: u64) -> Option<remu64::memory::MemoryRegionRef<'_>> {
        let offset = usize::try_from(addr.checked_sub(self.start)?).ok()?;
        (offset < self.bytes.len()).then_some(remu64::memory::MemoryRegionRef {
            address: self.start,
            data: &self.bytes,
            permissions: remu64::Permission::READ,
        })
    }

    fn find_region_mut(&mut self, _addr: u64) -> Option<remu64::memory::MemoryRegionMut<'_>> {
        None
    }

    fn permissions(&self, addr: u64) -> remu64::Result<remu64::Permission> {
        match self.find_region(addr) {
            Some(_) => Ok(remu64::Permission::READ),
            None => Err(remu64::EmulatorError::UnmappedMemory {
                address: addr,
                size: 1,
                kind: remu64::AccessKind::Read,
            }),
        }
    }

    fn stretch_at(&self, addr: u64) -> remu64::memory::Stretch {
        let end = self.start + self.bytes.len() as u64;
        if addr < self.start {
            remu64::memory::Stretch::Absent { end: self.start }
        } else if addr < end {
            remu64::memory::Stretch::Held { end }
        } else {
            remu64::memory::Stretch::Absent { end: u64::MAX }
        }
    }

    fn map(&mut self, _: u64, _: usize, _: remu64::Permission) -> remu64::Result<()> {
        Ok(())
    }

    fn unmap(&mut self, _: u64, _: usize) -> remu64::Result<()> {
        Ok(())
    }

    fn protect(&mut self, _: u64, _: usize, _: remu64::Permission) -> remu64::Result<()> {
        Ok(())
    }
}

/// A small image: headers, `.text` at 0x1000 and `.rdata` at 0x2000, each
/// a page of one byte value.
fn small_file() -> crate::pe_image::PeImage {
    use crate::function_map::test_image::{self, CODE, RDATA};
    test_image::build(
        true,
        &[
            (".text", 0x1000, CODE, vec![0xC3; 0x1000]),
            (".rdata", 0x2000, RDATA, vec![0x22; 0x1000]),
        ],
        &[],
        0x1000,
    )
}

/// The dump door's image (task K3h-g): a captured page is the dump's, and
/// every other byte of the module, before it and after it, is the file's.
#[test]
fn the_captured_pages_lie_over_the_file_and_the_file_fills_the_rest() {
    use crate::data_map::dump::CapturedOverFile;
    use remu64::memory::MemoryTrait;
    let file = small_file();
    let base = file.base();
    // A captured range that starts inside a page: the file's bytes before
    // it stop where it starts.
    let captured = base + 0x1800;
    let dump = Flat {
        start: captured,
        bytes: vec![0xAA; 0x800],
    };
    let mut view = CapturedOverFile::new(&dump, base, &file, vec![(captured, captured + 0x800)]);
    let mut buf = vec![0u8; 0x3000];
    view.read(base, &mut buf).expect("the module reads whole");
    assert_eq!(&buf[..2], b"MZ", "the headers are the file's");
    assert!(
        buf[0x1000..0x1800].iter().all(|b| *b == 0xC3),
        "the file's bytes up to the captured range"
    );
    assert!(
        buf[0x1800..0x2000].iter().all(|b| *b == 0xAA),
        "the captured range is the dump's"
    );
    assert!(
        buf[0x2000..].iter().all(|b| *b == 0x22),
        "the page after it is the file's"
    );
    assert!(view.permissions(base + 0x2000).is_ok());
    assert!(
        view.permissions(base + 0x10_0000).is_err(),
        "past the module"
    );
    // Read-only.
    assert!(view.map(base, 0x1000, remu64::Permission::ALL).is_err());
    assert!(view.unmap(base, 0x1000).is_err());
    assert!(view.protect(base, 0x1000, remu64::Permission::ALL).is_err());
}

/// The file's headers over captured pages whose own headers are not a PE's
/// (task K3h-g): the header span is the file's; a captured region that
/// starts below the module and runs into the span is cut at the module's
/// base, by a read and by `stretch_at`.
#[test]
fn the_files_headers_lie_over_the_captured_pages_and_cut_what_runs_into_them() {
    use crate::data_map::dump::FileHeaders;
    use remu64::memory::{MemoryTrait, Stretch};
    let file = small_file();
    let base = file.base();
    let below = base - 0x1000;
    let dump = Flat {
        start: below,
        bytes: (0..0x3000u32).map(|i| (i % 251) as u8).collect(),
    };
    let mut view = FileHeaders::new(&dump, base, &file);
    // A region below the base is cut at the base.
    let region = view.find_region(base - 0x10).expect("captured");
    assert_eq!((region.address, region.data.len()), (base - 0x10, 0x10));
    let expect: Vec<u8> = (0xFF0..0x1000u32).map(|i| (i % 251) as u8).collect();
    assert_eq!(region.data, &expect[..], "the bytes at the address asked");
    let mut buf = [0u8; 0x20];
    view.read(base - 0x10, &mut buf)
        .expect("reads across the base");
    assert_eq!(&buf[..0x10], &expect[..]);
    assert_eq!(&buf[0x10..0x12], b"MZ", "the header span is the file's");
    // Past the header page the dump answers.
    let mut word = [0u8; 4];
    view.read(base + 0x1000, &mut word).expect("captured");
    let at = (0x2000u32..0x2004)
        .map(|i| (i % 251) as u8)
        .collect::<Vec<_>>();
    assert_eq!(&word[..], &at[..]);
    // What the memory says, cut the same way.
    assert_eq!(view.stretch_at(base - 0x10), Stretch::Held { end: base });
    assert_eq!(
        view.stretch_at(below - 0x10),
        Stretch::Absent { end: below }
    );
    assert_eq!(view.stretch_at(base), Stretch::Held { end: base + 0x1000 });
    assert_eq!(
        view.stretch_at(base + 0x1000),
        Stretch::Held {
            end: below + 0x3000
        },
        "above the base nothing is cut"
    );
    assert!(view.map(base, 0x1000, remu64::Permission::ALL).is_err());
    assert!(view.unmap(base, 0x1000).is_err());
    assert!(view.protect(base, 0x1000, remu64::Permission::ALL).is_err());
}
