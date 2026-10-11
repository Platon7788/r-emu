//! Task K3h-d: the tests the mutation sweep over the K3 lines of
//! `data_map/dump.rs` asked for (its later lines). The record is
//! `rdex/tests/mutants.recorded`.
//!
//! Each test lays a map and a dump by hand ([`DumpSource`]) as
//! `tests/dump.rs` does and runs the dump door over them: the census join
//! (`join`, `seen_at`), the onexit table's decoding and certificate
//! (`decode`, `onexit`, `decode_table`, `weak_entries`), and the table's own
//! item cut out of the unknown items that cover it (`make_table_item`,
//! `cut`).

#[allow(unused_imports)]
use super::*;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::cancel::{CancelProbe, Cancelled};
use crate::data_map::crt::OnexitCall;
use crate::data_map::dump::{DumpCeilings, DumpSource, Facts, Section, apply, decode};
use crate::diagnostics::{
    CRT_ENTRY_NOT_FUNCTION, DATA_MAP_CEILING, INITIALIZER_CLASS_CONTESTED, ONEXIT_TABLE_FOREIGN,
    ONEXIT_TABLE_UNDECODABLE,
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
/// The measured x64 key (`tests/dump.rs`).
const COOKIE: u64 = 0x0000_2b05_c879_266d;
const CRT_BASE: u64 = 0x7ff9_1000_0000;
/// The onexit table the hints locate, and one past its three words.
const T: u32 = DATA + 0x100;
const E: u32 = T + 0x18;
const HEAP: u64 = 0x0000_01ee_0000_1000;

// ===========================================================================
// The fakes (as in `tests/dump.rs`)
// ===========================================================================

struct Fake {
    regions: Vec<(u64, Vec<u8>)>,
    captured: Vec<(u64, u64)>,
    file: Option<Vec<u8>>,
    cookie: Result<(u64, u64), String>,
}

impl Fake {
    fn new(file: Option<Vec<u8>>) -> Fake {
        Fake {
            regions: Vec::new(),
            captured: Vec::new(),
            file,
            cookie: Ok((CRT_BASE, COOKIE)),
        }
    }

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
    let section = |name: &str, start, end, writable, executable| Section {
        name: name.into(),
        start,
        end,
        writable,
        executable,
    };
    Facts {
        width: 8,
        is_dll,
        sections: vec![
            section(".data", DATA, RDATA, true, false),
            section(".rdata", RDATA, TEXT, false, false),
            section(".text", TEXT, END, false, true),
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

fn blank(start: u32, end: u32) -> DataItem {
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

fn class_array(start: u32, name: &str, count: u32) -> DataItem {
    item(
        start,
        start + 16 * count,
        ItemKind::Global {
            ty: GlobalType::ClassArray {
                class: class(name),
                count,
                stride: 16,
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

fn data_map(items: Vec<DataItem>) -> DataMap {
    DataMap {
        base: BASE,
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

fn apply_to(
    map: &mut DataMap,
    hints: &DumpHints,
    facts: &Facts,
    source: &dyn DumpSource,
    census: Option<&Census>,
    ceilings: &DumpCeilings,
    checkpoint: &Checkpoint<'_>,
) -> Result<(), Cancelled> {
    apply(
        map,
        hints,
        facts,
        source,
        census,
        &DataMapOptions::new().dump_identity("test.dmp", "ab12"),
        ceilings,
        checkpoint,
    )
}

fn run(map: &mut DataMap, hints: &DumpHints, facts: &Facts, fake: &Fake, census: Option<&Census>) {
    run_capped(map, hints, facts, fake, census, &DumpCeilings::default());
}

fn run_capped(
    map: &mut DataMap,
    hints: &DumpHints,
    facts: &Facts,
    fake: &Fake,
    census: Option<&Census>,
    ceilings: &DumpCeilings,
) {
    apply_to(
        map,
        hints,
        facts,
        fake,
        census,
        ceilings,
        &Checkpoint::never(),
    )
    .expect("no probe, so no cancel");
}

fn messages(map: &DataMap, code: &str) -> Vec<String> {
    map.diagnostics()
        .entries
        .iter()
        .filter(|e| e.code == code)
        .map(|e| e.message.clone())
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

fn text(offset: u32) -> u64 {
    BASE + u64::from(TEXT + offset)
}

fn hints_with(calls: &[bool]) -> DumpHints {
    DumpHints {
        onexit: calls
            .iter()
            .map(|atexit| {
                (
                    OnexitCall {
                        site: text(0x20),
                        table: T,
                        slot: RDATA + 0x800,
                    },
                    *atexit,
                )
            })
            .collect(),
        function_starts: vec![TEXT, TEXT + 0x40, TEXT + 0x80],
    }
}

fn onexit_hints() -> DumpHints {
    hints_with(&[true])
}

/// The DLL's dump: `.data` up to and past the table captured (zeros, the
/// table's three words encoded), the import slot naming the CRT, and the
/// array at `heap`.
fn onexit_dump(heap: u64, first: u64, last: u64, end: u64, entries: &[u64]) -> Fake {
    let mut data = vec![0u8; 0x100];
    data.extend(le(&[
        encode(first, COOKIE),
        encode(last, COOKIE),
        encode(end, COOKIE),
    ]));
    data.extend(vec![0u8; 0x28]);
    let encoded: Vec<u64> = entries.iter().map(|e| encode(*e, COOKIE)).collect();
    let fake = Fake::new(Some(file()))
        .capture(BASE + u64::from(DATA), data)
        .capture(BASE + u64::from(RDATA) + 0x800, le(&[CRT_BASE + 0x1234]));
    if encoded.is_empty() {
        fake
    } else {
        fake.capture(heap, le(&encoded))
    }
}

/// A two-entry table whose entries are function starts.
fn good_dump() -> Fake {
    onexit_dump(HEAP, HEAP, HEAP + 16, HEAP + 16, &[text(0x40), text(0x80)])
}

fn spans(items: &[DataItem]) -> Vec<(u32, u32)> {
    items.iter().map(|i| (i.start, i.end)).collect()
}

fn is_table(item: &DataItem) -> bool {
    item.kind
        == ItemKind::Global {
            ty: GlobalType::OnexitTable,
        }
}

/// The map after a good table is decoded over `items`.
fn table_over(items: Vec<DataItem>) -> DataMap {
    let mut map = data_map(items);
    run(&mut map, &onexit_hints(), &facts(true), &good_dump(), None);
    let undecodable = messages(&map, ONEXIT_TABLE_UNDECODABLE);
    assert!(undecodable.is_empty(), "the table decodes: {undecodable:?}");
    map
}

// ===========================================================================
// The census join
// ===========================================================================

/// `seen_at` finds the objects at a start by `partition_point(start <)`:
/// an object of the census below the global must not hide the one at it.
#[test]
fn a_census_object_below_the_global_does_not_hide_the_one_at_it() {
    let g = BASE + u64::from(DATA + 0x40);
    let vt = BASE + u64::from(RDATA);
    let fake = Fake::new(Some(file()));
    let census = Census::of_objects(vec![object(BASE + u64::from(DATA), vt), object(g, vt)]);
    let mut map = data_map(vec![class_global(DATA + 0x40, "Foo"), vtable(RDATA, "Foo")]);
    run(
        &mut map,
        &DumpHints::default(),
        &facts(false),
        &fake,
        Some(&census),
    );
    assert_eq!(
        map.items()[0].tier.name(),
        "observed",
        "the census object at the global's start, after one below it, makes it observed"
    );
}

/// A class array is joined element by element: an agreeing object at every
/// element's start makes it observed, one `init.census-global` per element.
#[test]
fn a_class_array_with_an_agreeing_object_at_every_element_is_observed() {
    let vt = BASE + u64::from(RDATA);
    let fake = Fake::new(Some(file()));
    let census = Census::of_objects(vec![
        object(BASE + u64::from(DATA), vt),
        object(BASE + u64::from(DATA + 16), vt),
    ]);
    let mut map = data_map(vec![class_array(DATA, "Foo", 2), vtable(RDATA, "Foo")]);
    run(
        &mut map,
        &DumpHints::default(),
        &facts(false),
        &fake,
        Some(&census),
    );
    let array = &map.items()[0];
    assert_eq!(
        array.tier.name(),
        "observed",
        "every element agrees: {array:?}"
    );
    let globals: Vec<u64> = array
        .proofs
        .iter()
        .filter_map(|p| match p {
            ProofStep::InitCensusGlobal { global, .. } => Some(*global),
            _ => None,
        })
        .collect();
    assert_eq!(
        globals,
        vec![BASE + u64::from(DATA), BASE + u64::from(DATA + 16)],
        "one census step per element, in order"
    );
}

/// One element with an agreeing object and one with none: not every start
/// is seen, so the array keeps its static tier.
#[test]
fn a_class_array_with_an_element_the_census_does_not_see_keeps_its_tier() {
    let vt = BASE + u64::from(RDATA);
    let fake = Fake::new(Some(file()));
    let census = Census::of_objects(vec![object(BASE + u64::from(DATA), vt)]);
    let mut map = data_map(vec![class_array(DATA, "Foo", 2), vtable(RDATA, "Foo")]);
    run(
        &mut map,
        &DumpHints::default(),
        &facts(false),
        &fake,
        Some(&census),
    );
    assert_eq!(
        map.items()[0].tier,
        Tier::Inferred,
        "the second element is unseen: no observation"
    );
}

fn final_store(global: u64, head: u64) -> ProofStep {
    ProofStep::InitFinalStore {
        initializer: text(0),
        at: text(4),
        global,
        head,
    }
}

/// Where the map names no class for the census's vftable, the global's own
/// final vptr store is compared: a store into this global naming that
/// vftable agrees.
#[test]
fn the_globals_own_final_store_naming_the_census_vftable_makes_it_observed() {
    let g = BASE + u64::from(DATA);
    let head = BASE + u64::from(RDATA) + 0x80;
    let fake = Fake::new(Some(file()));
    let census = Census::of_objects(vec![object(g, head)]);
    let mut global = class_global(DATA, "Foo");
    global.proofs.push(final_store(g, head));
    let mut map = data_map(vec![global]);
    run(
        &mut map,
        &DumpHints::default(),
        &facts(false),
        &fake,
        Some(&census),
    );
    assert_eq!(
        map.items()[0].tier.name(),
        "observed",
        "the store into this global names the census object's vftable"
    );
}

/// A final store into another global is not this global's evidence: the
/// census vftable it names does not agree with this global's claim.
#[test]
fn a_final_store_into_another_global_is_not_compared() {
    let g = BASE + u64::from(DATA);
    let own = BASE + u64::from(RDATA) + 0x80;
    let other = BASE + u64::from(RDATA) + 0xC0;
    let fake = Fake::new(Some(file()));
    let census = Census::of_objects(vec![object(g, other)]);
    let mut global = class_global(DATA, "Foo");
    global.proofs.push(final_store(g, own));
    global
        .proofs
        .push(final_store(BASE + u64::from(DATA + 0x100), other));
    let mut map = data_map(vec![global]);
    run(
        &mut map,
        &DumpHints::default(),
        &facts(false),
        &fake,
        Some(&census),
    );
    let global = &map.items()[0];
    assert!(
        matches!(global.kind, ItemKind::Unknown { .. }) && global.contested.len() == 2,
        "the census names another vftable than this global's own store: contested, {global:?}"
    );
}

/// `n` class globals of `Foo` each with a census object of `Bar`.
fn contested_globals(n: u32) -> DataMap {
    let bar = BASE + u64::from(RDATA) + 0x40;
    let fake = Fake::new(Some(file()));
    let starts: Vec<u32> = (0..n).map(|i| DATA + 0x10 * i).collect();
    let census = Census::of_objects(
        starts
            .iter()
            .map(|s| object(BASE + u64::from(*s), bar))
            .collect(),
    );
    let mut items: Vec<DataItem> = starts.iter().map(|s| class_global(*s, "Foo")).collect();
    items.push(vtable(RDATA, "Foo"));
    items.push(vtable(RDATA + 0x40, "Bar"));
    let mut map = data_map(items);
    run(
        &mut map,
        &DumpHints::default(),
        &facts(false),
        &fake,
        Some(&census),
    );
    map
}

#[test]
fn thirty_two_contested_globals_are_each_listed_and_no_more_is_counted() {
    let map = contested_globals(32);
    let pe0252 = messages(&map, INITIALIZER_CLASS_CONTESTED);
    assert_eq!(pe0252.len(), 32, "one PE0252 per global: {pe0252:#?}");
    assert!(
        pe0252.iter().all(|m| !m.contains("more global(s)")),
        "32 contested globals are all listed, so none is counted as more: {pe0252:#?}"
    );
}

#[test]
fn the_thirty_third_contested_global_is_counted_in_one_more_message() {
    let map = contested_globals(33);
    let pe0252 = messages(&map, INITIALIZER_CLASS_CONTESTED);
    assert_eq!(pe0252.len(), 33, "32 listed and one count: {pe0252:#?}");
    let more: Vec<&String> = pe0252
        .iter()
        .filter(|m| m.contains("more global(s)"))
        .collect();
    assert_eq!(more.len(), 1, "one count message: {pe0252:#?}");
    assert!(
        more[0].starts_with("1 more global(s)"),
        "the 33rd global past the 32 listed: {}",
        more[0]
    );
}

/// A CRT entry constructing an observed global takes that global's tier and
/// census steps, found by its start, not another item's.
#[test]
fn a_crt_construction_of_an_observed_global_takes_that_globals_tier() {
    let g = DATA + 0x10;
    let vt = BASE + u64::from(RDATA);
    let fake = Fake::new(Some(file()));
    let census = Census::of_objects(vec![object(BASE + u64::from(g), vt)]);
    let mut map = data_map(vec![
        blank(DATA, DATA + 8),
        class_global(g, "Foo"),
        vtable(RDATA, "Foo"),
    ]);
    map.crt_tables.found.push(CrtTable {
        kind: CrtTableKind::CxxInit,
        start: RDATA + 0x100,
        end: RDATA + 0x110,
        entries: vec![CrtEntry {
            slot: RDATA + 0x108,
            target: Some(TEXT),
            constructs: vec![GlobalConstruction {
                global: g,
                class: class("Foo"),
                exactness: ClassExactness::Exact,
                tier: Tier::Inferred,
                proofs: Vec::new(),
            }],
            registers: Vec::new(),
        }],
        tier: Tier::Proven,
        proofs: Vec::new(),
    });
    run(
        &mut map,
        &DumpHints::default(),
        &facts(false),
        &fake,
        Some(&census),
    );
    assert_eq!(map.items()[1].tier.name(), "observed");
    let construction = &map.crt_tables.found[0].entries[0].constructs[0];
    assert_eq!(
        construction.tier.name(),
        "observed",
        "the construction takes the tier of the global at its start: {construction:?}"
    );
    assert!(
        construction
            .proofs
            .iter()
            .any(|p| p.rule_id() == "init.census-global"),
        "and its census step: {construction:?}"
    );
}

// ===========================================================================
// The encoding
// ===========================================================================

/// A cookie at the top of its width: the rotation is taken modulo the
/// pointer's bits, never by an addition that overflows.
#[test]
fn a_cookie_at_the_top_of_its_width_decodes_without_overflow() {
    for cookie in [u64::MAX, u64::MAX - 1, u64::MAX - 63] {
        for p in [0u64, 0x7ff9_0fdd_25c0, 0x1000] {
            assert_eq!(
                decode(encode(p, cookie), cookie, 8),
                p,
                "x64, cookie {cookie:#x}"
            );
        }
    }
    for c in [u32::MAX, u32::MAX - 1, u32::MAX - 31] {
        for p in [0u32, 0x7144_2640, 0x1000] {
            let encoded = u64::from(p.rotate_left(c % 32) ^ c);
            assert_eq!(
                decode(encoded, u64::from(c), 4),
                u64::from(p),
                "x86, cookie {c:#x}"
            );
        }
    }
}

// ===========================================================================
// The onexit table: who is told, and which calls
// ===========================================================================

#[test]
fn pe0255_an_exe_importing_the_crts_atexit_is_noted_without_a_located_table() {
    let fake = Fake::new(Some(file()));
    let mut map = data_map(Vec::new());
    run(&mut map, &DumpHints::default(), &facts(false), &fake, None);
    assert_eq!(
        messages(&map, ONEXIT_TABLE_FOREIGN).len(),
        1,
        "the import alone says the EXE's atexit goes to the CRT DLL: {}",
        map.diagnostics()
    );
}

#[test]
fn an_exe_without_the_import_or_a_located_table_gets_no_pe0255() {
    let fake = Fake::new(Some(file()));
    let mut f = facts(false);
    f.crt_atexit_import = false;
    let mut map = data_map(Vec::new());
    run(&mut map, &DumpHints::default(), &f, &fake, None);
    assert!(
        messages(&map, ONEXIT_TABLE_FOREIGN).is_empty(),
        "nothing says this EXE registers anything: {}",
        map.diagnostics()
    );
}

/// Two calls hand over one table; the second lies in the `atexit` wrapper.
/// The table is an `atexit` table if any call says so.
#[test]
fn a_table_any_call_of_the_atexit_wrapper_hands_over_is_an_atexit_table() {
    let mut map = data_map(vec![blank(T, E)]);
    run(
        &mut map,
        &hints_with(&[false, true]),
        &facts(true),
        &good_dump(),
        None,
    );
    let functions: Vec<u32> = map.atexit().iter().map(|r| r.function).collect();
    assert_eq!(
        functions,
        vec![TEXT + 0x40, TEXT + 0x80],
        "the second call is the wrapper's: its entries are atexit registrations"
    );
}

#[test]
fn one_weak_entry_is_listed_with_no_count_of_more() {
    let fake = onexit_dump(HEAP, HEAP, HEAP + 16, HEAP + 16, &[text(0x40), text(0x13)]);
    let mut map = data_map(vec![blank(T, E)]);
    run(&mut map, &onexit_hints(), &facts(true), &fake, None);
    let weak = messages(&map, CRT_ENTRY_NOT_FUNCTION);
    assert_eq!(weak.len(), 1, "{}", map.diagnostics());
    assert!(weak[0].starts_with("1 entr(ies)"), "{}", weak[0]);
    assert!(
        !weak[0].contains(" more)"),
        "one weak entry is listed whole, with no count of more: {}",
        weak[0]
    );
}

// ===========================================================================
// The onexit table: its certificate
// ===========================================================================

/// The one refusal of a table, `PE0254`, and its message.
fn refusal(first: u64, last: u64, end: u64) -> Option<String> {
    let fake = onexit_dump(HEAP, first, last, end, &[]);
    let mut map = data_map(vec![blank(T, E)]);
    run(&mut map, &onexit_hints(), &facts(true), &fake, None);
    let refused = messages(&map, ONEXIT_TABLE_UNDECODABLE);
    assert!(refused.len() <= 1, "{refused:?}");
    if refused.is_empty() {
        assert!(
            is_table(&map.items()[0]),
            "a table not refused is the table's item: {:?}",
            map.items()[0]
        );
    }
    refused.into_iter().next()
}

#[test]
fn a_cookie_not_read_refuses_the_table_and_is_no_cancel() {
    let mut fake = good_dump();
    fake.cookie = Err("the module states no SecurityCookie".to_string());
    let mut map = data_map(vec![blank(T, E)]);
    let result = apply_to(
        &mut map,
        &onexit_hints(),
        &facts(true),
        &fake,
        None,
        &DumpCeilings::default(),
        &Checkpoint::never(),
    );
    assert_eq!(
        result,
        Ok(()),
        "no probe was asked: the call is not cancelled"
    );
    let refused = messages(&map, ONEXIT_TABLE_UNDECODABLE);
    assert_eq!(refused.len(), 1, "{}", map.diagnostics());
    assert!(
        refused[0].contains("the CRT's key is not read"),
        "{}",
        refused[0]
    );
    assert!(map.atexit().is_empty());
}

/// A source whose key search the cancel stops: it asks the probe, which
/// has just turned `true`, and fails.
struct CancelledSearch<'a, 'p> {
    inner: Fake,
    flag: Arc<AtomicBool>,
    checkpoint: &'a Checkpoint<'p>,
}

impl DumpSource for CancelledSearch<'_, '_> {
    fn captured(&self) -> &[(u64, u64)] {
        self.inner.captured()
    }

    fn read_dump(&self, va: u64, buf: &mut [u8]) -> bool {
        self.inner.read_dump(va, buf)
    }

    fn read_file(&self, rva: u32, buf: &mut [u8]) -> bool {
        self.inner.read_file(rva, buf)
    }

    fn has_file(&self) -> bool {
        self.inner.has_file()
    }

    fn cookie_of_module_at(&self, _: u64) -> Result<(u64, u64), String> {
        self.flag.store(true, Ordering::Relaxed);
        assert!(self.checkpoint.poll(), "the probe answers true now");
        Err("the search for the CRT's image was cancelled".to_string())
    }
}

#[test]
fn a_key_search_the_cancel_stopped_is_a_cancel_not_a_refusal() {
    let flag = Arc::new(AtomicBool::new(false));
    let probe: CancelProbe = {
        let flag = Arc::clone(&flag);
        Arc::new(move || flag.load(Ordering::Relaxed))
    };
    let checkpoint = Checkpoint::new(Some(&probe));
    let source = CancelledSearch {
        inner: good_dump(),
        flag,
        checkpoint: &checkpoint,
    };
    let mut map = data_map(vec![blank(T, E)]);
    let result = apply_to(
        &mut map,
        &onexit_hints(),
        &facts(true),
        &source,
        None,
        &DumpCeilings::default(),
        &checkpoint,
    );
    assert_eq!(
        result,
        Err(Cancelled),
        "the key search failed because the call was cancelled: {}",
        map.diagnostics()
    );
}

#[test]
fn bounds_out_of_order_with_last_below_first_are_refused() {
    let why = refusal(HEAP + 16, HEAP, HEAP + 32).expect("refused");
    assert!(why.contains("decode out of order"), "{why}");
}

#[test]
fn a_misaligned_first_alone_is_refused() {
    let why = refusal(HEAP + 4, HEAP + 16, HEAP + 16).expect("refused");
    assert!(why.contains("not pointer aligned"), "{why}");
}

#[test]
fn a_misaligned_last_alone_is_refused() {
    let why = refusal(HEAP, HEAP + 4, HEAP + 16).expect("refused");
    assert!(why.contains("not pointer aligned"), "{why}");
}

/// Three nulls, `encode(null)` three times: the empty table every measured
/// DLL held, decoded and not refused.
#[test]
fn an_all_null_table_is_an_empty_table_not_a_refusal() {
    assert_eq!(refusal(0, 0, 0), None, "three nulls are an empty table");
}

#[test]
fn an_array_starting_inside_the_tables_three_words_is_refused() {
    let table = BASE + u64::from(T);
    let why = refusal(table + 16, table + 16, table + 24).expect("refused");
    assert!(why.contains("overlaps the table itself"), "{why}");
}

#[test]
fn an_array_starting_right_after_the_table_is_not_an_overlap() {
    let after = BASE + u64::from(E);
    assert_eq!(
        refusal(after, after, after + 8),
        None,
        "the array begins where the table ends"
    );
}

#[test]
fn an_array_ending_right_at_the_table_is_not_an_overlap() {
    let table = BASE + u64::from(T);
    assert_eq!(
        refusal(table - 8, table - 8, table),
        None,
        "the array ends where the table begins"
    );
}

#[test]
fn a_table_declaring_exactly_the_ceiling_is_read_whole_and_not_partial() {
    let entries = [text(0x40), text(0x80), text(0x40)];
    let fake = onexit_dump(HEAP, HEAP, HEAP + 24, HEAP + 24, &entries);
    let mut map = data_map(vec![blank(T, E)]);
    run_capped(
        &mut map,
        &onexit_hints(),
        &facts(true),
        &fake,
        None,
        &DumpCeilings {
            onexit_entries: 3,
            ..DumpCeilings::default()
        },
    );
    assert_eq!(map.atexit().len(), 3);
    assert!(
        messages(&map, DATA_MAP_CEILING).is_empty(),
        "3 entries under a ceiling of 3 reach nothing: {}",
        map.diagnostics()
    );
    let capped = match map.status() {
        DataMapStatus::Partial(reasons) => reasons.iter().any(|r| {
            matches!(
                r,
                PartialReason::Ceiling {
                    limit: "MAX_ONEXIT_ENTRIES",
                    ..
                }
            )
        }),
        _ => false,
    };
    assert!(
        !capped,
        "not partial for the onexit ceiling: {:?}",
        map.status()
    );
}

// ===========================================================================
// The table's own item
// ===========================================================================

fn accessed_at(bytes: u8) -> ItemKind {
    ItemKind::Unknown {
        width: Width::Accessed {
            bytes,
            mixed: false,
            accesses: 1,
        },
    }
}

/// An unknown item over the table and 16 bytes on each side, accessed at 4,
/// with children touching every edge of the table and crossing none, the
/// first one after the table accessed at 2.
fn covering_item() -> DataItem {
    let mut whole = item(T - 16, E + 16, accessed_at(4), Tier::Proven);
    whole.children = vec![
        blank(T - 16, T - 8),
        blank(T - 8, T),
        blank(T, T + 8),
        blank(T + 8, T + 16),
        blank(T + 16, E),
        item(E, E + 8, accessed_at(2), Tier::Proven),
        blank(E + 8, E + 16),
    ];
    whole
}

/// The table is cut out of an item whose children touch its edges and cross
/// none: the part before keeps the item's kind, the part after is unknown
/// at its first child's width, and each part holds exactly its children.
#[test]
fn the_table_is_cut_out_of_an_item_whose_children_touch_its_edges() {
    let map = table_over(vec![covering_item()]);
    let items = map.items();
    assert_eq!(
        spans(items),
        vec![(T - 16, T), (T, E), (E, E + 16)],
        "before, the table, after: {items:#?}"
    );
    assert!(is_table(&items[1]), "{:?}", items[1].kind);
    assert_eq!(spans(&items[0].children), vec![(T - 16, T - 8), (T - 8, T)]);
    assert_eq!(
        spans(&items[1].children),
        vec![(T, T + 8), (T + 8, T + 16), (T + 16, E)]
    );
    assert_eq!(spans(&items[2].children), vec![(E, E + 8), (E + 8, E + 16)]);
    assert_eq!(
        items[0].kind,
        accessed_at(4),
        "the part starting where the item does keeps its kind"
    );
    assert_eq!(
        items[2].kind,
        accessed_at(2),
        "the part after is unknown at the width of its first child"
    );
}

/// A child crossing the table's start: the item is left whole.
#[test]
fn a_child_crossing_the_tables_start_leaves_the_item_whole() {
    let mut whole = blank(T - 16, E);
    whole.children = vec![blank(T - 8, T + 8)];
    let mut map = data_map(vec![whole]);
    run(&mut map, &onexit_hints(), &facts(true), &good_dump(), None);
    assert_eq!(
        spans(map.items()),
        vec![(T - 16, E)],
        "a child crosses the table's start: nothing is cut, {:#?}",
        map.items()
    );
    assert!(matches!(map.items()[0].kind, ItemKind::Unknown { .. }));
}

/// An unknown item ending where the table starts is no part of it: it is
/// left as it was, its value kept.
#[test]
fn an_item_ending_where_the_table_starts_is_left_as_it_was() {
    let map = table_over(vec![blank(T - 8, T), blank(T, E)]);
    assert_eq!(spans(map.items()), vec![(T - 8, T), (T, E)]);
    assert!(is_table(&map.items()[1]));
    assert!(
        map.items()[0].current.is_some(),
        "the item before the table keeps its captured value: {:?}",
        map.items()[0]
    );
}

/// The unknown items do not reach the table's start: nothing is made.
#[test]
fn unknown_items_starting_past_the_tables_start_make_no_table() {
    let mut map = data_map(vec![blank(T + 8, E)]);
    run(&mut map, &onexit_hints(), &facts(true), &good_dump(), None);
    assert_eq!(spans(map.items()), vec![(T + 8, E)]);
    assert!(
        matches!(map.items()[0].kind, ItemKind::Unknown { .. }),
        "the table's first word is covered by no item: {:?}",
        map.items()[0]
    );
}

/// Two contiguous unknown items covering the table are its children.
#[test]
fn two_contiguous_unknown_items_covering_the_table_become_its_children() {
    let map = table_over(vec![blank(T, T + 8), blank(T + 8, E)]);
    assert_eq!(spans(map.items()), vec![(T, E)]);
    assert!(is_table(&map.items()[0]), "{:?}", map.items()[0]);
    assert_eq!(
        spans(&map.items()[0].children),
        vec![(T, T + 8), (T + 8, E)]
    );
}

/// One unknown item exactly the table: it becomes the table, its children
/// the table's, and it is not kept as a child of itself.
#[test]
fn one_unknown_item_exactly_the_table_becomes_the_table_with_no_child() {
    let map = table_over(vec![blank(T, E)]);
    assert_eq!(spans(map.items()), vec![(T, E)]);
    assert!(is_table(&map.items()[0]));
    assert!(
        map.items()[0].children.is_empty(),
        "the item the table replaces is not its child: {:#?}",
        map.items()[0].children
    );
}

#[test]
fn an_item_over_the_table_that_is_not_unknown_is_left_alone() {
    let pointer = item(
        T,
        E,
        ItemKind::Pointer {
            target: PointerTarget::Outside(0),
        },
        Tier::Proven,
    );
    let mut map = data_map(vec![pointer]);
    run(&mut map, &onexit_hints(), &facts(true), &good_dump(), None);
    assert_eq!(spans(map.items()), vec![(T, E)]);
    assert!(
        matches!(map.items()[0].kind, ItemKind::Pointer { .. }),
        "a pointer item is no part of a table: {:?}",
        map.items()[0].kind
    );
}

#[test]
fn a_contested_unknown_item_over_the_table_is_left_alone() {
    let mut contested = blank(T, E);
    contested.contested.push(ContestedClaim {
        start: T,
        end: E,
        kind: ItemKind::Pointer {
            target: PointerTarget::Outside(0),
        },
        name: None,
        tier: Tier::Candidate,
        proofs: Vec::new(),
        code: None,
    });
    let mut map = data_map(vec![contested]);
    run(&mut map, &onexit_hints(), &facts(true), &good_dump(), None);
    assert!(
        matches!(map.items()[0].kind, ItemKind::Unknown { .. })
            && map.items()[0].contested.len() == 1,
        "an item holding a contested claim is not replaced: {:?}",
        map.items()[0]
    );
}

/// An item starting where the table ends is no part of it: a pointer there
/// does not stop the table being made.
#[test]
fn an_item_starting_where_the_table_ends_is_no_part_of_it() {
    let pointer = item(
        E,
        E + 8,
        ItemKind::Pointer {
            target: PointerTarget::Outside(0),
        },
        Tier::Proven,
    );
    let map = table_over(vec![blank(T, E), pointer]);
    assert_eq!(spans(map.items()), vec![(T, E), (E, E + 8)]);
    assert!(
        is_table(&map.items()[0]),
        "the pointer after the table's last word does not cover it: {:?}",
        map.items()[0].kind
    );
    assert!(matches!(map.items()[1].kind, ItemKind::Pointer { .. }));
}

/// Unknown items covering the table's two ends with a gap between them do
/// not cover it contiguously: nothing is made.
#[test]
fn unknown_items_with_a_gap_over_the_table_make_no_table() {
    let map = table_over(vec![blank(T, T + 8), blank(T + 16, E)]);
    assert_eq!(
        spans(map.items()),
        vec![(T, T + 8), (T + 16, E)],
        "a gap at the table's second word: nothing is cut, {:#?}",
        map.items()
    );
    assert!(
        map.items().iter().all(|i| !is_table(i)),
        "no table item over a gap: {:#?}",
        map.items()
    );
}
