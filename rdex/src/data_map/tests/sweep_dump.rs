//! Task K3h-d: the tests the mutation sweep over the K3 lines of
//! `data_map/dump.rs` asked for. The record is `rdex/tests/mutants.recorded`.
//!
//! Two halves. The first runs [`apply`] over a dump laid by hand
//! ([`Fake`], as in `tests/dump.rs`), wrapped in a step budget ([`Budget`])
//! so that a loop which stops making progress fails in milliseconds instead
//! of hanging: every source call is counted, and the checkpoint's probe
//! answers "cancel" once it has been asked too often. The second writes a
//! minidump and a module file to a scratch directory and runs the public
//! door, [`data_map_of_dump_module`], so the loader's own [`DumpSource`]
//! (the captured ranges it merges, its reads, the CRT key it looks up by
//! module) is what the values and the onexit table depend on.

#[allow(unused_imports)]
use super::*;

use std::cell::Cell;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::cancel::{CancelProbe, Cancelled};
use crate::data_map::crt::OnexitCall;
use crate::data_map::dump::{DumpCeilings, DumpSource, Facts, Section, apply};
use crate::diagnostics::{
    CRT_ENTRY_NOT_FUNCTION, DATA_NOT_CAPTURED, INITIALIZER_CLASS_CONTESTED,
    ONEXIT_TABLE_UNDECODABLE,
};
use crate::objects::{
    Census, ClassExactness, ObjectExtent, ObjectLocation, ObjectProof, ObjectState, ObjectTier,
    ReportedObject,
};

// ===========================================================================
// A dump laid by hand, under a step budget
// ===========================================================================

const MB: u64 = 0x7ff6_0000_0000;
/// `.data` (writable), `.rdata` (read-only), `.text`, and nothing after.
const RW: u32 = 0x1000;
const RO: u32 = 0x2000;
const TX: u32 = 0x3000;
const TOP: u32 = 0x4000;
const KEY: u64 = 0x0000_2b05_c879_266d;
const CRT: u64 = 0x7ff9_1000_0000;

/// How many source calls one [`apply`] may make before the test calls it a
/// loop that makes no progress. The largest test here makes a few hundred.
const SOURCE_CALLS: u64 = 100_000;

/// How often the probe may be asked before it answers "cancel": a walk that
/// ticks forever reaches it after a million ticks.
const PROBE_ASKS: usize = 1_000;

struct Fake {
    regions: Vec<(u64, Vec<u8>)>,
    captured: Vec<(u64, u64)>,
    file: Option<Vec<u8>>,
}

impl Fake {
    fn new(file: Option<Vec<u8>>) -> Fake {
        Fake {
            regions: Vec::new(),
            captured: Vec::new(),
            file,
        }
    }

    fn capture(mut self, va: u64, bytes: Vec<u8>) -> Fake {
        let end = va + bytes.len() as u64;
        self.captured.push((va, end));
        self.captured.sort_unstable();
        self.regions.push((va, bytes));
        self
    }
}

/// [`Fake`] counting every call; past [`SOURCE_CALLS`] it panics.
struct Budget<'a> {
    fake: &'a Fake,
    calls: Cell<u64>,
}

impl Budget<'_> {
    fn spend(&self, what: &str) {
        let calls = self.calls.get() + 1;
        self.calls.set(calls);
        assert!(
            calls <= SOURCE_CALLS,
            "the dump door made more than {SOURCE_CALLS} source calls (the last one `{what}`): a loop that makes no progress"
        );
    }
}

impl DumpSource for Budget<'_> {
    fn captured(&self) -> &[(u64, u64)] {
        self.spend("captured");
        &self.fake.captured
    }

    fn read_dump(&self, va: u64, buf: &mut [u8]) -> bool {
        self.spend("read_dump");
        for (i, byte) in buf.iter_mut().enumerate() {
            let Some(at) = va.checked_add(i as u64) else {
                return false;
            };
            let Some((start, bytes)) = self
                .fake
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
        self.spend("read_file");
        let Some(file) = &self.fake.file else {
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
        self.spend("has_file");
        self.fake.file.is_some()
    }

    fn cookie_of_module_at(&self, va: u64) -> Result<(u64, u64), String> {
        self.spend("cookie_of_module_at");
        if va < CRT {
            return Err(format!("{va:#x} lies in no module the dump lists"));
        }
        Ok((CRT, KEY))
    }
}

fn section(name: &str, start: u32, end: u32, writable: bool, executable: bool) -> Section {
    Section {
        name: name.into(),
        start,
        end,
        writable,
        executable,
    }
}

fn facts(is_dll: bool) -> Facts {
    Facts {
        width: 8,
        is_dll,
        sections: vec![
            section(".data", RW, RO, true, false),
            section(".rdata", RO, TX, false, false),
            section(".text", TX, TOP, false, true),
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

fn hand_map(items: Vec<DataItem>) -> DataMap {
    DataMap {
        base: MB,
        items,
        crt_tables: CrtTables::default(),
        atexit: Vec::new(),
        diagnostics: Diagnostics::new(),
        status: DataMapStatus::Complete,
    }
}

fn le(words: &[u64]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}

fn encode(p: u64, cookie: u64) -> u64 {
    p.rotate_left((cookie % 64) as u32) ^ cookie
}

fn zeros() -> Vec<u8> {
    vec![0u8; TOP as usize]
}

fn census_object(start: u64, end: u64, vftable: u64, location: ObjectLocation) -> ReportedObject {
    ReportedObject {
        width: 8,
        start,
        state: ObjectState::Live,
        tier: ObjectTier::Observed,
        location,
        class_vftable: vftable,
        exactness: ClassExactness::Exact,
        proofs: vec![ObjectProof::Global],
        lifecycle: None,
        end,
        extent: ObjectExtent::Vptrs,
    }
}

/// [`apply`] over `fake` under the step budget; `Err` only for a cancel.
fn budgeted(
    map: &mut DataMap,
    hints: &DumpHints,
    facts: &Facts,
    fake: &Fake,
    census: Option<&Census>,
    ceilings: &DumpCeilings,
) -> Result<(), Cancelled> {
    let asks = Arc::new(AtomicUsize::new(0));
    let counter = asks.clone();
    let probe: CancelProbe =
        Arc::new(move || counter.fetch_add(1, Ordering::Relaxed) + 1 > PROBE_ASKS);
    let source = Budget {
        fake,
        calls: Cell::new(0),
    };
    apply(
        map,
        hints,
        facts,
        &source,
        census,
        &DataMapOptions::new().dump_identity("sweep.dmp", "cd34"),
        ceilings,
        &Checkpoint::new(Some(&probe)),
    )
}

/// [`budgeted`], which must finish: a cancel here is the probe's budget
/// spent by a walk that never ends.
fn finish(
    map: &mut DataMap,
    hints: &DumpHints,
    facts: &Facts,
    fake: &Fake,
    census: Option<&Census>,
    ceilings: &DumpCeilings,
) {
    budgeted(map, hints, facts, fake, census, ceilings).unwrap_or_else(|_| {
        panic!(
            "the dump door was cancelled: its probe was asked more than {PROBE_ASKS} times, a walk that makes no progress"
        )
    });
}

fn codes_of(map: &DataMap) -> Vec<&'static str> {
    map.diagnostics().entries.iter().map(|e| e.code).collect()
}

fn reached_of(map: &DataMap, limit: &str) -> Option<u64> {
    match map.status() {
        DataMapStatus::Partial(reasons) => reasons.iter().find_map(|r| match r {
            PartialReason::Ceiling {
                limit: l, reached, ..
            } if *l == limit => Some(*reached),
            _ => None,
        }),
        _ => None,
    }
}

// ===========================================================================
// Facts
// ===========================================================================

const WRITE: u32 = 0xC000_0040;

#[test]
fn facts_of_reads_each_sections_rights_from_its_characteristics() {
    let image = test_image::build(
        true,
        &[
            (".text", 0x1000, CODE, vec![0xC3; 0x10]),
            (".rdata", 0x2000, RDATA, vec![1; 0x10]),
            (".data", 0x3000, WRITE, vec![2; 0x10]),
        ],
        &[],
        0x1000,
    );
    let facts = Facts::of(&ParsedImage::new(&image));
    let rights: Vec<(&str, u32, bool, bool)> = facts
        .sections
        .iter()
        .map(|s| (s.name.as_str(), s.start, s.writable, s.executable))
        .collect();
    assert_eq!(
        rights,
        vec![
            (".text", 0x1000, false, true),
            (".rdata", 0x2000, false, false),
            (".data", 0x3000, true, false),
        ],
        "each mapped section, by start: writable only where MEM_WRITE is set, executable only where MEM_EXECUTE or CNT_CODE is"
    );
    assert_eq!(facts.width, 8);
    assert!(!facts.crt_atexit_import, "the image imports nothing");
}

/// An x64 image whose one import is `library!name`.
fn importing(library: &str, name: &str) -> PeImage {
    let mut rdata = Vec::new();
    // The IAT at 0x2000 and the ILT at 0x2020 name the hint/name at 0x2090.
    put(&mut rdata, 0x00, &0x2090u64.to_le_bytes());
    put(&mut rdata, 0x20, &0x2090u64.to_le_bytes());
    let mut descriptor = [0u8; 20];
    descriptor[0..4].copy_from_slice(&0x2020u32.to_le_bytes());
    descriptor[12..16].copy_from_slice(&0x2100u32.to_le_bytes());
    descriptor[16..20].copy_from_slice(&0x2000u32.to_le_bytes());
    put(&mut rdata, 0x40, &descriptor);
    put(&mut rdata, 0x92, format!("{name}\0").as_bytes());
    put(&mut rdata, 0x100, format!("{library}\0").as_bytes());
    rdata.resize(0x200, 0);
    test_image::build(
        true,
        &[
            (".text", 0x1000, CODE, vec![0xC3; 0x10]),
            (".rdata", 0x2000, RDATA, rdata),
        ],
        &[(1, 0x2040, 40), (12, 0x2000, 16)],
        0x1000,
    )
}

#[test]
fn facts_of_sees_a_crt_atexit_import_only_by_its_name_from_a_crt_library() {
    let cases = [
        ("ucrtbase.dll", "_crt_atexit", true),
        (
            "api-ms-win-crt-runtime-l1-1-0.dll",
            "_register_onexit_function",
            true,
        ),
        ("ucrtbase.dll", "_initterm", false),
        ("other.dll", "_crt_atexit", false),
    ];
    for (library, name, expected) in cases {
        let image = importing(library, name);
        let facts = Facts::of(&ParsedImage::new(&image));
        assert_eq!(
            facts.crt_atexit_import, expected,
            "{library}!{name}: the name must be `_crt_atexit` or `_register_onexit_function` and the library a CRT's"
        );
    }
}

// ===========================================================================
// The values walk
// ===========================================================================

#[test]
fn a_cancel_stops_the_values_walk() {
    // No section and an EXE without the CRT import: the values walk is the
    // only work, and its tick the only ask that can stop it.
    let facts = Facts {
        width: 8,
        is_dll: false,
        sections: Vec::new(),
        crt_atexit_import: false,
    };
    let items: Vec<DataItem> = (0..4096u32)
        .map(|i| blank(RW + i * 8, RW + i * 8 + 8))
        .collect();
    let mut map = hand_map(items);
    let fake = Fake::new(None);
    let probe: CancelProbe = Arc::new(|| true);
    let source = Budget {
        fake: &fake,
        calls: Cell::new(0),
    };
    let result = apply(
        &mut map,
        &DumpHints::default(),
        &facts,
        &source,
        None,
        &DataMapOptions::new(),
        &DumpCeilings::default(),
        &Checkpoint::new(Some(&probe)),
    );
    assert_eq!(
        result,
        Err(Cancelled),
        "a probe answering true stops the walk over 4096 items"
    );
}

#[test]
fn only_a_pointer_shaped_item_carries_the_edge_into_a_census_object() {
    let heap = 0x0000_01ee_c392_5da0u64;
    let kinds = [
        (
            "unknown, not accessed",
            ItemKind::Unknown {
                width: Width::NotAccessed,
            },
            false,
        ),
        (
            "unknown, accessed at 8 bytes",
            ItemKind::Unknown {
                width: Width::Accessed {
                    bytes: 8,
                    mixed: false,
                    accesses: 1,
                },
            },
            true,
        ),
        (
            "unknown, accessed at 4 bytes",
            ItemKind::Unknown {
                width: Width::Accessed {
                    bytes: 4,
                    mixed: false,
                    accesses: 1,
                },
            },
            false,
        ),
        (
            "__guard_check_icall_fptr",
            ItemKind::Global {
                ty: GlobalType::Header(HeaderGlobal::GuardCheckIcall),
            },
            true,
        ),
        (
            "__security_cookie",
            ItemKind::Global {
                ty: GlobalType::Header(HeaderGlobal::SecurityCookie),
            },
            false,
        ),
    ];
    let words: Vec<u64> = kinds.iter().map(|_| heap + 4).collect();
    let fake = Fake::new(Some(zeros())).capture(MB + u64::from(RW), le(&words));
    let census = Census::of_objects(vec![census_object(
        heap,
        heap + 0x20,
        MB + u64::from(RO),
        ObjectLocation::Heap,
    )]);
    let items = kinds
        .iter()
        .enumerate()
        .map(|(i, (_, kind, _))| {
            let start = RW + 8 * i as u32;
            item(start, start + 8, kind.clone(), Tier::Proven)
        })
        .collect();
    let mut map = hand_map(items);
    finish(
        &mut map,
        &DumpHints::default(),
        &facts(true),
        &fake,
        Some(&census),
        &DumpCeilings::default(),
    );
    for ((what, _, pointer), item) in kinds.iter().zip(map.items()) {
        let value = item.current.as_ref().expect("every item is captured");
        assert_eq!(value.word, Some(heap + 4), "{what}");
        let expected = pointer.then_some(ObjectEdge {
            start: heap,
            width: 8,
        });
        assert_eq!(
            value.points_into, expected,
            "{what}: only a pointer-shaped item's word is an edge into the census object"
        );
    }
}

/// An uncaptured item from the end of `.rdata` into `.text`: the file
/// stands in for no byte of it, because a section it stands in for must
/// hold the whole gap.
#[test]
fn the_file_stands_in_only_for_a_gap_its_read_only_section_holds_whole() {
    let mut file = zeros();
    file[(TX - 8) as usize..(TX + 8) as usize].copy_from_slice(&[7; 16]);
    let fake = Fake::new(Some(file));
    let mut map = hand_map(vec![blank(TX - 8, TX + 8)]);
    finish(
        &mut map,
        &DumpHints::default(),
        &facts(true),
        &fake,
        None,
        &DumpCeilings::default(),
    );
    let item = &map.items()[0];
    assert_eq!(
        item.value,
        ValueOrigin::NotCaptured,
        "the gap runs past `.rdata`'s end"
    );
    assert!(item.current.is_none(), "not captured: no value");
}

/// A gap the file stands in for is read from the file at the gap's own RVA.
#[test]
fn the_file_stands_in_with_the_bytes_at_the_gaps_own_rva() {
    let mut file = zeros();
    file[RO as usize..RO as usize + 8].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    let fake = Fake::new(Some(file));
    let mut map = hand_map(vec![blank(RO, RO + 8)]);
    finish(
        &mut map,
        &DumpHints::default(),
        &facts(true),
        &fake,
        None,
        &DumpCeilings::default(),
    );
    let item = &map.items()[0];
    assert_eq!(item.value, ValueOrigin::File, "no byte captured");
    let value = item.current.as_ref().expect("the file stands in");
    assert_eq!(value.bytes, vec![1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(value.word, Some(0x0807_0605_0403_0201));
}

/// A stand-in gap longer than one piece is read piece after piece, to its
/// end.
#[test]
fn a_stand_in_gap_longer_than_a_piece_is_read_piece_by_piece() {
    let mut file = zeros();
    file.resize(0x6000, 0);
    for (i, byte) in file[RO as usize..RO as usize + 0x2000]
        .iter_mut()
        .enumerate()
    {
        *byte = (i / 0x1000 + 1) as u8;
    }
    let mut facts = facts(true);
    facts.sections[1].end = RO + 0x2000;
    facts.sections[2] = section(".text", RO + 0x2000, RO + 0x3000, false, true);
    let fake = Fake::new(Some(file));
    let mut map = hand_map(vec![blank(RO, RO + 0x2000)]);
    finish(
        &mut map,
        &DumpHints::default(),
        &facts,
        &fake,
        None,
        &DumpCeilings {
            value_bytes: 0x3000,
            ..DumpCeilings::default()
        },
    );
    let value = map.items()[0].current.as_ref().expect("the file stands in");
    assert_eq!(value.bytes.len(), 0x2000, "both pieces of the gap");
    assert_eq!(value.bytes[0x0FFF], 1);
    assert_eq!(
        value.bytes[0x1000], 2,
        "the second piece is the file's second page"
    );
    assert!(!value.truncated);
}

/// The stand-in bytes are charged one piece at a time, before the read: a
/// piece past the ceiling is not charged at all.
#[test]
fn a_stand_in_piece_past_the_compare_ceiling_is_not_charged() {
    let fake = Fake::new(Some(zeros()));
    let mut map = hand_map(vec![blank(RO, RO + 16)]);
    finish(
        &mut map,
        &DumpHints::default(),
        &facts(true),
        &fake,
        None,
        &DumpCeilings {
            compare_bytes: 10,
            ..DumpCeilings::default()
        },
    );
    assert_eq!(
        map.items()[0].value,
        ValueOrigin::Memory,
        "past the ceiling"
    );
    assert_eq!(
        reached_of(&map, "MAX_DATA_DUMP_COMPARE_BYTES"),
        Some(1),
        "one unit for the gap, then the 16-byte piece does not fit under 10"
    );
}

/// An item the dump captures in part keeps at most `value_bytes` of its
/// bytes, captured and stood in for together, and says it was cut.
#[test]
fn a_value_is_cut_at_the_value_ceiling_across_captured_and_stand_in_bytes() {
    let mut file = zeros();
    file[RO as usize..RO as usize + 16].copy_from_slice(&[3; 16]);
    let fake = Fake::new(Some(file)).capture(MB + u64::from(RO), vec![3; 4]);
    let mut map = hand_map(vec![blank(RO, RO + 16)]);
    finish(
        &mut map,
        &DumpHints::default(),
        &facts(true),
        &fake,
        None,
        &DumpCeilings {
            value_bytes: 8,
            ..DumpCeilings::default()
        },
    );
    let item = &map.items()[0];
    assert_eq!(item.value, ValueOrigin::DumpEqualsFile);
    let value = item.current.as_ref().expect("captured and stood in for");
    assert_eq!(
        value.bytes,
        vec![3; 8],
        "4 captured bytes, then 4 of the file's: 8 kept"
    );
    assert!(value.truncated, "16 bytes, 8 kept: cut");
}

/// Every loop of the values walk moves on: an item whose start is a
/// captured range's end, captured items, stand-in gaps shorter and longer
/// than the value ceiling. Under the step budget a loop that stops making
/// progress fails here at once.
#[test]
fn every_loop_of_the_values_walk_makes_progress() {
    for value_bytes in [256usize, 8] {
        let fake = Fake::new(Some(zeros())).capture(MB + u64::from(RW), vec![5; 0x10]);
        let mut map = hand_map(vec![
            blank(RW, RW + 8),
            blank(RW + 8, RW + 0x10),
            blank(RW + 0x10, RW + 0x18),
            blank(RO, RO + 4),
            blank(RO + 0x10, RO + 0x20),
        ]);
        finish(
            &mut map,
            &DumpHints::default(),
            &facts(true),
            &fake,
            None,
            &DumpCeilings {
                value_bytes,
                ..DumpCeilings::default()
            },
        );
        let values: Vec<ValueOrigin> = map.items().iter().map(|i| i.value).collect();
        assert_eq!(
            values,
            vec![
                ValueOrigin::DumpDiffers,
                ValueOrigin::DumpDiffers,
                ValueOrigin::NotCaptured,
                ValueOrigin::File,
                ValueOrigin::File,
            ],
            "value_bytes {value_bytes}: two captured items, one starting where the capture ends, two stand-in gaps"
        );
        let kept: Vec<usize> = map
            .items()
            .iter()
            .map(|i| i.current.as_ref().map_or(0, |v| v.bytes.len()))
            .collect();
        let cut = value_bytes.min(16);
        assert_eq!(kept, vec![8, 8, 0, 4, cut], "value_bytes {value_bytes}");
    }
}

/// A writable section the dump captures whole is no `PE0261`; one it
/// captures in part is, naming the bytes missing, whatever the walk over
/// its ranges.
#[test]
fn pe0261_is_given_only_for_a_section_the_dump_leaves_bytes_of() {
    let fake = Fake::new(Some(zeros())).capture(MB + u64::from(RW), vec![0; 0x1000]);
    let mut map = hand_map(vec![blank(RW, RW + 8)]);
    finish(
        &mut map,
        &DumpHints::default(),
        &facts(true),
        &fake,
        None,
        &DumpCeilings::default(),
    );
    assert!(
        !codes_of(&map).contains(&DATA_NOT_CAPTURED),
        "`.data` is captured whole: {}",
        map.diagnostics()
    );
    // Three ranges in `.data`, two gaps.
    let fake = Fake::new(Some(zeros()))
        .capture(MB + u64::from(RW), vec![0; 0x100])
        .capture(MB + u64::from(RW) + 0x200, vec![0; 0x100])
        .capture(MB + u64::from(RW) + 0x400, vec![0; 0xC00]);
    let mut map = hand_map(vec![blank(RW, RW + 8)]);
    finish(
        &mut map,
        &DumpHints::default(),
        &facts(true),
        &fake,
        None,
        &DumpCeilings::default(),
    );
    assert_eq!(codes_of(&map), vec![DATA_NOT_CAPTURED]);
    let message = &map.diagnostics().entries[0].message;
    assert!(
        message.contains("512 of the 4096 bytes"),
        "two gaps of 256 bytes: {message}"
    );
}

// ===========================================================================
// The census join
// ===========================================================================

fn keyed(name: &str, key: &str) -> ClassRef {
    ClassRef {
        name: name.into(),
        id: None,
        key: Some(ClassKey::RttiName(key.into())),
    }
}

fn class_item(start: u32, class: ClassRef) -> DataItem {
    item(
        start,
        start + 16,
        ItemKind::Global {
            ty: GlobalType::Class {
                class,
                exactness: ClassExactness::Exact,
            },
        },
        Tier::Inferred,
    )
}

/// Where both the claim and the census's class carry a key, the keys decide,
/// not the names.
#[test]
fn the_census_join_compares_keys_where_both_classes_carry_one() {
    let g = MB + u64::from(RW);
    let vt = MB + u64::from(RO);
    let fake = Fake::new(Some(zeros())).capture(g, le(&[vt, 0]));
    let census = Census::of_objects(vec![census_object(g, g + 8, vt, ObjectLocation::Global)]);
    let mut map = hand_map(vec![
        class_item(RW, keyed("ns::Foo", ".?AVFoo@ns@@")),
        item(
            RO,
            RO + 16,
            ItemKind::VTable {
                class: Some(keyed("Foo (another spelling)", ".?AVFoo@ns@@")),
            },
            Tier::Proven,
        ),
    ]);
    finish(
        &mut map,
        &DumpHints::default(),
        &facts(false),
        &fake,
        Some(&census),
        &DumpCeilings::default(),
    );
    let global = &map.items()[0];
    assert_eq!(
        global.tier.name(),
        "observed",
        "one key, two spellings of the name: the same class ({})",
        map.diagnostics()
    );
    assert!(global.contested.is_empty());
    assert!(!codes_of(&map).contains(&INITIALIZER_CLASS_CONTESTED));
}

/// Where the map names no class for the census object's vftable, the
/// static claim's own final vptr stores decide.
#[test]
fn the_census_join_falls_back_to_the_claims_own_vptr_stores() {
    let g = MB + u64::from(RW);
    // A vftable the map holds no item for.
    let vt = MB + u64::from(RO) + 0x80;
    let fake = Fake::new(Some(zeros())).capture(g, le(&[vt, 0]));
    let census = Census::of_objects(vec![census_object(g, g + 8, vt, ObjectLocation::Global)]);
    let mut global = class_item(
        RW,
        ClassRef {
            name: "Foo".into(),
            id: None,
            key: None,
        },
    );
    global.proofs.push(ProofStep::InitFinalStore {
        initializer: MB + u64::from(TX),
        at: MB + u64::from(TX) + 4,
        global: g,
        head: vt,
    });
    let mut map = hand_map(vec![global]);
    finish(
        &mut map,
        &DumpHints::default(),
        &facts(false),
        &fake,
        Some(&census),
        &DumpCeilings::default(),
    );
    assert_eq!(
        map.items()[0].tier.name(),
        "observed",
        "the census object's vftable is the head the initializer stores: {}",
        map.diagnostics()
    );
}

// ===========================================================================
// The onexit table
// ===========================================================================

fn onexit_hints() -> DumpHints {
    DumpHints {
        onexit: vec![(
            OnexitCall {
                site: MB + u64::from(TX) + 0x20,
                table: RW + 0x100,
                slot: RO + 0x800,
            },
            true,
        )],
        function_starts: vec![TX, TX + 0x40],
    }
}

/// An entry decoding to the first byte past the last executable section is
/// in no section: a `PE0254`, not a candidate.
#[test]
fn an_onexit_entry_one_past_the_last_section_is_in_no_section() {
    let heap = 0x0000_01ee_0000_1000u64;
    let mut data = vec![0u8; 0x100];
    data.extend(le(&[
        encode(heap, KEY),
        encode(heap + 8, KEY),
        encode(heap + 8, KEY),
    ]));
    let fake = Fake::new(Some(zeros()))
        .capture(MB + u64::from(RW), data)
        .capture(MB + u64::from(RO) + 0x800, le(&[CRT + 0x1234]))
        .capture(heap, le(&[encode(MB + u64::from(TOP), KEY)]));
    let mut map = hand_map(vec![blank(RW + 0x100, RW + 0x118)]);
    finish(
        &mut map,
        &onexit_hints(),
        &facts(true),
        &fake,
        None,
        &DumpCeilings::default(),
    );
    let codes = codes_of(&map);
    assert!(
        codes.contains(&ONEXIT_TABLE_UNDECODABLE) && !codes.contains(&CRT_ENTRY_NOT_FUNCTION),
        "the entry at the end of `.text` is refused, never a candidate: {}",
        map.diagnostics()
    );
    assert!(map.atexit().is_empty(), "no entry of a refused table");
}

// ===========================================================================
// The loader's source: a minidump and a module file written by hand
// ===========================================================================

/// The modules' base: the test images' own `ImageBase`.
const MODULE: u64 = 0x1_4000_0000;
/// The module image's size: headers, `.text`, `.rdata`, `.data`.
const MODULE_SIZE: u32 = 0x4000;
/// The CRT module, right after the module: a lookup that takes the
/// module's end for its own lands in the module.
const UCRT: u64 = MODULE + MODULE_SIZE as u64;
const UCRT_SIZE: u32 = 0x3000;

/// One module list entry: its recorded path, base and `SizeOfImage`.
struct Listed {
    path: String,
    base: u64,
    size: u32,
}

fn u16le(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn u32le(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn u64le(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

/// A minidump: a system-info stream (x64), the module list, and a memory
/// list capturing `memory`'s `(va, bytes)` ranges.
fn minidump(modules: &[Listed], memory: &[(u64, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    let directory = 32u32;
    u32le(&mut out, 0x504d_444d); // MDMP
    u32le(&mut out, 42899);
    u32le(&mut out, 3);
    u32le(&mut out, directory);
    u32le(&mut out, 0);
    u32le(&mut out, 0);
    u64le(&mut out, 0);
    out.resize(out.len() + 36, 0);

    let system = out.len() as u32;
    u16le(&mut out, 9); // PROCESSOR_ARCHITECTURE_AMD64
    u16le(&mut out, 6);
    u16le(&mut out, 0);
    out.extend_from_slice(&[8, 1]);
    u32le(&mut out, 10);
    u32le(&mut out, 0);
    u32le(&mut out, 22631);
    u32le(&mut out, 2);
    u32le(&mut out, 0);
    u16le(&mut out, 0);
    u16le(&mut out, 0);
    out.extend_from_slice(&[0; 24]);
    let system_len = out.len() as u32 - system;

    let mut names = Vec::new();
    for module in modules {
        names.push(out.len() as u32);
        let wide: Vec<u16> = module.path.encode_utf16().collect();
        u32le(&mut out, (wide.len() * 2) as u32);
        for unit in wide {
            u16le(&mut out, unit);
        }
        u16le(&mut out, 0);
    }
    let list = out.len() as u32;
    u32le(&mut out, modules.len() as u32);
    for (module, name) in modules.iter().zip(&names) {
        u64le(&mut out, module.base);
        u32le(&mut out, module.size);
        u32le(&mut out, 0); // CheckSum
        u32le(&mut out, 0); // TimeDateStamp: the test images' own
        u32le(&mut out, *name);
        out.extend_from_slice(&[0; 52]); // VS_FIXEDFILEINFO
        out.extend_from_slice(&[0; 8]); // CvRecord
        out.extend_from_slice(&[0; 24]); // MiscRecord, Reserved0, Reserved1
    }
    let list_len = out.len() as u32 - list;

    let descriptors = out.len() as u32;
    let descriptors_len = 4 + 16 * memory.len() as u32;
    let mut at = descriptors + descriptors_len;
    u32le(&mut out, memory.len() as u32);
    for (va, bytes) in memory {
        u64le(&mut out, *va);
        u32le(&mut out, bytes.len() as u32);
        u32le(&mut out, at);
        at += bytes.len() as u32;
    }
    for (_, bytes) in memory {
        out.extend_from_slice(bytes);
    }

    for (i, (kind, size, rva)) in [
        (7u32, system_len, system),
        (4, list_len, list),
        (5, descriptors_len, descriptors),
    ]
    .into_iter()
    .enumerate()
    {
        let at = directory as usize + 12 * i;
        out[at..at + 4].copy_from_slice(&kind.to_le_bytes());
        out[at + 4..at + 8].copy_from_slice(&size.to_le_bytes());
        out[at + 8..at + 12].copy_from_slice(&rva.to_le_bytes());
    }
    out
}

/// A scratch directory under the temporary directory, removed when dropped.
struct Scratch(std::path::PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Scratch {
    fn new(tag: &str) -> Scratch {
        let dir =
            std::env::temp_dir().join(format!("rdex-sweep-dump-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("the scratch directory is made");
        Scratch(dir)
    }

    fn path(&self, name: &str) -> String {
        self.0.join(name).to_string_lossy().into_owned()
    }

    /// The data map of the module at `base` of the dump written here.
    fn map(&self, modules: &[Listed], memory: &[(u64, Vec<u8>)], base: u64) -> DataMap {
        let dump = self.0.join("sweep.dmp");
        std::fs::write(&dump, minidump(modules, memory)).expect("the dump is written");
        let loader = crate::MinidumpLoader::load(&dump)
            .map(|loader| loader.with_disk_images(crate::disk_image::DiskImageOptions::searching()))
            .expect("the hand-made dump loads");
        let set = loader.module_set().expect("the dump's module set");
        let module = set
            .modules
            .into_iter()
            .find(|m| m.base == base)
            .expect("the module set holds the module");
        crate::data_map::data_map_of_dump_module(&loader, &module, None, &DataMapOptions::new())
            .expect("no probe")
    }
}

/// `file` (a [`test_image::build_file`] image) laid out as the loader maps
/// it, `size` bytes: headers, then each section's raw bytes at its RVA.
fn mapped(file: &[u8], size: u32) -> Vec<u8> {
    let mut out = vec![0u8; size as usize];
    out[..0x400].copy_from_slice(&file[..0x400]);
    let count = u16::from_le_bytes([file[0x46], file[0x47]]) as usize;
    for i in 0..count {
        let header = test_image::SECTION_TABLE + i * 40;
        let word = |at: usize| {
            u32::from_le_bytes(file[header + at..header + at + 4].try_into().unwrap()) as usize
        };
        let (rva, raw_size, raw) = (word(12), word(16), word(20));
        let take = raw_size.min(out.len() - rva);
        out[rva..rva + take].copy_from_slice(&file[raw..raw + take]);
    }
    out
}

/// The value module's file: `.text` reads the word at `.data`'s start (so
/// the map holds an accessed item there), `.data` starts with a non-zero
/// word.
fn value_module() -> Vec<u8> {
    let code = Code::new().mov_rax(0x3000).done();
    let mut data = vec![0u8; 0x1000];
    data[..8].copy_from_slice(&[0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18]);
    test_image::build_file(
        true,
        &[
            (".text", 0x1000, CODE, code),
            (".rdata", 0x2000, RDATA, vec![0x22; 0x40]),
            (".data", 0x3000, WRITE, data),
        ],
        &[],
        0x1000,
    )
}

const WORD: u64 = 0x1817_1615_1413_1211;

fn item_at(map: &DataMap, rva: u32) -> &DataItem {
    map.items()
        .iter()
        .find(|i| i.start == rva)
        .unwrap_or_else(|| panic!("an item starts at {rva:#x}: {:?}", spans_of(map)))
}

fn spans_of(map: &DataMap) -> Vec<(u32, u32, ValueOrigin)> {
    map.items()
        .iter()
        .map(|i| (i.start, i.end, i.value))
        .collect()
}

/// The module's file is on disk where the dump recorded it; the dump
/// captures `.data` in two ranges with a 256-byte gap. The word the code
/// reads is captured and equals the file's; the gap is one `PE0261`.
#[test]
fn the_loaders_captured_ranges_and_reads_tell_the_dump_from_the_file() {
    let scratch = Scratch::new("file");
    let file = value_module();
    let path = scratch.path("module.dll");
    std::fs::write(&path, &file).expect("the module file is written");
    let image = mapped(&file, MODULE_SIZE);
    let memory = vec![
        (MODULE + 0x3000, image[0x3000..0x3100].to_vec()),
        (MODULE + 0x3200, image[0x3200..0x4000].to_vec()),
    ];
    let map = scratch.map(
        &[Listed {
            path,
            base: MODULE,
            size: MODULE_SIZE,
        }],
        &memory,
        MODULE,
    );
    let word = item_at(&map, 0x3000);
    assert_eq!(
        word.value,
        ValueOrigin::DumpEqualsFile,
        "captured, read from the dump and from the file, equal: {:?}",
        spans_of(&map)
    );
    assert_eq!(
        word.current.as_ref().and_then(|v| v.word),
        Some(WORD),
        "the dump's word"
    );
    let missing: Vec<&str> = map
        .diagnostics()
        .entries
        .iter()
        .filter(|e| e.code == DATA_NOT_CAPTURED)
        .map(|e| e.message.as_str())
        .collect();
    assert_eq!(
        missing.len(),
        1,
        "one PE0261, for `.data`: {}",
        map.diagnostics()
    );
    assert!(
        missing[0].contains("256 of the 4096 bytes of the section .data"),
        "the gap between the two captured ranges: {}",
        missing[0]
    );
}

/// No file where the dump recorded one: the static map is the image as the
/// dump holds it, and a captured value is the dump's, `memory`, with
/// nothing to compare it with.
#[test]
fn without_the_module_file_a_captured_value_is_memory() {
    let scratch = Scratch::new("nofile");
    let file = value_module();
    let image = mapped(&file, MODULE_SIZE);
    let map = scratch.map(
        &[Listed {
            path: scratch.path("absent.dll"),
            base: MODULE,
            size: MODULE_SIZE,
        }],
        &[(MODULE, image)],
        MODULE,
    );
    let word = item_at(&map, 0x3000);
    assert_eq!(
        word.value,
        ValueOrigin::Memory,
        "no file to compare with: {:?}",
        spans_of(&map)
    );
    assert_eq!(word.current.as_ref().and_then(|v| v.word), Some(WORD));
}

/// A DLL that registers in its onexit table at `.data + 0x100` through
/// `ucrtbase.dll!_register_onexit_function` (its slot at `.rdata`'s start),
/// mapped, with the slot bound to `provider` and the table holding `cookie`
/// three times: three encoded nulls under it.
fn onexit_module(provider: u64, cookie: u64) -> Vec<u8> {
    // lea rcx, [rip + table]; call [rip + slot]; ret
    let mut code = vec![0x48, 0x8D, 0x0D];
    code.extend_from_slice(&((0x3100i64 - 0x1007) as i32).to_le_bytes());
    code.extend_from_slice(&[0xFF, 0x15]);
    code.extend_from_slice(&((0x2000i64 - 0x100D) as i32).to_le_bytes());
    code.push(0xC3);
    let mut rdata = Vec::new();
    put(&mut rdata, 0x00, &0x2090u64.to_le_bytes());
    put(&mut rdata, 0x20, &0x2090u64.to_le_bytes());
    let mut descriptor = [0u8; 20];
    descriptor[0..4].copy_from_slice(&0x2020u32.to_le_bytes());
    descriptor[12..16].copy_from_slice(&0x2100u32.to_le_bytes());
    descriptor[16..20].copy_from_slice(&0x2000u32.to_le_bytes());
    put(&mut rdata, 0x40, &descriptor);
    put(&mut rdata, 0x92, b"_register_onexit_function\0");
    put(&mut rdata, 0x100, b"ucrtbase.dll\0");
    rdata.resize(0x200, 0);
    let mut data = vec![0u8; 0x1000];
    data[0x100..0x118].copy_from_slice(&le(&[cookie, cookie, cookie]));
    let mut file = test_image::build_file(
        true,
        &[
            (".text", 0x1000, CODE, code),
            (".rdata", 0x2000, RDATA, rdata),
            (".data", 0x3000, WRITE, data),
        ],
        &[(1, 0x2040, 40), (12, 0x2000, 16)],
        0x1000,
    );
    // IMAGE_FILE_DLL beside the builder's EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE.
    file[0x44 + 18..0x44 + 20].copy_from_slice(&0x2022u16.to_le_bytes());
    let mut image = mapped(&file, MODULE_SIZE);
    image[0x2000..0x2008].copy_from_slice(&provider.to_le_bytes());
    image
}

/// The CRT module, mapped: a load config at `.rdata` whose
/// `SecurityCookie` is `.data`'s first word, which holds `cookie`.
fn ucrt_module(cookie: u64) -> Vec<u8> {
    let mut config = vec![0u8; 0x60];
    config[0..4].copy_from_slice(&0x60u32.to_le_bytes());
    config[0x58..0x60].copy_from_slice(&(UCRT + 0x2000).to_le_bytes());
    let file = test_image::build_file(
        true,
        &[
            (".rdata", 0x1000, RDATA, config),
            (".data", 0x2000, WRITE, cookie.to_le_bytes().to_vec()),
        ],
        &[(10, 0x1000, 0x60)],
        0,
    );
    mapped(&file, UCRT_SIZE)
}

/// The onexit table's key is the cookie of the module its import slot's
/// value lies in, found by `[base, base + size)` among the dump's modules
/// (here the slot holds the CRT's base, which is also the module's end) and
/// read from the dump. Three encoded nulls decode to an empty table under
/// that key alone.
#[test]
fn the_onexit_key_is_the_cookie_of_the_module_the_import_resolves_into() {
    let scratch = Scratch::new("onexit");
    let modules = [
        Listed {
            path: scratch.path("module.dll"),
            base: MODULE,
            size: MODULE_SIZE,
        },
        Listed {
            path: scratch.path("ucrtbase.dll"),
            base: UCRT,
            size: UCRT_SIZE,
        },
    ];
    let memory = vec![(MODULE, onexit_module(UCRT, KEY)), (UCRT, ucrt_module(KEY))];
    let map = scratch.map(&modules, &memory, MODULE);
    assert!(
        !codes_of(&map).contains(&ONEXIT_TABLE_UNDECODABLE),
        "the table decodes under the CRT's cookie: {}",
        map.diagnostics()
    );
    let table = map
        .items()
        .iter()
        .find(|i| {
            i.kind
                == ItemKind::Global {
                    ty: GlobalType::OnexitTable,
                }
        })
        .unwrap_or_else(|| {
            panic!(
                "the table's item: {:?} {}",
                spans_of(&map),
                map.diagnostics()
            )
        });
    assert_eq!(table.start, 0x3100);
    let keys: Vec<u64> = table
        .proofs
        .iter()
        .filter_map(|p| match p {
            ProofStep::AtexitDecodedEntry { key_module, .. } => Some(*key_module),
            _ => None,
        })
        .collect();
    assert_eq!(keys, vec![UCRT], "decoded with the CRT module's key");
}
