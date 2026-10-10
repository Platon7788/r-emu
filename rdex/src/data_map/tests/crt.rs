//! The CRT tables (task K3c): the arbiter's subsumption rule, and one test
//! per code on x64 images laid by hand, each with an import of
//! `ucrtbase.dll!_initterm`, a `__xc` table and, where asked, its POGO
//! groups.

use super::*;
use crate::diagnostics::{
    CRT_ENTRY_NOT_FUNCTION, CRT_TABLE_BOUNDS_DISAGREE, CRT_TABLE_NOT_FOUND, TLS_CALLBACKS_DISAGREE,
};

// ===========================================================================
// The arbiter: a CRT table holds the run a shape-only claim saw
// ===========================================================================

fn crt(kind: CrtTableKind) -> ItemKind {
    ItemKind::CrtTable(kind)
}

#[test]
fn a_crt_table_two_sources_found_outranks_the_run_inside_it_in_either_order() {
    for table_tier in [Tier::Proven, Tier::Inferred] {
        let claims = vec![
            c(0x100, 0x120, crt(CrtTableKind::CxxInit), table_tier.clone()),
            c(0x108, 0x118, fn_slice(2), Tier::Inferred),
        ];
        let mut reversed = claims.clone();
        reversed.reverse();
        for input in [claims, reversed] {
            let (items, diagnostics) = arbitrate(input, Vec::new(), usize::MAX);
            assert_eq!(spans(&items), vec![(0x100, 0x120, "crt-table")]);
            assert!(items[0].children.is_empty(), "the run is no item");
            let kept: Vec<_> = items[0]
                .contested
                .iter()
                .map(|r| (r.start, r.end, r.kind.name(), r.code))
                .collect();
            assert_eq!(kept, vec![(0x108, 0x118, "pointer-table", None)]);
            assert!(diagnostics.is_empty(), "{diagnostics}");
        }
    }
}

#[test]
fn a_candidate_crt_table_the_bracket_alone_found_outranks_nothing() {
    let claims = vec![
        c(
            0x100,
            0x120,
            crt(CrtTableKind::Unclassified),
            Tier::Candidate,
        ),
        c(0x108, 0x118, fn_slice(2), Tier::Inferred),
    ];
    let (items, _) = arbitrate(claims, Vec::new(), usize::MAX);
    assert_eq!(spans(&items), vec![(0x108, 0x118, "pointer-table")]);
    assert_eq!(items[0].contested[0].kind.name(), "crt-table");
}

// ===========================================================================
// Images laid by hand
// ===========================================================================

/// `.rdata` offsets of the pieces every image below holds.
const IAT: u32 = 0x2000;
const XC_A: u32 = 0x2100;
const XC_Z: u32 = 0x2110;
/// A function's first byte in `.text`: a `ret`.
const ENTRY: u32 = 0x1040;
/// The first consumer call, and the entry point.
const CALLS: u32 = 0x1100;

/// One consumer call: `lea rcx, [rip+first]; lea rdx, [rip+last];
/// call [rip+IAT]`, at `at`, 20 bytes.
fn consumer(code: &mut Vec<u8>, at: u32, first: u32, last: u32) {
    let o = (at - 0x1000) as usize;
    let rel = |target: u32, next: u32| (i64::from(target) - i64::from(next)) as i32;
    let mut bytes = vec![0x48, 0x8D, 0x0D];
    bytes.extend_from_slice(&rel(first, at + 7).to_le_bytes());
    bytes.extend_from_slice(&[0x48, 0x8D, 0x15]);
    bytes.extend_from_slice(&rel(last, at + 14).to_le_bytes());
    bytes.extend_from_slice(&[0xFF, 0x15]);
    bytes.extend_from_slice(&rel(IAT, at + 20).to_le_bytes());
    put(code, o, &bytes);
}

/// An x64 image: `.text` at 0x1000 whose code makes `calls` consumer
/// calls, each with the arguments `args` (then `ret`s); `.rdata` at 0x2000
/// with the import of `ucrtbase.dll!_initterm` (its slot at [`IAT`]), the
/// `__xc` table `[XC_A, XC_Z]` holding `entry` (a VA) in its one slot,
/// and, when `groups` is given, a debug directory whose POGO payload
/// records them.
fn crt_image(
    groups: Option<&[(u32, u32, &str)]>,
    calls: usize,
    args: (u32, u32),
    entry: u64,
) -> PeImage {
    PeImage::load(&crt_image_file(groups, calls, args, entry, false)).expect("the image loads")
}

/// [`crt_image`]'s file bytes; with `atexit`, the image also imports
/// `ucrtbase.dll!_crt_atexit` (its slot at `IAT + 8`).
fn crt_image_file(
    groups: Option<&[(u32, u32, &str)]>,
    calls: usize,
    args: (u32, u32),
    entry: u64,
    atexit: bool,
) -> Vec<u8> {
    // `ret`s throughout: the one at ENTRY is a function's, and the calls,
    // from 0x1100 (the entry point), end in one.
    let mut code: Vec<u8> = Vec::new();
    while code.len() <= 0x100 + 20 * calls {
        code.push(0xC3);
    }
    for i in 0..calls {
        consumer(&mut code, CALLS + 20 * i as u32, args.0, args.1);
    }
    let mut rdata = Vec::new();
    // The IAT and the ILT: the hint/name at 0x2090.
    put(&mut rdata, 0x00, &0x2090u64.to_le_bytes());
    put(&mut rdata, 0x20, &0x2090u64.to_le_bytes());
    // The descriptor and its terminator.
    let mut descriptor = [0u8; 20];
    descriptor[0..4].copy_from_slice(&0x2020u32.to_le_bytes());
    descriptor[12..16].copy_from_slice(&0x2080u32.to_le_bytes());
    descriptor[16..20].copy_from_slice(&IAT.to_le_bytes());
    put(&mut rdata, 0x40, &descriptor);
    put(&mut rdata, 0x80, b"ucrtbase.dll\0");
    put(&mut rdata, 0x92, b"_initterm\0");
    let iat_size = if atexit {
        // The second import: its hint/name at 0x20A0, after `_initterm`'s.
        put(&mut rdata, 0x08, &0x20A0u64.to_le_bytes());
        put(&mut rdata, 0x28, &0x20A0u64.to_le_bytes());
        put(&mut rdata, 0xA2, b"_crt_atexit\0");
        24
    } else {
        16
    };
    // The table: null, the entry, null.
    put(&mut rdata, 0x108, &entry.to_le_bytes());
    put(&mut rdata, 0x110, &[0; 8]);
    let mut directories = vec![(1usize, 0x2040u32, 40u32), (12, IAT, iat_size)];
    if let Some(groups) = groups {
        let payload = pogo(groups);
        let mut debug = [0u8; 28];
        debug[12..16].copy_from_slice(&13u32.to_le_bytes());
        debug[16..20].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        debug[20..24].copy_from_slice(&0x2200u32.to_le_bytes());
        put(&mut rdata, 0x180, &debug);
        put(&mut rdata, 0x200, &payload);
        directories.push((6, 0x2180, 28));
    }
    rdata.resize(0x300, 0);
    test_image::build_file(
        true,
        &[
            (".text", 0x1000, CODE, code),
            (".rdata", 0x2000, RDATA, rdata),
        ],
        &directories,
        CALLS,
    )
}

const XC: &[(u32, u32, &str)] = &[
    (XC_A, 8, ".CRT$XCA"),
    (0x2108, 8, ".CRT$XCU"),
    (XC_Z, 8, ".CRT$XCZ"),
];

fn table(map: &DataMap, kind: CrtTableKind) -> Option<&CrtTable> {
    map.crt_tables().found.iter().find(|t| t.kind == kind)
}

fn rules(table: &CrtTable) -> Vec<&'static str> {
    table.proofs.iter().map(ProofStep::rule_id).collect()
}

#[test]
fn the_pogo_groups_the_consumer_call_and_the_brackets_agree_and_the_table_is_proven() {
    let image = crt_image(Some(XC), 1, (XC_A, XC_Z), BASE + u64::from(ENTRY));
    let map = map_of(&image, &Ceilings::default());
    let xc = table(&map, CrtTableKind::CxxInit).expect("__xc");
    assert_eq!(
        (xc.start, xc.end, xc.tier.clone()),
        (XC_A, XC_Z, Tier::Proven)
    );
    assert_eq!(
        rules(xc),
        vec![
            "data.pogo-group",
            "data.pogo-group",
            "crt.consumer-import",
            "crt.bracket"
        ]
    );
    assert_eq!(xc.entries.len(), 1);
    assert_eq!(xc.entries[0].target, Some(ENTRY));
    let item = map.innermost_at(0x2108).expect("the table's item");
    assert_eq!(
        (item.start, item.end, &item.kind),
        (XC_A, XC_Z + 8, &ItemKind::CrtTable(CrtTableKind::CxxInit))
    );
    for code in [CRT_TABLE_BOUNDS_DISAGREE, CRT_ENTRY_NOT_FUNCTION] {
        assert!(!codes(&map).contains(&code), "{}", map.diagnostics());
    }
    assert!(
        !map.crt_tables()
            .not_searched
            .contains(&CrtTableKind::CxxInit)
    );
}

#[test]
fn two_sources_are_inferred_the_consumer_alone_with_its_brackets_or_the_pogo_record_alone() {
    // No POGO record: the consumer and the brackets.
    let image = crt_image(None, 1, (XC_A, XC_Z), BASE + u64::from(ENTRY));
    let map = map_of(&image, &Ceilings::default());
    let xc = table(&map, CrtTableKind::CxxInit).expect("__xc from the call");
    assert_eq!(xc.tier, Tier::Inferred);
    assert_eq!(rules(xc), vec!["crt.consumer-import", "crt.bracket"]);
    // No call: the POGO groups and the brackets (a `/MT` image, whose
    // `_initterm` has no import name).
    let image = crt_image(Some(XC), 0, (0, 0), BASE + u64::from(ENTRY));
    let map = map_of(&image, &Ceilings::default());
    let xc = table(&map, CrtTableKind::CxxInit).expect("__xc from POGO");
    assert_eq!(xc.tier, Tier::Inferred);
    assert_eq!(
        rules(xc),
        vec!["data.pogo-group", "data.pogo-group", "crt.bracket"]
    );
}

#[test]
fn pe0247_a_table_no_source_reaches_names_every_method_tried() {
    let image = crt_image(None, 0, (0, 0), BASE + u64::from(ENTRY));
    let map = map_of(&image, &Ceilings::default());
    assert!(map.crt_tables().found.is_empty());
    let searched: Vec<CrtTableKind> = map.crt_tables().not_found.iter().map(|s| s.kind).collect();
    for kind in [
        CrtTableKind::CInit,
        CrtTableKind::CxxInit,
        CrtTableKind::PreTerminators,
        CrtTableKind::Terminators,
        CrtTableKind::TlsDynamicInit,
        CrtTableKind::TlsCallbacks,
    ] {
        assert!(searched.contains(&kind), "{kind:?} was searched for");
    }
    assert!(map.crt_tables().not_searched.is_empty());
    let xc = map
        .crt_tables()
        .not_found
        .iter()
        .find(|s| s.kind == CrtTableKind::CxxInit)
        .expect("__xc");
    assert_eq!(
        xc.reasons.len(),
        3,
        "POGO, the consumer, the brackets: {:?}",
        xc.reasons
    );
    assert!(xc.reasons[0].contains("no POGO record"));
    assert!(xc.reasons[1].contains("0 call(s) reach"));
    let found = map.diagnostics().by_code(CRT_TABLE_NOT_FOUND);
    assert_eq!(found.len(), 6, "{}", map.diagnostics());
    assert!(found.iter().all(|f| f.severity == Severity::Note));
    assert!(found.iter().any(|f| f.message.contains("__xc")));
}

#[test]
fn pe0248_a_pogo_range_shifted_by_one_slot_is_reported_and_never_picked() {
    let shifted: &[(u32, u32, &str)] = &[(0x2108, 8, ".CRT$XCA"), (0x2118, 8, ".CRT$XCZ")];
    let image = crt_image(Some(shifted), 1, (XC_A, XC_Z), BASE + u64::from(ENTRY));
    let map = map_of(&image, &Ceilings::default());
    assert!(
        table(&map, CrtTableKind::CxxInit).is_none(),
        "refused, not picked"
    );
    assert!(
        !map.walk()
            .any(|i| matches!(i.kind, ItemKind::CrtTable(CrtTableKind::CxxInit))),
        "no claim either way"
    );
    let found = map.diagnostics().by_code(CRT_TABLE_BOUNDS_DISAGREE);
    assert_eq!(found.len(), 1, "{}", map.diagnostics());
    let message = &found[0].message;
    assert!(
        message.contains("0x2108..0x2118"),
        "the POGO bounds: {message}"
    );
    assert!(
        message.contains("0x2100..0x2110"),
        "the call's bounds: {message}"
    );
    assert_eq!(found[0].severity, Severity::Degraded);
    let search = map
        .crt_tables()
        .not_found
        .iter()
        .find(|s| s.kind == CrtTableKind::CxxInit)
        .expect("the refusal is a search");
    assert!(
        search
            .reasons
            .iter()
            .any(|r| r.contains("refused, not picked"))
    );
}

#[test]
fn pe0248_swapped_consumer_arguments_are_reported_and_never_picked() {
    let image = crt_image(Some(XC), 1, (XC_Z, XC_A), BASE + u64::from(ENTRY));
    let map = map_of(&image, &Ceilings::default());
    assert!(table(&map, CrtTableKind::CxxInit).is_none());
    assert_eq!(
        map.diagnostics().by_code(CRT_TABLE_BOUNDS_DISAGREE).len(),
        1,
        "{}",
        map.diagnostics()
    );
}

#[test]
fn pe0248_brackets_that_fail_where_one_source_states_the_bounds_refuse_the_table() {
    // The consumer alone names a range whose start word is not null.
    let image = crt_image(None, 1, (0x2108, XC_Z), BASE + u64::from(ENTRY));
    let map = map_of(&image, &Ceilings::default());
    assert!(map.crt_tables().found.is_empty());
    let found = map.diagnostics().by_code(CRT_TABLE_BOUNDS_DISAGREE);
    assert_eq!(found.len(), 1, "{}", map.diagnostics());
    assert!(found[0].message.contains("not a null bracket"));
}

#[test]
fn pe0249_a_slot_that_is_no_function_entry_is_kept_and_reported() {
    // The slot names `.rdata`, not code.
    let image = crt_image(Some(XC), 1, (XC_A, XC_Z), BASE + 0x2180);
    let map = map_of(&image, &Ceilings::default());
    let xc = table(&map, CrtTableKind::CxxInit).expect("the table is still found");
    assert_eq!(xc.entries[0].target, Some(0x2180), "kept");
    let found = map.diagnostics().by_code(CRT_ENTRY_NOT_FUNCTION);
    assert_eq!(found.len(), 1, "{}", map.diagnostics());
    assert!(found[0].message.contains("0x2108 holds 0x140002180"));
}

#[test]
fn pe0256_tls_brackets_that_miss_the_directorys_array_are_reported() {
    let wrong: &[(u32, u32, &str)] = &[
        (0x2040, 8, ".CRT$XLA"),
        (0x2048, 8, ".CRT$XLB"),
        (0x2058, 8, ".CRT$XLZ"),
    ];
    let image = tls_image(Some(wrong), 40);
    let map = map_of(&image, &Ceilings::default());
    assert!(table(&map, CrtTableKind::TlsCallbacks).is_none());
    let found = map.diagnostics().by_code(TLS_CALLBACKS_DISAGREE);
    assert_eq!(found.len(), 1, "{}", map.diagnostics());
    assert!(found[0].message.contains("`.CRT$XLZ` at 0x2058"));
    // The directory's own array stays the TLS callbacks.
    let array = map.innermost_at(0x2048).expect("the array");
    assert_eq!(array.kind.name(), "pointer-table");
    // And the agreeing brackets carry the bracket proof.
    let map = map_of(&tls_image(Some(XL), 40), &Ceilings::default());
    let xl = table(&map, CrtTableKind::TlsCallbacks).expect("__xl");
    assert!(rules(xl).contains(&"crt.bracket"));
}

#[test]
fn pe0259_the_consumer_calls_past_their_ceiling_are_counted_not_read() {
    let calls = crate::limits::MAX_CRT_CONSUMER_CALLS + 1;
    let image = crt_image(Some(XC), calls, (XC_A, XC_Z), BASE + u64::from(ENTRY));
    let map = map_of(&image, &Ceilings::default());
    let found = map.diagnostics().by_code(DATA_MAP_CEILING);
    assert!(
        found
            .iter()
            .any(|f| f.message.contains("MAX_CRT_CONSUMER_CALLS")),
        "{}",
        map.diagnostics()
    );
    assert!(matches!(
        map.status(),
        DataMapStatus::Partial(reasons) if reasons.iter().any(|r| matches!(
            r,
            PartialReason::Ceiling { limit: "MAX_CRT_CONSUMER_CALLS", reached, .. }
                if *reached == calls as u64
        ))
    ));
    // The calls read still agree: the table is found.
    assert_eq!(
        table(&map, CrtTableKind::CxxInit).map(|t| t.tier.clone()),
        Some(Tier::Proven)
    );
}

#[test]
fn a_cancel_during_the_consumer_search_returns_no_map() {
    let image = crt_image(Some(XC), 4, (XC_A, XC_Z), BASE + u64::from(ENTRY));
    let options = DataMapOptions::new().cancel(std::sync::Arc::new(|| true));
    let parsed = ParsedImage::new(&image);
    assert!(data_map(&parsed, &DataMapInputs::new(), &options).is_err());
}

// ===========================================================================
// Task K3e-R1: every sum over the image's values is checked
// ===========================================================================

/// An image base within a few pages of the top of the 64-bit address
/// space: `base + SizeOfImage` fits, so the loader accepts it.
const TOP: u64 = 0xFFFF_FFFF_FFF0_0000;

/// [`crt_image`] mapped at [`TOP`], with the `_crt_atexit` import when
/// `atexit`.
fn near_the_top(atexit: bool) -> PeImage {
    let mut bytes = crt_image_file(Some(XC), 1, (XC_A, XC_Z), TOP + u64::from(ENTRY), atexit);
    let at = test_image::OPTIONAL_HEADER + 24;
    bytes[at..at + 8].copy_from_slice(&TOP.to_le_bytes());
    PeImage::load(&bytes).expect("the loader holds the base: base + SizeOfImage fits")
}

/// The whole CRT search on an image near the top of the address space:
/// the import slot's VA, the decode's first byte, the table's slots and
/// end, and (with the `atexit` import) the initializers' VAs are all
/// checked sums that fit, so the table is found as it is at a low base and
/// nothing is refused.
#[test]
fn hostile_an_image_near_the_top_of_the_address_space_reads_its_crt_tables_with_checked_sums() {
    for atexit in [false, true] {
        let image = near_the_top(atexit);
        assert_eq!(image.base(), TOP);
        let map = map_of(&image, &Ceilings::default());
        let xc = table(&map, CrtTableKind::CxxInit).expect("__xc");
        assert_eq!(
            (xc.start, xc.end, xc.tier.clone()),
            (XC_A, XC_Z, Tier::Proven),
            "{}",
            map.diagnostics()
        );
        assert_eq!(xc.entries[0].target, Some(ENTRY));
        let item = map.innermost_at(0x2108).expect("the table's item");
        assert_eq!((item.start, item.end), (XC_A, XC_Z + 8));
        for code in [
            CRT_TABLE_BOUNDS_DISAGREE,
            crate::diagnostics::DATA_MAP_SOURCE_REFUSED,
        ] {
            assert!(!codes(&map).contains(&code), "{}", map.diagnostics());
        }
    }
}

/// A sum over the image's values that does not fit is a coded refusal,
/// never a panic: a table whose `__x?_z` bracket ends past the 32-bit RVA
/// space is a `PE0248` and no table; `__xd` bounds and an initializer past
/// the top of the address space above the base are each a `PE0250` note,
/// and nothing runs on them.
#[test]
fn hostile_a_sum_over_image_values_that_overflows_is_a_coded_refusal() {
    use crate::data_map::crt::{self, Certifier, Found, FunctionEvidence, Inputs};
    use crate::diagnostics::CRT_WRAPPER_UNCERTIFIED;
    let image = near_the_top(true);
    let parsed = ParsedImage::new(&image);
    let (imports, _) = parsed.imports_with_notes().expect("the imports");
    let functions = FunctionMap::of(&image, None);
    let inputs = Inputs {
        image: &image,
        functions: &functions,
        imports: Some(imports),
        groups: &[],
        pogo: false,
        tables: &[],
        width: 8,
        relocated: &[],
        certificates: true,
        named: &[],
    };
    let checkpoint = Checkpoint::never();
    let mut found = Found::default();
    let coded = |found: &Found, code: &str| {
        found
            .diagnostics
            .iter()
            .filter(|r| r.code == code)
            .map(|r| r.message.clone())
            .collect::<Vec<_>>()
    };

    // The table's end past `__x?_z` does not fit in a 32-bit RVA.
    crt::table(
        &mut found,
        &inputs,
        &FunctionEvidence::of(&inputs),
        CrtTableKind::CxxInit,
        (u32::MAX - 15, u32::MAX - 7),
        Tier::Inferred,
        Vec::new(),
        &checkpoint,
    )
    .expect("no probe");
    assert!(found.tables.found.is_empty() && found.claims.is_empty());
    let refused = coded(&found, CRT_TABLE_BOUNDS_DISAGREE);
    assert_eq!(refused.len(), 1, "{refused:?}");
    assert!(
        refused[0].contains("do not fit in a 32-bit RVA"),
        "{refused:?}"
    );

    // `__xd`'s bounds past the top of the address space above the base.
    let mut certifier = Certifier::new(&inputs);
    let certified = certifier
        .dyn_tls_init(&mut found, (u32::MAX - 16, u32::MAX - 8), &checkpoint)
        .expect("no probe");
    assert_eq!(certified, None);
    // An initializer there, handed to the `atexit` search.
    found.tables.found.push(CrtTable {
        kind: CrtTableKind::CxxInit,
        start: XC_A,
        end: XC_Z,
        entries: vec![CrtEntry {
            slot: 0x2108,
            target: Some(u32::MAX - 1),
            constructs: Vec::new(),
            registers: Vec::new(),
        }],
        tier: Tier::Proven,
        proofs: Vec::new(),
    });
    certifier.atexit(&mut found, &checkpoint).expect("no probe");
    let notes = coded(&found, CRT_WRAPPER_UNCERTIFIED);
    assert!(
        notes
            .iter()
            .any(|m| m.contains("`__xd` table") && m.contains("past the top")),
        "{notes:?}"
    );
    assert!(
        notes
            .iter()
            .any(|m| m.contains("initializer at RVA 0xfffffffe") && m.contains("past the top")),
        "{notes:?}"
    );
    assert!(
        found
            .diagnostics
            .iter()
            .filter(|r| r.code == CRT_WRAPPER_UNCERTIFIED)
            .all(|r| r.severity == Severity::Note)
    );
    assert_eq!(crt::va_of(&image, u32::MAX), None);
    assert_eq!(crt::va_of(&image, 0x2000), Some(TOP + 0x2000));
}

/// Task K3h: the `data_map` fuzz target's seeds from this module's images.
pub(super) fn fuzz_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let entry = BASE + u64::from(ENTRY);
    let shifted: &[(u32, u32, &str)] = &[(0x2108, 8, ".CRT$XCA"), (0x2118, 8, ".CRT$XCZ")];
    let mut top = crt_image_file(Some(XC), 1, (XC_A, XC_Z), TOP + u64::from(ENTRY), true);
    let at = test_image::OPTIONAL_HEADER + 24;
    top[at..at + 8].copy_from_slice(&TOP.to_le_bytes());
    vec![
        (
            "crt-three-sources-agree",
            crt_image_file(Some(XC), 1, (XC_A, XC_Z), entry, false),
        ),
        (
            "crt-consumer-alone",
            crt_image_file(None, 1, (XC_A, XC_Z), entry, false),
        ),
        (
            "crt-pogo-alone",
            crt_image_file(Some(XC), 0, (0, 0), entry, false),
        ),
        (
            "crt-pogo-shifted-one-slot",
            crt_image_file(Some(shifted), 1, (XC_A, XC_Z), entry, false),
        ),
        (
            "crt-consumer-arguments-swapped",
            crt_image_file(Some(XC), 1, (XC_Z, XC_A), entry, false),
        ),
        (
            "crt-bracket-not-null",
            crt_image_file(None, 1, (0x2108, XC_Z), entry, false),
        ),
        (
            "crt-slot-not-a-function",
            crt_image_file(Some(XC), 1, (XC_A, XC_Z), BASE + 0x2180, false),
        ),
        (
            "crt-consumer-calls-past-the-ceiling",
            crt_image_file(
                Some(XC),
                crate::limits::MAX_CRT_CONSUMER_CALLS + 1,
                (XC_A, XC_Z),
                entry,
                true,
            ),
        ),
        ("hostile-crt-near-the-top", top),
    ]
}
