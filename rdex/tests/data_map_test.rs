//! The data map (task K3b) through the facade: `DataMap` is `Send + Sync`,
//! and on every committed class-witness binary the map's items are sorted
//! and disjoint at every level with every child inside its parent (a
//! condition of VectRE's sign-off), `item_at` is the path to
//! `innermost_at`, and the artifact kinds are there.
use std::path::{Path, PathBuf};

use rdex::facts::{
    DataItem, DataMap, DataMapInputs, DataMapOptions, DataMapStatus, ItemKind, ParsedImage,
    PeImage, data_map, data_map_of_memory,
};

const fn assert_send_sync<T: Send + Sync>() {}

// Evaluated by the compiler, whether or not the test runs.
const _: () = {
    assert_send_sync::<DataMap>();
    assert_send_sync::<DataItem>();
    assert_send_sync::<DataMapOptions>();
    assert_send_sync::<DataMapInputs<'static>>();
};

fn witness_bins() -> Vec<PathBuf> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/class_witness/bin");
    let mut bins: Vec<PathBuf> = std::fs::read_dir(&dir)
        .expect("tests/class_witness/bin")
        .map(|e| e.expect("an entry").path())
        .filter(|p| p.extension().is_some_and(|e| e == "bin"))
        .collect();
    bins.sort();
    assert!(!bins.is_empty(), "no pinned witness binary");
    bins
}

/// Sorted, disjoint, each child inside its parent, at every level.
fn check_level(items: &[DataItem], parent: Option<(u32, u32)>, path: &str) {
    for item in items {
        assert!(item.start < item.end, "{path}: empty item {item:?}");
        if let Some((start, end)) = parent {
            assert!(
                start <= item.start && item.end <= end,
                "{path}: child {:#x}..{:#x} outside its parent {start:#x}..{end:#x}",
                item.start,
                item.end
            );
        }
        check_level(&item.children, Some((item.start, item.end)), path);
    }
    for pair in items.windows(2) {
        assert!(
            pair[0].end <= pair[1].start,
            "{path}: {:#x}..{:#x} and {:#x}..{:#x} are not sorted and disjoint",
            pair[0].start,
            pair[0].end,
            pair[1].start,
            pair[1].end
        );
    }
}

fn check_map(map: &DataMap, path: &str) {
    check_level(map.items(), None, path);
    for item in map.walk() {
        for rva in [item.start, item.end - 1] {
            let trail = map.item_at(rva);
            let innermost = map.innermost_at(rva).expect("an item holds its own bytes");
            assert_eq!(
                trail.last().map(|i| (i.start, i.end)),
                Some((innermost.start, innermost.end)),
                "{path}: item_at ends at innermost_at"
            );
            for pair in trail.windows(2) {
                assert!(pair[0].start <= pair[1].start && pair[1].end <= pair[0].end);
                assert!(pair[0].children.iter().any(|c| std::ptr::eq(c, pair[1])));
            }
        }
    }
}

#[test]
fn every_witness_map_is_a_sorted_disjoint_tree_with_its_artifact_kinds() {
    for bin in witness_bins() {
        let path = bin.display().to_string();
        let bytes = std::fs::read(&bin).expect("readable");
        let image = PeImage::load(&bytes).expect("a PE");
        let map = data_map(
            &ParsedImage::new(&image),
            &DataMapInputs::new(),
            &DataMapOptions::new(),
        )
        .expect("no probe, no cancel");
        check_map(&map, &path);
        assert_eq!(
            map.status(),
            &DataMapStatus::Complete,
            "{path}: {}",
            map.diagnostics()
        );
        let count = |name: &str| map.walk().filter(|i| i.kind.name() == name).count();
        assert!(count("import-slot") > 0, "{path}: no import slot");
        assert!(count("structure") > 0, "{path}: no header structure");
        if path.contains("-gr-") {
            assert!(count("vtable") > 0, "{path}: no vtable");
            assert!(count("rtti") > 0, "{path}: no RTTI object");
            // Task K3e-R1: every RTTI vtable starts at its meta word, the
            // pointer to its complete object locator, which is its first
            // child; the address point is past it.
            let width = if image.is_64_bit() { 8 } else { 4 };
            for item in map.items() {
                let rtti = item
                    .proofs
                    .iter()
                    .any(|p| matches!(p, rdex::evidence::ProofStep::RttiObject { .. }));
                if !matches!(item.kind, ItemKind::VTable { .. }) || !rtti {
                    continue;
                }
                assert_eq!(
                    item.address_point(),
                    Some(item.start + width),
                    "{path}: the RTTI vtable at {:#x} holds no meta word",
                    item.start
                );
                let point = item.start + width;
                assert!(
                    map.item_at(point)
                        .first()
                        .is_some_and(|top| top.start == item.start),
                    "{path}: item_at({point:#x}) does not find its vtable"
                );
            }
        }
        // Every import slot is a child of the import address table.
        for item in map.items() {
            assert!(
                !matches!(item.kind, ItemKind::ImportSlot { .. }),
                "{path}: an import slot at {:#x} outside the IAT",
                item.start
            );
        }
        // No same-tier contest on a compiler's own output.
        assert!(
            map.diagnostics().by_code("PE0257").is_empty(),
            "{path}: {}",
            map.diagnostics()
        );
    }
}

/// Task K3c: on every pinned witness binary (all `/MD`), `__xi` and `__xc`
/// are Proven by all three sources — the POGO groups, the `_initterm_e` and
/// `_initterm` import calls, the null brackets — and `__xp`, `__xt`, which
/// no call consumes, by the two others at Inferred; no source disagrees,
/// and no run of function pointers the scan saw inside a table is an item
/// of its own.
#[test]
fn every_witness_md_crt_table_is_proven_by_three_sources() {
    use rdex::data_map::CrtTableKind;
    use rdex::evidence::Tier;
    for bin in witness_bins() {
        let path = bin.display().to_string();
        let bytes = std::fs::read(&bin).expect("readable");
        let image = PeImage::load(&bytes).expect("a PE");
        let map = data_map(
            &ParsedImage::new(&image),
            &DataMapInputs::new(),
            &DataMapOptions::new(),
        )
        .expect("no cancel");
        for code in ["PE0248", "PE0249", "PE0256"] {
            assert!(
                map.diagnostics().by_code(code).is_empty(),
                "{path}: {}",
                map.diagnostics()
            );
        }
        let tables = &map.crt_tables().found;
        let tier = |kind: CrtTableKind| {
            tables.iter().find(|t| t.kind == kind).map(|t| {
                (
                    t.tier.clone(),
                    t.proofs.iter().map(|p| p.rule_id()).collect::<Vec<_>>(),
                )
            })
        };
        for kind in [CrtTableKind::CInit, CrtTableKind::CxxInit] {
            let (tier, rules) = tier(kind).unwrap_or_else(|| panic!("{path}: no {kind:?}"));
            assert_eq!(tier, Tier::Proven, "{path}: {kind:?} {rules:?}");
            for rule in ["data.pogo-group", "crt.consumer-import", "crt.bracket"] {
                assert!(rules.contains(&rule), "{path}: {kind:?} lacks {rule}");
            }
        }
        for kind in [CrtTableKind::PreTerminators, CrtTableKind::Terminators] {
            let (tier, rules) = tier(kind).unwrap_or_else(|| panic!("{path}: no {kind:?}"));
            assert_eq!(tier, Tier::Inferred, "{path}: {kind:?} {rules:?}");
            assert!(!rules.contains(&"crt.consumer-import"));
        }
        for table in tables.iter().filter(|t| t.tier != Tier::Candidate) {
            let item = map
                .item_at(table.start)
                .first()
                .copied()
                .unwrap_or_else(|| panic!("{path}: no item at {:#x}", table.start));
            assert_eq!(
                (item.start, &item.kind),
                (table.start, &ItemKind::CrtTable(table.kind)),
                "{path}"
            );
            // Task K3e: a table holds its relocated slots as child pointers,
            // and nothing else.
            for child in &item.children {
                assert!(
                    matches!(child.kind, ItemKind::Pointer { .. })
                        && (child.start - table.start) % (child.end - child.start) == 0,
                    "{path}: {:?} holds {child:?}",
                    table.kind
                );
            }
        }
    }
}

/// Task K3d: on every pinned witness binary (all `/MD`), the emulation
/// certificates run and fail nothing (no degraded `PE0250`, no partial
/// map), and turning them off changes no CRT table the import calls found:
/// what they add is the `__dyn_tls_init`, `atexit` and vector constructor
/// wrappers, and (task K3e) the registrations and class arrays the
/// initializers make through them.
#[test]
fn every_witness_md_map_with_certificates_keeps_the_tables_it_has_without_them() {
    use rdex::data_map::{CrtTableKind, DataMapStatus};
    use rdex::diagnostics::Severity;
    for bin in witness_bins() {
        let path = bin.display().to_string();
        let bytes = std::fs::read(&bin).expect("readable");
        let image = PeImage::load(&bytes).expect("a PE");
        let parsed = ParsedImage::new(&image);
        let on =
            data_map(&parsed, &DataMapInputs::new(), &DataMapOptions::new()).expect("no cancel");
        let off = data_map(
            &parsed,
            &DataMapInputs::new(),
            &DataMapOptions::new().emulation_certificates(false),
        )
        .expect("no cancel");
        assert!(
            on.diagnostics()
                .by_code("PE0250")
                .iter()
                .all(|f| f.severity == Severity::Note),
            "{path}: {}",
            on.diagnostics()
        );
        assert_eq!(on.status(), &DataMapStatus::Complete, "{path}");
        assert!(off.crt_tables().wrappers.is_empty(), "{path}");
        let tables = |map: &rdex::data_map::DataMap| {
            let mut found: Vec<_> = map
                .crt_tables()
                .found
                .iter()
                .filter(|t| t.kind != CrtTableKind::TlsDynamicInit)
                .cloned()
                .collect();
            for table in &mut found {
                for entry in &mut table.entries {
                    entry.registers.clear();
                    entry.constructs.clear();
                }
            }
            found
        };
        assert_eq!(tables(&on), tables(&off), "{path}");
    }
}

#[test]
fn the_memory_door_maps_the_image_the_file_door_maps() {
    let bin = witness_bins()
        .into_iter()
        .find(|p| p.to_string_lossy().contains("witness-x64-gr-o2"))
        .expect("the pinned x64 witness");
    let bytes = std::fs::read(&bin).expect("readable");
    let image = PeImage::load(&bytes).expect("a PE");
    let from_file = data_map(
        &ParsedImage::new(&image),
        &DataMapInputs::new(),
        &DataMapOptions::new(),
    )
    .expect("no cancel");
    let memory = image.as_memory();
    let from_memory = data_map_of_memory(
        &memory,
        image.base(),
        &DataMapInputs::new(),
        &DataMapOptions::new(),
    )
    .expect("no cancel");
    check_map(&from_memory, "memory");
    let kinds = |map: &DataMap| -> Vec<(u32, u32, &'static str)> {
        map.walk()
            .map(|i| (i.start, i.end, i.kind.name()))
            .collect()
    };
    assert_eq!(kinds(&from_file), kinds(&from_memory));
}

#[test]
fn a_map_crosses_threads_and_a_cancel_returns_no_map() {
    let bin = witness_bins().remove(0);
    let bytes = std::fs::read(&bin).expect("readable");
    let image = PeImage::load(&bytes).expect("a PE");
    let map = std::sync::Arc::new(
        data_map(
            &ParsedImage::new(&image),
            &DataMapInputs::new(),
            &DataMapOptions::new(),
        )
        .expect("no cancel"),
    );
    let shared = std::sync::Arc::clone(&map);
    let first = map.items()[0].start;
    let answered = std::thread::spawn(move || shared.innermost_at(first).map(|i| i.start))
        .join()
        .expect("the thread");
    assert_eq!(answered, Some(first));

    let cancelled = data_map(
        &ParsedImage::new(&image),
        &DataMapInputs::new(),
        &DataMapOptions::new().cancel(std::sync::Arc::new(|| true)),
    );
    assert!(cancelled.is_err(), "a probe that answers true cancels");
}
