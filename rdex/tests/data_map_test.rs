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
