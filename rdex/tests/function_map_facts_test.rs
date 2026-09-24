//! `FunctionMap` as an analysis input (task R7, VectRE request R7): on real
//! images, the same image gives `==` maps with the same fingerprint however it
//! is built — twice from the same bytes, from a copy of the bytes, on another
//! thread — and the facts do not depend on the diagnostics carried beside them.
//!
//! The sensitivity property (one fact flipped moves the fingerprint and breaks
//! `==`) and the recorded fingerprint of a map holding every variant are unit
//! tests in `rdex/src/function_map.rs` (`facts_tests`), where a map can be
//! built by hand, together with the by-hand measurement of what the
//! fingerprint costs (`fingerprint_cost_on_large_images`, ignored); the
//! recorded fingerprints of two fixture images are in
//! `tests/function_map_test.rs`.
//!
//! # Host requirements
//!
//! Windows, with the System32 and SysWOW64 images below and the corpus
//! sample's entries this file picks from `remu64-coverage/samples/deep64.list`.
//! `RDEX_REQUIRE_FUNCTION_MAP_ORACLE=1` (which `cargo xtask gate` sets) turns
//! a missing image into a failure naming it, as it does for
//! `function_map_host_oracle.rs`.

use std::hash::{BuildHasher, Hash};
use std::sync::Arc;

use rdex::facts::{FunctionMap, FunctionMapFingerprint, PeImage};

const REQUIRE: &str = "RDEX_REQUIRE_FUNCTION_MAP_ORACLE";

fn strict() -> bool {
    std::env::var(REQUIRE).as_deref() == Ok("1")
}

/// The System32 images: three x64 ones the function-map oracle also reads,
/// and one x86 (no `.pdata`, so no extents).
const SYSTEM_IMAGES: &[&str] = &[
    "C:/Windows/System32/ntdll.dll",
    "C:/Windows/System32/kernelbase.dll",
    "C:/Windows/System32/combase.dll",
    "C:/Windows/SysWOW64/ntdll.dll",
];

/// Which entries of `deep64.list` (the coverage figure's reference sample,
/// comments and `?` entries left out) the determinism leg adds: fixed
/// positions, so the sample is the same on every run.
const CORPUS_PICKS: &[usize] = &[4, 13, 26];

fn corpus_sample() -> Vec<String> {
    let list = include_str!("../../remu64-coverage/samples/deep64.list");
    let entries: Vec<&str> = list
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#') && !line.starts_with('?'))
        .collect();
    CORPUS_PICKS
        .iter()
        .map(|&i| {
            entries
                .get(i)
                .unwrap_or_else(|| panic!("deep64.list has no entry {i}"))
                .to_string()
        })
        .collect()
}

/// The bytes of `path`, or a skip — a failure under the strict variable.
fn read(path: &str) -> Option<Vec<u8>> {
    match std::fs::read(path) {
        Ok(bytes) => Some(bytes),
        Err(error) => {
            assert!(
                !strict(),
                "{REQUIRE}=1 but {path} could not be read ({error}); the determinism leg for it did not run, so it verified nothing"
            );
            eprintln!("skipping {path}: {error}");
            None
        }
    }
}

/// The map as VectRE would build it from a file: loaded, type recovery run.
fn map_of(bytes: &[u8]) -> FunctionMap {
    FunctionMap::of_file(bytes).expect("the image maps")
}

/// `Hash` through one fixed hasher, so two maps' values can be compared.
fn std_hash(map: &FunctionMap) -> u64 {
    std::hash::BuildHasherDefault::<std::hash::DefaultHasher>::default().hash_one(map)
}

#[test]
fn an_arc_of_the_map_is_a_salsa_input_shape() {
    fn input<T: Send + Sync + Eq + Hash + Clone + std::fmt::Debug + 'static>() {}
    input::<Arc<FunctionMap>>();
    input::<FunctionMap>();
    input::<FunctionMapFingerprint>();
}

#[test]
fn the_same_image_gives_equal_maps_however_it_is_built() {
    let mut images: Vec<String> = SYSTEM_IMAGES.iter().map(|s| s.to_string()).collect();
    images.extend(corpus_sample());
    let mut checked = 0;
    for path in &images {
        let Some(bytes) = read(path) else {
            continue;
        };
        let first = map_of(&bytes);
        let again = map_of(&bytes);
        let copy = bytes.clone();
        let threaded = std::thread::spawn(move || map_of(&copy))
            .join()
            .expect("the build on another thread does not panic");
        for (how, other) in [
            ("built again from the same bytes", &again),
            (
                "built on another thread from a copy of the bytes",
                &threaded,
            ),
        ] {
            assert_eq!(
                first.fingerprint(),
                other.fingerprint(),
                "{path}: the map {how} has another fingerprint"
            );
            assert!(first == *other, "{path}: the map {how} is not ==");
            assert_eq!(std_hash(&first), std_hash(other), "{path}: Hash differs");
        }
        // The diagnostics are carried beside the facts: `of_file` prepends
        // the loader's notes after the build, `of_with_type_recovery` over the
        // loaded image does not, and the two are the same facts.
        let image = PeImage::load(&bytes).expect("the image loads");
        let direct = FunctionMap::of_with_type_recovery(&image);
        assert_eq!(
            first.fingerprint(),
            direct.fingerprint(),
            "{path}: of_file and of_with_type_recovery disagree on the facts"
        );
        assert!(
            first == direct,
            "{path}: of_file and of_with_type_recovery are not =="
        );
        let shared = Arc::new(first);
        assert!(Arc::clone(&shared) == shared, "{path}: an Arc is == itself");
        eprintln!(
            "{path}: {} functions, {} candidates, {} data symbols, {} diagnostics ({} from the loader), fingerprint {}",
            shared.functions().len(),
            shared.candidates().len(),
            shared.data().len(),
            shared.diagnostics().entries.len(),
            shared.diagnostics().entries.len() - direct.diagnostics().entries.len(),
            shared.fingerprint()
        );
        checked += 1;
    }
    if checked == 0 {
        eprintln!("skipping: none of the images is on this host");
    }
}

/// A map read back through `serde` does not carry a fingerprint it could
/// have been handed: it takes its own on first use, and is the same facts.
#[cfg(feature = "serde")]
#[test]
fn a_map_read_back_through_serde_takes_its_own_fingerprint() {
    let Some(bytes) = read("C:/Windows/System32/ntdll.dll") else {
        return;
    };
    let map = map_of(&bytes);
    let json = serde_json::to_vec(&map).expect("serialises");
    assert!(
        !String::from_utf8_lossy(&json).contains("fingerprint"),
        "the fingerprint is not serialised"
    );
    let back: FunctionMap = serde_json::from_slice(&json).expect("deserialises");
    assert_eq!(back.fingerprint(), map.fingerprint());
    assert!(back == map);
}
