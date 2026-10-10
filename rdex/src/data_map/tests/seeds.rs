//! Task K3h: the `data_map` fuzz target's committed seeds, written from the
//! images the data map's own hostile and per-code tests lay by hand, so the
//! fuzzer starts from every shape a review found worth a test, and the
//! gate's replay (`rdex/tests/fuzz_regressions.rs`) holds each to the
//! oracle on every `cargo test`.
//!
//! ```text
//! cargo test -p rdex --lib bless_the_data_map_fuzz_seeds -- --ignored
//! ```

use std::path::PathBuf;

/// Where the seeds are committed.
fn seed_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fuzz_seeds/data_map")
}

/// Every seed, by name.
fn seeds() -> Vec<(&'static str, Vec<u8>)> {
    let mut all = super::fuzz_seeds();
    all.extend(super::crt::fuzz_seeds());
    all.extend(super::certificate::fuzz_seeds());
    all.extend(super::globals::fuzz_seeds());
    all
}

/// Writes every seed. Run by hand after a change to a builder.
#[test]
#[ignore = "writes rdex/tests/fuzz_seeds/data_map; run by hand after a change to a test image"]
fn bless_the_data_map_fuzz_seeds() {
    let dir = seed_dir();
    std::fs::create_dir_all(&dir).expect("the seed directory");
    for (name, bytes) in seeds() {
        let path = dir.join(format!("{name}.bin"));
        std::fs::write(&path, &bytes).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    }
}

/// The committed seeds are exactly what the builders lay: a builder changed
/// without a re-bless, or a seed edited or dropped by hand, is red here.
#[test]
fn the_committed_data_map_seeds_are_the_test_images() {
    let dir = seed_dir();
    let built = seeds();
    assert!(built.len() >= 20, "{} seeds", built.len());
    for (name, bytes) in &built {
        let path = dir.join(format!("{name}.bin"));
        let committed = std::fs::read(&path).unwrap_or_else(|e| {
            panic!(
                "{}: {e}; run `cargo test -p rdex --lib bless_the_data_map_fuzz_seeds -- --ignored`",
                path.display()
            )
        });
        assert!(
            committed == *bytes,
            "{} is not the image its builder lays now; re-bless it",
            path.display()
        );
    }
    let committed = std::fs::read_dir(&dir)
        .expect("the seed directory")
        .filter_map(Result::ok)
        .count();
    assert_eq!(
        committed,
        built.len(),
        "{} holds a file no builder writes",
        dir.display()
    );
}
