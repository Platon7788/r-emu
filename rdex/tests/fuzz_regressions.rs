//! The fuzz findings, replayed as gate tests (task FUZZ).
//!
//! Every input a fuzz target under `rdex/fuzz/` ever failed on is committed
//! under `tests/fuzz_regressions/<target>/`, one file per finding, named for
//! what it found; the target's committed seeds are under
//! `rdex/fuzz/seeds/<target>/`. This test runs each of them through the
//! target's own oracle — the code in `tests/fuzz_oracles/`, which the fuzz
//! target runs on every input — so a finding, once fixed, stays fixed on
//! every `cargo test`, with no fuzzer and no nightly toolchain.
//!
//! The fuzzer itself is not a gate step: it is open-ended. It runs off-line,
//! `cargo xtask fuzz <target> --time <seconds>`.

mod fuzz_oracles;

use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[global_allocator]
static ALLOCATOR: fuzz_oracles::alloc::Counting = fuzz_oracles::alloc::Counting;

/// One replay at a time: the allocator's counters are the process's.
static SERIAL: Mutex<()> = Mutex::new(());

/// The files of `dir`, sorted; none when it does not exist.
fn inputs_in(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .collect();
    files.sort();
    files
}

/// The committed regressions and seeds of `target`, each through `check`;
/// `(regressions, seeds)` replayed. Every failure is collected and named.
fn replay(target: &str, check: impl Fn(&[u8]) -> Result<String, String>) -> (usize, usize) {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    assert!(
        fuzz_oracles::alloc::is_installed(),
        "the counting allocator is not this binary's: every memory bound would pass"
    );
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let regressions = inputs_in(&crate_dir.join("tests/fuzz_regressions").join(target));
    let seeds = inputs_in(&crate_dir.join("fuzz/seeds").join(target));
    let mut failed = Vec::new();
    for path in regressions.iter().chain(&seeds) {
        let bytes =
            std::fs::read(path).unwrap_or_else(|e| panic!("reading {}: {e}", path.display()));
        let name = path
            .strip_prefix(crate_dir)
            .unwrap_or(path)
            .display()
            .to_string();
        // A panic in the reader is a finding too: caught, so every input is
        // replayed and every failure named, not only the first.
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| check(&bytes))) {
            Ok(Ok(summary)) => eprintln!("{name}: {summary}"),
            Ok(Err(finding)) => failed.push(format!("{name}: {finding}")),
            Err(panic) => failed.push(format!(
                "{name}: panicked: {}",
                panic
                    .downcast_ref::<String>()
                    .map(String::as_str)
                    .or_else(|| panic.downcast_ref::<&str>().copied())
                    .unwrap_or("(not a string)")
            )),
        }
    }
    assert!(
        failed.is_empty(),
        "{} of the {} committed input(s) of the `{target}` target fail its oracle:\n{}",
        failed.len(),
        regressions.len() + seeds.len(),
        failed.join("\n")
    );
    (regressions.len(), seeds.len())
}

#[test]
fn every_clr_metadata_finding_and_seed_holds_to_its_oracle() {
    let (regressions, seeds) = replay("clr_metadata", |root| {
        fuzz_oracles::clr::check(root).map(|c| {
            format!(
                "{} rows, {} values, {} copied, refusals {:?}; peak {} B, {} B in {} allocations",
                c.reading.rows,
                c.reading.values,
                c.reading.copied,
                c.reading.refusals,
                c.usage.peak,
                c.usage.total,
                c.usage.calls
            )
        })
    });
    assert!(
        seeds > 0,
        "no seed of the clr_metadata target was found under rdex/fuzz/seeds/clr_metadata: the replay replayed nothing"
    );
    eprintln!("clr_metadata: {regressions} regression(s) and {seeds} seed(s) replayed");
}

#[test]
fn every_pointer_tables_finding_and_seed_holds_to_its_oracle() {
    use fuzz_oracles::pdata::{PdataInput, check};
    let (regressions, seeds) = replay("pointer_tables", |bytes| {
        // As libFuzzer hands them to the target: bytes the input cannot be
        // decoded from are skipped there, so they are here.
        let Some(input) = PdataInput::from_bytes(bytes) else {
            return Ok("not an input".to_string());
        };
        check(&input).map(|c| {
            format!(
                "{} entries, decoded {:?}, {} asks{}; peak {} B",
                c.entries,
                c.decoded.iter().map(|(_, d)| *d).collect::<Vec<_>>(),
                c.asks,
                if c.cancelled { ", cancelled" } else { "" },
                c.usage.peak
            )
        })
    });
    assert!(
        seeds > 0,
        "no seed of the pointer_tables target was found under rdex/fuzz/seeds/pointer_tables: the replay replayed nothing"
    );
    eprintln!("pointer_tables: {regressions} regression(s) and {seeds} seed(s) replayed");
}

/// The seeds of the `pointer_tables` fuzz target, written to
/// `rdex/fuzz/seeds/pointer_tables/` as the shapes R13 and its three review
/// rounds were made of ([`fuzz_oracles::pdata::seeds`]), each through
/// `PdataInput::to_bytes`. Run by hand after a change to the recipe:
/// `cargo test -p rdex --test fuzz_regressions bless_the_pointer_tables_fuzz_seeds -- --ignored --nocapture`.
#[test]
#[ignore = "writes rdex/fuzz/seeds/pointer_tables; run by hand after a change to the seed recipe"]
fn bless_the_pointer_tables_fuzz_seeds() {
    use fuzz_oracles::pdata::{PdataInput, check, seeds};
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/pointer_tables");
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("creating {}: {e}", dir.display()));
    let mut total = 0;
    for (name, input) in seeds() {
        let bytes = input.to_bytes();
        assert_eq!(
            PdataInput::from_bytes(&bytes).as_ref(),
            Some(&input),
            "{name}: to_bytes is not the inverse of the decoding"
        );
        let checked =
            check(&input).unwrap_or_else(|f| panic!("the seed {name} fails the oracle: {f}"));
        let path = dir.join(format!("{name}.bin"));
        std::fs::write(&path, &bytes).unwrap_or_else(|e| panic!("writing {}: {e}", path.display()));
        total += bytes.len();
        eprintln!(
            "{name}: {} bytes, {} entries, decoded {:?}, {} asks",
            bytes.len(),
            checked.entries,
            checked.decoded,
            checked.asks
        );
    }
    eprintln!("{total} bytes of seeds");
}

/// A secondary target's oracle (`fuzz_oracles::secondary`).
type SecondaryOracle = fn(&[u8]) -> Result<fuzz_oracles::alloc::Usage, String>;

/// The three secondary targets (`pe_relocations`, `minidump_streams`,
/// `demangle`): each finding and seed through its no-panic, bounded-memory
/// oracle in `fuzz_oracles::secondary`.
#[test]
fn every_secondary_target_finding_and_seed_holds_to_its_oracle() {
    use fuzz_oracles::secondary::{demangle, relocations, streams};
    let targets: [(&str, SecondaryOracle); 3] = [
        ("pe_relocations", relocations),
        ("minidump_streams", streams),
        ("demangle", demangle),
    ];
    for (target, oracle) in targets {
        let (regressions, seeds) = replay(target, |bytes| {
            oracle(bytes).map(|u| {
                format!(
                    "peak {} B, {} B in {} allocations",
                    u.peak, u.total, u.calls
                )
            })
        });
        assert!(
            seeds > 0,
            "no seed of the {target} target was found under rdex/fuzz/seeds/{target}: the replay replayed nothing"
        );
        eprintln!("{target}: {regressions} regression(s) and {seeds} seed(s) replayed");
    }
}
