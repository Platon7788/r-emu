//! The Q1 impact number of task ARCH-AUDIT-2a1 (for the record, not a gate):
//! over the dump corpus `cargo xtask corpus-check` reads, how many bytes the
//! dump doors served as if they were the process's that the process snapshot
//! calls only the file's initial value.
//!
//! Per dump and module, every uncaptured byte of the module is classified by
//! `ProcessSnapshot::origin_at` and counted per class:
//!
//! * **data map** (`data_map_of_dump_module`): its `CapturedOverFile` serves
//!   every uncaptured byte from the file, so every `FileInitial(Writable)`
//!   and `FileInitial(LoaderWritten(kind))` byte is an answer that came from
//!   the file's initial value (its items say `ValueOrigin::File`);
//! * **the old view** (`memory_with_disk_images`): it serves the headers and
//!   the read-only sections less the IAT, as the process's — so each
//!   `FileInitial(LoaderWritten(kind))` byte it serves is a read `CURRENT`
//!   now refuses that a consumer got as if it were current. Ten are named.
//!
//! What the numbers are (review 2a1 B M9): the data-map column is **an upper
//! bound by origin class** — the snapshot's classes over each module's
//! uncaptured bytes, not answers taken from `data_map_of_dump_module`, which
//! reads only the bytes its items cover; both columns depend on this host's
//! files (the search finds this host's DLLs with default
//! `DiskImageOptions`); the old view's column counts loader-written bytes
//! only, not the `FileInferred` bytes it also served as current; and the ten
//! samples are the walk's first ten, all of one module.
//!
//! Off-line: `RDEX_DUMP_CORPUS=<dir with manifest.tsv>
//! cargo test --release -p rdex --test snapshot_q1_corpus -- --ignored --nocapture`.

use std::collections::BTreeMap;
use std::path::Path;

use rdex::origin::{InitialKind, Origin};
use rdex::{DiskImageOptions, MinidumpLoader};
use remu64::memory::{MemoryTrait, Stretch};

#[test]
#[ignore = "off-line: the corpus is not in the repository; see the module doc"]
fn q1_the_bytes_the_dump_doors_served_from_the_files_initial_values() {
    let Ok(root) = std::env::var("RDEX_DUMP_CORPUS") else {
        eprintln!("RDEX_DUMP_CORPUS is not set");
        return;
    };
    let root = Path::new(&root);
    let manifest = std::fs::read_to_string(root.join("manifest.tsv")).expect("manifest.tsv");
    let mut data_map: BTreeMap<String, u64> = BTreeMap::new();
    let mut old_view: BTreeMap<String, u64> = BTreeMap::new();
    let mut samples: Vec<String> = Vec::new();
    let (mut dumps, mut modules, mut refused) = (0u64, 0u64, Vec::new());
    for line in manifest.lines().skip(2) {
        let Some(path) = line.split('\t').next() else {
            continue;
        };
        let path = root.join(path);
        let loader = match MinidumpLoader::load(&path).map(|loader| {
            loader.with_disk_images(rdex::minidump_modules::DiskImageOptions::searching())
        }) {
            Ok(loader) => loader,
            Err(error) => {
                refused.push(format!("{}: {error:#}", path.display()));
                continue;
            }
        };
        let snapshot = match loader.snapshot(&DiskImageOptions::searching()) {
            Ok(snapshot) => snapshot,
            Err(error) => {
                refused.push(format!("{}: {error}", path.display()));
                continue;
            }
        };
        dumps += 1;
        #[expect(deprecated, reason = "the old view is what the count measures against")]
        let old = loader.memory_with_disk_images();
        for module in snapshot.modules() {
            modules += 1;
            let end = module.base + module.size;
            let mut at = module.base;
            while at < end {
                let span = snapshot.origin_at(at);
                if span.end <= at {
                    break;
                }
                let stop = span.end.min(end);
                let len = stop - at;
                let key = match span.origin {
                    Origin::FileInitial(InitialKind::Writable) => {
                        Some("FileInitial(Writable)".to_string())
                    }
                    Origin::FileInitial(InitialKind::LoaderWritten(kind)) => {
                        Some(format!("FileInitial(LoaderWritten({}))", kind.name()))
                    }
                    _ => None,
                };
                if let Some(key) = key {
                    *data_map.entry(key.clone()).or_default() += len;
                    if matches!(
                        span.origin,
                        Origin::FileInitial(InitialKind::LoaderWritten(_))
                    ) {
                        let mut served = 0u64;
                        let mut walk = at;
                        while walk < stop {
                            match old.stretch_at(walk) {
                                Stretch::Held { end } | Stretch::Zero { end } => {
                                    let e = end.min(stop);
                                    served += e - walk;
                                    walk = e;
                                }
                                Stretch::Absent { end } => walk = end.min(stop).max(walk + 1),
                                _ => break,
                            }
                        }
                        if served > 0 {
                            *old_view.entry(key.clone()).or_default() += served;
                            if samples.len() < 10 {
                                samples.push(format!(
                                    "{} {} RVA {:#x}+{served:#x} {key}",
                                    path.file_name().unwrap().to_string_lossy(),
                                    module.name,
                                    at - module.base
                                ));
                            }
                        }
                    }
                }
                at = stop;
            }
        }
    }
    eprintln!(
        "Q1: {dumps} dumps, {modules} modules; refused {}: {refused:#?}",
        refused.len()
    );
    eprintln!(
        "Q1 data map, an upper bound by origin class (the snapshot's classes over each module's uncaptured bytes, not answers taken from data_map_of_dump_module; this host's files, default DiskImageOptions): {data_map:#?}"
    );
    eprintln!(
        "Q1 old view (loader-written bytes served as current; the FileInferred bytes it also served as current are not counted): {old_view:#?}"
    );
    eprintln!("Q1 samples: {samples:#?}");
}
