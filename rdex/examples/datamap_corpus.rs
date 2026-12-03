//! `cargo run -p rdex --release --example datamap_corpus -- <manifest.tsv> [--shard K --of N]`
//!
//! Task K3h: the data map's dump door ([`data_map_of_dump_module`], no
//! census) over every module of every dump a dump-corpus manifest lists
//! (`cargo xtask corpus-check` reads the same file; its rows' paths are
//! relative to the manifest's directory). **Counts only:** no address and no
//! module name is printed, so the output can be quoted in a record.
//!
//! One `dump` line per dump, tab separated, `key=value`: the dump's manifest
//! path, its view (`presented`, or `native-of-wow64` when the presented view
//! was refused, as `corpus_facts` reads it), the modules in its module set
//! and how many were mapped, the items at every level per kind and per
//! tier, the partial maps, every ceiling reached (by name: modules and the
//! largest count reached), every refused source (by name: modules), the
//! modules whose map has no item although its image read (no `image
//! headers` refusal), the panics, and the seconds it took. A `panic`, a
//! ceiling and an empty map of a readable image are findings, and each is
//! also printed on its own `finding` line with the module's ordinal in the
//! set (not its name). `--shard K --of N` takes every N-th dump from the
//! K-th (0-based), so N processes can share a manifest; a `totals` line
//! ends each process's output.

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::time::Instant;

use rdex::MinidumpLoader;
use rdex::data_map::{DataMapOptions, DataMapStatus, PartialReason, data_map_of_dump_module};

#[derive(Default)]
struct Tally {
    dumps: usize,
    not_loaded: usize,
    modules: usize,
    mapped: usize,
    items: usize,
    kinds: BTreeMap<String, usize>,
    tiers: BTreeMap<String, usize>,
    partial: usize,
    /// limit -> (modules, largest count reached)
    ceilings: BTreeMap<String, (usize, u64)>,
    refused: BTreeMap<String, usize>,
    empty_readable: usize,
    panics: usize,
}

fn add(into: &mut BTreeMap<String, usize>, from: &BTreeMap<String, usize>) {
    for (k, v) in from {
        *into.entry(k.clone()).or_default() += v;
    }
}

fn main() {
    let mut manifest = None;
    let mut shard = 0usize;
    let mut of = 1usize;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--shard" => shard = args.next().and_then(|n| n.parse().ok()).unwrap_or(0),
            "--of" => of = args.next().and_then(|n| n.parse().ok()).unwrap_or(1).max(1),
            _ => manifest = Some(arg),
        }
    }
    let Some(manifest) = manifest else {
        eprintln!("datamap_corpus: a manifest path is required");
        std::process::exit(2);
    };
    let text = std::fs::read_to_string(&manifest).expect("the manifest reads");
    let root = Path::new(&manifest).parent().unwrap_or(Path::new("."));
    let rows: Vec<&str> = text
        .lines()
        .filter(|l| !l.starts_with('#') && !l.starts_with("path\t") && !l.trim().is_empty())
        .filter_map(|l| l.split('\t').next())
        .collect();
    // A panic is counted and reported by the loop; keep the default hook's
    // message off the output.
    std::panic::set_hook(Box::new(|_| {}));
    let options = DataMapOptions::new();
    let mut totals = Tally::default();
    for (index, rel) in rows.iter().enumerate() {
        if index % of != shard {
            continue;
        }
        let started = Instant::now();
        let path = root.join(rel);
        let (loader, view) = match MinidumpLoader::load(&path).map(|loader| {
            loader.with_disk_images(rdex::minidump_modules::DiskImageOptions::searching())
        }) {
            Ok(l) => (l, "presented"),
            Err(_) => match MinidumpLoader::load_native_view_of_wow64(&path).map(|loader| {
                loader.with_disk_images(rdex::minidump_modules::DiskImageOptions::searching())
            }) {
                Ok(l) => (l, "native-of-wow64"),
                Err(e) => {
                    println!("dump\t{rel}\tnot-loaded\t{e}");
                    totals.not_loaded += 1;
                    continue;
                }
            },
        };
        let set = match loader.module_set() {
            Ok(set) => set,
            Err(e) => {
                println!("dump\t{rel}\tno-module-set\t{e}");
                totals.not_loaded += 1;
                continue;
            }
        };
        let mut t = Tally {
            dumps: 1,
            modules: set.modules.len(),
            ..Tally::default()
        };
        for (ordinal, module) in set.modules.iter().enumerate() {
            let result = catch_unwind(AssertUnwindSafe(|| {
                data_map_of_dump_module(&loader, module, None, &options)
            }));
            let map = match result {
                Ok(Ok(map)) => map,
                Ok(Err(_)) => unreachable!("no probe was given"),
                Err(payload) => {
                    let what = payload
                        .downcast_ref::<String>()
                        .cloned()
                        .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
                        .unwrap_or_default();
                    println!("finding\t{rel}\tmodule #{ordinal}\tpanic\t{what}");
                    t.panics += 1;
                    continue;
                }
            };
            t.mapped += 1;
            let mut count = 0usize;
            for item in map.walk() {
                count += 1;
                *t.kinds.entry(item.kind.name().to_string()).or_default() += 1;
                *t.tiers.entry(item.tier.name().to_string()).or_default() += 1;
            }
            t.items += count;
            let mut headers_refused = false;
            if let DataMapStatus::Partial(reasons) = map.status() {
                t.partial += 1;
                for reason in reasons {
                    match reason {
                        PartialReason::Ceiling { limit, reached, .. } => {
                            let e = t.ceilings.entry(limit.to_string()).or_default();
                            e.0 += 1;
                            e.1 = e.1.max(*reached);
                            println!(
                                "finding\t{rel}\tmodule #{ordinal}\tceiling\t{limit}\treached {reached}"
                            );
                        }
                        PartialReason::SourceRefused { source, .. } => {
                            headers_refused |= *source == "image headers";
                            *t.refused.entry(source.to_string()).or_default() += 1;
                        }
                        other => {
                            *t.refused.entry(format!("{other:?}")).or_default() += 1;
                        }
                    }
                }
            }
            if count == 0 && !headers_refused {
                t.empty_readable += 1;
                println!(
                    "finding\t{rel}\tmodule #{ordinal}\tempty map of a readable image\tsize {:#x}",
                    module.size
                );
            }
        }
        let ceilings: Vec<String> = t
            .ceilings
            .iter()
            .map(|(k, (n, max))| format!("{k}:{n}(max {max})"))
            .collect();
        println!(
            "dump\t{rel}\tview={view}\tmodules={}\tmapped={}\titems={}\tkinds={:?}\ttiers={:?}\tpartial={}\tceilings=[{}]\trefused={:?}\tempty-readable={}\tpanics={}\tseconds={:.1}",
            t.modules,
            t.mapped,
            t.items,
            t.kinds,
            t.tiers,
            t.partial,
            ceilings.join(", "),
            t.refused,
            t.empty_readable,
            t.panics,
            started.elapsed().as_secs_f64()
        );
        totals.dumps += 1;
        totals.modules += t.modules;
        totals.mapped += t.mapped;
        totals.items += t.items;
        add(&mut totals.kinds, &t.kinds);
        add(&mut totals.tiers, &t.tiers);
        totals.partial += t.partial;
        for (k, (n, max)) in t.ceilings {
            let e = totals.ceilings.entry(k).or_default();
            e.0 += n;
            e.1 = e.1.max(max);
        }
        add(&mut totals.refused, &t.refused);
        totals.empty_readable += t.empty_readable;
        totals.panics += t.panics;
    }
    let ceilings: Vec<String> = totals
        .ceilings
        .iter()
        .map(|(k, (n, max))| format!("{k}:{n}(max {max})"))
        .collect();
    println!(
        "totals\tdumps={}\tnot-loaded={}\tmodules={}\tmapped={}\titems={}\tkinds={:?}\ttiers={:?}\tpartial={}\tceilings=[{}]\trefused={:?}\tempty-readable={}\tpanics={}",
        totals.dumps,
        totals.not_loaded,
        totals.modules,
        totals.mapped,
        totals.items,
        totals.kinds,
        totals.tiers,
        totals.partial,
        ceilings.join(", "),
        totals.refused,
        totals.empty_readable,
        totals.panics
    );
}
