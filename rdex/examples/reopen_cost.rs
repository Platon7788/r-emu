//! `cargo run -p rdex --release --no-default-features --example reopen_cost -- <image.dll>... [--rounds N] [--only PHASE] [--spin SECONDS]`
//!
//! Task R39 (phase 1, profile only): the cost of the `rdex::facts` calls
//! VectRE makes to **open a PE file** and to build its **function map and
//! names**, in the order VectRE makes them (`vect_image::Image::open_pe`,
//! `Image::function_map`, `vect_db::rdex_names`), each timed apart.
//!
//! Build it with `--no-default-features`: VectRE depends on rdex with
//! `default-features = false`, so its rdex has no `parallel` (rayon) and
//! every reader runs on one thread. A default-features build here would time
//! a different program.
//!
//! What is timed is rdex alone. VectRE's own glue between the calls (its
//! `ExportedSymbol`/`SeedEntry` mapping, `bounds_of_pe`'s handler probe, the
//! salsa bookkeeping) is not reproduced; the report says so beside the total.
//!
//! The file is read once per round (`std::fs::read`, the OS file cache warm
//! after the untimed warm-up round). Each round runs every phase; the report
//! gives the least and the median of each phase over `--rounds` (5 by
//! default) after one untimed warm-up. `--only PHASE` loops one phase's
//! prerequisites once and the phase itself for `--spin` seconds, for a
//! sampling profiler attached to the process (xperf); the phase names are
//! the row labels of the report.

use std::time::{Duration, Instant};

use rdex::facts::{
    FunctionMap, FunctionMapOptions, HandlerNames, NameSource, ParsedImage, PeImage,
    PointerTableOptions, ReadOptions, cxx_seeds_from_parsed_with, entry_points_with_diagnostics,
    pointer_tables_from_parsed_with, read_pe_delay_imports_with_diagnostics,
    read_pe_exception_directory_typed, read_pe_exports_with_notes_typed,
    read_pe_imports_with_notes_typed, relocation_blocks_typed, scope_seeds_from_parsed_with,
};

/// The phases in the order VectRE runs them. `open:` is `Image::open_pe`,
/// `map:` is `Image::function_map` plus `vect_db::rdex_names`.
const PHASES: &[&str] = &[
    "open: fs::read",
    "open: PeImage::load",
    "open: exports",
    "open: .pdata",
    "open: imports",
    "open: delay imports",
    "open: entry_points (loader tables)",
    "open: HandlerNames::new",
    "open: scope seeds",
    "open: cxx seeds",
    "open: pointer_tables",
    "open: relocation walk",
    "map: FunctionMap::of_parsed_with",
    "map: names (render)",
];

struct Round {
    times: Vec<Duration>,
    counts: Counts,
}

#[derive(Default, Clone, Copy)]
struct Counts {
    exports: usize,
    pdata: usize,
    imports: usize,
    delay: usize,
    loader_seeds: usize,
    scope_seeds: usize,
    cxx_seeds: usize,
    tables: usize,
    reloc_blocks: usize,
    reloc_entries: usize,
    functions: usize,
    names: usize,
    build_work: u64,
}

/// Runs `f`, returns its value and how long it took.
fn timed<T>(f: impl FnOnce() -> T) -> (T, Duration) {
    let t = Instant::now();
    let v = f();
    (v, t.elapsed())
}

fn one_round(path: &str, only: Option<(&str, Duration)>) -> Round {
    let mut times = Vec::with_capacity(PHASES.len());
    let mut c = Counts::default();
    // `spin(i, f)`: time `f` once, or — under `--only` naming phase `i` —
    // repeat it until the spin time is spent (for the sampling profiler).
    macro_rules! phase {
        ($i:expr, $body:expr) => {{
            let (v, d) = timed(|| $body);
            if let Some((name, spin)) = only
                && name == PHASES[$i]
            {
                let until = Instant::now() + spin;
                let mut n = 1u64;
                while Instant::now() < until {
                    let _ = std::hint::black_box($body);
                    n += 1;
                }
                eprintln!("spun {:?} {n} times", PHASES[$i]);
                std::process::exit(0);
            }
            times.push(d);
            v
        }};
    }
    let file = phase!(0, std::fs::read(path).expect("read the image"));
    let pe = phase!(1, PeImage::load(&file).expect("load the image"));
    let exports = phase!(2, read_pe_exports_with_notes_typed(&pe));
    let pdata = phase!(3, read_pe_exception_directory_typed(&pe));
    let imports = phase!(4, read_pe_imports_with_notes_typed(&pe));
    let delay = phase!(5, read_pe_delay_imports_with_diagnostics(&pe));
    c.exports = exports.as_ref().map_or(0, |(e, _)| e.len());
    c.pdata = pdata.as_ref().map_or(0, Vec::len);
    c.imports = imports.as_ref().map_or(0, |(i, _)| i.len());
    c.delay = delay.as_ref().map_or(0, |(i, _)| i.len());

    // `PeDirectories::parsed`: the context the three seed readers share.
    let mut parsed = ParsedImage::new(&pe).with_exception_directory_result(pdata.as_deref());
    if let Ok((e, _)) = &exports {
        parsed = parsed.with_exports(&e[..]);
    }
    if let Ok((i, n)) = &imports {
        parsed = parsed.with_imports(&i[..], &n[..]);
    }
    let loader = phase!(6, entry_points_with_diagnostics(&pe));
    c.loader_seeds = loader.as_ref().map_or(0, |(s, _)| s.len());
    // `seeds_of_pe`: the handler names see the ordinary and the delay imports.
    let mut all_imports = imports.as_ref().map(|(i, _)| i.clone()).unwrap_or_default();
    if let Ok((d, _)) = &delay {
        all_imports.extend(d.iter().cloned());
    }
    let no_exports = Vec::new();
    let export_list = exports.as_ref().map_or(&no_exports, |(e, _)| e);
    let names = phase!(7, HandlerNames::new(&pe, &all_imports, export_list));
    let resolve = |va: u64| names.resolve(va);
    let read = ReadOptions::new();
    let scope = phase!(8, scope_seeds_from_parsed_with(&parsed, &resolve, &read));
    c.scope_seeds = scope.as_ref().map_or(0, |(s, _)| s.len());
    let cxx = phase!(9, cxx_seeds_from_parsed_with(&parsed, &resolve, &read));
    c.cxx_seeds = cxx.as_ref().map_or(0, |(s, _)| s.len());
    let functions = pdata.as_deref().unwrap_or(&[]);
    let table_options = PointerTableOptions::new();
    let tables = phase!(
        10,
        pointer_tables_from_parsed_with(&parsed, None, functions, None, &table_options)
    );
    c.tables = tables.as_ref().map_or(0, |(t, _)| t.len());
    let relocs = phase!(11, relocation_blocks_typed(&pe));
    if let Ok((blocks, _)) = &relocs {
        c.reloc_blocks = blocks.len();
        c.reloc_entries = blocks.iter().map(|b| b.entries.len()).sum();
    }

    // `Image::parsed` + `Image::function_map`: a fresh context over the
    // tables `open_pe` kept, with the delay imports this time.
    let mut parsed = ParsedImage::new(&pe).with_exception_directory_result(pdata.as_deref());
    if let Ok((e, _)) = &exports {
        parsed = parsed.with_exports(&e[..]);
    }
    if let Ok((i, n)) = &imports {
        parsed = parsed.with_imports(&i[..], &n[..]);
    }
    if let Ok((d, _)) = &delay {
        parsed = parsed.with_delay_imports(&d[..]);
    }
    let map_options = FunctionMapOptions::new();
    let map = phase!(
        12,
        FunctionMap::of_parsed_with(&parsed, None, &map_options).expect("no cancel")
    );
    c.functions = map.functions().len();
    c.build_work = map.build_work();
    // `vect_db::rdex_names`: the first rendered name of a derived or
    // declared source per function.
    let base = pe.base();
    let rendered = phase!(13, {
        let mut n = 0usize;
        for f in map.functions() {
            let va = base.saturating_add(u64::from(f.start));
            let names =
                std::iter::once((&f.name, f.source)).chain(f.aliases.iter().map(|(n, s)| (n, *s)));
            for (name, source) in names {
                if !matches!(
                    source,
                    NameSource::EntryPoint
                        | NameSource::TlsDirectory
                        | NameSource::ImportDirectory
                        | NameSource::Rtti
                        | NameSource::LoadConfig
                        | NameSource::ClrMetadata
                ) {
                    continue;
                }
                let r = name.render(va);
                if !r.is_empty() {
                    n += 1;
                    break;
                }
            }
        }
        n
    });
    c.names = rendered;
    std::hint::black_box((&scope, &cxx, &tables, &relocs, &loader, &map));
    Round { times, counts: c }
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

fn main() {
    let mut paths = Vec::new();
    let mut rounds = 5usize;
    let mut only: Option<String> = None;
    let mut spin = 20u64;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--rounds" => {
                rounds = args
                    .next()
                    .and_then(|s| s.parse().ok())
                    .expect("--rounds N")
            }
            "--only" => only = args.next(),
            "--spin" => {
                spin = args
                    .next()
                    .and_then(|s| s.parse().ok())
                    .expect("--spin SECONDS")
            }
            _ => paths.push(a),
        }
    }
    assert!(
        !paths.is_empty(),
        "usage: reopen_cost <image>... [--rounds N] [--only PHASE]"
    );
    if let Some(name) = &only {
        assert!(
            PHASES.contains(&name.as_str()),
            "--only takes one of {PHASES:?}"
        );
        let _ = one_round(&paths[0], None);
        let _ = one_round(&paths[0], Some((name.as_str(), Duration::from_secs(spin))));
        unreachable!("the named phase exits the process");
    }
    for path in &paths {
        let _warm = one_round(path, None);
        let all: Vec<Round> = (0..rounds).map(|_| one_round(path, None)).collect();
        let c = all[0].counts;
        println!("== {path}  ({rounds} rounds after 1 warm-up; least / median, ms)");
        println!(
            "  exports {} | .pdata {} | imports {} + delay {} | loader seeds {} | scope {} | cxx {} | tables {} | reloc blocks {} entries {} | functions {} | names {} | build_work {}",
            c.exports,
            c.pdata,
            c.imports,
            c.delay,
            c.loader_seeds,
            c.scope_seeds,
            c.cxx_seeds,
            c.tables,
            c.reloc_blocks,
            c.reloc_entries,
            c.functions,
            c.names,
            c.build_work
        );
        let mut least_total = Duration::ZERO;
        let mut open_total = Duration::ZERO;
        let mut median_total = Duration::ZERO;
        let mut sum_rounds: Vec<Duration> = all.iter().map(|r| r.times.iter().sum()).collect();
        sum_rounds.sort();
        for (i, name) in PHASES.iter().enumerate() {
            let mut t: Vec<Duration> = all.iter().map(|r| r.times[i]).collect();
            t.sort();
            least_total += t[0];
            median_total += t[t.len() / 2];
            if name.starts_with("open:") {
                open_total += t[0];
            }
            println!("  {name:<40} {:>9.1} {:>9.1}", ms(t[0]), ms(t[t.len() / 2]));
        }
        println!(
            "  {:<40} {:>9.1} {:>9.1}  (open part, least: {:.1})",
            "sum of phases",
            ms(least_total),
            ms(median_total),
            ms(open_total)
        );
        println!(
            "  whole round least {:.1} ms, median {:.1} ms (rdex calls only; VectRE's own glue not reproduced)",
            ms(sum_rounds[0]),
            ms(sum_rounds[sum_rounds.len() / 2])
        );
    }
}
