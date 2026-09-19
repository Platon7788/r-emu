//! `rdex`'s reader benchmarks — criterion, the numbers a person reads.
//!
//! Wave 6, task 0 (audit decision D4): performance is measured, not assumed.
//! The record beside this file, `readers.recorded`, carries the dated
//! absolutes from the reference host; it is **not a gate step** and nothing
//! compares against it automatically — the perf rule with a digest is
//! remu64's, for its interpreter. What the record buys is a number to put
//! next to a later one: a 2× regression on the same host is a review
//! finding, and without the record there is nothing to be 2× of.
//!
//! Every workload here is a reader that exists today, over shipped System32
//! images (the same ones the host oracles compare on), so a change to a
//! reader has a number waiting. Later tasks add their readers here as they
//! land (`recover_types`, `pointer_tables`, `rebuild_imports`, `call_stack`,
//! `load_lenient(OnDemand)` on a 300 MiB fixture) and re-take the record.
//!
//!     cargo bench -p rdex --bench readers
//!
//! A missing input file is reported and its group skipped: this is not an
//! oracle, and a bench that panics on a Linux box helps nobody.

use std::hint::black_box;
use std::time::Duration;

use criterion::{Criterion, criterion_group, criterion_main};
use rdex::pe_certificates::read_pe_certificates;
use rdex::pe_debug::read_pe_debug_directory;
use rdex::pe_exception::read_pe_exception_directory;
use rdex::pe_exports::read_pe_exports;
use rdex::pe_image::PeImage;
use rdex::pe_imports::read_pe_imports;
use rdex::pe_load_config::read_pe_load_config;
use rdex::pe_relocations::relocation_blocks;
use rdex::pe_resources::read_pe_resources;

/// The images, and why each (counts measured 2026-09-19 on Windows 11
/// 26200): `ntdll` for the largest export table of the reference set (2,516
/// names, 5,680 `.pdata` entries), `combase` for a wide import table (545
/// imports, 74 relocation blocks, one attribute certificate), `shell32`'s
/// `.mun` for the resource tree — since Windows 10 19H1 an inbox DLL's
/// resources live in `SystemResources\<name>.mun`, and `shell32.dll` itself
/// keeps four leaves where its `.mun` keeps 2,946 — and `uiautomationcore`
/// for the most RTTI type descriptors (448).
const NTDLL: &str = "C:\\Windows\\System32\\ntdll.dll";
const COMBASE: &str = "C:\\Windows\\System32\\combase.dll";
const SHELL32_MUN: &str = "C:\\Windows\\SystemResources\\shell32.dll.mun";
const UIAUTOMATION: &str = "C:\\Windows\\System32\\uiautomationcore.dll";

fn file(path: &str) -> Option<Vec<u8>> {
    match std::fs::read(path) {
        Ok(bytes) => Some(bytes),
        Err(error) => {
            eprintln!("skipping every workload over {path}: {error}");
            None
        }
    }
}

fn load(c: &mut Criterion) {
    let Some(ntdll) = file(NTDLL) else { return };
    let Some(combase) = file(COMBASE) else { return };
    let mut group = c.benchmark_group("load");
    group.throughput(criterion::Throughput::Bytes(ntdll.len() as u64));
    group.bench_function("PeImage::load ntdll", |b| {
        b.iter(|| PeImage::load(black_box(&ntdll)).expect("ntdll loads"))
    });
    group.throughput(criterion::Throughput::Bytes(combase.len() as u64));
    group.bench_function("PeImage::load combase", |b| {
        b.iter(|| PeImage::load(black_box(&combase)).expect("combase loads"))
    });
    // At a base other than the preferred one, so the relocation walk runs.
    group.bench_function("PeImage::load_at combase (relocated)", |b| {
        b.iter(|| PeImage::load_at(black_box(&combase), 0x7ff8_0000_0000).expect("loads"))
    });
    group.finish();
}

fn directories(c: &mut Criterion) {
    let Some(ntdll) = file(NTDLL) else { return };
    let Some(combase) = file(COMBASE) else { return };
    let Some(shell32) = file(SHELL32_MUN) else {
        return;
    };
    let ntdll_image = PeImage::load(&ntdll).expect("ntdll loads");
    let combase_image = PeImage::load(&combase).expect("combase loads");
    let shell32_image = PeImage::load(&shell32).expect("shell32.dll.mun loads");

    let mut group = c.benchmark_group("directories");
    group.bench_function("read_pe_exports ntdll", |b| {
        b.iter(|| read_pe_exports(black_box(&ntdll_image)).expect("exports"))
    });
    group.bench_function("read_pe_imports combase", |b| {
        b.iter(|| read_pe_imports(black_box(&combase_image)).expect("imports"))
    });
    group.bench_function("read_pe_exception_directory ntdll", |b| {
        b.iter(|| read_pe_exception_directory(black_box(&ntdll_image)).expect(".pdata"))
    });
    group.bench_function("read_pe_load_config combase", |b| {
        b.iter(|| read_pe_load_config(black_box(&combase_image)).expect("load config"))
    });
    group.bench_function("read_pe_resources shell32.dll.mun", |b| {
        b.iter(|| read_pe_resources(black_box(&shell32_image)).expect("resources"))
    });
    group.bench_function("read_pe_debug_directory combase", |b| {
        b.iter(|| read_pe_debug_directory(black_box(&combase_image)).expect("debug"))
    });
    group.bench_function("relocation_blocks combase", |b| {
        b.iter(|| relocation_blocks(black_box(&combase_image)).expect("relocations"))
    });
    group.bench_function("read_pe_certificates combase", |b| {
        b.iter(|| read_pe_certificates(black_box(&combase)).expect("certificates"))
    });
    group.finish();
}

/// Every `.?A…@@` type-descriptor string in `bytes` — the scan the RTTI
/// reader of a later task will run over a section, with `memchr::memmem`.
fn type_descriptors(bytes: &[u8]) -> Vec<&str> {
    let finder = memchr::memmem::Finder::new(b".?A");
    let mut out = Vec::new();
    for start in finder.find_iter(bytes) {
        let rest = &bytes[start..];
        let Some(end) = memchr::memchr(0, rest) else {
            continue;
        };
        let candidate = &rest[..end];
        if candidate.ends_with(b"@@")
            && candidate.len() <= 4096
            && candidate.iter().all(|b| b.is_ascii_graphic())
            && let Ok(text) = std::str::from_utf8(candidate)
        {
            out.push(text);
        }
    }
    out
}

fn demangle(c: &mut Criterion) {
    let Some(uia) = file(UIAUTOMATION) else {
        return;
    };
    let descriptors = type_descriptors(&uia);
    let mut group = c.benchmark_group("demangle");
    group.throughput(criterion::Throughput::Elements(descriptors.len() as u64));
    group.bench_function("scan type descriptors uiautomationcore", |b| {
        b.iter(|| type_descriptors(black_box(&uia)).len())
    });
    group.bench_function("msvc demangle every descriptor", |b| {
        b.iter(|| {
            descriptors
                .iter()
                .filter(|d| rdex::demangle::msvc(black_box(d)).is_ok())
                .count()
        })
    });
    group.throughput(criterion::Throughput::Elements(1));
    // A generic `size_hint` instantiation from the v0 fixture object: back
    // references, a closure, nested paths — the grammar's ordinary case.
    group.bench_function("rust demangle one v0 name", |b| {
        b.iter(|| {
            rdex::demangle::rust(black_box(
                "_RNvXs0_NtNtNtCs8xEFJqa6dYS_4core4iter8adapters3mapINtB5_3MapINtNtNtBb_5slice4iter4IterReENCINvCsqKpssbiwxm_8v0_names8show_allB1m_E0ENtNtNtB9_6traits8iterator8Iterator9size_hintB1u_",
            ))
            .expect("demangles")
        })
    });
    group.bench_function("itanium demangle one name", |b| {
        b.iter(|| {
            rdex::demangle::itanium(black_box("_ZTVN12rdex_fixture7DiamondE")).expect("demangles")
        })
    });
    group.finish();
}

fn configure() -> Criterion {
    Criterion::default()
        .warm_up_time(Duration::from_secs(1))
        .measurement_time(Duration::from_secs(3))
        .sample_size(30)
}

criterion_group! {
    name = readers;
    config = configure();
    targets = load, directories, demangle
}
criterion_main!(readers);
