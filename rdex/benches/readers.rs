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
use rdex::pe_anomalies::read_pe_anomalies;
use rdex::pe_certificates::read_pe_certificates;
use rdex::pe_debug::read_pe_debug_directory;
use rdex::pe_exception::read_pe_exception_directory;
use rdex::pe_exports::read_pe_exports;
use rdex::pe_image::PeImage;
use rdex::pe_imports::read_pe_imports;
use rdex::pe_load_config::read_pe_load_config;
use rdex::pe_relocations::relocation_blocks;
use rdex::pe_resources::{embedded_images, read_pe_resources, string_tables};
use rdex::pointer_tables::pointer_tables;
use rdex::rtti::recover_types;

/// The test fixture builder, for the 300 MiB image no shipped file
/// provides. `dead_code` is allowed inside it.
#[path = "../tests/pe_fixture/mod.rs"]
mod pe_fixture;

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
/// `shell32.dll`'s string tables live in its language MUI, not in the
/// `.mun` (which has 2,946 leaves and no `RT_STRING`): the first of these
/// the host has is the `string_tables` input (456 blocks in `ru-RU`'s,
/// measured 2026-09-19).
const SHELL32_MUI: &[&str] = &[
    "C:\\Windows\\System32\\en-US\\shell32.dll.mui",
    "C:\\Windows\\System32\\ru-RU\\shell32.dll.mui",
];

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

/// Wave 6 task 5: `PeInspect::anomalies` (item 18) and the resource
/// readers (item 16). The 300 MiB image is three 100 MiB sections of
/// seeded pseudo-random bytes — the entropy pass has to read every byte,
/// which is the cost the D4 amendment asks to see measured; the shipped
/// images give the ordinary case.
fn anomalies(c: &mut Criterion) {
    let Some(ntdll) = file(NTDLL) else { return };
    let Some(combase) = file(COMBASE) else { return };
    let Some(shell32) = file(SHELL32_MUN) else {
        return;
    };
    let Some(mui) = SHELL32_MUI.iter().find_map(|path| file(path)) else {
        return;
    };
    let big = three_hundred_mib();
    let shell32_image = PeImage::load(&shell32).expect("shell32.dll.mun loads");
    let mui_image = PeImage::load(&mui).expect("shell32.dll.mui loads");
    let mui_resources = read_pe_resources(&mui_image).expect("resources");
    let blocks = string_tables(&mui_resources, &mui_image)
        .expect("decodes")
        .len();

    let mut group = c.benchmark_group("anomalies");
    group.throughput(criterion::Throughput::Bytes(big.len() as u64));
    group.bench_function("read_pe_anomalies 300 MiB", |b| {
        b.iter(|| read_pe_anomalies(black_box(big)).expect("parses"))
    });
    group.throughput(criterion::Throughput::Bytes(ntdll.len() as u64));
    group.bench_function("read_pe_anomalies ntdll", |b| {
        b.iter(|| read_pe_anomalies(black_box(&ntdll)).expect("parses"))
    });
    group.throughput(criterion::Throughput::Bytes(combase.len() as u64));
    group.bench_function("read_pe_anomalies combase", |b| {
        b.iter(|| read_pe_anomalies(black_box(&combase)).expect("parses"))
    });
    group.throughput(criterion::Throughput::Bytes(shell32.len() as u64));
    group.bench_function("embedded_images shell32.dll.mun", |b| {
        b.iter(|| embedded_images(black_box(&shell32_image)).expect("scans"))
    });
    group.throughput(criterion::Throughput::Elements(blocks as u64));
    group.bench_function("string_tables shell32.dll.mui", |b| {
        b.iter(|| string_tables(black_box(&mui_resources), &mui_image).expect("decodes"))
    });
    group.finish();
}

/// D4's two table readers over `combase.dll`: the type recovery (wave 6
/// task 6), and the pointer-table scan given its result (task 6b) — every
/// function's code decoded once for its jump tables, its QueryInterface
/// slots read for the COM rule, and `.rdata`/`.data` scanned word by word
/// for runs. The scan finds a code pointer by a linear search of the
/// section table per word, not the page bitmap and `memchr` the D4
/// amendment sketched: this row is the measurement that decides whether it
/// has to (fix round 1, the D4 ruling).
fn tables(c: &mut Criterion) {
    let Some(combase) = file(COMBASE) else { return };
    let image = PeImage::load(&combase).expect("combase loads");
    let mut group = c.benchmark_group("tables");
    group.bench_function("recover_types combase", |b| {
        b.iter(|| recover_types(black_box(&image), None).expect("recovers"))
    });
    let info = recover_types(&image, None).expect("recovers");
    group.bench_function("pointer_tables combase (TypeInfo given)", |b| {
        b.iter(|| pointer_tables(black_box(&image), Some(&info), &[]).expect("scans"))
    });
    // The same with one function range instead of the whole `.pdata`: no
    // jump-table decoding to speak of, so what is left is the `.rdata` and
    // `.data` scan and the COM reads — D4's `pointer_tables(combase .rdata)`.
    let first = read_pe_exception_directory(&image).expect("pdata")[..1].to_vec();
    group.bench_function(
        "pointer_tables combase .rdata (one function decoded)",
        |b| b.iter(|| pointer_tables(black_box(&image), Some(&info), &first).expect("scans")),
    );
    group.finish();
}

/// SplitMix64 bytes, the same generator `tests/pe_anomalies_test.rs`
/// seeds its entropy fixtures with.
fn splitmix_bytes(seed: u64, n: usize) -> Vec<u8> {
    let mut state = seed;
    (0..n)
        .map(|_| {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            (z ^ (z >> 31)) as u8
        })
        .collect()
}

/// A PE whose three sections hold 300 MiB of raw bytes and whose
/// `SizeOfImage` covers them — built **once per bench process** (fix
/// round 1, L10): about a second of SplitMix64 and, while the builder
/// copies the sections into the file, 600 MB resident; after that the
/// 300 MB file alone, shared by every group that asks.
fn three_hundred_mib() -> &'static [u8] {
    static BIG: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    BIG.get_or_init(build_three_hundred_mib)
}

fn build_three_hundred_mib() -> Vec<u8> {
    use pe_fixture::{
        Fixture, IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_MEM_EXECUTE,
        IMAGE_SCN_MEM_READ, SECTION_ALIGNMENT, Section, TEXT_RVA,
    };
    const SECTION: usize = 100 << 20;
    let mut fixture = Fixture::x64();
    fixture.entry_point = TEXT_RVA;
    for index in 0..3u32 {
        let name: &'static str = ["big0", "big1", "big2"][index as usize];
        let characteristics = if index == 0 {
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ
        } else {
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ
        };
        fixture = fixture.section(Section::new(
            name,
            TEXT_RVA + index * (SECTION as u32),
            characteristics,
            splitmix_bytes(0x300 + u64::from(index), SECTION),
        ));
    }
    let size_of_image = (TEXT_RVA + 3 * SECTION as u32).next_multiple_of(SECTION_ALIGNMENT);
    fixture.size_of_image(size_of_image).build()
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
    targets = load, directories, demangle, anomalies, tables
}
criterion_main!(readers);
