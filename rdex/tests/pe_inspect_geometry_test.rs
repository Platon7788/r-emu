//! The header-only probe answers what `PeImage::load` refuses from the
//! headers alone, with the same error — task R25.1 (VectRE request R25,
//! item 1).
//!
//! Before this task the probe read the headers and refused nothing about
//! their geometry: an image whose `ImageBase + SizeOfImage` runs past 2^64
//! was described, and the refusal (`PE0013`) came only when the image was
//! loaded for analysis. VectRE kept a copy of the loader's rule in its probe.
//! Now `PeInspect::load_refusal` calls the loader's own check,
//! `pe_image::check_header_geometry`, so there is no copy to drift, and
//! `PeInspect::from_bytes` refuses what is not a PE with the loader's error.
//! `from_bytes` still *describes* an image whose geometry the loader refuses,
//! because saying what is odd about such a file is what the probe's
//! `anomalies` is for.
//!
//! "The probe's answer" below is `from_bytes`'s refusal, or, when it
//! describes the file, `load_refusal`. The property, over the header fields
//! that decide geometry (`ImageBase`, `SizeOfImage`, `SizeOfHeaders`,
//! `SectionAlignment`, `FileAlignment`, the file's length, and each
//! section's RVA, virtual size, raw size and raw pointer), at both widths:
//!
//! * **The probe refuses ⇒ the loader refuses, identically**: the same
//!   `PeLoadError` value and the same sentence.
//! * **The loader refuses from the headers ⇒ the probe refuses,
//!   identically.** What the loader may refuse and the probe not is only
//!   what is not a fact of the headers: the file's bytes past its headers
//!   (`PE0008`, truncation, which `load_lenient` maps), the data directories
//!   (`PE0002`/`PE0012`, which a lenient load drops), relocations
//!   (`PE0001`/`PE0009`), and a .NET image (`PE0006`), which the probe
//!   describes on purpose and names through `PeInspect::clr_header`.

use proptest::prelude::*;
use rdex::PeImage;
use rdex::facts::{PeInspect, PeLoadError};

const MACHINE_AMD64: u16 = 0x8664;
const MACHINE_I386: u16 = 0x14c;
const TEXT: u32 = 0x6000_0020; // code | execute | read

/// One section header's geometry.
#[derive(Clone, Copy, Debug)]
struct Section {
    rva: u32,
    virtual_size: u32,
    raw_size: u32,
    raw_ptr: u32,
}

/// The header fields the property ranges over.
#[derive(Clone, Debug)]
struct Geometry {
    is_64_bit: bool,
    image_base: u64,
    size_of_image: u32,
    size_of_headers: u32,
    section_alignment: u32,
    file_alignment: u32,
    sections: Vec<Section>,
    /// The file's length: at least the section table, at most 64 KiB.
    file_len: usize,
}

fn put16(file: &mut [u8], at: usize, value: u16) {
    file[at..at + 2].copy_from_slice(&value.to_le_bytes());
}
fn put32(file: &mut [u8], at: usize, value: u32) {
    file[at..at + 4].copy_from_slice(&value.to_le_bytes());
}
fn put64(file: &mut [u8], at: usize, value: u64) {
    file[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

/// The file those fields describe: a DOS header, `PE\0\0`, the COFF header,
/// an optional header with 16 empty data directories, the section table,
/// and `0xCC` everywhere else.
fn build(g: &Geometry) -> Vec<u8> {
    let pe = 0x40usize;
    let coff = pe + 4;
    let optional = coff + 20;
    let optional_size = if g.is_64_bit { 112 + 128 } else { 96 + 128 };
    let table = optional + optional_size;
    let table_end = table + 40 * g.sections.len();
    let mut file = vec![0xCCu8; g.file_len.max(table_end)];
    file[..table_end].fill(0);
    file[0] = b'M';
    file[1] = b'Z';
    put32(&mut file, 0x3c, pe as u32);
    file[pe..pe + 4].copy_from_slice(b"PE\0\0");
    put16(
        &mut file,
        coff,
        if g.is_64_bit {
            MACHINE_AMD64
        } else {
            MACHINE_I386
        },
    );
    put16(&mut file, coff + 2, g.sections.len() as u16);
    put16(&mut file, coff + 16, optional_size as u16);
    put16(&mut file, coff + 18, 0x2022); // executable | large address aware | DLL
    put16(&mut file, optional, if g.is_64_bit { 0x20b } else { 0x10b });
    if g.is_64_bit {
        put64(&mut file, optional + 24, g.image_base);
    } else {
        put32(&mut file, optional + 28, g.image_base as u32);
    }
    put32(&mut file, optional + 32, g.section_alignment);
    put32(&mut file, optional + 36, g.file_alignment);
    put16(&mut file, optional + 40, 6); // major OS version
    put16(&mut file, optional + 48, 6); // major subsystem version
    put32(&mut file, optional + 56, g.size_of_image);
    put32(&mut file, optional + 60, g.size_of_headers);
    put16(&mut file, optional + 68, 2); // GUI
    put32(&mut file, optional + optional_size - 128 - 4, 16);
    for (index, section) in g.sections.iter().enumerate() {
        let header = table + 40 * index;
        file[header..header + 5].copy_from_slice(b".text");
        file[header + 5] = b'0' + index as u8;
        put32(&mut file, header + 8, section.virtual_size);
        put32(&mut file, header + 12, section.rva);
        put32(&mut file, header + 16, section.raw_size);
        put32(&mut file, header + 20, section.raw_ptr);
        put32(&mut file, header + 36, TEXT);
    }
    file
}

/// A well-formed image, the property's starting point.
fn well_formed(is_64_bit: bool) -> Geometry {
    Geometry {
        is_64_bit,
        image_base: if is_64_bit {
            0x1_8000_0000
        } else {
            0x1000_0000
        },
        size_of_image: 0x3000,
        size_of_headers: 0x400,
        section_alignment: 0x1000,
        file_alignment: 0x200,
        sections: vec![
            Section {
                rva: 0x1000,
                virtual_size: 0x800,
                raw_size: 0x800,
                raw_ptr: 0x400,
            },
            Section {
                rva: 0x2000,
                virtual_size: 0x100,
                raw_size: 0x200,
                raw_ptr: 0xc00,
            },
        ],
        file_len: 0xe00,
    }
}

/// A refusal and its sentence.
type Answer = Option<(PeLoadError, String)>;

/// What `load` and the probe say about `file`, each as the `PeLoadError`
/// and the sentence it prints: the probe is `from_bytes`, then
/// `load_refusal` over the file it described.
fn both(file: &[u8]) -> (Answer, Answer) {
    let typed = |error: anyhow::Error, door: &str| {
        let text = error.to_string();
        let typed = error.downcast::<PeLoadError>().unwrap_or_else(|error| {
            panic!("{door} refused with an error that is not a PeLoadError: {error:#}")
        });
        (typed, text)
    };
    (
        PeImage::load(file).err().map(|e| typed(e, "PeImage::load")),
        match PeInspect::from_bytes(file) {
            Err(e) => Some(typed(e, "PeInspect::from_bytes")),
            Ok(inspect) => inspect.load_refusal().cloned().map(|e| {
                let text = e.to_string();
                (e, text)
            }),
        },
    )
}

/// A refusal that is not a fact of the headers alone — see the module doc.
fn beyond_the_headers(error: &PeLoadError) -> bool {
    matches!(
        error,
        PeLoadError::TruncatedFile { .. }
            | PeLoadError::DirectoryPastImage { .. }
            | PeLoadError::DirectoryZeroRva { .. }
            | PeLoadError::MalformedRelocations { .. }
            | PeLoadError::NotRelocatable { .. }
            | PeLoadError::ManagedImage { .. }
    )
}

/// `Ok` with the probe's refusal (`None` when it has none), or `Err`
/// naming the disagreement.
fn check(g: &Geometry) -> Result<Answer, String> {
    let file = build(g);
    match both(&file) {
        (load, Some(inspect)) => {
            if load.as_ref() != Some(&inspect) {
                return Err(format!(
                    "PeInspect::from_bytes refused with {inspect:?} and PeImage::load answered {load:?}, for {g:?}"
                ));
            }
            return Ok(Some(inspect));
        }
        (Some((load, text)), None) => {
            if !beyond_the_headers(&load) {
                return Err(format!(
                    "PeImage::load refused from the headers ({load:?}: {text}) and PeInspect::from_bytes accepted {g:?}"
                ));
            }
        }
        (None, None) => {}
    }
    Ok(None)
}

#[test]
fn the_well_formed_image_is_accepted_by_both() {
    for is_64_bit in [true, false] {
        let file = build(&well_formed(is_64_bit));
        let (load, inspect) = both(&file);
        assert_eq!((load, inspect), (None, None), "is_64_bit = {is_64_bit}");
    }
}

/// VectRE's case: `ImageBase + SizeOfImage` past 2^64.
#[test]
fn an_image_that_ends_past_the_address_space_is_refused_by_the_probe_as_by_the_loader() {
    let mut g = well_formed(true);
    g.image_base = 0xffff_ffff_ffff_0000;
    g.size_of_image = 0x1_0000 + 0x1000;
    let file = build(&g);
    let described = PeInspect::from_bytes(&file).expect("the probe still describes it");
    assert_eq!(described.preferred_base, g.image_base);
    let (load, inspect) = both(&file);
    let (inspect, text) = inspect.expect("the probe refuses it");
    assert!(
        matches!(inspect, PeLoadError::HeaderGeometry { .. }),
        "{inspect:?}"
    );
    assert!(
        text.contains("runs past the end of the address space"),
        "{text}"
    );
    assert_eq!(load, Some((inspect, text)));
}

/// Every `HeaderGeometry` refusal the loader makes, one field at a time.
#[test]
fn every_header_geometry_refusal_is_the_probes_too() {
    let mut cases: Vec<(&str, Geometry)> = Vec::new();
    let base = well_formed(true);
    let mut g = base.clone();
    g.size_of_headers = 0x4000;
    cases.push(("SizeOfHeaders past SizeOfImage", g));
    let mut g = base.clone();
    g.size_of_headers = 0x1200;
    g.sections[0].rva = 0x2000;
    g.sections[1].rva = 0x3000;
    g.size_of_image = 0x4000;
    g.file_len = 0x1000;
    cases.push(("SizeOfHeaders past the file", g));
    let mut g = base.clone();
    g.file_alignment = 0x300;
    cases.push(("FileAlignment not a power of two", g));
    let mut g = base.clone();
    g.sections[1].rva = 0x2800;
    g.size_of_image = 0x4000;
    cases.push(("a section RVA off SectionAlignment", g));
    let mut g = base.clone();
    g.sections[1].raw_ptr = 0xd00;
    cases.push(("a raw pointer off FileAlignment", g));
    for (what, g) in cases {
        let (load, inspect) = both(&build(&g));
        let load = load.unwrap_or_else(|| panic!("{what}: the loader accepts it"));
        assert!(
            matches!(load.0, PeLoadError::HeaderGeometry { .. }),
            "{what}: {load:?}"
        );
        assert_eq!(inspect.as_ref(), Some(&load), "{what}");
    }
}

fn section() -> impl Strategy<Value = Section> {
    (
        prop::sample::select(vec![0u32, 0x800, 0x1000, 0x2000, 0x3000, 0xffff_f000]),
        prop::sample::select(vec![0u32, 0x10, 0x800, 0x1000, 0x2000, 0xffff_ff00]),
        prop::sample::select(vec![0u32, 0x10, 0x200, 0x800, 0xffff_fe00]),
        prop::sample::select(vec![0u32, 0x100, 0x400, 0xc00, 0x1000, 0xffff_fe00]),
    )
        .prop_map(|(rva, virtual_size, raw_size, raw_ptr)| Section {
            rva,
            virtual_size,
            raw_size,
            raw_ptr,
        })
}

fn geometry() -> impl Strategy<Value = Geometry> {
    (
        any::<bool>(),
        prop::sample::select(vec![
            0x1_8000_0000u64,
            0x1000_0000,
            0x1_0000,
            0xffff_ffff_ffff_0000,
            u64::MAX - 0xfff,
            0xffff_f000,
        ]),
        prop::sample::select(vec![0u32, 0x1000, 0x3000, 0x5000, 0x2_0000, 0x4000_1000]),
        prop::sample::select(vec![0u32, 0x200, 0x400, 0x1000, 0x1200, 0x6000]),
        prop::sample::select(vec![0x200u32, 0x1000, 0x1800, 0x2000]),
        prop::sample::select(vec![0u32, 0x100, 0x200, 0x300, 0x1000, 0x4000]),
        prop::collection::vec(section(), 0..4),
        prop::sample::select(vec![0x300usize, 0xe00, 0x2000, 0x1_0000]),
    )
        .prop_map(
            |(
                is_64_bit,
                image_base,
                size_of_image,
                size_of_headers,
                section_alignment,
                file_alignment,
                sections,
                file_len,
            )| Geometry {
                is_64_bit,
                image_base,
                size_of_image,
                size_of_headers,
                section_alignment,
                file_alignment,
                sections,
                file_len,
            },
        )
}

/// One field of a well-formed image changed at a time, then several: the
/// first reaches every single refusal, the second their orderings.
fn perturbed() -> impl Strategy<Value = Geometry> {
    (any::<bool>(), 0usize..9, geometry()).prop_map(|(is_64_bit, field, wild)| {
        let mut g = well_formed(is_64_bit);
        match field {
            0 => g.image_base = wild.image_base,
            1 => g.size_of_image = wild.size_of_image,
            2 => g.size_of_headers = wild.size_of_headers,
            3 => g.section_alignment = wild.section_alignment,
            4 => g.file_alignment = wild.file_alignment,
            5 => {
                if let Some(section) = wild.sections.first() {
                    g.sections[1] = *section;
                }
            }
            6 => g.file_len = wild.file_len,
            7 => g.sections = wild.sections,
            _ => g = Geometry { is_64_bit, ..wild },
        }
        g
    })
}

/// Every refusal the shared check makes, by code, and `PE0013` by the
/// sentence of each of its cases: what the property below must reach at
/// least once, or it proved nothing about that case (R25 review, item 3).
/// The raw-offset overflow case of `PE0013` is not here: `u32 + u32` cannot
/// overflow a 64-bit `usize`, so no input reaches it on this host.
const REACHED: &[(&str, &str)] = &[
    ("PE0005", ""),
    ("PE0013", "runs past the end of the address space"),
    ("PE0013", "the headers do not fit in the image"),
    ("PE0013", "but the file is only"),
    ("PE0013", "FileAlignment ="),
    ("PE0013", "not a multiple of SectionAlignment"),
    ("PE0013", "not a multiple of FileAlignment"),
    ("PE0015", ""),
    ("PE0003", ""),
    ("PE0004", ""),
];

/// The property over 4096 generated geometries, then its reach: every entry
/// of [`REACHED`] was the refusal of at least one of them.
#[test]
fn the_probe_refuses_exactly_what_the_loader_refuses_from_the_headers() {
    use proptest::test_runner::{Config, TestRunner};
    let tally = std::cell::RefCell::new(vec![0usize; REACHED.len()]);
    let mut runner = TestRunner::new(Config {
        cases: 4096,
        failure_persistence: None,
        ..Config::default()
    });
    runner
        .run(&perturbed(), |g| {
            let refusal = check(&g).map_err(TestCaseError::fail)?;
            if let Some((error, text)) = refusal {
                for (count, (code, fragment)) in tally.borrow_mut().iter_mut().zip(REACHED) {
                    if error.code() == *code && text.contains(fragment) {
                        *count += 1;
                    }
                }
            }
            Ok(())
        })
        .unwrap_or_else(|failure| panic!("{failure}"));
    let tally = tally.into_inner();
    let report: Vec<String> = REACHED
        .iter()
        .zip(&tally)
        .map(|((code, fragment), count)| format!("{code} {fragment:?}: {count}"))
        .collect();
    eprintln!("reach: {}", report.join(", "));
    for ((code, fragment), count) in REACHED.iter().zip(&tally) {
        assert!(
            *count >= 1,
            "no generated geometry was refused with {code} {fragment:?}: the property proved nothing about it ({})",
            report.join(", ")
        );
    }
}

/// The refusal is the one `from_bytes` found in the bytes it described, and
/// no other bytes can be asked about (R25 review, item 1: the first cut took
/// a `file` again and answered for whatever bytes it was handed).
#[test]
fn the_refusal_belongs_to_the_bytes_the_probe_described() {
    let good = build(&well_formed(true));
    let mut g = well_formed(true);
    g.image_base = 0xffff_ffff_ffff_0000;
    g.size_of_image = 0x1_0000 + 0x1000;
    let bad = build(&g);
    let described_good = PeInspect::from_bytes(&good).expect("a PE");
    let described_bad = PeInspect::from_bytes(&bad).expect("described, not refused");
    assert_eq!(described_good.load_refusal(), None);
    assert!(
        matches!(
            described_bad.load_refusal(),
            Some(PeLoadError::HeaderGeometry { .. })
        ),
        "{:?}",
        described_bad.load_refusal()
    );
}
