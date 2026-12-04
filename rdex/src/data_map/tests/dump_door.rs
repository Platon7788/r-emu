//! Task K3h-g: the dump door maps a module **as the process had it**. The
//! captured pages are the image; the module's file, whose identity the
//! disk-image search accepted, fills only pages the dump did not capture,
//! and only while the captured section table agrees with the file's. Each
//! disagreement is a `PE0262`.
//!
//! The fixtures are minidumps laid by hand: one module, the x64 class
//! witness mapped at its base (its pages, or some of them, captured), and a
//! file at the path the module list records, with the witness's
//! `TimeDateStamp` and `SizeOfImage`, so the disk-image search accepts it.
//! Windows only: the search opens only a drive-absolute recorded path.

use std::path::PathBuf;

use crate::MinidumpLoader;
use crate::data_map::{
    DataMap, DataMapInputs, DataMapOptions, ValueOrigin, data_map_of_dump_module,
    data_map_of_memory,
};
use crate::diagnostics::{DATA_NOT_CAPTURED, DUMP_IMAGE_DIFFERS_FROM_FILE, Severity};
use crate::pe_image::PeImage;
use remu64::memory::{MemoryTrait, OwnedMemory};

/// The x64 class witness, `/GR`, `/O2` (rdex/tests/class_witness).
const WITNESS_X64: &[u8] = include_bytes!("../../../tests/class_witness/bin/witness-x64-gr-o2.bin");

const MODULE_LIST_STREAM: u32 = 4;
const MEMORY_LIST_STREAM: u32 = 5;
const SYSTEM_INFO_STREAM: u32 = 7;
const ARCH_AMD64: u16 = 9;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

/// `file` mapped at its preferred base: `(base, the mapped bytes)`.
fn mapped(file: &[u8]) -> (u64, Vec<u8>) {
    let image = PeImage::load(file).expect("the witness loads");
    let base = image.base();
    let mut memory: OwnedMemory = OwnedMemory::new();
    image.map_into(&mut memory).expect("the witness maps");
    // The committed witness, a few hundred KiB: its declared size is its size.
    let size = image.size_of_image();
    let mut bytes = vec![0u8; usize::try_from(size).expect("a small image")];
    for (page, chunk) in bytes.chunks_mut(0x1000).enumerate() {
        let _ = memory.read(base + page as u64 * 0x1000, chunk);
    }
    (base, bytes)
}

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().expect("4 bytes"))
}

/// A section header of the PE in `bytes` (a file or a mapped image: the
/// headers are at the same offsets): `(header offset, name, VirtualAddress,
/// VirtualSize, PointerToRawData, SizeOfRawData)`.
fn sections(bytes: &[u8]) -> Vec<(usize, String, u32, u32, u32, u32)> {
    let nt = u32_at(bytes, 0x3c) as usize;
    let count = u16_at(bytes, nt + 6) as usize;
    let optional = u16_at(bytes, nt + 20) as usize;
    let table = nt + 24 + optional;
    (0..count)
        .map(|i| {
            let at = table + 40 * i;
            let name = String::from_utf8_lossy(&bytes[at..at + 8])
                .trim_end_matches('\0')
                .to_string();
            (
                at,
                name,
                u32_at(bytes, at + 12),
                u32_at(bytes, at + 8),
                u32_at(bytes, at + 20),
                u32_at(bytes, at + 16),
            )
        })
        .collect()
}

fn section<'a>(
    all: &'a [(usize, String, u32, u32, u32, u32)],
    name: &str,
) -> &'a (usize, String, u32, u32, u32, u32) {
    all.iter()
        .find(|s| s.1 == name)
        .unwrap_or_else(|| panic!("the witness has {name}"))
}

/// A scratch directory, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        // Two tests can read the same time.
        let serial = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "rdex-k3hg-{tag}-{}-{}-{serial}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&dir).expect("the scratch directory");
        Scratch(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn le32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn le64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put(out: &mut Vec<u8>, bytes: &[u8]) -> u32 {
    let at = u32::try_from(out.len()).expect("a fixture under 4 GiB");
    out.extend_from_slice(bytes);
    at
}

/// A dump listing one module (`path`, `base`, `size`, `stamp`, no CodeView
/// record) and capturing `ranges`.
fn dump(path: &str, base: u64, size: u32, stamp: u32, ranges: &[(u64, Vec<u8>)]) -> Vec<u8> {
    let mut out = vec![0u8; 32];
    let mut streams: Vec<(u32, Vec<u8>)> = Vec::new();

    let mut system = Vec::new();
    system.extend_from_slice(&ARCH_AMD64.to_le_bytes());
    system.extend_from_slice(&6u16.to_le_bytes());
    system.extend_from_slice(&0u16.to_le_bytes());
    system.extend_from_slice(&[8, 1]);
    le32(&mut system, 10);
    le32(&mut system, 0);
    le32(&mut system, 22631);
    le32(&mut system, 2);
    le32(&mut system, 0);
    system.extend_from_slice(&[0u8; 28]);
    streams.push((SYSTEM_INFO_STREAM, system));

    let wide: Vec<u16> = path.encode_utf16().collect();
    let mut name = Vec::new();
    le32(&mut name, (wide.len() * 2) as u32);
    for unit in wide {
        name.extend_from_slice(&unit.to_le_bytes());
    }
    name.extend_from_slice(&[0, 0]);
    let name_at = put(&mut out, &name);
    let mut modules = Vec::new();
    le32(&mut modules, 1);
    le64(&mut modules, base);
    le32(&mut modules, size);
    le32(&mut modules, 0);
    le32(&mut modules, stamp);
    le32(&mut modules, name_at);
    modules.extend_from_slice(&[0u8; 52 + 8 + 8 + 16]);
    streams.push((MODULE_LIST_STREAM, modules));

    let mut memory = Vec::new();
    le32(&mut memory, ranges.len() as u32);
    for (start, bytes) in ranges {
        let at = put(&mut out, bytes);
        le64(&mut memory, *start);
        le32(&mut memory, bytes.len() as u32);
        le32(&mut memory, at);
    }
    streams.push((MEMORY_LIST_STREAM, memory));

    let mut directory = Vec::new();
    for (kind, blob) in &streams {
        let at = put(&mut out, blob);
        directory.push((*kind, blob.len() as u32, at));
    }
    let directory_at = u32::try_from(out.len()).expect("small");
    for &(kind, size, at) in &directory {
        le32(&mut out, kind);
        le32(&mut out, size);
        le32(&mut out, at);
    }
    out[0..4].copy_from_slice(&0x504d_444du32.to_le_bytes());
    out[4..8].copy_from_slice(&42899u32.to_le_bytes());
    out[8..12].copy_from_slice(&(directory.len() as u32).to_le_bytes());
    out[12..16].copy_from_slice(&directory_at.to_le_bytes());
    out
}

/// The dump door's map of the one module of a dump capturing `ranges` of
/// the witness, whose file on disk is `file`.
fn door(tag: &str, file: &[u8], ranges: &[(u64, Vec<u8>)]) -> DataMap {
    let scratch = Scratch::new(tag);
    let path = scratch.0.join("witness-x64.exe");
    std::fs::write(&path, file).expect("the module's file");
    let image = PeImage::load(WITNESS_X64).expect("the witness loads");
    let nt = u32_at(WITNESS_X64, 0x3c) as usize;
    let stamp = u32_at(WITNESS_X64, nt + 8);
    let bytes = dump(
        path.to_str().expect("a UTF-8 temp path"),
        image.base(),
        u32::try_from(image.size_of_image()).expect("small"),
        stamp,
        ranges,
    );
    let dump_path = scratch.0.join("fixture.dmp");
    std::fs::write(&dump_path, bytes).expect("the fixture dump");
    let loader = MinidumpLoader::load(&dump_path)
        .map(|loader| loader.with_disk_images(crate::disk_image::DiskImageOptions::searching()))
        .expect("the fixture dump loads");
    let set = loader.module_set().expect("the module set");
    let module = set
        .modules
        .iter()
        .find(|m| m.base == image.base())
        .expect("the witness is listed");
    let memory = crate::minidump_modules::DumpWithDiskImages::new(&loader);
    assert!(
        memory.disk_image(image.base()).is_some(),
        "the fixture's file passes the identity check: {:?}",
        memory.disk_image_outcome(image.base())
    );
    data_map_of_dump_module(&loader, module, None, &DataMapOptions::new()).expect("no probe")
}

/// The memory door's map of `bytes` mapped at `base`.
fn memory_door(base: u64, bytes: &[u8]) -> DataMap {
    let mut memory: OwnedMemory = OwnedMemory::new();
    memory
        .map(base, bytes.len(), remu64::Permission::ALL)
        .expect("maps");
    memory.write(base, bytes).expect("writes");
    data_map_of_memory(&memory, base, &DataMapInputs::new(), &DataMapOptions::new())
        .expect("no probe")
}

/// Every item at every level, as `(start, end, kind)`.
fn shape(map: &DataMap) -> Vec<(u32, u32, &'static str)> {
    map.walk()
        .map(|item| (item.start, item.end, item.kind.name()))
        .collect()
}

fn pe0262(map: &DataMap) -> Vec<&crate::diagnostics::Refusal> {
    map.diagnostics()
        .iter()
        .filter(|d| d.code == DUMP_IMAGE_DIFFERS_FROM_FILE)
        .collect()
}

/// A module whose file's code differs from the captured code (a file
/// unpacked or patched at run time keeps its section table): the map is the
/// captured image's, item for item what the memory door gives over the same
/// pages, and a `PE0262` note counts the differing bytes of `.text`. Before
/// task K3h-g the door mapped the file, whose code here is all `int3`.
#[test]
fn the_dump_door_maps_the_captured_code_where_the_file_differs_and_names_it() {
    let (base, captured) = mapped(WITNESS_X64);
    let mut file = WITNESS_X64.to_vec();
    let text = section(&sections(&file), ".text").clone();
    let raw = text.4 as usize..(text.4 + text.5) as usize;
    file[raw].fill(0xCC);

    let map = door("code", &file, &[(base, captured.clone())]);
    let expected = memory_door(base, &captured);
    assert!(
        shape(&expected).len() > 100,
        "the witness maps to many items"
    );
    assert_eq!(
        shape(&map),
        shape(&expected),
        "the dump door maps the captured image"
    );
    let notes = pe0262(&map);
    assert_eq!(notes.len(), 1, "{}", map.diagnostics());
    assert_eq!(notes[0].severity, Severity::Note);
    assert!(
        notes[0].message.contains("\".text\""),
        "{}",
        notes[0].message
    );
    // The file's identity holds and its section table agrees: values are
    // still compared with it.
    assert!(
        map.walk()
            .any(|item| item.value == ValueOrigin::DumpEqualsFile),
        "values are compared with the file"
    );
}

/// The captured section table marks `.rdata` writable where the file does
/// not: the file is not the image the process had. It is set aside with a
/// degraded `PE0262`, fills no page (so the `.rdata` the dump did not capture
/// is a `PE0261`), and no value is compared with it. Before task K3h-g the
/// layout and the stand-in came from the file: no `PE0262`, no `PE0261` for
/// `.rdata`.
#[test]
fn a_captured_section_table_differing_from_the_files_sets_the_file_aside() {
    let (base, mut captured) = mapped(WITNESS_X64);
    let all = sections(&captured);
    let rdata = section(&all, ".rdata").clone();
    let flags = u32_at(&captured, rdata.0 + 36) | IMAGE_SCN_MEM_WRITE;
    captured[rdata.0 + 36..rdata.0 + 40].copy_from_slice(&flags.to_le_bytes());
    // Everything but `.rdata`.
    let (lo, hi) = (rdata.2 as usize, (rdata.2 + rdata.3) as usize);
    let hi = hi.next_multiple_of(0x1000).min(captured.len());
    let ranges = vec![
        (base, captured[..lo].to_vec()),
        (base + hi as u64, captured[hi..].to_vec()),
    ];

    let map = door("table", WITNESS_X64, &ranges);
    let set_aside = pe0262(&map);
    assert_eq!(set_aside.len(), 1, "{}", map.diagnostics());
    assert_eq!(set_aside[0].severity, Severity::Degraded);
    assert!(
        set_aside[0].message.contains("its characteristics"),
        "{}",
        set_aside[0].message
    );
    assert!(
        map.diagnostics()
            .iter()
            .any(|d| d.code == DATA_NOT_CAPTURED && d.message.contains(".rdata")),
        "the captured layout says `.rdata` is writable, and nothing stands in for it: {}",
        map.diagnostics()
    );
    assert!(
        map.walk().all(|item| !matches!(
            item.value,
            ValueOrigin::File | ValueOrigin::DumpEqualsFile | ValueOrigin::DumpDiffers
        )),
        "no value comes from or is compared with a file set aside"
    );
}

/// Captured headers that are not a PE's (scrambled after load): the file's
/// headers lay out the captured pages, so the map is the captured image's,
/// as the memory door gives it over the same pages with the true headers,
/// and a degraded `PE0262` says so. Before task K3h-g the map was the file's.
#[test]
fn captured_headers_that_are_not_a_pes_are_laid_out_by_the_files() {
    let (base, captured) = mapped(WITNESS_X64);
    let mut file = WITNESS_X64.to_vec();
    let text = section(&sections(&file), ".text").clone();
    file[text.4 as usize..(text.4 + text.5) as usize].fill(0xCC);
    let mut scrambled = captured.clone();
    scrambled[..0x400].fill(0xA5);

    let map = door("headers", &file, &[(base, scrambled)]);
    let expected = memory_door(base, &captured);
    assert_eq!(shape(&map), shape(&expected), "the captured code is mapped");
    let laid_out = pe0262(&map);
    assert_eq!(laid_out.len(), 1, "{}", map.diagnostics());
    assert_eq!(laid_out[0].severity, Severity::Degraded);
    assert!(
        laid_out[0].message.contains("are not a PE's"),
        "{}",
        laid_out[0].message
    );
}

/// A dump that captured none of the module (a `MiniDumpNormal` dump): the
/// file fills every page the dump did not capture, writable sections and
/// the IAT included, so the static map is the file door's item for item
/// (the RTTI in `.data` among them). The file's bytes there are the image
/// the process started from, and the values still say they were not
/// captured. A first cut filled through `DumpWithDiskImages`, which serves
/// no writable section, and lost the witness's RTTI.
#[test]
fn a_module_the_dump_did_not_capture_is_mapped_from_its_file_whole() {
    let map = door("normal", WITNESS_X64, &[]);
    let image = PeImage::load(WITNESS_X64).expect("the witness loads");
    let expected = crate::data_map::data_map(
        &crate::parsed_image::ParsedImage::new(&image),
        &DataMapInputs::new(),
        &DataMapOptions::new(),
    )
    .expect("no probe");
    assert!(
        map.walk().any(|item| item.kind.name() == "rtti"),
        "the RTTI in `.data` is mapped"
    );
    assert_eq!(shape(&map), shape(&expected), "the file door's items");
    assert!(pe0262(&map).is_empty(), "{}", map.diagnostics());
    assert!(
        map.diagnostics()
            .iter()
            .any(|d| d.code == DATA_NOT_CAPTURED && d.message.contains(".data")),
        "the values of `.data` are not captured: {}",
        map.diagnostics()
    );
}
