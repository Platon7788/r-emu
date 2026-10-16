//! Task R4 (VectRE's request R4): the contract between a minidump's captured
//! ranges and the regions of the memory rdex builds from it, held on
//! synthetic memory lists the test writes byte by byte.
//!
//! The contract, as `MinidumpLoader::captured_regions` documents it: one
//! region per non-empty descriptor of the memory list the dump serves, never
//! merged with a neighbour and never split, ascending and disjoint;
//! `captured_ranges()` is those regions' `(start, end)`; the memory
//! `create_memory()` returns holds exactly those regions, so each captured
//! range lies in exactly one of its regions; and each region's permission
//! says where it came from.
//!
//! The oracle here is the list the test wrote, not rdex: every expectation is
//! computed from the descriptors and memory-info entries before any rdex call
//! reads the file. The real-writer half of the same claim is
//! `minidump_host_oracle.rs`'s
//! `every_captured_range_of_a_real_dump_is_exactly_one_region_of_its_memory`.

use proptest::prelude::*;
use rdex::minidump_loader::MinidumpLoader;
use rdex::minidump_memory::{MinidumpMemory, ProtectionSource, protection_to_permission};
use rdex::process_trait::ProcessTrait;
use remu64::memory::MemoryTrait;
use std::sync::atomic::{AtomicUsize, Ordering};

const MINIDUMP_SIGNATURE: u32 = 0x504d_444d;
const MINIDUMP_VERSION: u32 = 42899;
const MEMORY_LIST_STREAM: u32 = 5;
const SYSTEM_INFO_STREAM: u32 = 7;
const MEMORY64_LIST_STREAM: u32 = 9;
const MEMORY_INFO_LIST_STREAM: u32 = 16;
/// `PROCESSOR_ARCHITECTURE_AMD64`.
const ARCH_AMD64: u16 = 9;
const PAGE: u64 = 0x1000;
/// Where every synthetic layout starts; far from zero so an off-by-one below
/// the first region still lands on an address.
const WINDOW: u64 = 0x10_0000;

/// Win32 protections the test draws from, with two values that are not Win32
/// constants (`0`, a blank field; `0x1000`, garbage).
const PROTECTIONS: [u32; 7] = [0x01, 0x02, 0x04, 0x20, 0x40, 0, 0x1000];

fn recognised(protection: u32) -> bool {
    !matches!(protection, 0 | 0x1000)
}

/// One memory-info entry: `[base, base + size)` with a protection.
#[derive(Clone, Debug)]
struct Info {
    base: u64,
    size: u64,
    protection: u32,
}

/// A memory list in the writer's own order, plus what else the dump carries.
#[derive(Clone, Debug)]
struct Spec {
    /// `(base, size)` in descriptor order.
    descriptors: Vec<(u64, u64)>,
    /// `None`: no `MemoryInfoListStream` at all.
    info: Option<Vec<Info>>,
    /// Write a 32-bit `MemoryListStream` instead of a `Memory64ListStream`.
    list32: bool,
    /// Also write a `MemoryListStream` holding these descriptors beside the
    /// `Memory64ListStream` (ignored when `list32`): the dump with both lists.
    extra_list32: Option<Vec<(u64, u64)>>,
}

/// The byte at `offset` of descriptor `index`: distinct per descriptor, so a
/// region serving another descriptor's bytes reads back wrong.
fn byte_of(index: usize, offset: u64) -> u8 {
    let mut x = (index as u64) << 40 ^ offset ^ 0x9e37_79b9_7f4a_7c15;
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    (x ^ (x >> 31)) as u8
}

fn bytes_of(spec: &Spec, index: usize) -> Vec<u8> {
    let (_, size) = spec.descriptors[index];
    (0..size).map(|offset| byte_of(index, offset)).collect()
}

fn build(spec: &Spec) -> Vec<u8> {
    let extra = spec.extra_list32.is_some() && !spec.list32;
    let streams = 2 + u32::from(spec.info.is_some()) + u32::from(extra);
    let directory = 32u32;
    let mut out = Vec::new();
    let u16le = |out: &mut Vec<u8>, v: u16| out.extend_from_slice(&v.to_le_bytes());
    let u32le = |out: &mut Vec<u8>, v: u32| out.extend_from_slice(&v.to_le_bytes());
    let u64le = |out: &mut Vec<u8>, v: u64| out.extend_from_slice(&v.to_le_bytes());

    // Header, then a directory patched once the streams' RVAs are known.
    u32le(&mut out, MINIDUMP_SIGNATURE);
    u32le(&mut out, MINIDUMP_VERSION);
    u32le(&mut out, streams);
    u32le(&mut out, directory);
    u32le(&mut out, 0);
    u32le(&mut out, 0);
    u64le(&mut out, 0);
    out.resize(out.len() + 12 * streams as usize, 0);
    let mut entries: Vec<(u32, u32, u32)> = Vec::new();

    // SystemInfoStream, 56 bytes: the loader refuses a dump without one.
    let rva = out.len() as u32;
    u16le(&mut out, ARCH_AMD64);
    u16le(&mut out, 6);
    u16le(&mut out, 0);
    out.extend_from_slice(&[8, 1]);
    u32le(&mut out, 10);
    u32le(&mut out, 0);
    u32le(&mut out, 22631);
    u32le(&mut out, 2);
    u32le(&mut out, 0);
    u16le(&mut out, 0);
    u16le(&mut out, 0);
    out.extend_from_slice(&[0; 24]);
    entries.push((SYSTEM_INFO_STREAM, out.len() as u32 - rva, rva));

    if spec.list32 {
        // MemoryListStream: count, then (base u64, size u32, rva u32) each;
        // the data follows the list in descriptor order.
        let rva = out.len() as u32;
        let count = spec.descriptors.len();
        let mut data_rva = rva + 4 + 16 * count as u32;
        u32le(&mut out, count as u32);
        for &(base, size) in &spec.descriptors {
            u64le(&mut out, base);
            u32le(&mut out, size as u32);
            u32le(&mut out, data_rva);
            data_rva += size as u32;
        }
        entries.push((MEMORY_LIST_STREAM, out.len() as u32 - rva, rva));
        for index in 0..count {
            out.extend_from_slice(&bytes_of(spec, index));
        }
    } else {
        // Memory64ListStream: count, base RVA, then (base, size) each; the
        // data is one run in descriptor order starting at the base RVA.
        let rva = out.len() as u32;
        let count = spec.descriptors.len() as u64;
        let data_rva = u64::from(rva) + 16 + 16 * count;
        u64le(&mut out, count);
        u64le(&mut out, data_rva);
        for &(base, size) in &spec.descriptors {
            u64le(&mut out, base);
            u64le(&mut out, size);
        }
        entries.push((MEMORY64_LIST_STREAM, out.len() as u32 - rva, rva));
        for index in 0..spec.descriptors.len() {
            out.extend_from_slice(&bytes_of(spec, index));
        }
    }

    if let Some(extra) = spec.extra_list32.as_ref().filter(|_| !spec.list32) {
        // A second, 32-bit list beside the 64-bit one; its bytes are tagged
        // apart from the 64-bit list's so a region serving them would show.
        let rva = out.len() as u32;
        let mut data_rva = rva + 4 + 16 * extra.len() as u32;
        u32le(&mut out, extra.len() as u32);
        for &(base, size) in extra {
            u64le(&mut out, base);
            u32le(&mut out, size as u32);
            u32le(&mut out, data_rva);
            data_rva += size as u32;
        }
        entries.push((MEMORY_LIST_STREAM, out.len() as u32 - rva, rva));
        for (index, &(_, size)) in extra.iter().enumerate() {
            out.extend((0..size).map(|offset| byte_of(1000 + index, offset)));
        }
    }

    if let Some(info) = &spec.info {
        let rva = out.len() as u32;
        u32le(&mut out, 16);
        u32le(&mut out, 48);
        u64le(&mut out, info.len() as u64);
        for entry in info {
            u64le(&mut out, entry.base);
            u64le(&mut out, entry.base);
            u32le(&mut out, 0x04); // allocation protection, deliberately not `protection`
            u32le(&mut out, 0);
            u64le(&mut out, entry.size);
            u32le(&mut out, 0x1000); // MEM_COMMIT
            u32le(&mut out, entry.protection);
            u32le(&mut out, 0x2_0000); // MEM_PRIVATE
            u32le(&mut out, 0);
        }
        entries.push((MEMORY_INFO_LIST_STREAM, out.len() as u32 - rva, rva));
    }

    for (i, &(kind, size, rva)) in entries.iter().enumerate() {
        let at = directory as usize + 12 * i;
        out[at..at + 4].copy_from_slice(&kind.to_le_bytes());
        out[at + 4..at + 8].copy_from_slice(&size.to_le_bytes());
        out[at + 8..at + 12].copy_from_slice(&rva.to_le_bytes());
    }
    out
}

/// A dump file on disk, removed when dropped.
struct DumpFile(std::path::PathBuf);

impl DumpFile {
    fn new(spec: &Spec) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "rdex-captured-regions-{}-{}.dmp",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&path, build(spec)).expect("the synthetic dump is written");
        DumpFile(path)
    }
}

impl Drop for DumpFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// A descriptor the expectation keeps: `(index in the writer's order, base,
/// size)`.
type Kept = (usize, u64, u64);

/// What the list the test wrote says rdex must keep: the non-empty
/// descriptors, stably sorted by base, a descriptor kept unless it starts
/// inside the one kept before it; and the left-out ones as `(base, size)`.
fn expected_kept(spec: &Spec) -> (Vec<Kept>, Vec<(u64, u64)>) {
    let mut order: Vec<Kept> = spec
        .descriptors
        .iter()
        .enumerate()
        .filter(|&(_, &(_, size))| size != 0)
        .map(|(index, &(base, size))| (index, base, size))
        .collect();
    order.sort_by_key(|&(_, base, _)| base);
    let mut kept: Vec<Kept> = Vec::new();
    let mut left_out = Vec::new();
    for (index, base, size) in order {
        match kept.last() {
            Some(&(_, kept_base, kept_size)) if base < kept_base + kept_size => {
                left_out.push((base, size));
            }
            _ => kept.push((index, base, size)),
        }
    }
    (kept, left_out)
}

/// The permission and its source the list the test wrote says the region
/// `[base, base + size)` gets, by linear scans over the info entries: the
/// entry containing `base` decides the permission; the region is `Mixed`
/// when that entry is a recognised constant but some later byte of the region
/// is in an entry with another protection value, or in no entry at all.
fn expected_protection(spec: &Spec, base: u64, size: u64) -> (u32, ProtectionSource) {
    const RWX: u32 = 0x7;
    let Some(info) = &spec.info else {
        return (RWX, ProtectionSource::NoInfoStream);
    };
    let containing = |address: u64| {
        info.iter()
            .find(|entry| entry.base <= address && address < entry.base + entry.size)
    };
    let Some(first) = containing(base) else {
        return (RWX, ProtectionSource::Undescribed);
    };
    let bits = protection_to_permission(first.protection).bits();
    if !recognised(first.protection) {
        return (bits, ProtectionSource::Unrecognised);
    }
    let end = base + size;
    let mut at = first.base + first.size;
    while at < end {
        match containing(at) {
            Some(entry) if entry.protection == first.protection => at = entry.base + entry.size,
            _ => return (bits, ProtectionSource::Mixed),
        }
    }
    (bits, ProtectionSource::Recorded)
}

/// What `memory.stretch_at` answers over `regions` (`(base, size)`,
/// ascending, disjoint): each region held to its end from its first byte and
/// its last; outside every region absent up to the next one's start (or the
/// top of the address space).
/// Probed at 0, at each region's edges and a byte past each, and at the top.
fn stretches_follow_the_regions(name: &str, memory: &dyn MemoryTrait, regions: &[(u64, u64)]) {
    use remu64::memory::Stretch;
    let mut probes = vec![0u64, u64::MAX];
    for &(base, size) in regions {
        probes.extend([base, base + size - 1, base + size, base.saturating_sub(1)]);
    }
    for at in probes {
        let inside = regions
            .iter()
            .find(|&&(base, size)| base <= at && at < base + size);
        let want = match inside {
            Some(&(base, size)) => Stretch::Held { end: base + size },
            None => Stretch::Absent {
                end: regions
                    .iter()
                    .map(|&(base, _)| base)
                    .find(|&base| base > at)
                    .unwrap_or(u64::MAX),
            },
        };
        assert_eq!(
            memory.stretch_at(at),
            want,
            "{name}.stretch_at({at:#x}) over {regions:x?}"
        );
    }
}

/// Every claim of the contract, on one synthetic dump. Returns what it saw
/// so the named tests below can also assert which case they built.
fn check(spec: &Spec) -> Outcome {
    let file = DumpFile::new(spec);
    let (kept, left_out) = expected_kept(spec);

    // The view `MinidumpMemory::new` builds, overlaps and all: the half of
    // the contract that holds even for a dump the loader refuses.
    let dump = minidump::Minidump::read_path(&file.0).expect("the synthetic dump parses");
    let view = MinidumpMemory::new(&dump);
    let view_regions: Vec<(u64, u64)> = view
        .regions()
        .map(|region| (region.start(), region.size() as u64))
        .collect();
    assert_eq!(
        view_regions,
        kept.iter()
            .map(|&(_, base, size)| (base, size))
            .collect::<Vec<_>>(),
        "the view keeps each non-empty descriptor whole, in address order, and leaves out one starting inside a kept one: {spec:x?}"
    );
    assert_eq!(
        view.overlapping_regions()
            .iter()
            .map(|&(base, size)| (base, size as u64))
            .collect::<Vec<_>>(),
        left_out,
        "and records exactly the ones it left out"
    );
    assert!(view.unaddressable_regions().is_empty());
    assert!(
        view_regions
            .windows(2)
            .all(|pair| pair[0].0 + pair[0].1 <= pair[1].0),
        "the view's regions are disjoint and ascending"
    );
    assert_eq!(
        view.memory_ranges(),
        view_regions
            .iter()
            .map(|&(base, size)| (base, base + size))
            .collect::<Vec<_>>()
    );
    // `stretch_at`, through the view and through a reference to it (task
    // FUZZ-F1 fix round 1, M7).
    let by_ref = &view;
    for (name, memory) in [
        ("MinidumpMemory", &view as &dyn MemoryTrait),
        ("&MinidumpMemory", &by_ref as &dyn MemoryTrait),
    ] {
        stretches_follow_the_regions(name, memory, &view_regions);
    }

    // The loader: refuses exactly the lists with an overlap.
    let loader = match MinidumpLoader::load(&file.0) {
        Ok(loader) => {
            assert!(
                left_out.is_empty(),
                "a list whose descriptors overlap loaded: {spec:x?}"
            );
            loader
        }
        Err(error) => {
            assert!(
                !left_out.is_empty(),
                "a list with no overlap was refused: {error:#}; {spec:x?}"
            );
            assert!(format!("{error:#}").contains("overlaps"), "{error:#}");
            return Outcome::Refused;
        }
    };

    // The dump with disk images behind it: held where the dump holds, and
    // absent up to the next captured range elsewhere, since a dump with no
    // module list has no disk image to serve anything (task R26.3; it was
    // `Unknown` there, task FUZZ-F1 fix round 1, M7).
    #[expect(
        deprecated,
        reason = "the deprecated old view, held to what it answered (task ARCH-AUDIT-2a1)"
    )]
    let old_view = loader.memory_with_disk_images();
    stretches_follow_the_regions("DumpWithDiskImages", &old_view, &view_regions);

    let regions: Vec<_> = loader.captured_regions().collect();
    assert_eq!(
        loader.captured_regions().len(),
        kept.len(),
        "one region per non-empty descriptor"
    );
    for (region, &(index, base, size)) in regions.iter().zip(&kept) {
        assert_eq!(
            (region.start(), region.size() as u64, region.end()),
            (base, size, base + size),
            "descriptor {index}"
        );
        assert_eq!(
            region.bytes(),
            bytes_of(spec, index).as_slice(),
            "descriptor {index}'s bytes"
        );
        let (bits, source) = expected_protection(spec, base, size);
        assert_eq!(
            (region.permissions().bits(), region.protection_source()),
            (bits, source),
            "descriptor {index}'s permission and where it came from"
        );
        assert_eq!(
            region.protection_source().is_guess(),
            source != ProtectionSource::Recorded
        );
    }

    // `captured_ranges` is the iterator's ranges, in its order.
    assert_eq!(
        loader.captured_ranges(),
        regions
            .iter()
            .map(|region| (region.start(), region.end()))
            .collect::<Vec<_>>(),
        "captured_ranges() is defined as the regions' ranges"
    );
    // `guessed_protection_regions` and `protections_are_synthetic` are the
    // iterator's sources, read another way.
    assert_eq!(
        loader.guessed_protection_regions(),
        regions
            .iter()
            .filter(|region| {
                region.protection_source().is_guess()
                    && region.protection_source() != ProtectionSource::NoInfoStream
            })
            .map(|region| (region.start(), region.size()))
            .collect::<Vec<_>>()
    );
    assert_eq!(loader.protections_are_synthetic(), spec.info.is_none());
    // The loader's keyed map holds the same ranges.
    let mut keyed: Vec<(u64, u64)> = loader
        .get_memory_regions()
        .values()
        .map(|&(base, size)| (base, base + size as u64))
        .collect();
    keyed.sort_unstable();
    assert_eq!(keyed, loader.captured_ranges());

    // The memory `create_memory` returns: each captured range is exactly one
    // of its regions, and reads there answer the dump's bytes.
    let memory = loader.create_memory().expect("a dump's memory");
    for region in &regions {
        for probe in [region.start(), region.end() - 1] {
            let found = memory
                .find_region(probe)
                .unwrap_or_else(|| panic!("{probe:#x} is captured"));
            assert_eq!(
                (found.start(), found.end(), found.permissions.bits()),
                (region.start(), region.end(), region.permissions().bits()),
                "the region of create_memory() holding {probe:#x} is the captured range"
            );
            assert_eq!(found.data, region.bytes());
        }
        // `bytes_at` answers inside the region and refuses across its end.
        let size = region.size();
        assert_eq!(region.bytes_at(region.start(), size), Some(region.bytes()));
        assert_eq!(
            region.bytes_at(region.end() - 1, 1),
            Some(&region.bytes()[size - 1..])
        );
        assert_eq!(region.bytes_at(region.start(), size + 1), None);
        assert_eq!(region.bytes_at(region.end(), 0), None);
        assert_eq!(region.bytes_at(region.start().wrapping_sub(1), 1), None);
        assert_eq!(region.bytes_at(u64::MAX, 2), None);
        assert!(region.contains(region.start()) && !region.contains(region.end()));
    }
    // Nothing else is mapped: one byte before and after each region is
    // either another captured region or nothing.
    for region in &regions {
        for probe in [region.start().wrapping_sub(1), region.end()] {
            if let Some(found) = memory.find_region(probe) {
                assert!(
                    regions
                        .iter()
                        .any(|other| other.start() == found.start() && other.end() == found.end()),
                    "{probe:#x} is in a region that is not a captured range"
                );
            }
        }
    }
    Outcome::Loaded {
        regions: regions.len(),
        adjacent: regions
            .windows(2)
            .filter(|pair| pair[0].end() == pair[1].start())
            .count(),
        empty: spec
            .descriptors
            .iter()
            .filter(|&&(_, size)| size == 0)
            .count(),
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Refused,
    Loaded {
        regions: usize,
        adjacent: usize,
        empty: usize,
    },
}

fn info_exact(descriptors: &[(u64, u64)], protection: u32) -> Option<Vec<Info>> {
    Some(
        descriptors
            .iter()
            .filter(|&&(_, size)| size != 0)
            .map(|&(base, size)| Info {
                base,
                size,
                protection,
            })
            .collect(),
    )
}

// ---------------------------------------------------------------------------
// The named cases: each of the brief's shapes once, by hand.
// ---------------------------------------------------------------------------

#[test]
fn adjacent_descriptors_are_two_regions_and_neither_is_merged_into_the_other() {
    let descriptors = vec![
        (WINDOW, PAGE),
        (WINDOW + PAGE, 2 * PAGE),
        (WINDOW + 3 * PAGE, PAGE),
    ];
    for list32 in [false, true] {
        let spec = Spec {
            info: info_exact(&descriptors, 0x04),
            descriptors: descriptors.clone(),
            list32,
            extra_list32: None,
        };
        assert_eq!(
            check(&spec),
            Outcome::Loaded {
                regions: 3,
                adjacent: 2,
                empty: 0
            }
        );
    }
}

#[test]
fn an_empty_descriptor_is_no_region_and_no_captured_range() {
    let descriptors = vec![
        (WINDOW, PAGE),
        (WINDOW + 4 * PAGE, 0),
        (WINDOW + 8 * PAGE, 0x20),
    ];
    let spec = Spec {
        info: info_exact(&descriptors, 0x02),
        descriptors,
        list32: false,
        extra_list32: None,
    };
    assert_eq!(
        check(&spec),
        Outcome::Loaded {
            regions: 2,
            adjacent: 0,
            empty: 1
        }
    );
}

#[test]
fn an_unsorted_list_comes_out_in_address_order() {
    let descriptors = vec![
        (WINDOW + 8 * PAGE, PAGE),
        (WINDOW, 0x123),
        (WINDOW + 2 * PAGE, PAGE),
    ];
    let spec = Spec {
        info: None,
        descriptors,
        list32: false,
        extra_list32: None,
    };
    assert_eq!(
        check(&spec),
        Outcome::Loaded {
            regions: 3,
            adjacent: 0,
            empty: 0
        }
    );
}

#[test]
fn an_overlap_is_refused_by_the_loader_and_left_out_whole_by_the_view() {
    // The second starts inside the first; the third shares the first's base.
    let descriptors = vec![
        (WINDOW, 2 * PAGE),
        (WINDOW + PAGE, 2 * PAGE),
        (WINDOW, PAGE),
    ];
    let spec = Spec {
        info: info_exact(&descriptors[..1], 0x04),
        descriptors,
        list32: false,
        extra_list32: None,
    };
    assert_eq!(check(&spec), Outcome::Refused);
}

#[test]
fn each_regions_permission_says_whether_it_was_recorded_or_guessed_and_how() {
    // Four regions: recorded, recorded with a value that means nothing,
    // described by no entry, and (in the second dump) no stream at all.
    let descriptors = vec![
        (WINDOW, PAGE),
        (WINDOW + 2 * PAGE, PAGE),
        (WINDOW + 4 * PAGE, PAGE),
    ];
    let spec = Spec {
        info: Some(vec![
            Info {
                base: WINDOW,
                size: PAGE,
                protection: 0x20,
            },
            Info {
                base: WINDOW + 2 * PAGE,
                size: PAGE,
                protection: 0,
            },
        ]),
        descriptors: descriptors.clone(),
        list32: false,
        extra_list32: None,
    };
    check(&spec);
    let file = DumpFile::new(&spec);
    let loader = MinidumpLoader::load(&file.0).unwrap();
    let sources: Vec<ProtectionSource> = loader
        .captured_regions()
        .map(|region| region.protection_source())
        .collect();
    assert_eq!(
        sources,
        [
            ProtectionSource::Recorded,
            ProtectionSource::Unrecognised,
            ProtectionSource::Undescribed
        ]
    );

    let spec = Spec {
        info: None,
        descriptors,
        list32: false,
        extra_list32: None,
    };
    check(&spec);
    let file = DumpFile::new(&spec);
    let loader = MinidumpLoader::load(&file.0).unwrap();
    assert!(
        loader
            .captured_regions()
            .all(|region| region.protection_source() == ProtectionSource::NoInfoStream)
    );
}

#[test]
fn a_dump_with_no_memory_list_has_no_regions() {
    let spec = Spec {
        info: None,
        descriptors: Vec::new(),
        list32: false,
        extra_list32: None,
    };
    assert_eq!(
        check(&spec),
        Outcome::Loaded {
            regions: 0,
            adjacent: 0,
            empty: 0
        }
    );
}

// ---------------------------------------------------------------------------
// The property: random lists — unsorted, with adjacency, gaps, empty
// descriptors, overlaps, shared bases and unaligned sizes — and random
// memory-info entries laid out independently of them.
// ---------------------------------------------------------------------------

/// A descriptor placed relative to the one generated before it.
#[derive(Clone, Debug)]
enum Placement {
    /// Directly after the previous one's end.
    Adjacent,
    /// After a gap of this many pages.
    Gap(u64),
    /// Starting this many bytes inside the previous one.
    Inside(u64),
}

fn placement() -> impl Strategy<Value = Placement> {
    prop_oneof![
        4 => Just(Placement::Adjacent),
        4 => (1u64..4).prop_map(Placement::Gap),
        1 => (0u64..0x1800).prop_map(Placement::Inside),
    ]
}

fn size() -> impl Strategy<Value = u64> {
    prop_oneof![
        1 => Just(0u64),
        4 => (1u64..4).prop_map(|pages| pages * PAGE),
        2 => 1u64..0x2400,
    ]
}

fn spec() -> impl Strategy<Value = Spec> {
    (
        prop::collection::vec((placement(), size()), 0..10),
        any::<bool>(),
        prop::collection::vec((0u64..3, 1u64..4, 0usize..PROTECTIONS.len()), 0..12),
        any::<bool>(),
    )
        .prop_flat_map(|(placed, with_info, info_runs, list32)| {
            let mut descriptors = Vec::new();
            let mut cursor = WINDOW;
            let mut previous: Option<(u64, u64)> = None;
            for (placement, size) in placed {
                let base = match (placement, previous) {
                    (Placement::Inside(offset), Some((base, size))) if size > 0 => {
                        base + offset % size
                    }
                    (Placement::Gap(pages), _) => cursor + pages * PAGE,
                    _ => cursor,
                };
                descriptors.push((base, size));
                cursor = cursor.max(base + size);
                previous = Some((base, size));
            }
            // Info entries tile the window independently: a gap of `skip`
            // pages, then an entry of `pages` pages.
            let info = with_info.then(|| {
                let mut at = WINDOW;
                info_runs
                    .iter()
                    .map(|&(skip, pages, protection)| {
                        at += skip * PAGE;
                        let entry = Info {
                            base: at,
                            size: pages * PAGE,
                            protection: PROTECTIONS[protection],
                        };
                        at += pages * PAGE;
                        entry
                    })
                    .collect()
            });
            let len = descriptors.len();
            (
                Just(descriptors),
                Just(info),
                Just(list32),
                Just(len)
                    .prop_flat_map(|len| Just((0..len).collect::<Vec<usize>>()).prop_shuffle()),
            )
        })
        .prop_map(|(descriptors, info, list32, order)| Spec {
            descriptors: order.iter().map(|&i| descriptors[i]).collect(),
            info,
            list32,
            extra_list32: None,
        })
}

/// How many lists the property draws. Deterministic (`TestRunner::deterministic`),
/// so a failure reproduces and the tallies below are the same on every run.
const CASES: usize = 512;

/// The property, with what the draws reached counted and floored: a green
/// run over lists that never touched, never overlapped or never carried an
/// empty descriptor would prove nothing about those cases.
#[test]
fn every_captured_range_is_exactly_one_region_on_any_memory_list() {
    use proptest::strategy::ValueTree;
    use proptest::test_runner::TestRunner;

    let mut runner = TestRunner::deterministic();
    let strategy = spec();
    let (mut refused, mut loaded, mut adjacent, mut empty, mut list32, mut unsorted) =
        (0, 0, 0, 0, 0, 0);
    let mut sources = std::collections::HashMap::<ProtectionSource, usize>::new();
    for _ in 0..CASES {
        let spec = strategy
            .new_tree(&mut runner)
            .expect("the strategy draws")
            .current();
        list32 += usize::from(spec.list32);
        unsorted += usize::from(!spec.descriptors.is_sorted_by_key(|&(base, _)| base));
        match check(&spec) {
            Outcome::Refused => refused += 1,
            Outcome::Loaded {
                adjacent: pairs,
                empty: holes,
                ..
            } => {
                loaded += 1;
                adjacent += pairs;
                empty += holes;
                for (_, base, size) in expected_kept(&spec).0 {
                    *sources
                        .entry(expected_protection(&spec, base, size).1)
                        .or_default() += 1;
                }
            }
        }
    }
    println!(
        "R4 property over {CASES} lists: loaded {loaded}, refused {refused}, adjacent pairs {adjacent}, empty descriptors {empty}, 32-bit lists {list32}, unsorted {unsorted}, sources {sources:?}"
    );
    let floor = CASES / 20;
    for (what, count) in [
        ("refused (overlapping) lists", refused),
        ("loaded lists", loaded),
        ("adjacent pairs in loaded lists", adjacent),
        ("empty descriptors in loaded lists", empty),
        ("32-bit memory lists", list32),
        ("unsorted lists", unsorted),
    ] {
        assert!(
            count >= floor,
            "the draws reached only {count} {what}, under the floor of {floor}"
        );
    }
    for source in [
        ProtectionSource::Recorded,
        ProtectionSource::Unrecognised,
        ProtectionSource::Undescribed,
        ProtectionSource::NoInfoStream,
        ProtectionSource::Mixed,
    ] {
        let count = sources.get(&source).copied().unwrap_or(0);
        assert!(
            count >= floor,
            "the draws gave only {count} regions a {source:?} permission, under the floor of {floor}"
        );
    }
}

/// A descriptor whose exclusive end would be 2^64 or more (so a byte at
/// `u64::MAX` can never be captured) has no `u64` end. Before task R4 the view
/// kept it, and `captured_ranges()` and a `find_region` at its base overflowed (measured:
/// a panic in the debug build for both shapes below). Now the view leaves it
/// out and records it, and the loader refuses the dump naming it.
#[test]
fn a_range_running_past_the_top_of_the_address_space_is_refused_not_wrapped() {
    // Ending exactly at 2^64, and running past it.
    for (base, size) in [(u64::MAX - 0xfff, PAGE), (u64::MAX - 0x7ff, PAGE)] {
        let spec = Spec {
            descriptors: vec![(WINDOW, PAGE), (base, size)],
            info: None,
            list32: false,
            extra_list32: None,
        };
        let file = DumpFile::new(&spec);
        let dump = minidump::Minidump::read_path(&file.0).expect("the synthetic dump parses");
        let view = MinidumpMemory::new(&dump);
        assert_eq!(view.memory_ranges(), vec![(WINDOW, WINDOW + PAGE)]);
        assert_eq!(view.unaddressable_regions(), &[(base, size as usize)]);
        assert!(view.overlapping_regions().is_empty());
        assert!(view.find_region(base).is_none());
        assert!(view.find_region(u64::MAX).is_none());

        let error = MinidumpLoader::load(&file.0)
            .err()
            .expect("a range past the top of the address space must not load");
        let message = format!("{error:#}");
        assert!(
            message.contains(&format!("captured range at {base:#x}"))
                && message.contains("has its exclusive end at 2^64 or beyond"),
            "the refusal names the range: {message}"
        );
    }
}

/// A dump carrying both a `MemoryListStream` and a `Memory64ListStream`: the
/// `minidump` crate serves the 64-bit list, so the 32-bit list's ranges would
/// be in no region with nothing saying so. The loader refuses it by name when
/// the 32-bit list holds any descriptor; an empty 32-bit list beside the
/// 64-bit one loses nothing and loads.
#[test]
fn a_dump_carrying_both_memory_lists_is_refused_rather_than_losing_one() {
    let descriptors = vec![(WINDOW, PAGE), (WINDOW + 4 * PAGE, PAGE)];
    let spec = Spec {
        info: None,
        descriptors: descriptors.clone(),
        list32: false,
        extra_list32: Some(vec![
            (WINDOW + 8 * PAGE, 0x200),
            (WINDOW + 10 * PAGE, 0x100),
        ]),
    };
    let file = DumpFile::new(&spec);
    let error = MinidumpLoader::load(&file.0)
        .err()
        .expect("a dump whose 32-bit memory list would be ignored must not load");
    let message = format!("{error:#}");
    assert!(
        message.contains("both a MemoryListStream (2 descriptors) and a Memory64ListStream")
            && message.contains("rdex reads one address space from one list"),
        "the refusal names both lists: {message}"
    );

    // An empty 32-bit list beside the 64-bit one drops nothing.
    let spec = Spec {
        extra_list32: Some(Vec::new()),
        ..spec
    };
    assert_eq!(
        check(&spec),
        Outcome::Loaded {
            regions: 2,
            adjacent: 0,
            empty: 0
        }
    );
}

/// A region the memory-info list describes more than one way. The permission
/// is the entry at the base's, which is right for the head only, so the
/// region is tagged `Mixed`, counts as a guess and is listed in
/// `guessed_protection_regions`. A region covered by several entries that all
/// carry the same protection is still `Recorded`, and a base whose own entry
/// is not a Win32 constant stays `Unrecognised`.
#[test]
fn a_region_the_info_list_describes_more_than_one_way_is_tagged_mixed() {
    let info = |base: u64, pages: u64, protection: u32| Info {
        base,
        size: pages * PAGE,
        protection,
    };
    let a = WINDOW; // two entries, two protections
    let b = WINDOW + 4 * PAGE; // an entry, then a tail no entry covers
    let c = WINDOW + 8 * PAGE; // two entries, one protection
    let d = WINDOW + 12 * PAGE; // an unrecognised base entry, then another
    let spec = Spec {
        descriptors: vec![(a, 2 * PAGE), (b, 2 * PAGE), (c, 2 * PAGE), (d, 2 * PAGE)],
        info: Some(vec![
            info(a, 1, 0x02),
            info(a + PAGE, 1, 0x04),
            info(b, 1, 0x20),
            info(c, 1, 0x02),
            info(c + PAGE, 1, 0x02),
            info(d, 1, 0),
            info(d + PAGE, 1, 0x04),
        ]),
        list32: false,
        extra_list32: None,
    };
    check(&spec);
    let file = DumpFile::new(&spec);
    let loader = MinidumpLoader::load(&file.0).unwrap();
    let got: Vec<(u64, ProtectionSource, u32, bool)> = loader
        .captured_regions()
        .map(|region| {
            (
                region.start(),
                region.protection_source(),
                region.permissions().bits(),
                region.protection_source().is_guess(),
            )
        })
        .collect();
    let read = protection_to_permission(0x02).bits();
    let read_exec = protection_to_permission(0x20).bits();
    assert_eq!(
        got,
        [
            (a, ProtectionSource::Mixed, read, true),
            (b, ProtectionSource::Mixed, read_exec, true),
            (c, ProtectionSource::Recorded, read, false),
            (d, ProtectionSource::Unrecognised, 0, true),
        ]
    );
    assert_eq!(
        loader.guessed_protection_regions(),
        [
            (a, 2 * PAGE as usize),
            (b, 2 * PAGE as usize),
            (d, 2 * PAGE as usize)
        ]
    );
}

/// A dump holding `regions` (`(base, bytes)`, ascending, disjoint) in a
/// `Memory64ListStream`, with the `SystemInfoStream` the loader requires.
fn dump_of_regions(regions: &[(u64, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    let u16le = |out: &mut Vec<u8>, v: u16| out.extend_from_slice(&v.to_le_bytes());
    let u32le = |out: &mut Vec<u8>, v: u32| out.extend_from_slice(&v.to_le_bytes());
    let u64le = |out: &mut Vec<u8>, v: u64| out.extend_from_slice(&v.to_le_bytes());
    let directory = 32u32;
    u32le(&mut out, MINIDUMP_SIGNATURE);
    u32le(&mut out, MINIDUMP_VERSION);
    u32le(&mut out, 2);
    u32le(&mut out, directory);
    u32le(&mut out, 0);
    u32le(&mut out, 0);
    u64le(&mut out, 0);
    out.resize(out.len() + 24, 0);
    let system = out.len() as u32;
    u16le(&mut out, ARCH_AMD64);
    u16le(&mut out, 6);
    u16le(&mut out, 0);
    out.extend_from_slice(&[8, 1]);
    u32le(&mut out, 10);
    u32le(&mut out, 0);
    u32le(&mut out, 22631);
    u32le(&mut out, 2);
    u32le(&mut out, 0);
    u16le(&mut out, 0);
    u16le(&mut out, 0);
    out.extend_from_slice(&[0; 24]);
    let system_len = out.len() as u32 - system;
    let list = out.len() as u32;
    let data = u64::from(list) + 16 + 16 * regions.len() as u64;
    u64le(&mut out, regions.len() as u64);
    u64le(&mut out, data);
    for (base, bytes) in regions {
        u64le(&mut out, *base);
        u64le(&mut out, bytes.len() as u64);
    }
    let list_len = out.len() as u32 - list;
    for (_, bytes) in regions {
        out.extend_from_slice(bytes);
    }
    for (i, (kind, size, rva)) in [
        (SYSTEM_INFO_STREAM, system_len, system),
        (MEMORY64_LIST_STREAM, list_len, list),
    ]
    .into_iter()
    .enumerate()
    {
        let at = directory as usize + 12 * i;
        out[at..at + 4].copy_from_slice(&kind.to_le_bytes());
        out[at + 4..at + 8].copy_from_slice(&size.to_le_bytes());
        out[at + 8..at + 12].copy_from_slice(&rva.to_le_bytes());
    }
    out
}

/// A module read back out of a real minidump with a hole (task FUZZ-F1 fix
/// round 3, M3; the `OwnedMemory` case is `pe_image_test.rs`): an image's
/// headers and sections captured as regions, one page of its data left
/// out; `PeImage::from_mapped_memory` over `MinidumpMemory` answers that
/// page `Absent`, as `ModuleBytes` over the same memory does, and the two
/// agree on every other byte of the sections.
#[test]
fn a_real_dumps_hole_is_absent_through_the_image_and_through_the_memory() {
    use rdex::PeImage;
    use rdex::byte_source::{ByteSource, Chunk, GapKind, ModuleBytes};
    let base = 0x1_8000_0000u64;
    // A PE32+ of headers, .text and three pages of .data, built by hand: the
    // fixture builder is not linked into this test.
    let mut file = vec![0u8; 0x400];
    file[0..2].copy_from_slice(b"MZ");
    file[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    file[0x40..0x44].copy_from_slice(b"PE\0\0");
    let put16 =
        |file: &mut Vec<u8>, at: usize, v: u16| file[at..at + 2].copy_from_slice(&v.to_le_bytes());
    let put32 =
        |file: &mut Vec<u8>, at: usize, v: u32| file[at..at + 4].copy_from_slice(&v.to_le_bytes());
    put16(&mut file, 0x44, 0x8664);
    put16(&mut file, 0x46, 2);
    put16(&mut file, 0x54, 240);
    put16(&mut file, 0x56, 0x2022);
    let optional = 0x58;
    put16(&mut file, optional, 0x20b);
    file[optional + 24..optional + 32].copy_from_slice(&base.to_le_bytes());
    put32(&mut file, optional + 32, 0x1000);
    put32(&mut file, optional + 36, 0x200);
    put32(&mut file, optional + 56, 0x5000);
    put32(&mut file, optional + 60, 0x400);
    put32(&mut file, optional + 108, 16);
    let table = optional + 240;
    for (i, (name, rva, raw, pointer, flags)) in [
        (&b".text"[..], 0x1000u32, 0x200u32, 0x400u32, 0x6000_0020u32),
        (&b".data"[..], 0x2000, 0x3000, 0x600, 0xC000_0040),
    ]
    .into_iter()
    .enumerate()
    {
        let at = table + 40 * i;
        file[at..at + name.len()].copy_from_slice(name);
        put32(&mut file, at + 8, raw);
        put32(&mut file, at + 12, rva);
        put32(&mut file, at + 16, raw);
        put32(&mut file, at + 20, pointer);
        put32(&mut file, at + 36, flags);
    }
    file.resize(0x600, 0xC3);
    file.extend((0..0x3000u32).map(|i| (i % 251) as u8 | 1));
    let image = PeImage::load(&file).expect("the image loads");
    // Its pages as a process holds them, the second page of .data left out.
    let hole = 0x3000u64;
    let page = |rva: u64| {
        let mut bytes = vec![0u8; 0x1000];
        image.read_into(rva, &mut bytes).expect("inside");
        bytes
    };
    let regions = vec![
        (base, [page(0), page(0x1000), page(0x2000)].concat()),
        (base + 0x4000, page(0x4000)),
    ];
    let path = std::env::temp_dir().join(format!(
        "rdex-captured-regions-hole-{}.dmp",
        std::process::id()
    ));
    std::fs::write(&path, dump_of_regions(&regions)).expect("the dump is written");
    let dump = minidump::Minidump::read_path(&path).expect("the dump parses");
    let memory = MinidumpMemory::new(&dump);
    let back = PeImage::from_mapped_memory(&memory, base).expect("reads back");
    let module = ModuleBytes::new(&memory, base, 0x5000);
    let state = |chunk: Chunk<'_>| match chunk {
        Chunk::Held(bytes) => format!("held {:02x?}", &bytes[..1]),
        Chunk::Zero(_) => "zero".to_string(),
        Chunk::Absent(_) => "absent".to_string(),
        other => format!("{other:?}"),
    };
    for rva in (0x1000..0x5000u64).step_by(0x100) {
        let a = state(back.chunk_at(rva, 1));
        let b = state(module.chunk_at(rva, 1));
        let agree = a == b || (a == "zero" && b == "held [00]");
        assert!(
            agree,
            "RVA {rva:#x}: the image read back answers {a}, the memory {b}"
        );
    }
    assert_eq!(state(back.chunk_at(hole, 0x1000)), "absent");
    let gap = back
        .read_into(hole - 8, &mut [0u8; 16])
        .expect_err("a read into the hole");
    assert_eq!((gap.at, gap.kind), (hole, GapKind::Absent));
    drop(dump);
    let _ = std::fs::remove_file(&path);
}
