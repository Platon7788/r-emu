//! The image doors' oracle (task FUZZ-F1), the inputs under
//! `tests/fuzz_regressions/pe_image/` and `tests/fuzz_seeds/pe_image/`
//! replayed through it by `tests/fuzz_regressions.rs`: a file of arbitrary bytes
//! through the three readers whose buffers were sized by the `SizeOfImage`
//! an image declares — `PeImage::load` (strict and lenient), the image read
//! back out of memory (`PeImage::from_mapped_memory`, over the loaded
//! image's own `as_memory`), and type recovery over a module view, from the
//! image and from memory — each held to a memory bound that follows the
//! bytes the file holds, not the size it declares.
//!
//! It is the `pe_image` fuzz target's oracle too
//! (`rdex/fuzz/fuzz_targets/pe_image.rs`, `cargo xtask fuzz pe_image`, task
//! FUZZ-F1 round 1): no panic, every door measured, any bytes.
//!
//! Round 1 added the doors over a dump (an `OwnedMemory` mapping only the
//! image's present pages), the relocation walk and a moved load, and a CPU
//! bound over all the doors, [`WORK`], linear in the bytes the loader
//! copies: before round 1 the page walks followed the `SizeOfImage` the
//! header declared.
//!
//! # The bounds
//!
//! Two, because two kinds of door read two kinds of input (task FUZZ-F1 fix
//! round 1, addendum 3):
//!
//! * **A door over the file** — `load`, `load_lenient`, `load_at`, the
//!   relocation walk, type recovery over the loaded image — may hold
//!
//!   > `8 × the file's length + 256 × its section count + 8 MiB`
//!
//!   ([`bound`]): what the file holds, never what the loader chose to copy.
//!   Until addendum 3 the bound was four times the bytes the loader copies,
//!   and a file whose sections all map one raw range made that grow with
//!   the attack: 4,096 sections over one page of a 168 KB file declared
//!   16 MiB of copies, and the bound followed.
//! * **A door over a memory** — `from_mapped_memory` and type recovery from
//!   memory, over the image as memory and over a dump of it — may hold
//!
//!   > `4 × the bytes the memory holds, in pages + 256 × the section count + 8 MiB`
//!
//!   ([`memory_bound`]): a memory's pages are what it holds, each once.
//!
//! The constant covers what no input can grow: the header span
//! `from_mapped_memory` keeps in one run (at most 2.6 MB, the format's own
//! limit) and the readers' fixed tables. Before task FUZZ-F1 a 1.5 KB file
//! declaring 1 GiB held 1 GiB in the first door and 3 GiB in type recovery
//! from memory (`benches/image_memory.recorded`).

use rdex::pe_image::PeImage;
use remu64::Permission;
use remu64::memory::{MemoryTrait, OwnedMemory};

use super::alloc::{Usage, measure};

/// The constant part of the bound: see the module documentation.
pub const BASE: u64 = 8 << 20;

/// What one input did.
#[derive(Debug)]
pub struct Checked {
    /// The bytes the loader copies, in pages ([`present_pages`]).
    pub present_pages: u64,
    /// `SizeOfImage` as loaded, or 0 when the load refused.
    pub size_of_image: u64,
    /// Each door's name, its allocations and its CPU.
    pub doors: Vec<(&'static str, Door)>,
}

/// The pages the loader's copy lands in: the headers and each section's raw
/// data as `PeImage::load` copies them, as whole 4 KiB pages at their RVAs.
/// Zero for a file whose headers do not parse.
pub fn present_pages(file: &[u8]) -> u64 {
    use object::LittleEndian as LE;
    use object::read::pe::{ImageNtHeaders, ImageOptionalHeader};
    fn typed<Nt: ImageNtHeaders>(file: &[u8]) -> Option<u64> {
        let dos = object::pe::ImageDosHeader::parse(file).ok()?;
        let mut offset = u64::from(dos.nt_headers_offset());
        let (nt, _) = Nt::parse(file, &mut offset).ok()?;
        let optional = nt.optional_header();
        let alignment = u64::from(optional.section_alignment().max(1));
        let len = file.len() as u64;
        let pages = |start: u64, bytes: u64| {
            if bytes == 0 {
                0
            } else {
                (start + bytes).div_ceil(4096) - start / 4096
            }
        };
        let mut total = pages(0, u64::from(optional.size_of_headers()).min(len));
        for section in nt.sections(file, offset).ok()?.iter() {
            let raw = u64::from(section.size_of_raw_data.get(LE));
            let pointer = u64::from(section.pointer_to_raw_data.get(LE));
            let virtual_size = u64::from(section.virtual_size.get(LE));
            let declared = if virtual_size == 0 { raw } else { virtual_size };
            let mapped = declared.next_multiple_of(alignment);
            let copied = raw
                .next_multiple_of(512)
                .min(mapped)
                .min(len.saturating_sub(pointer));
            total += pages(u64::from(section.virtual_address.get(LE)), copied);
        }
        Some(total * 4096)
    }
    match object::read::pe::optional_header_magic(file) {
        Ok(object::pe::IMAGE_NT_OPTIONAL_HDR64_MAGIC) => {
            typed::<object::pe::ImageNtHeaders64>(file).unwrap_or(0)
        }
        Ok(object::pe::IMAGE_NT_OPTIONAL_HDR32_MAGIC) => {
            typed::<object::pe::ImageNtHeaders32>(file).unwrap_or(0)
        }
        _ => 0,
    }
}

/// `NumberOfSections`, from the COFF header, or 0.
pub fn section_count(file: &[u8]) -> u64 {
    let Some(at) = file
        .get(0x3c..0x40)
        .map(|b| u32::from_le_bytes(b.try_into().expect("four bytes")) as usize)
    else {
        return 0;
    };
    file.get(at + 6..at + 8)
        .map_or(0, |b| u64::from(u16::from_le_bytes([b[0], b[1]])))
}

/// The bound a door over the file is held to: see the module documentation.
pub fn bound(file: &[u8]) -> u64 {
    8 * file.len() as u64 + 256 * section_count(file) + BASE
}

/// The bytes `image`'s address space holds, as whole pages: what the image
/// as memory — or a dump of it — holds.
pub fn held_pages(image: &PeImage) -> u64 {
    let mut pages = 0u64;
    let mut last_page_end = 0u64;
    for (rva, bytes) in image.image().extents() {
        let from = (u64::from(rva) / 4096).max(last_page_end);
        let to = (u64::from(rva) + bytes.len() as u64).div_ceil(4096);
        pages += to.saturating_sub(from);
        last_page_end = last_page_end.max(to);
    }
    pages * 4096
}

/// The bound a door over a memory holding `image` is held to: see the
/// module documentation.
pub fn memory_bound(image: &PeImage, file: &[u8]) -> u64 {
    4 * held_pages(image) + 256 * section_count(file) + BASE
}

/// The most a dump built for the dump doors may hold: 64 MiB. A dump of an
/// image whose sections alias one raw range would be the whole aliased
/// extent, which is the test's allocation and not the reader's.
const MAX_DUMP: u64 = 64 << 20;

/// This thread's CPU time per byte the loader copies (in pages), and per
/// input, that [`check`] allows over all its doors together.
///
/// * **The base** (task FUZZ-F1 round 1): measured in the replay's debug
///   build over the committed seeds and findings once round 1's walks
///   followed the bytes present — at most 4.1 ms an input
///   (`guard-cf-table-in-zero-fill`, 8 KiB present) — then about ten times.
/// * **The slope** (fix round 1, M5): round 1 took it as total time over
///   present bytes on inputs of at most 16 KiB, where the fixed cost
///   dominates, and allowed 5 µs a byte — some thirty times what a byte
///   costs. Measured instead by `calibrate_the_image_cpu_slope`
///   (`fuzz_regressions.rs`, by hand) on 2026-09-28, the fastest of three
///   runs of every door, debug build: a least-squares line through six
///   System32 DLLs of 2.2 to 24 MB present (dbghelp, ntdll, kernelbase,
///   combase, windows.storage, mshtml) has a slope of 140.1 ns a byte, an
///   intercept of -14 ms and r² 0.997, and the most any input of at least
///   1 MiB cost was 163.6 ns a byte (ntdll); images of distinct synthetic
///   sections fit 4.8 ns a byte, and the aliasing regression 20.1. The
///   slope is ten times the most: 1.7 µs.
///
/// Before round 1 a door read every page the header declared — 1.1 s for
/// `from_mapped_memory` and 4.5 s for type recovery from memory, in a
/// release build, over a 1.5 KB file declaring 1 GiB — and its CPU followed
/// `SizeOfImage`, which no allocation shows.
pub const WORK: super::work::Linear = super::work::Linear {
    per_unit: std::time::Duration::from_nanos(CPU_PER_BYTE_NS),
    base: std::time::Duration::from_millis(CPU_BASE_MS),
};

/// See [`WORK`].
const CPU_PER_BYTE_NS: u64 = 1_700;
/// See [`WORK`].
const CPU_BASE_MS: u64 = 50;

/// What one door did: its allocations and this thread's CPU for it.
#[derive(Debug, Clone, Copy)]
pub struct Door {
    pub usage: Usage,
    pub cpu: std::time::Duration,
}

/// `f` measured: its answer, its allocations, this thread's CPU.
fn door<T>(f: impl FnOnce() -> T) -> (T, Door) {
    let ((out, usage), cpu) = super::work::timed(|| measure(f));
    (out, Door { usage, cpu })
}

/// The image's present bytes as a dump holds them: an `OwnedMemory` that
/// maps only the pages its runs touch, at its base — what a minidump's
/// `MemoryListStream` carries for a module (task FUZZ-F1 round 1: the doors
/// over memory are measured over one that does not hold the zero fill, not
/// only over [`PeImage::as_memory`], which answers every byte). `None` for a
/// base the engine's memory cannot map (not page-aligned, or an image that
/// reaches the top of the address space).
fn dump_of(image: &PeImage) -> Option<OwnedMemory> {
    let base = image.base();
    if !base.is_multiple_of(0x1000) || held_pages(image) > MAX_DUMP {
        return None;
    }
    base.checked_add(image.size_of_image().next_multiple_of(0x1000))?;
    let mut pages: Vec<(u64, u64)> = Vec::new();
    for (rva, bytes) in image.image().extents() {
        let start = u64::from(rva) & !0xFFF;
        let end = (u64::from(rva) + bytes.len() as u64).next_multiple_of(0x1000);
        match pages.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => pages.push((start, end)),
        }
    }
    let mut memory = OwnedMemory::new();
    for (start, end) in pages {
        memory
            .map(base + start, (end - start) as usize, Permission::READ)
            .ok()?;
    }
    for (rva, bytes) in image.image().extents() {
        memory.write_code(base + u64::from(rva), bytes).ok()?;
    }
    Some(memory)
}

/// Every door over `file`, each measured: each held to [`bound`] in
/// memory, all of them together to [`WORK`] in this thread's CPU. A panic
/// in a reader is the caller's to catch (the replay catches it; libFuzzer
/// names it).
pub fn check(file: &[u8]) -> Result<Checked, String> {
    super::alloc::assert_installed("pe_image");
    let present = present_pages(file);
    let limit = bound(file);
    let mut memory_limit = limit;
    let mut doors: Vec<(&'static str, Door)> = Vec::new();
    let (strict, measured) = door(|| PeImage::load(file));
    doors.push(("PeImage::load", measured));
    let (loaded, measured) = door(|| PeImage::load_lenient(file));
    doors.push(("PeImage::load_lenient", measured));
    let mut size_of_image = 0;
    if let Ok((image, _)) = loaded {
        size_of_image = image.size_of_image();
        memory_limit = memory_bound(&image, file);
        let memory = image.as_memory();
        let base = image.base();
        let (out, measured) = door(|| PeImage::from_mapped_memory(&memory, base));
        drop(out);
        doors.push(("PeImage::from_mapped_memory", measured));
        let (out, measured) = door(|| rdex::rtti::recover_types_from_memory(&memory, base, None));
        drop(out);
        doors.push(("rtti::recover_types_from_memory", measured));
        let (out, measured) = door(|| rdex::rtti::recover_types(&image, None));
        drop(out);
        doors.push(("rtti::recover_types", measured));
        let (out, measured) = door(|| rdex::relocation_blocks(&image));
        drop(out);
        doors.push(("pe_relocations::relocation_blocks", measured));
        if let Some(dump) = dump_of(&image) {
            let (out, measured) = door(|| PeImage::from_mapped_memory(&dump, base));
            drop(out);
            doors.push(("PeImage::from_mapped_memory (dump)", measured));
            let (out, measured) = door(|| rdex::rtti::recover_types_from_memory(&dump, base, None));
            drop(out);
            doors.push(("rtti::recover_types_from_memory (dump)", measured));
        }
    }
    if let Ok(image) = &strict
        && let Some(moved) = image.base().checked_add(0x1_0000)
    {
        let (out, measured) = door(|| PeImage::load_at(file, moved));
        drop(out);
        doors.push(("PeImage::load_at (moved)", measured));
    }
    drop(strict);
    // Every door is measured and every excess named, not only the first.
    let sections = section_count(file);
    let mut over: Vec<String> = doors
        .iter()
        .filter_map(|(name, d)| {
            let over_memory = name.contains("memory");
            let limit = if over_memory { memory_limit } else { limit };
            (d.usage.peak as u64 > limit).then(|| {
                let rule = if over_memory {
                    "4 per byte the memory holds, in pages, 256 per section, and 8 MiB"
                } else {
                    "8 per byte of the file, 256 per section, and 8 MiB"
                };
                format!(
                    "{name}: a file of {} bytes and {sections} sections held {} bytes at its peak, above the bound of {limit} ({rule})",
                    file.len(),
                    d.usage.peak
                )
            })
        })
        .collect();
    let cpu: std::time::Duration = doors.iter().map(|(_, d)| d.cpu).sum();
    if let Err(finding) = super::work::hold(
        "pe_image",
        "bytes the loader copies, in pages",
        cpu,
        present,
        WORK,
    ) {
        let slowest = doors
            .iter()
            .max_by_key(|(_, d)| d.cpu)
            .map(|(name, d)| format!(" (the slowest door: {name}, {:?})", d.cpu))
            .unwrap_or_default();
        over.push(format!("{finding}{slowest}"));
    }
    if over.is_empty() {
        Ok(Checked {
            present_pages: present,
            size_of_image,
            doors,
        })
    } else {
        Err(over.join("; "))
    }
}

/// A PE32+ whose `sections` sections all take their raw data from one blob
/// of the file (task FUZZ-F1 fix round 1, addendum 3): section `i` reads
/// `raw` bytes at the blob's start plus `i × step` (`step` 0: every section
/// the same range; otherwise overlapping ranges), each mapped at its own
/// RVA, one after another. The file is its headers and one blob of
/// `raw + step × (sections - 1)` bytes; the image is `sections × raw`.
pub fn aliasing_image(sections: u16, raw: u32, step: u32) -> Vec<u8> {
    let n = u32::from(sections);
    let table = 0x40 + 4 + 20 + 240;
    let headers = (table + 40 * n).next_multiple_of(0x200);
    let blob = raw + step * n.saturating_sub(1);
    let first_rva = headers.next_multiple_of(0x1000);
    let extent = raw.next_multiple_of(0x1000);
    let size_of_image = first_rva + n * extent;
    let mut file = vec![0u8; (headers + blob) as usize];
    let put16 = |file: &mut Vec<u8>, at: u32, v: u16| {
        file[at as usize..at as usize + 2].copy_from_slice(&v.to_le_bytes())
    };
    let put32 = |file: &mut Vec<u8>, at: u32, v: u32| {
        file[at as usize..at as usize + 4].copy_from_slice(&v.to_le_bytes())
    };
    file[0] = b'M';
    file[1] = b'Z';
    put32(&mut file, 0x3c, 0x40);
    file[0x40..0x44].copy_from_slice(b"PE\0\0");
    let coff = 0x44;
    put16(&mut file, coff, 0x8664);
    put16(&mut file, coff + 2, sections);
    put16(&mut file, coff + 16, 240);
    put16(&mut file, coff + 18, 0x2022);
    let optional = coff + 20;
    put16(&mut file, optional, 0x20b);
    file[optional as usize + 24..optional as usize + 32]
        .copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
    put32(&mut file, optional + 32, 0x1000);
    put32(&mut file, optional + 36, 0x200);
    put32(&mut file, optional + 56, size_of_image);
    put32(&mut file, optional + 60, headers);
    put32(&mut file, optional + 108, 16);
    for i in 0..n {
        let at = table + 40 * i;
        file[at as usize..at as usize + 5].copy_from_slice(b".alia");
        put32(&mut file, at + 8, raw);
        put32(&mut file, at + 12, first_rva + i * extent);
        put32(&mut file, at + 16, raw);
        put32(&mut file, at + 20, headers + i * step);
        put32(&mut file, at + 36, 0x4000_0040);
    }
    for (i, byte) in file[headers as usize..].iter_mut().enumerate() {
        *byte = (i as u8) | 0x41;
    }
    file
}

/// The `pe_image` seeds: fixtures a reader accepts, at both
/// widths, and the shapes the findings were made of at a size the loader's
/// copy governs.
pub fn seeds() -> Vec<(&'static str, Vec<u8>)> {
    use super::pe_fixture::{Fixture, Section};
    let mut data = Section::data(vec![0x11; 0x40]);
    data.virtual_size = 0x3000;
    vec![
        (
            "x64-text-rdata-data",
            Fixture::x64()
                .section(Section::text(vec![0xC3; 0x40]))
                .section(Section::rdata(vec![0x22; 0x80]))
                .section(Section::data(vec![0x33; 0x20]))
                .build(),
        ),
        (
            "x86-text",
            Fixture::x86()
                .section(Section::text(vec![0xC3; 0x10]))
                .build(),
        ),
        (
            "x64-bss-tail",
            Fixture::x64()
                .size_of_image(0x8000)
                .section(Section::text(vec![0xC3; 0x10]))
                .section(data)
                .build(),
        ),
    ]
}
