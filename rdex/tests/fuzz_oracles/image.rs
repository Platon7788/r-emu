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
//! # The bound
//!
//! [`present_pages`] is the bytes the loader copies out of the file — the
//! headers and each section's raw data, as `PeImage::load` copies them
//! (`SizeOfRawData` rounded to its sector, clipped to the section and to the
//! file) — counted in whole 4 KiB pages at the RVAs they land at. Each door
//! may hold at its peak
//!
//! > `4 × present_pages + 8 MiB`
//!
//! — the image and a second copy of it (the page read of
//! `from_mapped_memory` holds the pages it read while the loader copies them;
//! type recovery from memory holds its view beside that load), each with
//! room for growth; and a constant for everything no input can grow: the
//! header span `from_mapped_memory` keeps in one run (at most 2.6 MB, the
//! format's own limit), and the readers' fixed tables. Before task FUZZ-F1 a
//! 1.5 KB file declaring 1 GiB held 1 GiB in the first door and 3 GiB in
//! the third (`benches/image_memory.recorded`).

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

/// The bound every door is held to for `file`.
pub fn bound(file: &[u8]) -> u64 {
    4 * present_pages(file) + BASE
}

/// This thread's CPU time per byte the loader copies (in pages), and per
/// input, that [`check`] allows over all its doors together (task FUZZ-F1
/// round 1): measured in the replay's debug build over the committed seeds
/// and findings once round 1's walks followed the bytes present — at most
/// 4.1 ms an input (`guard-cf-table-in-zero-fill`, 8 KiB present), at most
/// 0.5 µs a byte — then about ten times each. Before round 1 a door read every page
/// the header declared — 1.1 s for `from_mapped_memory` and 4.5 s for type
/// recovery from memory, in a release build, over a 1.5 KB file declaring
/// 1 GiB — and its CPU followed `SizeOfImage`, which no allocation shows.
pub const WORK: super::work::Linear = super::work::Linear {
    per_unit: std::time::Duration::from_nanos(CPU_PER_BYTE_NS),
    base: std::time::Duration::from_millis(CPU_BASE_MS),
};

/// See [`WORK`].
const CPU_PER_BYTE_NS: u64 = 5_000;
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
    if !base.is_multiple_of(0x1000) {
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
    let mut doors: Vec<(&'static str, Door)> = Vec::new();
    let (strict, measured) = door(|| PeImage::load(file));
    doors.push(("PeImage::load", measured));
    let (loaded, measured) = door(|| PeImage::load_lenient(file));
    doors.push(("PeImage::load_lenient", measured));
    let mut size_of_image = 0;
    if let Ok((image, _)) = loaded {
        size_of_image = image.size_of_image();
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
    let mut over: Vec<String> = doors
        .iter()
        .filter(|(_, d)| d.usage.peak as u64 > limit)
        .map(|(name, d)| {
            format!(
                "{name}: a file of {} bytes whose loader copies {present} bytes in pages held {} bytes at its peak, above the bound of {limit} (4 per byte copied, in pages, and {BASE})",
                file.len(),
                d.usage.peak
            )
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
