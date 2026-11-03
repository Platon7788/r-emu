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
//! One, over every door, and it follows the file (task FUZZ-F1 fix round 2,
//! I3):
//!
//! > `8 × the file's length + 256 × its section count + 8 MiB`
//!
//! ([`bound`]): what the file holds, never what the loader chose to copy,
//! nor what a memory holding the loaded image holds. Fix round 1 held the
//! doors over a memory to four times the pages that memory holds, and a
//! file whose 65,535 sections all map one raw range makes those pages 768
//! MiB from 2.6 MB: `from_mapped_memory` reached 1.63 GB and type recovery
//! from memory 2.45 GB, and passed. A reader of a memory holds each distinct
//! page once, as the loader holds the file once.
//!
//! The constant covers what no input can grow: the header span
//! `from_mapped_memory` keeps in one run (at most 2.6 MB, the format's own
//! limit) and the readers' fixed tables. Before task FUZZ-F1 a 1.5 KB file
//! declaring 1 GiB held 1 GiB in the first door and 3 GiB in type recovery
//! from memory (`benches/image_memory.recorded`).
//!
//! The CPU bound, [`WORK`], is linear in each door's own input
//! ([`cpu_unit`], the controller's ruling on fix round 2): the file's
//! length for the doors over the file, and the address space the sections
//! map — capped at 1 GiB — for the doors whose input is that space (the
//! image read back out of memory, type recovery). It is not linear in the
//! file's length for those: aliasing sections make their input up to about
//! 6,400 times the file, and they read or scan all of it.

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
    /// Each door's name, its allocations and its CPU (the first run).
    pub doors: Vec<(&'static str, Door)>,
    /// Each group's CPU in the fastest of the runs [`check`] made.
    pub fastest: Vec<(CpuUnit, std::time::Duration)>,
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

/// The relocation sites the file can declare: its base relocation
/// directory's size, clipped to the file's length, over two bytes an entry
/// (task FUZZ-F1 fix round 3, IMP-1). Zero for a file whose headers do not
/// parse or that has no directory.
pub fn relocation_sites(file: &[u8]) -> u64 {
    use object::read::pe::ImageNtHeaders;
    fn typed<Nt: ImageNtHeaders>(file: &[u8]) -> Option<u64> {
        let dos = object::pe::ImageDosHeader::parse(file).ok()?;
        let mut offset = u64::from(dos.nt_headers_offset());
        let (_, directories) = Nt::parse(file, &mut offset).ok()?;
        let directory = directories.get(object::pe::IMAGE_DIRECTORY_ENTRY_BASERELOC)?;
        let size = u64::from(directory.size.get(object::LittleEndian));
        Some(size.min(file.len() as u64) / 2)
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

/// What a relocated load stores per relocation site beyond what the file
/// bound covers (task FUZZ-F1 fix round 3, IMP-1), derived from the storage
/// layout rather than fitted:
///
/// * a site is two bytes of `.reloc`, so the file bound's eight bytes per
///   byte of the file give it sixteen;
/// * the load keeps, per site, its record (`RelocationSite`, an RVA and a
///   kind: eight bytes, the answer `relocations()` gives) and, while the walk
///   runs, its decoded entry (`(u16, u16)`: four) — twelve, inside the
///   sixteen with the file's own copy of its two;
/// * and the word the site writes, a patch of twelve bytes (an RVA and the
///   eight bytes the word holds). No layout of an eight-byte word written
///   in place of eight bytes the file shares is smaller than eight; the
///   patch's RVA is its place. That word is this term.
///
/// Measured: `relocated_aliasing_image(64, 126, 512)`, 4,161,024 sites in a
/// file of 8,841,216 bytes, holds 108,991,246 bytes at the moved load's
/// peak — 26.2 a site — against a file bound of 79,134,976 and a bound with
/// this term of 129,067,264. Only the moved load is charged it; the constant
/// and the factor per byte of the file are not raised.
pub const BYTES_PER_RELOCATION_SITE: u64 = 12;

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

/// The section headers the file holds: `NumberOfSections`, but no more than
/// the whole 40-byte headers that fit between the end of the optional header
/// and the end of the file (task ORACLE-CPU review: a count the header
/// declares and the file does not hold buys no CPU). 0 without a COFF header.
pub fn table_sections(file: &[u8]) -> u64 {
    let Some(at) = file
        .get(0x3c..0x40)
        .map(|b| u32::from_le_bytes(b.try_into().expect("four bytes")) as u64)
    else {
        return 0;
    };
    let Some(optional) = file
        .get(at as usize + 20..at as usize + 22)
        .map(|b| u64::from(u16::from_le_bytes([b[0], b[1]])))
    else {
        return 0;
    };
    let table = at + 24 + optional;
    let held = (file.len() as u64).saturating_sub(table) / 40;
    section_count(file).min(held)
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

/// What a door's CPU is charged by: its own input (the controller's ruling on
/// fix round 2, I3), and the group its CPU is summed and held in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpuUnit {
    /// Per byte of the file.
    File,
    /// The page reads: per byte of the file and per mapped unit
    /// ([`mapped_units`]) at [`NS_PER_PAGE_UNIT`].
    Pages,
    /// The type-recovery scans: per byte of the file and per mapped unit at
    /// [`NS_PER_SCAN_UNIT`].
    Scan,
}

/// The groups, in the order [`check`] holds and reports them.
pub const CPU_UNITS: [CpuUnit; 3] = [CpuUnit::File, CpuUnit::Pages, CpuUnit::Scan];

/// The most mapped address space a door is charged for: 1 GiB, the most an
/// image may declare (`MAX_IMAGE_SIZE`). Past it the cancel guarantee is
/// what bounds a door (task R8).
pub const MAPPED_CAP: u64 = 1 << 30;

/// What a door over the mapped address space is charged per section, in
/// bytes of it: a page. Such a door visits every section, and a section
/// costs it about a page's worth even when it maps a few bytes (task
/// ORACLE-CPU, measured on 65,535 sections of a few bytes each, 2.6 MB
/// present: 4.4 µs a section for the page reads and 129 µs for the three
/// scans, in the default build). Charged per byte present alone, that
/// input cost the scans 3.2 µs a byte (8.46 s over 2,625,536 bytes), some
/// twenty-five times what a byte of the 65,535 aliasing sections costs them
/// (122 ns: 98.9 s over 807,919,616).
pub const BYTES_PER_SECTION: u64 = 4096;

/// A door over the mapped address space's input: the bytes the sections map
/// as the loader copies them ([`present_pages`]) and [`BYTES_PER_SECTION`]
/// per section header the file holds ([`table_sections`]), at most
/// [`MAPPED_CAP`].
pub fn mapped_units(present: u64, sections: u64) -> u64 {
    present
        .saturating_add(sections.saturating_mul(BYTES_PER_SECTION))
        .min(MAPPED_CAP)
}

/// The CPU the page reads (`PeImage::from_mapped_memory`, over the image and
/// over its dump) may spend per mapped unit, beyond [`WORK`] per byte of
/// the file: ten times the most measured (task ORACLE-CPU). Measured
/// 2026-11-03 by `measure_the_image_doors` (`fuzz_regressions.rs`, by hand),
/// the replay's debug build, the fastest of three runs, on the work clock
/// (`work::timed`), in the default and the one-thread build: over every
/// input of at least 1 MiB of units the most was 1.76 ns a unit (dbghelp,
/// one-thread build); 65,535 aliasing sections 0.62 ns; 65,535 sections
/// of a few bytes 1.07 ns. Ten times the most is 18 ns.
///
/// Before task ORACLE-CPU these doors and the scans were one group at 50 ns
/// a mapped byte, ten times what the calling thread's clock measured
/// (FUZZ-F1 fix round 3, IMP-4a: 4.95 ns a byte before its page reader).
/// That clock missed the scans' work on rayon's workers, which the work
/// clock reads: about 110 ns a byte. Held in one group under the scans'
/// limit, the page reads of the 65,535 aliasing sections (0.68 s) could
/// grow over two thousand times unseen (that input's scan limit is 1,772
/// s). An injected O(pages × runs) walk in the page reader (a sum over
/// every run at each run it records) took the 65,535-section input to
/// 117.5 s on the old clock in the fastest of three runs: red against
/// round 3's 44.9 s, and green against round 2's 1,373 s. The same walk
/// at the top of `PageReader::run` (every run recorded, extended or new)
/// took this group to 28.46 s on the work clock: red against its 23.86 s
/// (task ORACLE-CPU, default build, the fastest of three runs).
pub const NS_PER_PAGE_UNIT: u64 = 18;

/// The CPU the type-recovery scans (`rtti::recover_types`, and
/// `rtti::recover_types_from_memory` over the image and its dump) may spend:
/// [`SCAN_BASE`], [`NS_PER_SCAN_FILE_BYTE`] per byte of the file and
/// [`NS_PER_SCAN_UNIT`] per mapped unit, each ten times the most measured
/// where its term is the one that grows (task ORACLE-CPU, the review's I2).
/// Measured 2026-11-03 as [`NS_PER_PAGE_UNIT`] was, both builds:
///
/// * **Per mapped unit**, over the inputs of at least 16 MiB of units: at
///   most 163.0 ns (`sections-overlap-raw-ranges`, default build); 65,535
///   aliasing sections 92 ns, 4,000 sections over one page repeated 109 ns,
///   65,535 sections of a few bytes 31 ns (default build; the one-thread
///   build up to 30 % less, rayon's overhead with six workers being the
///   difference). Ten times the most is 1,630 ns.
/// * **Per byte of the file**, over the files of at least 1 MiB whose units
///   are at most twice the file: at most 408.6 ns (dbghelp, default build),
///   real images' RTTI being denser than the synthetic inputs'. Ten times
///   that is 4,090 ns. A real image's units are about its file, so it is
///   charged by both terms; an aliasing input by the second almost alone.
/// * **The base**: the most an input below those sizes cost the scans was
///   15.7 ms (`x64-text-rdata-data`, a 2.5 KB seed); ten times that is
///   160 ms.
///
/// The headroom this leaves differs by class, and is the price of one limit
/// for all of them: on the fastest run of the default build the 65,535
/// aliasing sections have 18 times their cost, the one-page-repeated
/// input 15 times, the System32 DLLs 14 to 22 times, the 65,535 sections of
/// a few bytes 54 times. A scan regression smaller than that on one class
/// is not seen here; a growth with the input's square is. The figures were
/// taken with six rayon workers (`RAYON_NUM_THREADS=6`, the shared host's
/// rule); the gate runs rayon's default, a worker per logical CPU, and the
/// work clock charges the pool's overhead too: 30 % from one thread to six
/// on the aliasing inputs, so on sixteen, by that slope, their headroom
/// would be about twelve times (an estimate, not a measurement).
///
/// The scans run over rayon under `parallel`; until task ORACLE-CPU the
/// calling thread's clock saw almost none of their work, and they were
/// held, with the page reads, to 50 ns a mapped byte: in the one-thread
/// build, where the calling thread does all of it, three inputs went red.
pub const NS_PER_SCAN_UNIT: u64 = 1_630;

/// See [`NS_PER_SCAN_UNIT`].
pub const NS_PER_SCAN_FILE_BYTE: u64 = 4_090;

/// See [`NS_PER_SCAN_UNIT`].
pub const SCAN_BASE: std::time::Duration = std::time::Duration::from_millis(160);

/// The unit each door's CPU is charged in, with the reason. Memory is held
/// to the file for every door ([`bound`]); CPU is not, for the doors whose
/// input is the mapped address space: sections that map one raw range of
/// the file make it up to about 6,400 times the file, and those doors read
/// or scan every byte of it.
pub fn cpu_unit(door: &str) -> CpuUnit {
    match door {
        // Reads every page the memory holds, to learn what it holds: its
        // input is the mapped address space, which is a dump's memory.
        "PeImage::from_mapped_memory" | "PeImage::from_mapped_memory (dump)" => CpuUnit::Pages,
        // The same page reads, and then scans every scanned section.
        "rtti::recover_types_from_memory" | "rtti::recover_types_from_memory (dump)" => {
            CpuUnit::Scan
        }
        // Scans every scanned section at its own RVA: a vtable's meaning
        // depends on its address, so an aliased section is another scan.
        "rtti::recover_types" => CpuUnit::Scan,
        // The loads, the relocation walk and the chunk walk follow the file:
        // what they copy, walk or hand out is the file's bytes, shared.
        _ => CpuUnit::File,
    }
}

/// What one group of doors may spend: [`WORK`] per byte of the file; for
/// the page reads [`NS_PER_PAGE_UNIT`] per mapped unit ([`mapped_units`])
/// beside it; for the scans their own terms ([`NS_PER_SCAN_UNIT`]).
pub fn cpu_limit(unit: CpuUnit, file: &[u8], present: u64) -> std::time::Duration {
    use std::time::Duration;
    let len = file.len() as u64;
    let units = mapped_units(present, table_sections(file));
    match unit {
        CpuUnit::File => WORK.at(len),
        CpuUnit::Pages => {
            WORK.at(len) + Duration::from_nanos(units.saturating_mul(NS_PER_PAGE_UNIT))
        }
        CpuUnit::Scan => {
            SCAN_BASE
                + Duration::from_nanos(len.saturating_mul(NS_PER_SCAN_FILE_BYTE))
                + Duration::from_nanos(units.saturating_mul(NS_PER_SCAN_UNIT))
        }
    }
}

/// A group's CPU in one run of the doors.
fn group_cpu(doors: &[(&'static str, Door)], unit: CpuUnit) -> std::time::Duration {
    doors
        .iter()
        .filter(|(name, _)| cpu_unit(name) == unit)
        .map(|(_, d)| d.cpu)
        .sum()
}

/// A group's name in a report.
fn unit_name(unit: CpuUnit) -> &'static str {
    match unit {
        CpuUnit::File => "file",
        CpuUnit::Pages => "pages",
        CpuUnit::Scan => "scan",
    }
}

/// Each group's CPU (the fastest run [`check`] held) against its limit, for
/// a report: `file 12ms of 336ms, pages 18ms of 900ms, scan 1.2s of 9.1s`.
pub fn cpu_margins(file: &[u8], checked: &Checked) -> String {
    CPU_UNITS
        .into_iter()
        .map(|unit| {
            let cpu = checked
                .fastest
                .iter()
                .find(|(u, _)| *u == unit)
                .map_or_else(|| group_cpu(&checked.doors, unit), |(_, cpu)| *cpu);
            format!(
                "{} {cpu:.1?} of {:.1?}",
                unit_name(unit),
                cpu_limit(unit, file, checked.present_pages)
            )
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// The most a dump built for the dump doors may hold: 64 MiB. A dump of an
/// image whose sections alias one raw range would be the whole aliased
/// extent, which is the test's allocation and not the reader's.
const MAX_DUMP: u64 = 64 << 20;

/// The work's CPU time per unit of a door's input ([`cpu_unit`]: a byte of
/// the file, or of the address space the sections map), and per input,
/// that [`check`] allows each of the two groups of doors together.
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
/// * **Re-measured on the work clock** (task ORACLE-CPU, 2026-11-03,
///   `measure_the_image_doors`, both builds): the doors over the file cost
///   at most 154.5 ns a byte of a file of at least 1 MiB (65,535 aliasing
///   sections); ten times that is within 1.7 µs, which stands. The doors
///   over the mapped space have their own slopes ([`NS_PER_PAGE_UNIT`],
///   [`NS_PER_SCAN_UNIT`]) beside this one.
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

/// What one door did: its allocations and the work's CPU for it.
#[derive(Debug, Clone, Copy)]
pub struct Door {
    pub usage: Usage,
    pub cpu: std::time::Duration,
}

/// `f` measured: its answer, its allocations, the work's CPU.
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
pub fn dump_of(image: &PeImage) -> Option<OwnedMemory> {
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
/// memory, all of them together to [`WORK`] in the work's CPU. A panic
/// in a reader is the caller's to catch (the replay catches it; libFuzzer
/// names it).
pub fn check(file: &[u8]) -> Result<Checked, String> {
    super::alloc::assert_installed("pe_image");
    let present = present_pages(file);
    let limit = bound(file);
    let (doors, size_of_image) = run_doors(file);
    // Every door is measured and every excess named, not only the first.
    // The moved load also stores a word per relocation site
    // ([`BYTES_PER_RELOCATION_SITE`]).
    let sections = section_count(file);
    let sites = relocation_sites(file);
    let mut over: Vec<String> = doors
        .iter()
        .filter_map(|(name, d)| {
            let (limit, rule) = if *name == "PeImage::load_at (moved)" {
                (
                    limit + BYTES_PER_RELOCATION_SITE * sites,
                    "8 per byte of the file, 256 per section, 12 per relocation site, and 8 MiB",
                )
            } else {
                (limit, "8 per byte of the file, 256 per section, and 8 MiB")
            };
            (d.usage.peak as u64 > limit).then(|| {
                format!(
                    "{name}: a file of {} bytes, {sections} sections and {sites} relocation sites held {} bytes at its peak, above the bound of {limit} ({rule})",
                    file.len(),
                    d.usage.peak
                )
            })
        })
        .collect();
    // CPU, per door's own input (the controller's rulings on fix rounds 2
    // and 3): a door over the file per byte of the file; a door over the
    // mapped address space per byte of the file and per mapped unit, the
    // page reads and the scans each at their own slope (task ORACLE-CPU;
    // see `cpu_unit`, `cpu_limit`). Held on the fastest of up to three
    // runs, as the slopes were calibrated: a group over its limit runs the
    // doors again.
    let mut fastest = Vec::new();
    for unit in CPU_UNITS {
        let allowed = cpu_limit(unit, file, present);
        let mut best = group_cpu(&doors, unit);
        let mut best_doors = doors.clone();
        let mut runs = 1;
        while best > allowed && runs < 3 {
            let (again, _) = run_doors(file);
            let cpu = group_cpu(&again, unit);
            if cpu < best {
                best = cpu;
                best_doors = again;
            }
            runs += 1;
        }
        fastest.push((unit, best));
        if best > allowed {
            let slowest = best_doors
                .iter()
                .filter(|(name, _)| cpu_unit(name) == unit)
                .max_by_key(|(_, d)| d.cpu)
                .map(|(name, d)| format!(" (the slowest door: {name}, {:?})", d.cpu))
                .unwrap_or_default();
            let units = mapped_units(present, table_sections(file));
            let what = match unit {
                CpuUnit::File => "the doors over the file".to_string(),
                CpuUnit::Pages => format!(
                    "the page reads over the mapped address space ({units} units: {present} bytes present and {BYTES_PER_SECTION} per section header held, at most 1 GiB, at {NS_PER_PAGE_UNIT} ns each, and the file's {} bytes at {:?} each)",
                    file.len(),
                    WORK.per_unit
                ),
                CpuUnit::Scan => format!(
                    "the type-recovery scans ({units} mapped units at {NS_PER_SCAN_UNIT} ns each, the file's {} bytes at {NS_PER_SCAN_FILE_BYTE} ns each, and {SCAN_BASE:?})",
                    file.len()
                ),
            };
            over.push(format!(
                "pe_image: {what} took {best:?} of the work's CPU in the fastest of {runs} run(s), above their limit of {allowed:?}: work that grows faster than the input, which no allocation shows{slowest}"
            ));
        }
    }
    if over.is_empty() {
        Ok(Checked {
            present_pages: present,
            size_of_image,
            doors,
            fastest,
        })
    } else {
        Err(over.join("; "))
    }
}

/// Every door over `file`, once, each measured; and `SizeOfImage` as the
/// lenient load mapped it (0 when it refused).
pub fn run_doors(file: &[u8]) -> (Vec<(&'static str, Door)>, u64) {
    let mut doors: Vec<(&'static str, Door)> = Vec::new();
    let (strict, measured) = door(|| PeImage::load(file));
    doors.push(("PeImage::load", measured));
    let (loaded, measured) = door(|| PeImage::load_lenient(file));
    doors.push(("PeImage::load_lenient", measured));
    let mut size_of_image = 0;
    if let Ok((image, _)) = loaded {
        size_of_image = image.size_of_image();
        // The image's bytes walked through the read API, as a scanner walks
        // them (fix round 2, I2): one chunk after another, to its end.
        let (walked, measured) = door(|| {
            use rdex::byte_source::ByteSource as _;
            image
                .chunks(0, image.size_of_image())
                .map(|chunk| chunk.len())
                .sum::<u64>()
        });
        assert_eq!(walked, image.size_of_image(), "the chunks cover the image");
        doors.push(("ByteSource::chunks", measured));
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
    (doors, size_of_image)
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
        *byte = fill(i);
    }
    file
}

/// The blob's byte at `i`: never zero, and repeating nowhere a page could
/// see (task FUZZ-F1 fix round 3: `(i as u8) | 0x41` repeated every 256
/// bytes, so every page of the blob was the same page and `sections-overlap`
/// was sections over one page).
pub fn fill(i: usize) -> u8 {
    let mut x = (i as u64) ^ 0x9e37_79b9_7f4a_7c15;
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    ((x ^ (x >> 31)) as u8) | 1
}

/// [`aliasing_image`] whose blob is one page repeated (fix round 3, IMP-2):
/// every page of every section holds the same bytes, so a reader that keeps
/// one run per page it recognises keeps one per mapped page.
pub fn aliasing_image_of_one_page(sections: u16, raw: u32) -> Vec<u8> {
    let mut file = aliasing_image(sections, raw, 0);
    let blob = file.len() - raw as usize;
    for (i, byte) in file[blob..].iter_mut().enumerate() {
        *byte = fill(i % 4096);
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

/// A PE32+ whose `sections` sections all map one blob of `pages` pages, and
/// whose `.reloc` gives every page of every section `per_page` `DIR64`
/// entries, spread evenly over the page (task FUZZ-F1 fix round 2, C1): one
/// relocation site per stretch of address space the aliasing multiplies,
/// each written when the image is moved, none touching the next. The
/// review's input is `relocated_aliasing_image(16, 126, 256)`: 516,096
/// sites, one every 16 bytes.
pub fn relocated_aliasing_image(sections: u16, pages: u32, per_page: u32) -> Vec<u8> {
    assert!(
        per_page > 0 && per_page <= 512 && (4096 / per_page).is_multiple_of(8),
        "a page holds at most 512 words, evenly spread"
    );
    let stride = 4096 / per_page;
    let n = u32::from(sections) + 1;
    let table = 0x40 + 4 + 20 + 240;
    let headers = (table + 40 * n).next_multiple_of(0x200);
    let extent = pages * 0x1000;
    let blob = extent;
    let first_rva = headers.next_multiple_of(0x1000);
    let reloc_rva = first_rva + u32::from(sections) * extent;
    let mut reloc = Vec::new();
    for s in 0..u32::from(sections) {
        for p in 0..pages {
            reloc.extend_from_slice(&(first_rva + s * extent + p * 0x1000).to_le_bytes());
            reloc.extend_from_slice(&(8 + 2 * per_page).to_le_bytes());
            for w in 0..per_page {
                reloc.extend_from_slice(&((10u16 << 12) | (w * stride) as u16).to_le_bytes());
            }
        }
    }
    let reloc_raw = (reloc.len() as u32).next_multiple_of(0x200);
    let reloc_extent = reloc_raw.next_multiple_of(0x1000);
    let size_of_image = reloc_rva + reloc_extent;
    let mut file = vec![0u8; (headers + blob + reloc_raw) as usize];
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
    put16(&mut file, coff + 2, n as u16);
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
    put16(&mut file, optional + 70, 0x0040);
    put32(&mut file, optional + 108, 16);
    // IMAGE_DIRECTORY_ENTRY_BASERELOC.
    put32(&mut file, optional + 112 + 5 * 8, reloc_rva);
    put32(&mut file, optional + 112 + 5 * 8 + 4, reloc.len() as u32);
    for i in 0..u32::from(sections) {
        let at = table + 40 * i;
        file[at as usize..at as usize + 5].copy_from_slice(b".alia");
        put32(&mut file, at + 8, extent);
        put32(&mut file, at + 12, first_rva + i * extent);
        put32(&mut file, at + 16, blob);
        put32(&mut file, at + 20, headers);
        put32(&mut file, at + 36, 0x4000_0040);
    }
    let at = table + 40 * u32::from(sections);
    file[at as usize..at as usize + 6].copy_from_slice(b".reloc");
    put32(&mut file, at + 8, reloc.len() as u32);
    put32(&mut file, at + 12, reloc_rva);
    put32(&mut file, at + 16, reloc_raw);
    put32(&mut file, at + 20, headers + blob);
    put32(&mut file, at + 36, 0x4200_0040);
    for (i, byte) in file[headers as usize..(headers + blob) as usize]
        .iter_mut()
        .enumerate()
    {
        *byte = (i as u8) | 0x41;
    }
    let start = (headers + blob) as usize;
    file[start..start + reloc.len()].copy_from_slice(&reloc);
    file
}

/// A PE32+ of `sections` sections, each a page at its own RVA declaring
/// 0x200 bytes of raw data at the file's end — a file that stops at its
/// headers (task FUZZ-F1 fix round 2, I2): loaded leniently, every section
/// is a truncated tail, and a reader that looks every tail up in turn
/// costs `sections²`.
pub fn truncated_sections_image(sections: u16) -> Vec<u8> {
    let n = u32::from(sections);
    let table = 0x40 + 4 + 20 + 240;
    let headers = (table + 40 * n).next_multiple_of(0x200);
    let first_rva = headers.next_multiple_of(0x1000);
    let size_of_image = first_rva + n * 0x1000;
    let mut file = vec![0u8; headers as usize];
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
        file[at as usize..at as usize + 5].copy_from_slice(b".trun");
        put32(&mut file, at + 8, 0x1000);
        put32(&mut file, at + 12, first_rva + i * 0x1000);
        put32(&mut file, at + 16, 0x200);
        put32(&mut file, at + 20, headers);
        put32(&mut file, at + 36, 0x4000_0040);
    }
    file
}
