//! What [`rdex::PeImage`] does to a PE file, checked against images built
//! field by field so that exactly one thing can be moved at a time.
//!
//! # Why a builder and not a checked-in fixture
//!
//! Every refusal this loader owes a caller is a refusal about a *malformed*
//! image, and malformed images are not lying around. The builder below writes a
//! well-formed PE32+ (and PE32) by construction and exposes each field a test
//! wants to corrupt: a section that overlaps its neighbour, a relocation type
//! nothing may apply, a `SizeOfHeaders` past the end of the file. A checked-in
//! binary could carry only one of those.
//!
//! # The check that needs no oracle
//!
//! [`loading_at_a_second_base_moves_every_relocated_site_and_nothing_else`] is
//! the one this component most needs, and it costs nothing to run: load the
//! same file at two bases, then walk the **byte difference** between the two
//! images. Every differing byte has to fall inside a recorded relocation site,
//! and every site's value has to have moved by exactly the delta. A relocation
//! that was skipped shows up as a site that did not move; a relocation applied
//! to the wrong address shows up as a differing byte no site covers. Starting
//! from the diff rather than from the site list is what makes it a check rather
//! than a restatement of the implementation.
//!
//! The Windows-only half — the same comparison against real system DLLs, and
//! against the OS loader's own mapping of one — lives in
//! `pe_image_host_oracle.rs`, where a skip is countable and
//! `RDEX_REQUIRE_PE_LOAD_ORACLE=1` turns it into a failure.

mod host_files;
mod pe_fixture;

use pe_fixture::{Fixture, Section};
use rdex::PeImage;
use rdex::pe_image::{MACHINE_AMD64, MACHINE_I386, RelocationKind};
use remu64::Permission;
use remu64::memory::{MemoryTrait as _, OwnedMemory};

// ---------------------------------------------------------------------------
// The builder
// ---------------------------------------------------------------------------

/// Section alignment every image below uses: remu64's page size, which is the
/// smallest this loader accepts.
const SECTION_ALIGNMENT: u32 = 0x1000;
/// File alignment, as MSVC emits it.
const FILE_ALIGNMENT: u32 = 0x200;
/// Where the headers stop and the first section's raw data may start.
const SIZE_OF_HEADERS: u32 = 0x400;

const IMAGE_SCN_CNT_CODE: u32 = 0x0000_0020;
const IMAGE_SCN_CNT_INITIALIZED_DATA: u32 = 0x0000_0040;
const IMAGE_SCN_CNT_UNINITIALIZED_DATA: u32 = 0x0000_0080;
const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

const IMAGE_FILE_RELOCS_STRIPPED: u16 = 0x0001;

const IMAGE_REL_BASED_ABSOLUTE: u16 = 0;
const IMAGE_REL_BASED_HIGH: u16 = 1;
const IMAGE_REL_BASED_HIGHLOW: u16 = 3;
const IMAGE_REL_BASED_HIGHADJ: u16 = 4;
const IMAGE_REL_BASED_DIR64: u16 = 10;

const DIRECTORY_BASERELOC: usize = 5;
const DIRECTORY_COM_DESCRIPTOR: usize = 14;

/// A section the builder will lay out.
struct SectionSpec {
    name: &'static str,
    /// `VirtualSize`. Zero means "as big as the raw data", which some linkers
    /// still emit.
    virtual_size: u32,
    characteristics: u32,
    /// Raw bytes. `SizeOfRawData` is this rounded up to [`FILE_ALIGNMENT`]
    /// unless [`raw_size_override`](Self::raw_size_override) says otherwise.
    data: Vec<u8>,
    raw_size_override: Option<u32>,
    /// Force the section's RVA instead of packing it after the previous one.
    rva_override: Option<u32>,
}

impl SectionSpec {
    fn new(name: &'static str, characteristics: u32, data: Vec<u8>) -> Self {
        SectionSpec {
            name,
            virtual_size: data.len() as u32,
            characteristics,
            data,
            raw_size_override: None,
            rva_override: None,
        }
    }
}

/// A PE32+ (or PE32) image assembled field by field.
struct PeBuilder {
    machine: u16,
    magic: u16,
    image_base: u64,
    entry_point: u32,
    section_alignment: u32,
    size_of_headers: u32,
    size_of_image_override: Option<u32>,
    file_characteristics: u16,
    number_of_rva_and_sizes: u32,
    /// Data directories the caller sets by hand, `(index, rva, size)`. The
    /// relocation directory is filled in automatically when a `.reloc` section
    /// is generated.
    directories: Vec<(usize, u32, u32)>,
    sections: Vec<SectionSpec>,
    /// Truncate the finished file to this many bytes.
    truncate_to: Option<usize>,
}

impl PeBuilder {
    fn x64() -> Self {
        PeBuilder {
            machine: MACHINE_AMD64,
            magic: 0x20b,
            image_base: 0x1_4000_0000,
            entry_point: 0,
            section_alignment: SECTION_ALIGNMENT,
            size_of_headers: SIZE_OF_HEADERS,
            size_of_image_override: None,
            file_characteristics: 0,
            number_of_rva_and_sizes: 16,
            directories: Vec::new(),
            sections: Vec::new(),
            truncate_to: None,
        }
    }

    fn x86() -> Self {
        PeBuilder {
            machine: MACHINE_I386,
            magic: 0x10b,
            image_base: 0x1000_0000,
            ..PeBuilder::x64()
        }
    }

    fn section(mut self, spec: SectionSpec) -> Self {
        self.sections.push(spec);
        self
    }

    /// Append a `.reloc` section holding one block for `page_rva` with
    /// `entries` as raw `(type, offset)` pairs, and point data directory 5 at
    /// it.
    ///
    /// The entries are written exactly as given, padding included, so a test
    /// can put a type in there that no loader may apply.
    fn reloc_block(mut self, page_rva: u32, entries: &[(u16, u16)]) -> Self {
        let mut block = Vec::new();
        let size_of_block = 8 + 2 * entries.len() as u32;
        block.extend_from_slice(&page_rva.to_le_bytes());
        block.extend_from_slice(&size_of_block.to_le_bytes());
        for (typ, offset) in entries {
            block.extend_from_slice(&((typ << 12) | (offset & 0xfff)).to_le_bytes());
        }
        let size = block.len() as u32;
        self.sections.push(SectionSpec::new(
            ".reloc",
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            block,
        ));
        // The RVA is filled in by `build`, which is the only place that knows
        // where the section landed; the marker is the index.
        self.directories.push((DIRECTORY_BASERELOC, u32::MAX, size));
        self
    }

    fn build(&self) -> Vec<u8> {
        let dos_size = 0x40usize;
        let pe_offset = dos_size;
        let coff = pe_offset + 4;
        let optional = coff + 20;
        let optional_size = if self.magic == 0x20b {
            112 + 8 * self.number_of_rva_and_sizes as usize
        } else {
            96 + 8 * self.number_of_rva_and_sizes as usize
        };
        let section_table = optional + optional_size;
        assert!(
            section_table + self.sections.len() * 40 <= self.size_of_headers as usize,
            "the builder's headers do not fit in SizeOfHeaders"
        );

        // Lay the sections out: packed at SectionAlignment in memory, at
        // FileAlignment on disk, unless a test overrode either.
        let mut rva = self
            .size_of_headers
            .next_multiple_of(self.section_alignment);
        let mut raw_ptr = self.size_of_headers;
        let mut placed = Vec::new();
        let mut highest = rva;
        for spec in &self.sections {
            let virtual_size = if spec.virtual_size == 0 {
                spec.data.len() as u32
            } else {
                spec.virtual_size
            };
            let raw_size = spec
                .raw_size_override
                .unwrap_or_else(|| (spec.data.len() as u32).next_multiple_of(FILE_ALIGNMENT));
            let at = spec.rva_override.unwrap_or(rva);
            placed.push((at, virtual_size, raw_size, raw_ptr));
            rva = (at + virtual_size.max(1)).next_multiple_of(self.section_alignment);
            highest = highest.max(rva);
            raw_ptr += (spec.data.len() as u32).next_multiple_of(FILE_ALIGNMENT);
        }
        // `SizeOfImage` covers the highest section end, not the last one laid
        // out: a test that overrides an RVA can put a section behind another.
        let size_of_image = self.size_of_image_override.unwrap_or(highest);

        let mut file = vec![0u8; raw_ptr as usize];
        file[0] = b'M';
        file[1] = b'Z';
        write32(&mut file, 0x3c, pe_offset as u32);
        file[pe_offset..pe_offset + 4].copy_from_slice(b"PE\0\0");

        write16(&mut file, coff, self.machine);
        write16(&mut file, coff + 2, self.sections.len() as u16);
        write16(&mut file, coff + 16, optional_size as u16);
        write16(&mut file, coff + 18, self.file_characteristics);

        write16(&mut file, optional, self.magic);
        write32(&mut file, optional + 16, self.entry_point);
        let directory_offset = if self.magic == 0x20b {
            write64(&mut file, optional + 24, self.image_base);
            optional + 112
        } else {
            write32(&mut file, optional + 28, self.image_base as u32);
            optional + 96
        };
        write32(&mut file, optional + 32, self.section_alignment);
        write32(&mut file, optional + 36, FILE_ALIGNMENT);
        write32(&mut file, optional + 56, size_of_image);
        write32(&mut file, optional + 60, self.size_of_headers);
        write32(
            &mut file,
            directory_offset - 4,
            self.number_of_rva_and_sizes,
        );

        for (index, spec) in self.sections.iter().enumerate() {
            let (at, virtual_size, raw_size, raw) = placed[index];
            let header = section_table + index * 40;
            let name = spec.name.as_bytes();
            file[header..header + name.len()].copy_from_slice(name);
            write32(&mut file, header + 8, spec.virtual_size.max(virtual_size));
            write32(&mut file, header + 12, at);
            write32(&mut file, header + 16, raw_size);
            write32(&mut file, header + 20, raw);
            write32(&mut file, header + 36, spec.characteristics);
            file[raw as usize..raw as usize + spec.data.len()].copy_from_slice(&spec.data);
        }

        for &(index, dir_rva, dir_size) in &self.directories {
            let entry = directory_offset + index * 8;
            let dir_rva = if dir_rva == u32::MAX {
                // The `.reloc` section is the last one the builder appended.
                placed
                    .iter()
                    .zip(&self.sections)
                    .find(|(_, spec)| spec.name == ".reloc")
                    .map(|(placed, _)| placed.0)
                    .expect("a relocation directory needs a .reloc section")
            } else {
                dir_rva
            };
            write32(&mut file, entry, dir_rva);
            write32(&mut file, entry + 4, dir_size);
        }

        if let Some(length) = self.truncate_to {
            file.truncate(length);
        }
        file
    }
}

fn write16(buffer: &mut [u8], at: usize, value: u16) {
    buffer[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn write32(buffer: &mut [u8], at: usize, value: u32) {
    buffer[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn write64(buffer: &mut [u8], at: usize, value: u64) {
    buffer[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

/// A `.text` section with `size` bytes of `0x90`.
fn text(size: usize) -> SectionSpec {
    SectionSpec::new(
        ".text",
        IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
        vec![0x90; size],
    )
}

/// The ordinary three-section x64 image, with two `DIR64` relocations in
/// `.text` and one non-padding `ABSOLUTE`.
fn relocatable_image() -> Vec<u8> {
    let mut code = vec![0x90u8; 0x100];
    code[0x10..0x18].copy_from_slice(&0x1_4000_1234u64.to_le_bytes());
    code[0x20..0x28].copy_from_slice(&0x1_4000_5678u64.to_le_bytes());
    PeBuilder::x64()
        .section(SectionSpec::new(
            ".text",
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
            code,
        ))
        .section(SectionSpec::new(
            ".data",
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            vec![0x11; 0x20],
        ))
        .reloc_block(
            0x1000,
            &[
                (IMAGE_REL_BASED_DIR64, 0x10),
                (IMAGE_REL_BASED_DIR64, 0x20),
                // A *non-padding* ABSOLUTE: type 0 with a non-zero offset. The
                // all-zero padding entry below it is dropped before this
                // loader ever sees it, so without this one nothing would prove
                // ABSOLUTE is recognised rather than merely unreachable.
                (IMAGE_REL_BASED_ABSOLUTE, 0x30),
                (IMAGE_REL_BASED_ABSOLUTE, 0),
            ],
        )
        .build()
}

/// `IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE`.
const DYNAMIC_BASE: u16 = 0x40;

/// `file` with `OptionalHeader.DllCharacteristics` set to `flags` (at
/// optional-header offset 70 in both PE32 and PE32+).
fn with_dll_characteristics(mut file: Vec<u8>, flags: u16) -> Vec<u8> {
    let e_lfanew = u32::from_le_bytes(file[0x3c..0x40].try_into().unwrap()) as usize;
    let at = e_lfanew + 24 + 70;
    file[at..at + 2].copy_from_slice(&flags.to_le_bytes());
    file
}

// ---------------------------------------------------------------------------
// 5.2 — parsing and section mapping
// ---------------------------------------------------------------------------

#[test]
fn a_well_formed_image_maps_its_sections_at_their_rvas() {
    let file = relocatable_image();
    let image = PeImage::load(&file).expect("this image is well formed");

    assert_eq!(image.base(), 0x1_4000_0000);
    assert_eq!(image.preferred_base(), 0x1_4000_0000);
    assert!(image.is_64_bit());
    assert_eq!(image.machine(), MACHINE_AMD64);

    let text = &image.sections()[0];
    assert_eq!(text.name, ".text");
    assert_eq!(text.rva, 0x1000);
    assert_eq!(
        &image.image().get(0x1000..0x1004).unwrap()[..],
        &[0x90, 0x90, 0x90, 0x90],
        "the .text raw data must be at its RVA, not at its file offset"
    );

    let data = &image.sections()[1];
    assert_eq!(data.name, ".data");
    assert_eq!(
        &image
            .image()
            .get(data.rva as usize..data.rva as usize + 4)
            .unwrap()[..],
        &[0x11; 4],
        ".data must be at its own RVA and hold its own bytes"
    );

    // The headers are part of the image: `pe_symbolizer` reads the export
    // directory back out of guest memory, and a `GetModuleHandle` result is
    // expected to point at an `MZ`.
    assert_eq!(&image.image().get(0..2).unwrap()[..], b"MZ");
}

#[test]
fn a_bss_section_is_zero_filled_past_its_raw_data() {
    let mut bss = SectionSpec::new(
        ".bss",
        IMAGE_SCN_CNT_UNINITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        vec![0xAA; 0x40],
    );
    bss.virtual_size = 0x3000;
    let file = PeBuilder::x64().section(text(0x100)).section(bss).build();
    let image = PeImage::load(&file).expect("this image is well formed");

    let section = image
        .sections()
        .iter()
        .find(|section| section.name == ".bss")
        .expect("the .bss section is in the table");
    assert_eq!(section.virtual_size, 0x3000);
    let at = section.rva as usize;
    assert_eq!(
        &image.image().get(at..at + 0x40).unwrap()[..],
        &[0xAA; 0x40],
        "the initialised part of .bss is what the file holds"
    );
    assert!(
        image.image().get(at + 0x40..at + 0x3000).unwrap()[..]
            .iter()
            .all(|&byte| byte == 0),
        "everything from SizeOfRawData to VirtualSize must be zero — this is the .bss fill, and \
         guest code that reads an uninitialised global before writing it reads whatever is here"
    );
}

/// `SizeOfRawData` routinely exceeds `VirtualSize` by a few hundred bytes
/// because it is rounded to `FileAlignment`. A *hostile* one can exceed it by
/// megabytes, and a loader that copied it wholesale would overwrite whatever
/// section comes next.
#[test]
fn raw_data_larger_than_the_section_owns_is_clipped_rather_than_spilling() {
    // 0x2000 bytes on disk, 0x100 of address space: the section really holds
    // the raw data it claims, so nothing here is a truncation — the only
    // question is how much of it the loader copies.
    let mut overlong = SectionSpec::new(
        ".text",
        IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
        vec![0xCC; 0x2000],
    );
    overlong.virtual_size = 0x100;
    overlong.raw_size_override = Some(0x2000);
    // `.data` is pushed well clear, so the address space between the two is
    // claimed by no section at all. **That gap is what makes this test work:**
    // sections are copied in table order, so a spill onto the *next* section
    // would be overwritten by that section's own copy and leave no trace. A
    // gap is written by nobody and must stay zero.
    let mut data = SectionSpec::new(
        ".data",
        IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        vec![0x11; 0x20],
    );
    data.rva_override = Some(0x4000);
    let file = PeBuilder::x64().section(overlong).section(data).build();

    let image = PeImage::load(&file).expect("an overlong SizeOfRawData is clipped, not refused");
    assert_eq!(
        &image.image().get(0x1000..0x1004).unwrap()[..],
        &[0xCC; 4],
        ".text keeps the raw data that fits in the address space it owns"
    );
    assert!(
        image.image().get(0x2000..0x4000).unwrap()[..]
            .iter()
            .all(|&byte| byte == 0),
        "`.text` owns 0x1000..0x2000 and nothing owns 0x2000..0x4000; a loader that copied all \
         0x2000 bytes of its SizeOfRawData has written over address space the section does not \
         own, which for a real image is the next section"
    );
    let data = image
        .sections()
        .iter()
        .find(|section| section.name == ".data")
        .expect(".data is in the table");
    assert_eq!(
        &image
            .image()
            .get(data.rva as usize..data.rva as usize + 4)
            .unwrap()[..],
        &[0x11; 4],
        ".data must hold its own bytes"
    );
}

#[test]
fn each_section_is_mapped_with_its_own_rights() {
    let file = relocatable_image();
    let image = PeImage::load(&file).unwrap();
    let mut memory: OwnedMemory = OwnedMemory::new();
    image.map_into(&mut memory).expect("the image maps");

    let text = image.base() + 0x1000;
    let data = image.base() + u64::from(image.sections()[1].rva);

    let mut byte = [0u8; 1];
    memory
        .read(text, &mut byte)
        .expect(".text is readable, because PAGE_EXECUTE is readable on x86-64");
    assert_eq!(byte[0], 0x90);
    assert!(
        memory.write(text, &[0xCC]).is_err(),
        ".text is not writable, and a guest store to it must fault rather than succeed"
    );
    memory.write(data, &[0x22]).expect(".data is writable");

    // And the headers came along, read-only.
    let mut magic = [0u8; 2];
    memory.read(image.base(), &mut magic).unwrap();
    assert_eq!(&magic, b"MZ");
    assert!(
        memory.write(image.base(), &[0]).is_err(),
        "the headers are mapped read-only, as the loader maps them"
    );
}

#[test]
fn an_execute_only_section_is_still_readable_when_mapped() {
    let file = PeBuilder::x64()
        .section(SectionSpec::new(
            ".text",
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE,
            vec![0x90; 0x40],
        ))
        .build();
    let image = PeImage::load(&file).unwrap();
    assert!(image.sections()[0].permission.contains(Permission::READ));
    assert!(image.sections()[0].permission.contains(Permission::EXEC));

    let mut memory: OwnedMemory = OwnedMemory::new();
    image.map_into(&mut memory).unwrap();
    let mut byte = [0u8; 1];
    memory
        .read(image.base() + 0x1000, &mut byte)
        .expect("IMAGE_SCN_MEM_EXECUTE without MEM_READ still maps PAGE_EXECUTE_READ");
}

#[test]
fn an_entry_point_of_zero_is_no_entry_point_rather_than_the_image_base() {
    let file = PeBuilder::x64().section(text(0x40)).build();
    assert_eq!(PeImage::load(&file).unwrap().entry_point(), None);

    let mut builder = PeBuilder::x64();
    builder.entry_point = 0x1020;
    let file = builder.section(text(0x40)).build();
    assert_eq!(
        PeImage::load(&file).unwrap().entry_point(),
        Some(0x1_4000_1020)
    );
}

// ---------------------------------------------------------------------------
// 5.2 — refusals
// ---------------------------------------------------------------------------

#[track_caller]
fn refusal(file: &[u8], expected: &str) {
    let error = PeImage::load(file)
        .err()
        .map(|error| format!("{error:#}"))
        .unwrap_or_else(|| panic!("this image must be refused, and was not"));
    assert!(
        error.contains(expected),
        "the refusal must name `{expected}`, but said: {error}"
    );
}

#[test]
fn a_machine_with_no_emulator_behind_it_is_refused() {
    let mut builder = PeBuilder::x64();
    builder.machine = 0xaa64; // ARM64
    refusal(&builder.section(text(0x40)).build(), "0xaa64");
}

#[test]
fn a_dotnet_image_is_refused_naming_its_com_descriptor() {
    let mut builder = PeBuilder::x64();
    builder
        .directories
        .push((DIRECTORY_COM_DESCRIPTOR, 0x2000, 0x48));
    refusal(&builder.section(text(0x40)).build(), ".NET");
}

#[test]
fn a_sub_page_section_alignment_is_refused_rather_than_flattened() {
    let mut builder = PeBuilder::x64();
    builder.section_alignment = 0x200;
    refusal(&builder.section(text(0x40)).build(), "SectionAlignment");
}

#[test]
fn a_size_of_image_that_does_not_hold_the_sections_is_refused() {
    let mut builder = PeBuilder::x64();
    builder.size_of_image_override = Some(0x2000);
    let mut big = text(0x40);
    big.virtual_size = 0x8000;
    refusal(&builder.section(big).build(), "SizeOfImage");
}

#[test]
fn an_absurd_size_of_image_is_refused_before_it_is_allocated() {
    let mut builder = PeBuilder::x64();
    builder.size_of_image_override = Some(0xffff_f000);
    refusal(&builder.section(text(0x40)).build(), "SizeOfImage");
}

#[test]
fn a_truncated_file_is_refused_rather_than_padded() {
    let mut builder = PeBuilder::x64();
    builder.truncate_to = Some(0x600);
    refusal(&builder.section(text(0x400)).build(), "truncated");
}

#[test]
fn overlapping_sections_are_refused() {
    let mut first = text(0x40);
    first.virtual_size = 0x2000;
    let mut second = SectionSpec::new(
        ".data",
        IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
        vec![0x11; 0x20],
    );
    // Section-aligned, so this is genuinely an overlap and not an alignment
    // complaint: `.text` owns 0x1000..0x3000 and `.data` starts at 0x2000.
    second.rva_override = Some(0x2000);
    let file = PeBuilder::x64().section(first).section(second).build();
    let error = format!("{:#}", PeImage::load(&file).unwrap_err());
    assert!(
        error.contains("overlap") && error.contains(".text") && error.contains(".data"),
        "a section landing inside its neighbour must be refused naming both, but said: {error}"
    );
}

// ---------------------------------------------------------------------------
// 5.3 — relocations
// ---------------------------------------------------------------------------

/// The check this component most needs, and it needs no oracle at all.
///
/// Load the same file twice at two bases, then start from the **byte
/// difference** between the results. Every byte that changed must lie inside a
/// recorded relocation site, and every non-`ABSOLUTE` site must have moved by
/// exactly the delta. A skipped relocation fails the second condition; a
/// relocation applied to the wrong address fails the first.
#[test]
fn loading_at_a_second_base_moves_every_relocated_site_and_nothing_else() {
    // `DYNAMIC_BASE`, so the header's `ImageBase` is rewritten as Windows
    // rewrites it (task IMAGEBASE-FIXED-COLLISION; the fixed-base rule is
    // `a_relocated_fixed_base_image_keeps_the_files_image_base`).
    let file = with_dll_characteristics(relocatable_image(), DYNAMIC_BASE);
    let first = PeImage::load(&file).unwrap();
    let moved_to = 0x2_0000_0000u64;
    let second = PeImage::load_at(&file, moved_to).expect("this image carries relocations");

    let delta = moved_to.wrapping_sub(first.preferred_base());
    assert_eq!(second.relocation_delta(), delta);
    assert_eq!(
        first.image().len(),
        second.image().len(),
        "the same file must produce the same-sized image at any base"
    );

    // The sites are the *relocated* load's: at the preferred base the table
    // is not read at all, as the Windows loader does not read it
    // (`PE1003`), so `first` records none.
    assert!(
        first.relocations().is_empty(),
        "at the preferred base the relocation table is not walked, as on Windows"
    );
    assert_eq!(
        first
            .load_notes()
            .iter()
            .map(|n| n.code())
            .collect::<Vec<_>>(),
        vec!["PE1003"]
    );
    assert!(second.load_notes().is_empty(), "{:?}", second.load_notes());
    let applied: Vec<_> = second
        .relocations()
        .iter()
        .filter(|site| site.kind != RelocationKind::Absolute)
        .collect();
    assert!(
        !applied.is_empty(),
        "a fixture with no applicable relocations would pass this test vacuously"
    );
    assert!(
        second
            .relocations()
            .iter()
            .any(|site| site.kind == RelocationKind::Absolute),
        "the fixture carries a non-padding ABSOLUTE, and the loader must record it"
    );

    // Every byte a site covers — plus the one range that legitimately changes
    // without a relocation behind it: the mapped header's `ImageBase`, which
    // the Windows loader rewrites in a `DYNAMIC_BASE` image and which this
    // loader rewrites for the same reason. Asserted rather than merely excused.
    let mut covered = vec![false; first.image().len()];
    let (field, width) = first.image_base_field();
    assert_eq!(
        u64::from_le_bytes(
            second.image().get(field..field + width).unwrap()[..]
                .try_into()
                .unwrap()
        ),
        moved_to,
        "a relocated image's own header must say where it ended up; guest code recovers its base \
         from this field"
    );
    assert_eq!(
        u64::from_le_bytes(
            first.image().get(field..field + width).unwrap()[..]
                .try_into()
                .unwrap()
        ),
        first.preferred_base(),
        "an image at its preferred base keeps the header the file shipped"
    );
    for byte in 0..width {
        covered[field + byte] = true;
    }
    for site in second.relocations() {
        for byte in 0..site.kind.width() {
            covered[site.rva as usize + byte] = true;
        }
    }

    let mut changed = 0usize;
    let (first_flat, second_flat) = (first.image().to_flat(), second.image().to_flat());
    for (rva, (before, after)) in first_flat.iter().zip(&second_flat).enumerate() {
        if before == after {
            continue;
        }
        changed += 1;
        assert!(
            covered[rva],
            "rebasing changed the byte at RVA {rva:#x}, and no relocation covers it. A loader \
             that writes outside a relocation site has corrupted the image"
        );
    }
    assert!(
        changed > 0,
        "a rebase that changed nothing means the relocations were not applied at all"
    );

    for site in &applied {
        let at = site.rva as usize;
        let (before, after) = match site.kind {
            RelocationKind::HighLow => (
                u64::from(u32::from_le_bytes(
                    first.image().get(at..at + 4).unwrap()[..]
                        .try_into()
                        .unwrap(),
                )),
                u64::from(u32::from_le_bytes(
                    second.image().get(at..at + 4).unwrap()[..]
                        .try_into()
                        .unwrap(),
                )),
            ),
            RelocationKind::Dir64 => (
                u64::from_le_bytes(
                    first.image().get(at..at + 8).unwrap()[..]
                        .try_into()
                        .unwrap(),
                ),
                u64::from_le_bytes(
                    second.image().get(at..at + 8).unwrap()[..]
                        .try_into()
                        .unwrap(),
                ),
            ),
            RelocationKind::Absolute => unreachable!("filtered out above"),
            other => unreachable!("the fixture carries no {other:?} site"),
        };
        let expected = match site.kind {
            RelocationKind::HighLow => u64::from((before as u32).wrapping_add(delta as u32)),
            _ => before.wrapping_add(delta),
        };
        assert_eq!(
            after, expected,
            "the {:?} relocation at RVA {:#x} was {before:#x} and is {after:#x}; rebasing by \
             {delta:#x} should have made it {expected:#x}. A site that did not move is a pointer \
             still aimed at the preferred base, and it will be dereferenced thousands of \
             instructions from here",
            site.kind, site.rva
        );
    }

    // An ABSOLUTE site is a no-op by definition, so the bytes under it must be
    // untouched — the padding entry must not be applied as if it were a real
    // relocation.
    for site in second
        .relocations()
        .iter()
        .filter(|site| site.kind == RelocationKind::Absolute)
    {
        let at = site.rva as usize;
        assert_eq!(
            first.image().get(at..at + 8).unwrap()[..],
            second.image().get(at..at + 8).unwrap()[..],
            "an ABSOLUTE relocation is padding and must change nothing"
        );
    }
}

/// Task IMAGEBASE-FIXED-COLLISION: an image **without** `DYNAMIC_BASE`
/// mapped away from its preferred base keeps the file's `ImageBase` in its
/// header, as this host's loader leaves it (measured by
/// `pe_image_host_oracle.rs`'s `image_base` module: relocated by `ntdll` over
/// a taken base, and moved by Mandatory ASLR off a free one). Its sites are
/// relocated all the same. Both widths; the `DYNAMIC_BASE` rewrite is the
/// test above and the PE32 one below.
#[test]
fn a_relocated_fixed_base_image_keeps_the_files_image_base() {
    // Realistic flag sets too (fix round 1, I1): a `/DYNAMICBASE:NO` link
    // carries `TERMINAL_SERVER_AWARE | NX_COMPAT` (0x8100), and only bit 0x40
    // may decide.
    for flags in [0u16, 0x8100, 0x8120] {
        for (file, moved_to) in [
            (relocatable_image(), 0x2_0000_0000u64),
            (relocatable_image_x86(), 0x2000_0000u64),
        ] {
            let file = with_dll_characteristics(file, flags);
            a_relocated_fixed_base_image_keeps(&file, moved_to, flags);
        }
    }
}

/// The DYNAMIC_BASE side of the same rule, with the bit alone and with a
/// usual `/DYNAMICBASE` link's set (`0x8160`): the moved header says the load
/// base at both widths (fix round 1, I1).
#[test]
fn a_relocated_dynamic_base_image_says_its_load_base_whatever_else_is_set() {
    for flags in [DYNAMIC_BASE, 0x8160] {
        for (file, moved_to) in [
            (relocatable_image(), 0x2_0000_0000u64),
            (relocatable_image_x86(), 0x2000_0000u64),
        ] {
            let file = with_dll_characteristics(file, flags);
            let moved = PeImage::load_at(&file, moved_to).expect("this image carries relocations");
            let (field, width) = moved.image_base_field();
            let mut bytes = [0u8; 8];
            bytes[..width].copy_from_slice(&moved.image().get(field..field + width).unwrap());
            assert_eq!(
                u64::from_le_bytes(bytes),
                moved_to,
                "a DYNAMIC_BASE image (DllCharacteristics {flags:#x}) moved to {moved_to:#x} says its load base"
            );
        }
    }
}

/// One fixed-base image of [`a_relocated_fixed_base_image_keeps_the_files_image_base`].
fn a_relocated_fixed_base_image_keeps(file: &[u8], moved_to: u64, flags: u16) {
    {
        let preferred = PeImage::load(file).unwrap();
        let moved = PeImage::load_at(file, moved_to).expect("this image carries relocations");
        let (field, width) = moved.image_base_field();
        let read = |image: &PeImage| {
            let mut bytes = [0u8; 8];
            bytes[..width].copy_from_slice(&image.image().get(field..field + width).unwrap());
            u64::from_le_bytes(bytes)
        };
        assert_eq!(
            read(&moved),
            preferred.preferred_base(),
            "a fixed-base image (DllCharacteristics {flags:#x}) moved to {moved_to:#x} keeps the file's ImageBase in its header"
        );
        assert_eq!(moved.base(), moved_to);
        assert!(
            moved
                .relocations()
                .iter()
                .any(|site| site.kind != RelocationKind::Absolute),
            "its sites are relocated all the same"
        );
        let header = moved.size_of_headers() as usize;
        assert_eq!(
            moved.image().get(0..header).unwrap(),
            preferred.image().get(0..header).unwrap(),
            "no header byte of a fixed-base image changes when it moves"
        );
    }
}

/// The doors that read a module back out of memory serve the header the
/// loader would leave at that base, as `load_at` does (task
/// IMAGEBASE-FIXED-COLLISION fix round 1, M3, the controller's ruling: one
/// rule for every door). A fixed-base image keeps the `ImageBase` its pages
/// hold (the file's, which no loader rewrites), whether it is read in place
/// (`from_mapped_memory`) or as a moved copy (`from_mapped_memory_moved`); a
/// `DYNAMIC_BASE` one says the base it is served at. Its sites are relocated
/// for that base either way.
#[test]
fn the_memory_doors_serve_the_header_the_loader_would_leave() {
    let at = 0x3_0000_0000u64;
    for flags in [0u16, 0x8100, DYNAMIC_BASE, 0x8160] {
        let dynamic = flags & DYNAMIC_BASE != 0;
        let file = with_dll_characteristics(relocatable_image(), flags);
        let preferred = PeImage::load(&file).unwrap().preferred_base();
        let expected = if dynamic { at } else { preferred };
        let in_memory = |image: &PeImage| {
            let bytes = image.image().to_flat();
            let mut memory = OwnedMemory::new();
            memory
                .map(at, bytes.len().next_multiple_of(0x1000), Permission::READ)
                .unwrap();
            memory.write_code(at, &bytes).unwrap();
            memory
        };
        let image_base = |image: &PeImage| {
            let (field, width) = image.image_base_field();
            assert_eq!(width, 8);
            u64::from_le_bytes(
                image.image().get(field..field + 8).unwrap()[..]
                    .try_into()
                    .unwrap(),
            )
        };
        let slot = |image: &PeImage| {
            u64::from_le_bytes(
                image.image().get(0x1010..0x1018).unwrap()[..]
                    .try_into()
                    .unwrap(),
            )
        };
        // In place: the pages of the image as the loader leaves it at `at`.
        let loaded = PeImage::load_at(&file, at).unwrap();
        let read_back = PeImage::from_mapped_memory(&in_memory(&loaded), at).unwrap();
        assert_eq!(
            image_base(&read_back),
            expected,
            "from_mapped_memory (DllCharacteristics {flags:#x}) serves the ImageBase the process held"
        );
        assert_eq!(slot(&read_back), 0x1_4000_1234 - preferred + at);
        // A moved copy: the pages of the image at its preferred base, placed
        // at `at`.
        let held = PeImage::load(&file).unwrap();
        let moved = PeImage::from_mapped_memory_moved(&in_memory(&held), at, preferred).unwrap();
        assert_eq!(
            image_base(&moved),
            expected,
            "from_mapped_memory_moved (DllCharacteristics {flags:#x}) serves what load_at serves at the new base"
        );
        assert_eq!(
            image_base(&moved),
            image_base(&loaded),
            "and that is load_at's answer"
        );
        assert_eq!(
            slot(&moved),
            0x1_4000_1234 - preferred + at,
            "its sites are relocated for it"
        );
    }
}

/// The 32-bit half of the same check. `HIGHLOW` is what every PE32 image uses,
/// and a loader tested only on x64 would never execute that arm.
#[test]
fn a_pe32_image_rebases_through_highlow_relocations() {
    let file = with_dll_characteristics(relocatable_image_x86(), DYNAMIC_BASE);

    let first = PeImage::load(&file).unwrap();
    assert!(!first.is_64_bit());
    let second = PeImage::load_at(&file, 0x2000_0000).unwrap();
    assert_eq!(
        u32::from_le_bytes(
            second.image().get(0x1010..0x1014).unwrap()[..]
                .try_into()
                .unwrap()
        ),
        0x2000_1234,
        "a HIGHLOW site moves by the delta as a 32-bit value"
    );
    assert!(
        first.relocations().is_empty(),
        "not walked at the preferred base"
    );
    assert_eq!(second.relocations()[0].kind, RelocationKind::HighLow);
    // A `DYNAMIC_BASE` PE32 image's header says its load base, four bytes
    // wide (measured in a WoW64 child by `pe_image_host_oracle.rs`'s
    // `image_base` module; 2a2 design E12, one capture folder, agrees).
    let (field, width) = second.image_base_field();
    assert_eq!(width, 4);
    assert_eq!(
        u32::from_le_bytes(
            second.image().get(field..field + 4).unwrap()[..]
                .try_into()
                .unwrap()
        ),
        0x2000_0000
    );
}

/// The PE32 image of [`a_pe32_image_rebases_through_highlow_relocations`]:
/// one `HIGHLOW` site at RVA `0x1010`, no `DllCharacteristics`.
fn relocatable_image_x86() -> Vec<u8> {
    let mut code = vec![0x90u8; 0x100];
    code[0x10..0x14].copy_from_slice(&0x1000_1234u32.to_le_bytes());
    PeBuilder::x86()
        .section(SectionSpec::new(
            ".text",
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
            code,
        ))
        .reloc_block(
            0x1000,
            &[
                (IMAGE_REL_BASED_HIGHLOW, 0x10),
                (IMAGE_REL_BASED_ABSOLUTE, 0),
            ],
        )
        .build()
}

/// **The rule this component exists to keep.** A relocation type the loader
/// cannot apply is an error naming it, at load, and never a skip. The set
/// is `ntdll`'s: `HIGH`, `LOW` and `HIGHADJ` are applied since hardening
/// wave 5 task 8 (measured on the host), so the refused ones are the
/// machine-specific numbers and the unassigned ones.
#[test]
fn an_unsupported_relocation_type_is_refused_naming_it() {
    for (typ, name) in [(9, "IA64_IMM64"), (0xb, "unnamed"), (5, "MIPS_JMPADDR")] {
        let file = PeBuilder::x64()
            .section(text(0x100))
            .reloc_block(0x1000, &[(typ, 0x10), (IMAGE_REL_BASED_ABSOLUTE, 0)])
            .build();
        let error = format!(
            "{:#}",
            PeImage::load_at(&file, 0x2_0000_0000)
                .expect_err("an unapplicable relocation type must be refused")
        );
        assert!(
            error.contains(name),
            "the refusal must name the relocation type, but said: {error}"
        );
    }
}

/// And it is **not** refused at the *preferred* base, where the Windows
/// loader never reads the table — the load carries `PE1003` saying so, and
/// the first rebase is where a malformed table is found, exactly as on
/// Windows. Until hardening wave 5 task 8 the rule was the opposite, and it
/// refused images Windows runs every day (packers leave tables the loader
/// never reads).
#[test]
fn an_unsupported_relocation_type_is_not_seen_at_the_preferred_base_and_the_note_says_why() {
    let file = PeBuilder::x64()
        .section(text(0x100))
        .reloc_block(0x1000, &[(9, 0x10), (IMAGE_REL_BASED_ABSOLUTE, 0)])
        .build();
    let image = PeImage::load(&file).expect("the table is not read at the preferred base");
    assert!(image.relocations().is_empty());
    assert_eq!(image.relocation_blocks_walked(), 0);
    let notes: Vec<String> = image.load_notes().iter().map(|n| n.to_string()).collect();
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert!(
        notes[0].starts_with(
            "PE1003: the relocation table was not read: the image is mapped at its preferred base"
        ),
        "{}",
        notes[0]
    );
    let error = format!(
        "{:#}",
        PeImage::load_at(&file, 0x2_0000_0000).expect_err("the first rebase finds it")
    );
    assert!(error.contains("IA64_IMM64"), "{error}");
}

/// `HIGH`, `LOW` and `HIGHADJ` are applied with `ntdll`'s arithmetic; the
/// host's bytes for the same shapes are in `loader_parity_oracle.rs`.
#[test]
fn high_low_and_highadj_are_applied_as_ntdll_applies_them() {
    let mut code = vec![0x90u8; 0x100];
    // HIGH at +0x10: the high half of 0x1_4000_1000 as a 32-bit value.
    code[0x10..0x12].copy_from_slice(&0x4000u16.to_le_bytes());
    // LOW at +0x14: the low half.
    code[0x14..0x16].copy_from_slice(&0x1000u16.to_le_bytes());
    // HIGHADJ at +0x18 with addend 0x1234: high half of 0x4000_1234.
    code[0x18..0x1a].copy_from_slice(&0x4000u16.to_le_bytes());
    let file = PeBuilder::x64()
        .section(SectionSpec::new(
            ".text",
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
            code,
        ))
        .reloc_block(
            0x1000,
            &[
                (IMAGE_REL_BASED_HIGH, 0x10),
                (2, 0x14),
                (IMAGE_REL_BASED_HIGHADJ, 0x18),
                (0x1234 >> 12, 0x1234 & 0xfff),
            ],
        )
        .build();
    // Delta 0x0001_0000: the low half is unchanged, the high halves move
    // by one, and HIGHADJ rounds through +0x8000.
    let image = PeImage::load_at(&file, 0x1_4001_0000).unwrap();
    let at = |offset: usize| {
        u16::from_le_bytes(
            image.image().get(offset..offset + 2).unwrap()[..]
                .try_into()
                .unwrap(),
        )
    };
    assert_eq!(at(0x1010), 0x4001, "HIGH");
    assert_eq!(at(0x1014), 0x1000, "LOW");
    assert_eq!(
        at(0x1018),
        0x4001,
        "HIGHADJ: (0x4000 << 16) + 0x1234 + 0x10000 + 0x8000 = 0x4001_9234"
    );
    let kinds: Vec<RelocationKind> = image.relocations().iter().map(|s| s.kind).collect();
    assert_eq!(
        kinds,
        vec![
            RelocationKind::High,
            RelocationKind::Low,
            RelocationKind::HighAdj
        ],
        "the addend entry is consumed, not a site"
    );
    let notes: Vec<&str> = image.load_notes().iter().map(|n| n.code()).collect();
    assert_eq!(notes, vec!["PE1009"]);
}

#[test]
fn a_relocation_pointing_outside_the_image_is_refused() {
    let file = PeBuilder::x64()
        .section(text(0x100))
        .reloc_block(
            0xffff_f000,
            &[
                (IMAGE_REL_BASED_DIR64, 0xff8),
                (IMAGE_REL_BASED_ABSOLUTE, 0),
            ],
        )
        .build();
    let error = format!(
        "{:#}",
        PeImage::load_at(&file, 0x2_0000_0000).expect_err("the target leaves the image")
    );
    assert!(error.contains("outside"), "{error}");
}

#[test]
fn an_image_with_no_relocations_loads_at_its_preferred_base_and_refuses_to_move() {
    let file = PeBuilder::x64().section(text(0x100)).build();
    let image =
        PeImage::load(&file).expect("no relocation directory is fine at the preferred base");
    assert!(image.relocations().is_empty());
    assert!(!image.is_relocatable());

    let error = format!(
        "{:#}",
        PeImage::load_at(&file, 0x2_0000_0000)
            .expect_err("an image with no relocations cannot be moved")
    );
    assert!(
        error.contains("preferred base"),
        "the refusal must say what the caller can do instead, but said: {error}"
    );
}

#[test]
fn an_image_whose_relocations_were_stripped_refuses_to_move() {
    let mut builder = PeBuilder::x64();
    builder.file_characteristics = IMAGE_FILE_RELOCS_STRIPPED;
    let file = builder
        .section(text(0x100))
        .reloc_block(
            0x1000,
            &[(IMAGE_REL_BASED_DIR64, 0x10), (IMAGE_REL_BASED_ABSOLUTE, 0)],
        )
        .build();
    assert!(PeImage::load(&file).is_ok());
    let error = format!(
        "{:#}",
        PeImage::load_at(&file, 0x2_0000_0000).expect_err("RELOCS_STRIPPED means what it says")
    );
    assert!(error.contains("RELOCS_STRIPPED"), "{error}");
}

/// Mapping is idempotent in the sense that matters: the same file at the same
/// base is the same image, byte for byte, however many times it is loaded.
#[test]
fn the_same_file_at_the_same_base_is_the_same_image() {
    let file = relocatable_image();
    let first = PeImage::load(&file).unwrap();
    let second = PeImage::load(&file).unwrap();
    assert_eq!(first.image(), second.image());
    assert_eq!(first.relocations(), second.relocations());
}

// ---------------------------------------------------------------------------
// The TLS directory, at both widths — production item X6's last bullet
// ---------------------------------------------------------------------------

/// `IMAGE_DIRECTORY_ENTRY_TLS`.
const DIRECTORY_TLS: usize = 9;
/// Where the fixtures below put their `.tls` section.
const TLS_RVA: u32 = 0x1000;

/// An image with a TLS directory and two callbacks, at `pointer` bytes a field.
///
/// The layout is deliberately *not* symmetric between the widths: the directory
/// is 24 bytes at 32 bits and 40 at 64, so the callback array starts at a
/// different offset in the two files even though it is at the same place
/// relative to the section. That is what makes a reader that used the wrong
/// structure land on the wrong bytes rather than on a shifted copy of the right
/// ones.
fn image_with_tls(pointer: usize) -> (Vec<u8>, u64) {
    let (mut builder, base) = if pointer == 8 {
        (PeBuilder::x64(), 0x1_4000_0000u64)
    } else {
        (PeBuilder::x86(), 0x1000_0000u64)
    };
    let mut data = vec![0u8; 0x200];
    let directory = tls_directory_bytes(
        pointer,
        base + u64::from(TLS_RVA) + 0x100,
        base + u64::from(TLS_RVA) + 0x120,
        base + u64::from(TLS_RVA) + 0x140,
        base + u64::from(TLS_RVA) + 0x080,
        0x10,
        0x0030_0000,
    );
    data[..directory.len()].copy_from_slice(&directory);
    // The callback array at section offset 0x80: two entries and a terminator.
    for (index, callback) in [
        base + u64::from(TLS_RVA) + 0x180,
        base + u64::from(TLS_RVA) + 0x1c0,
        0,
    ]
    .into_iter()
    .enumerate()
    {
        let at = 0x80 + index * pointer;
        match pointer {
            8 => data[at..at + 8].copy_from_slice(&callback.to_le_bytes()),
            _ => data[at..at + 4].copy_from_slice(&(callback as u32).to_le_bytes()),
        }
    }
    builder
        .directories
        .push((DIRECTORY_TLS, TLS_RVA, if pointer == 8 { 40 } else { 24 }));
    let file = builder
        .section(SectionSpec::new(
            ".tls",
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            data,
        ))
        .build();
    (file, base)
}

/// One `IMAGE_TLS_DIRECTORY`, written at `pointer` bytes a pointer field.
fn tls_directory_bytes(
    pointer: usize,
    raw_start: u64,
    raw_end: u64,
    index: u64,
    callbacks: u64,
    zero_fill: u32,
    characteristics: u32,
) -> Vec<u8> {
    let mut bytes = Vec::new();
    for value in [raw_start, raw_end, index, callbacks] {
        match pointer {
            8 => bytes.extend_from_slice(&value.to_le_bytes()),
            _ => bytes.extend_from_slice(&(value as u32).to_le_bytes()),
        }
    }
    bytes.extend_from_slice(&zero_fill.to_le_bytes());
    bytes.extend_from_slice(&characteristics.to_le_bytes());
    bytes
}

/// **X6's last bullet.** The same six fields, read out of two structures of
/// different sizes, must produce the same six answers.
///
/// Stage 5's non-goal is that TLS callbacks are *parsed and exposed* though
/// never run automatically. Until X6 nothing parsed them at any width, so the
/// non-goal was describing a capability that did not exist; now it exists, and
/// this is the case that says it exists at **both** widths rather than at the
/// one the loader was written on.
#[test]
fn a_tls_directory_reads_the_same_six_fields_at_either_width() {
    for pointer in [4usize, 8] {
        let (file, base) = image_with_tls(pointer);
        let image = PeImage::load(&file).expect("this image is well formed");
        assert_eq!(image.is_64_bit(), pointer == 8);
        let tls = image
            .tls_directory()
            .expect("this image's TLS directory is well formed")
            .expect("this image declares a TLS directory");

        let at = |offset: u64| base + u64::from(TLS_RVA) + offset;
        assert_eq!(tls.raw_data_start, at(0x100));
        assert_eq!(tls.raw_data_end, at(0x120));
        assert_eq!(tls.index_address, at(0x140));
        assert_eq!(tls.callbacks_address, at(0x080));
        assert_eq!(tls.size_of_zero_fill, 0x10);
        assert_eq!(tls.characteristics, 0x0030_0000);
        assert_eq!(tls.template_size(), Some(0x20 + 0x10));
        assert_eq!(
            tls.callbacks,
            vec![at(0x180), at(0x1c0)],
            "{pointer}-byte fields: the callback array is null-terminated and holds two entries"
        );
    }
}

/// An image with no TLS directory reads as having none, rather than as having
/// one full of zeroes.
#[test]
fn an_image_with_no_tls_directory_reads_as_none() {
    let file = PeBuilder::x64().section(text(0x100)).build();
    let image = PeImage::load(&file).unwrap();
    assert!(image.tls_directory().unwrap().is_none());
}

/// A TLS directory whose declared size cannot hold the structure its own
/// optional header calls for is refused, naming the size.
///
/// This is the failure a wrong-width reader produces from the other direction:
/// a PE32 image declares 24 bytes, and a reader expecting 40 would take
/// `AddressOfCallBacks` from whatever follows the directory. Refusing on the
/// declared size is what turns that into a message.
#[test]
fn a_tls_directory_too_small_for_its_own_width_is_refused() {
    let (mut file, _) = image_with_tls(8);
    // The directory size lives in the data-directory entry, 4 bytes past its
    // RVA. Shrink it to a PE32-sized 24 in a PE32+ image.
    let lfanew = u32::from_le_bytes(file[0x3c..0x40].try_into().unwrap()) as usize;
    let directory_offset = lfanew + 4 + 20 + 112;
    write32(&mut file, directory_offset + DIRECTORY_TLS * 8 + 4, 24);
    let image = PeImage::load(&file).unwrap();
    let error = format!(
        "{:#}",
        image
            .tls_directory()
            .expect_err("a 24-byte PE32+ TLS directory cannot hold AddressOfCallBacks")
    );
    assert!(
        error.contains("0x18") && error.contains("64"),
        "the refusal must name the declared size and the width, but said: {error}"
    );
}

/// A callback array holding an address outside the image is refused, rather
/// than handed to a caller as something to run.
///
/// This is the shape a wrong-width read takes when it does not fail outright:
/// `AddressOfCallBacks` comes out of the bytes that hold the 32-bit structure's
/// `SizeOfZeroFill`/`Characteristics` tail, the array it points at is whatever
/// happens to be there, and the entries are plausible-looking numbers. Since
/// exposing the list exists so a caller may *call* one deliberately, an entry
/// that names nothing in this image is an error and not a value.
#[test]
fn a_tls_callback_outside_the_image_is_refused_naming_it() {
    let pointer = 4usize;
    let mut builder = PeBuilder::x86();
    let base = 0x1000_0000u64;
    let mut data = vec![0u8; 0x200];
    let directory = tls_directory_bytes(
        pointer,
        base + u64::from(TLS_RVA) + 0x100,
        base + u64::from(TLS_RVA) + 0x120,
        base + u64::from(TLS_RVA) + 0x140,
        base + u64::from(TLS_RVA) + 0x080,
        0,
        0,
    );
    data[..directory.len()].copy_from_slice(&directory);
    // One entry, pointing a long way past the end of a 0x2000-byte image.
    data[0x80..0x84].copy_from_slice(&0x1004_5000u32.to_le_bytes());
    builder.directories.push((DIRECTORY_TLS, TLS_RVA, 24));
    let file = builder
        .section(SectionSpec::new(
            ".tls",
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            data,
        ))
        .build();
    let image = PeImage::load(&file).unwrap();
    let error = format!(
        "{:#}",
        image
            .tls_directory()
            .expect_err("a callback outside the image is not something to expose")
    );
    assert!(
        error.contains("0x10045000"),
        "the refusal must name the address, but said: {error}"
    );
}

/// A callback array the walk cannot reach at all is an error naming where it
/// ran off, not an empty list.
#[test]
fn a_tls_callback_array_that_leaves_the_image_is_refused() {
    let pointer = 4usize;
    let mut builder = PeBuilder::x86();
    let base = 0x1000_0000u64;
    let mut data = vec![0u8; 0x200];
    let directory = tls_directory_bytes(
        pointer,
        base + u64::from(TLS_RVA) + 0x100,
        base + u64::from(TLS_RVA) + 0x120,
        base + u64::from(TLS_RVA) + 0x140,
        // Past the end of the image the section table describes.
        base + 0x9000,
        0,
        0,
    );
    data[..directory.len()].copy_from_slice(&directory);
    builder.directories.push((DIRECTORY_TLS, TLS_RVA, 24));
    let file = builder
        .section(SectionSpec::new(
            ".tls",
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            data,
        ))
        .build();
    let image = PeImage::load(&file).unwrap();
    let error = format!(
        "{:#}",
        image
            .tls_directory()
            .expect_err("an array outside the image cannot be walked")
    );
    assert!(
        error.contains("TLS callback array"),
        "the refusal must name what ran off, but said: {error}"
    );
}

// ---------------------------------------------------------------------------
// Task FUZZ-F1 fix round 1 (review I1): the reads a consumer makes of whole
// sections, through `ByteSource::chunks`, answer what the flat image did.
// ---------------------------------------------------------------------------

/// The printable ASCII runs of at least four bytes in `rva..rva + len`,
/// `(rva, text)`: the shape of VectRE's `strings` over one section. Walked
/// as chunks; a run carries across two held pieces that touch, and ends at
/// zero fill or at a byte nothing holds.
fn strings_by_chunks(
    source: &dyn rdex::byte_source::ByteSource,
    rva: u64,
    len: u64,
) -> Vec<(u64, String)> {
    let mut out = Vec::new();
    let mut current: Option<(u64, String)> = None;
    let mut at = rva;
    let end_run = |current: &mut Option<(u64, String)>, out: &mut Vec<(u64, String)>| {
        if let Some((start, text)) = current.take()
            && text.len() >= 4
        {
            out.push((start, text));
        }
    };
    for chunk in rdex::byte_source::Chunks::new(source, rva, len) {
        match &chunk {
            rdex::byte_source::Chunk::Held(bytes) => {
                for (i, &byte) in bytes.iter().enumerate() {
                    if (0x20..0x7f).contains(&byte) {
                        current
                            .get_or_insert_with(|| (at + i as u64, String::new()))
                            .1
                            .push(byte as char);
                    } else {
                        end_run(&mut current, &mut out);
                    }
                }
            }
            _ => end_run(&mut current, &mut out),
        }
        at += chunk.len();
    }
    end_run(&mut current, &mut out);
    out
}

/// The same scan over a flat buffer, `base` the RVA of `bytes[0]`.
fn strings_by_flat(bytes: &[u8], base: u64) -> Vec<(u64, String)> {
    let mut out = Vec::new();
    let mut start = None;
    for (i, &byte) in bytes.iter().chain(std::iter::once(&0)).enumerate() {
        if i < bytes.len() && (0x20..0x7f).contains(&byte) {
            start.get_or_insert(i);
        } else if let Some(s) = start.take()
            && i - s >= 4
        {
            out.push((
                base + s as u64,
                String::from_utf8_lossy(&bytes[s..i]).into_owned(),
            ));
        }
    }
    out
}

/// Sections whose raw data ends short of their mapped extent (so each ends
/// in zero fill), a string at the very end of `.rdata`'s raw data, and a
/// string that runs from the end of `.text`'s mapped extent into `.rdata`
/// — the two touching, so it lies across two held pieces.
fn sections_ending_in_zero_fill() -> Vec<u8> {
    let mut text = vec![0x90u8; 0x1000];
    text[0xFF8..].copy_from_slice(b"ACROSS__");
    let mut rdata = vec![0u8; 0x200];
    rdata[..8].copy_from_slice(b"BOUNDARY");
    rdata[0x10..0x1C].copy_from_slice(b"hello world\0");
    rdata[0x1F8..].copy_from_slice(b"TAILWORD");
    let mut rdata = Section::rdata(rdata);
    rdata.virtual_size = 0x1000;
    let mut data = Section::data(b"data-string\0".to_vec());
    data.virtual_size = 0x1000;
    Fixture::x64()
        .section(Section::text(text))
        .section(rdata)
        .section(data)
        .build()
}

#[test]
fn a_strings_scan_over_whole_sections_through_chunks_finds_what_the_flat_image_holds() {
    use rdex::byte_source::ByteSource;
    let mut images = vec![(
        "fixture".to_string(),
        PeImage::load(&sections_ending_in_zero_fill()).expect("the fixture loads"),
    )];
    for dll in ["kernelbase.dll", "ntdll.dll"] {
        let path = format!("C:/Windows/System32/{dll}");
        match host_files::read(&path) {
            Ok(file) => images.push((
                dll.to_string(),
                PeImage::load(&file).expect("a system DLL loads"),
            )),
            Err(failure) if failure.is_absent() => {}
            Err(failure) => panic!("this host cannot read {failure}"),
        }
    }
    for (name, image) in &images {
        let flat = image.image().to_flat();
        for section in image.sections() {
            let (rva, len) = (u64::from(section.rva), u64::from(section.mapped_size));
            let (from, to) = (rva as usize, (rva + len) as usize);
            assert_eq!(
                strings_by_chunks(image, rva, len),
                strings_by_flat(&flat[from..to], rva),
                "{name} {}",
                section.name
            );
            // The advice the review refused: a whole section is not one
            // slice, and says why.
            if section.raw_size < section.mapped_size {
                let gap = image
                    .slice(rva, len)
                    .expect_err("a section that ends in zero fill is not one slice");
                assert!(
                    matches!(
                        gap.kind,
                        rdex::byte_source::GapKind::Zero | rdex::byte_source::GapKind::Split
                    ),
                    "{name} {}: {gap}",
                    section.name
                );
            }
        }
        // And over the whole image: a string across two touching sections
        // is one string, as in the flat image.
        let len = image.size_of_image();
        assert_eq!(
            strings_by_chunks(image, 0, len),
            strings_by_flat(&flat, 0),
            "{name}: the whole image"
        );
    }
    let fixture = &images[0].1;
    let found = strings_by_chunks(fixture, 0, fixture.size_of_image());
    for want in ["ACROSS__BOUNDARY", "hello world", "TAILWORD", "data-string"] {
        assert!(
            found.iter().any(|(_, text)| text == want),
            "`{want}` in {found:?}"
        );
    }
}

/// A page map in the shape of VectRE's `PageMap::build`: every page of the
/// image once, with its state — held (some byte stored), zero (all zero
/// fill) or unmapped (no section or header claims it) — built from chunks,
/// and equal to the state derived independently from the section table and
/// the stored runs; every page that is held or zero reads, through
/// `read_into`, as the flat image does, and an unmapped one refuses.
#[test]
fn a_page_map_through_chunks_covers_every_page_once_with_its_state() {
    use rdex::byte_source::{ByteSource, Chunk, GapKind};
    const PAGE: u64 = 0x1000;
    let mut images = vec![PeImage::load(&sections_ending_in_zero_fill()).expect("loads")];
    match host_files::read("C:/Windows/System32/kernelbase.dll") {
        Ok(file) => images.push(PeImage::load(&file).expect("kernelbase.dll loads")),
        Err(failure) if failure.is_absent() => {}
        Err(failure) => panic!("this host cannot read {failure}"),
    }
    for image in &images {
        let len = image.size_of_image();
        let pages = len.div_ceil(PAGE) as usize;
        // 'h' held, 'u' unmapped, 'z' zero: the strongest state a page has.
        let mut walked = vec![b'z'; pages];
        let mut at = 0u64;
        for chunk in image.chunks(0, len) {
            let n = chunk.len();
            for page in at / PAGE..(at + n).div_ceil(PAGE) {
                let state = &mut walked[page as usize];
                match chunk {
                    Chunk::Held(_) => *state = b'h',
                    Chunk::Unmapped(_) if *state != b'h' => *state = b'u',
                    Chunk::Zero(_) | Chunk::Unmapped(_) => {}
                    ref other => panic!("a file's image answered {other:?}"),
                }
            }
            at += n;
        }
        assert_eq!(at, len, "the chunks cover the image exactly");
        // The same, from the section table and the stored runs.
        let mut expected = vec![b'u'; pages];
        let first = image
            .sections()
            .iter()
            .map(|s| s.rva)
            .min()
            .unwrap_or(u32::MAX);
        let headers = u64::from(image.size_of_headers().next_multiple_of(0x1000).min(first));
        let claimed = std::iter::once((0u64, headers)).chain(
            image
                .sections()
                .iter()
                .map(|s| (u64::from(s.rva), u64::from(s.end_rva()))),
        );
        for (from, to) in claimed {
            for page in from / PAGE..to.div_ceil(PAGE) {
                expected[page as usize] = b'z';
            }
        }
        for (rva, bytes) in image.image().extents() {
            let (from, to) = (u64::from(rva), u64::from(rva) + bytes.len() as u64);
            for page in from / PAGE..to.div_ceil(PAGE) {
                expected[page as usize] = b'h';
            }
        }
        assert_eq!(
            String::from_utf8_lossy(&walked),
            String::from_utf8_lossy(&expected),
            "the page map's states"
        );
        let flat = image.image().to_flat();
        let mut buffer = vec![0u8; PAGE as usize];
        for page in 0..pages as u64 {
            let n = PAGE.min(len - page * PAGE) as usize;
            let read = image.read_into(page * PAGE, &mut buffer[..n]);
            if walked[page as usize] == b'u' {
                let gap = read.expect_err("an unmapped page does not read");
                assert_eq!(gap.kind, GapKind::Unmapped);
            } else {
                read.expect("a claimed page reads");
                let from = (page * PAGE) as usize;
                assert_eq!(&buffer[..n], &flat[from..from + n]);
            }
        }
    }
}

/// Every state of a file's chunk view, pinned against a model of the section
/// table (task FUZZ-F1 fix round 1): over random PE32+ files — sections with
/// raw data shorter than their extent, pages left between sections and
/// past the last one, files cut short and loaded leniently — every byte's
/// state through `chunks` is the model's: `Held` the file's byte where the
/// loader copies one, `Truncated` where a section declares raw data the
/// file is too short to hold, `Zero` elsewhere in the headers' page and the
/// sections' extents, `Unmapped` where neither is. `read_into` and `slice`
/// agree with it on random ranges.
mod chunk_states {
    use super::pe_fixture::{
        Fixture, IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_MEM_READ, SIZE_OF_HEADERS, Section,
    };
    use proptest::prelude::*;
    use rdex::PeImage;
    use rdex::byte_source::{ByteSource, Chunk, GapKind};

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum State {
        Held(u8),
        Zero,
        Unmapped,
        Truncated,
    }

    const PAGE: u32 = 0x1000;

    /// One shape that has every state, so the property above is not only
    /// ever run over shapes that lack one: a section cut short by the file,
    /// a page between sections, a page past the last.
    #[test]
    fn one_file_has_every_state() {
        let mut first = Section::new(
            ".a",
            PAGE,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            vec![7; 0x100],
        );
        first.virtual_size = 0x800;
        let mut second = Section::new(
            ".b",
            3 * PAGE,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            vec![9; 0x400],
        );
        second.virtual_size = 0x800;
        let mut file = Fixture::x64()
            .size_of_image(5 * PAGE)
            .section(first)
            .section(second)
            .build();
        file.truncate(file.len() - 0x100);
        let (image, _) = PeImage::load_lenient(&file).expect("loads leniently");
        let mut seen = [false; 4];
        for chunk in image.chunks(0, image.size_of_image()) {
            seen[match chunk {
                Chunk::Held(_) => 0,
                Chunk::Zero(_) => 1,
                Chunk::Unmapped(_) => 2,
                Chunk::Truncated(_) => 3,
                other => panic!("{other:?}"),
            }] = true;
        }
        assert_eq!(seen, [true; 4], "held, zero, unmapped, truncated");
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 128, ..ProptestConfig::default() })]

        #[test]
        fn every_byte_has_the_state_the_section_table_gives_it(
            shapes in proptest::collection::vec((0u32..2, 0usize..0x700, 0u32..0x1800, any::<u8>()), 1..4),
            tail_pages in 0u32..3,
            cut in 0usize..0x500,
            queries in proptest::collection::vec((0u64..0x9000, 0u64..0x1800), 1..8),
        ) {
            let mut fixture = Fixture::x64();
            let mut at = PAGE;
            // (rva, mapped end, raw pointer, raw size, copied)
            let mut layout = Vec::new();
            let mut raw_ptr = SIZE_OF_HEADERS;
            for (index, &(gap, len, extra, seed)) in shapes.iter().enumerate() {
                let rva = at + gap * PAGE;
                let data: Vec<u8> = (0..len).map(|i| seed.wrapping_add(i as u8) | 1).collect();
                let raw_size = (len as u32).next_multiple_of(0x200);
                let virtual_size = (len as u32).max(1) + extra;
                let mapped = virtual_size.next_multiple_of(PAGE);
                let name = [".a", ".b", ".c", ".d"][index];
                let mut section = Section::new(
                    name,
                    rva,
                    IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
                    data,
                );
                section.virtual_size = virtual_size;
                fixture = fixture.section(section);
                let copied = raw_size.min(mapped);
                layout.push((rva, rva + mapped, raw_ptr, raw_size.min(mapped), copied));
                raw_ptr += raw_size;
                at = rva + mapped;
            }
            let size_of_image = at + tail_pages * PAGE;
            let mut file = fixture.size_of_image(size_of_image).build();
            let keep = file.len().saturating_sub(cut).max(SIZE_OF_HEADERS as usize);
            file.truncate(keep);
            let Ok((image, _)) = PeImage::load_lenient(&file) else {
                return Err(TestCaseError::reject("the lenient loader refuses this shape"));
            };
            prop_assert_eq!(image.size_of_image(), u64::from(size_of_image));

            // The model, byte by byte.
            let first = layout[0].0;
            let headers = SIZE_OF_HEADERS.next_multiple_of(PAGE).min(first);
            let model: Vec<State> = (0..size_of_image)
                .map(|rva| {
                    if rva < headers {
                        return if rva < SIZE_OF_HEADERS && (rva as usize) < file.len() {
                            // The headers as the loader leaves them: it zeroes the raw
                            // pointer of a section with no raw data (as the host does),
                            // so a header byte is the image's, not always the file's.
                            State::Held(image.image().read_array::<1>(rva as usize).expect("inside")[0])
                        } else {
                            State::Zero
                        };
                    }
                    for &(start, end, pointer, declared, copied) in &layout {
                        if start <= rva && rva < end {
                            let offset = rva - start;
                            let in_file = (pointer + offset) as usize;
                            let copies = copied > 0 && offset < copied;
                            return if copies && in_file < file.len() {
                                State::Held(file[in_file])
                            } else if offset < declared && in_file >= file.len() {
                                State::Truncated
                            } else {
                                State::Zero
                            };
                        }
                    }
                    State::Unmapped
                })
                .collect();

            let mut walked = Vec::with_capacity(size_of_image as usize);
            for chunk in image.chunks(0, u64::from(size_of_image)) {
                match &chunk {
                    Chunk::Held(bytes) => walked.extend(bytes.iter().map(|&b| State::Held(b))),
                    Chunk::Zero(n) => walked.extend(std::iter::repeat_n(State::Zero, *n as usize)),
                    Chunk::Unmapped(n) => walked.extend(std::iter::repeat_n(State::Unmapped, *n as usize)),
                    Chunk::Truncated(n) => walked.extend(std::iter::repeat_n(State::Truncated, *n as usize)),
                    other => prop_assert!(false, "a file's image answered {other:?}"),
                }
            }
            // Held zeros the loader copied are held; a held byte of zero and
            // zero fill differ only in state, and the model says which.
            prop_assert_eq!(&walked, &model);

            // The words the loader wrote into the headers: it zeroes the raw
            // pointer of a section with no raw data (as the host does), and
            // the image stores a written field as the aligned 8-byte words
            // that hold it, which `slice` does not lend (`Relocated`). A
            // pointer that is zero already is no write. The model knew the
            // bytes (2f9a353) and not the words (R25 review: the seed
            // `queries = [(0, 345)]` sliced across one).
            let table = 0x40 + 4 + 20 + 240;
            let written: Vec<u64> = layout
                .iter()
                .enumerate()
                .filter(|(_, section)| section.3 == 0)
                .map(|(index, _)| table + index * 40 + 20)
                .filter(|&field| {
                    field + 4 <= SIZE_OF_HEADERS as usize
                        && file.get(field..field + 4).is_some_and(|b| b != [0; 4])
                })
                .map(|field| (field & !7) as u64)
                .collect();
            let in_written = |rva: u64| written.iter().any(|&word| word <= rva && rva < word + 8);

            for (from, len) in queries {
                let end = from.saturating_add(len).min(u64::from(size_of_image));
                let mut buffer = vec![0xAAu8; len as usize];
                let read = image.read_into(from, &mut buffer);
                if from + len > u64::from(size_of_image) {
                    prop_assert_eq!(read.map_err(|gap| gap.kind), Err(GapKind::End));
                    continue;
                }
                let first_bad = (from..end).find(|&rva| {
                    matches!(model[rva as usize], State::Unmapped | State::Truncated)
                });
                match (read, first_bad) {
                    (Ok(()), None) => {
                        for (i, rva) in (from..end).enumerate() {
                            let want = match model[rva as usize] {
                                State::Held(b) => b,
                                _ => 0,
                            };
                            prop_assert_eq!(buffer[i], want);
                        }
                    }
                    (Err(gap), Some(bad)) => {
                        prop_assert_eq!(gap.at, bad);
                        let want = if model[bad as usize] == State::Unmapped {
                            GapKind::Unmapped
                        } else {
                            GapKind::Truncated
                        };
                        prop_assert_eq!(gap.kind, want);
                    }
                    (read, bad) => prop_assert!(false, "read {read:?}, model's first bad byte {bad:?}"),
                }
                let first_written = (from..end).find(|&rva| in_written(rva));
                match image.slice(from, len) {
                    Ok(bytes) => {
                        prop_assert_eq!(first_written, None, "a slice lent a written word");
                        for (i, rva) in (from..end).enumerate() {
                            prop_assert_eq!(model[rva as usize], State::Held(bytes[i]));
                        }
                    }
                    Err(gap) => {
                        prop_assert!(gap.at >= from && gap.at <= end);
                        if let Some(first) = first_written {
                            prop_assert!(gap.at <= first, "the gap at {:#x} is past the written word at {first:#x}", gap.at);
                        }
                        if len > 0 && gap.at < end {
                            let want = if in_written(gap.at) {
                                GapKind::Relocated
                            } else {
                                match model[gap.at as usize] {
                                State::Held(_) => GapKind::Split,
                                State::Zero => GapKind::Zero,
                                State::Unmapped => GapKind::Unmapped,
                                State::Truncated => GapKind::Truncated,
                                }
                            };
                            prop_assert_eq!(gap.kind, want, "at {:#x}", gap.at);
                        }
                    }
                }
            }
        }
    }
}

/// A write that changes nothing stores nothing (fix round 3, M2): the loader
/// zeroes the raw pointer of a section with no raw data, and one already
/// zero is no written word — an unmoved image's headers lend as one slice.
#[test]
fn an_unmoved_image_with_an_empty_section_has_no_written_words() {
    use rdex::byte_source::ByteSource;
    let mut bss = Section::new(
        ".bss",
        pe_fixture::DATA_RVA,
        pe_fixture::IMAGE_SCN_CNT_INITIALIZED_DATA | pe_fixture::IMAGE_SCN_MEM_READ,
        Vec::new(),
    );
    bss.virtual_size = 0x1000;
    let mut file = Fixture::x64()
        .section(Section::text(vec![0xC3; 0x10]))
        .section(bss)
        .build();
    // The builder gives .bss a raw pointer; one a linker leaves at zero is
    // the case: zeroing it again changes nothing.
    let pe = u32::from_le_bytes(file[0x3c..0x40].try_into().unwrap()) as usize;
    let optional_size = u16::from_le_bytes(file[pe + 20..pe + 22].try_into().unwrap()) as usize;
    let pointer = pe + 24 + optional_size + 40 + 20;
    file[pointer..pointer + 4].fill(0);
    let image = PeImage::load(&file).expect("loads");
    assert_eq!(image.image().patch_count(), 0);
    let headers = u64::from(image.size_of_headers());
    assert_eq!(
        image.slice(0, headers).map(<[u8]>::len),
        Ok(headers as usize)
    );
}

/// A moved image read three ways is what `map_into` maps (fix round 3,
/// IMP-3): the chunks, `read_into` and `slice` against the bytes a memory
/// holds after `map_into`, over every byte of every section; a slice over a
/// relocation site is `Relocated` at the site, and one clear of the sites is
/// lent.
#[test]
fn a_moved_image_reads_as_map_into_maps_it() {
    use rdex::byte_source::{ByteSource, Chunk, GapKind};
    use rdex::pe_relocations::IMAGE_REL_BASED_DIR64 as DIR64;
    let mut data = Vec::new();
    for i in 0..64u64 {
        data.extend_from_slice(&(pe_fixture::PREFERRED_BASE_64 + 0x1000 + i).to_le_bytes());
    }
    data.extend_from_slice(&[0x77; 0x200]);
    let sites: Vec<(u16, u16)> = (0..64u16)
        .filter(|i| i % 3 != 1)
        .map(|i| (DIR64, i * 8))
        .collect();
    let fixed_base = Fixture::x64()
        .section(Section::text(vec![0xC3; 0x10]))
        .section(Section::data(data))
        .reloc_blocks_raw(
            &[(pe_fixture::DATA_RVA, 8 + 2 * sites.len() as u32, &sites)],
            &[],
        )
        .build();
    // `DYNAMIC_BASE`, so the moved header's `ImageBase` is written (task
    // IMAGEBASE-FIXED-COLLISION).
    let file = with_dll_characteristics(fixed_base.clone(), DYNAMIC_BASE);
    let moved = pe_fixture::PREFERRED_BASE_64 + 0x7_0000_0000;
    let image = PeImage::load_at(&file, moved).expect("moves");
    // Without `DYNAMIC_BASE` the header keeps the file's bytes: lent whole.
    let kept = PeImage::load_at(&fixed_base, moved).expect("moves");
    let kept_headers = u64::from(kept.size_of_headers());
    assert_eq!(
        kept.slice(0, kept_headers)
            .expect("a fixed-base header is the file's"),
        &fixed_base[..kept_headers as usize]
    );
    assert!(image.image().patch_count() > 0);
    let mut memory: OwnedMemory = OwnedMemory::new();
    image.map_into(&mut memory).expect("maps");
    // The header span too (fix round 4): `ImageBase` there is a written
    // word of a moved image.
    let headers = u64::from(image.size_of_headers());
    let spans = std::iter::once(("the headers".to_string(), 0, headers)).chain(
        image
            .sections()
            .iter()
            .map(|s| (s.name.clone(), u64::from(s.rva), u64::from(s.end_rva()))),
    );
    for (name, start, end) in spans {
        let mut want = vec![0u8; (end - start) as usize];
        memory.read(moved + start, &mut want).expect("mapped");
        let mut walked = Vec::new();
        for chunk in image.chunks(start, end - start) {
            match chunk {
                Chunk::Held(bytes) => walked.extend_from_slice(&bytes),
                Chunk::Zero(n) => walked.resize(walked.len() + n as usize, 0),
                other => panic!("{}: {other:?}", name),
            }
        }
        assert_eq!(walked, want, "{}: the chunks", name);
        let mut read = vec![0u8; want.len()];
        image.read_into(start, &mut read).expect("read_into");
        assert_eq!(read, want, "{}: read_into", name);
    }
    let data_rva = u64::from(pe_fixture::DATA_RVA);
    let gap = image.slice(data_rva, 0x200).expect_err("over the sites");
    assert_eq!((gap.at, gap.kind), (data_rva, GapKind::Relocated));
    // Word 1 is not a site: a slice of it alone is lent, and one running on
    // into word 2 stops there.
    let lent = image.slice(data_rva + 8, 8).expect("clear of the sites");
    assert_eq!(
        lent,
        &(pe_fixture::PREFERRED_BASE_64 + 0x1001).to_le_bytes()
    );
    let gap = image.slice(data_rva + 8, 16).expect_err("into word 2");
    assert_eq!((gap.at, gap.kind), (data_rva + 16, GapKind::Relocated));
    // The moved header's ImageBase is a written word: a slice of the header
    // span stops at it.
    let gap = image.slice(0, headers).expect_err("the moved ImageBase");
    assert_eq!(gap.kind, GapKind::Relocated);
    assert!(gap.at < headers);
    // Past the sites the section's bytes are lent again.
    let tail = image
        .slice(data_rva + 0x200, 0x100)
        .expect("past the sites");
    assert!(tail.iter().all(|&b| b == 0x77));
}

/// A module read back out of a dump with a hole keeps the hole absent (task
/// FUZZ-F1 fix round 2, I1): `from_mapped_memory` over a memory holding an
/// image's pages with one page of `.data` left out answers that page
/// `Absent` — never `Zero` — through `chunks`, `read_into` and `slice`, as
/// `ModuleBytes` over the same memory does. The two agree byte by byte:
/// held bytes are equal, a byte the image calls zero fill reads zero from
/// the memory, and every byte the memory does not hold is `Absent` in the
/// image too — also where no section claims it (the page between `.text`
/// and `.data` here), which the image answered `Unmapped` until task
/// ARCH-AUDIT-3b (O2): an uncaptured page is absent wherever it lies.
#[test]
fn a_dumps_hole_is_absent_through_the_image_and_through_the_memory() {
    use rdex::byte_source::{ByteSource, Chunk, GapKind, ModuleBytes};
    let data: Vec<u8> = (0..0x3000u32).map(|i| (i % 251) as u8 | 1).collect();
    let file = Fixture::x64()
        .section(Section::text(vec![0xC3; 0x10]))
        .section(Section::data(data))
        .size_of_image(0x6000)
        .build();
    let image = PeImage::load(&file).expect("loads");
    let base = image.base();
    let mut memory = OwnedMemory::new();
    image.map_into(&mut memory).expect("maps");
    let data_rva = u64::from(pe_fixture::DATA_RVA);
    let hole = data_rva + 0x1000;
    memory.unmap(base + hole, 0x1000).expect("the hole");
    let back = PeImage::from_mapped_memory(&memory, base).expect("reads back");
    let module = ModuleBytes::new(&memory, base, image.size_of_image());

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum State {
        Byte(u8),
        Zero,
        Absent,
        Unmapped,
    }
    fn walk<'a>(chunks: impl Iterator<Item = Chunk<'a>>) -> Vec<State> {
        let mut states = Vec::new();
        for chunk in chunks {
            match chunk {
                Chunk::Held(bytes) => states.extend(bytes.iter().map(|&b| State::Byte(b))),
                Chunk::Zero(n) => states.extend(std::iter::repeat_n(State::Zero, n as usize)),
                Chunk::Absent(n) => states.extend(std::iter::repeat_n(State::Absent, n as usize)),
                Chunk::Unmapped(n) => {
                    states.extend(std::iter::repeat_n(State::Unmapped, n as usize))
                }
                other => panic!("a dump's module answered {other:?}"),
            }
        }
        states
    }
    let len = image.size_of_image();
    let from_image = walk(back.chunks(0, len));
    let from_memory = walk(module.chunks(0, len));
    assert_eq!(from_image.len(), from_memory.len());
    // The headers are left out: from_mapped_memory rewrites each section's
    // raw pointer and size to its own RVA (its documented answer).
    let first = image
        .sections()
        .iter()
        .map(|s| s.rva as usize)
        .min()
        .unwrap_or(0);
    for (rva, (a, b)) in from_image.iter().zip(&from_memory).enumerate().skip(first) {
        let agree = match (a, b) {
            (State::Byte(x), State::Byte(y)) => x == y,
            (State::Zero, State::Byte(0) | State::Zero) => true,
            (State::Byte(0), State::Zero) => true,
            (State::Absent, State::Absent) => true,
            _ => false,
        };
        assert!(
            agree,
            "RVA {rva:#x}: the image read back answers {a:?}, the memory {b:?}"
        );
    }
    let hole_range = hole as usize..hole as usize + 0x1000;
    assert!(
        from_image[hole_range.clone()]
            .iter()
            .all(|&s| s == State::Absent)
    );
    let mut buffer = [0u8; 0x20];
    let gap = back
        .read_into(hole - 0x10, &mut buffer)
        .expect_err("a read into the hole");
    assert_eq!((gap.at, gap.kind), (hole, GapKind::Absent));
    let gap = back.slice(hole, 8).expect_err("a slice of the hole");
    assert_eq!((gap.at, gap.kind), (hole, GapKind::Absent));
}
