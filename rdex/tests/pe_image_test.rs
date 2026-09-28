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
    let file = relocatable_image();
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
    // the Windows loader rewrites and which this loader rewrites for the same
    // reason. Asserted rather than merely excused.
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

/// The 32-bit half of the same check. `HIGHLOW` is what every PE32 image uses,
/// and a loader tested only on x64 would never execute that arm.
#[test]
fn a_pe32_image_rebases_through_highlow_relocations() {
    let mut code = vec![0x90u8; 0x100];
    code[0x10..0x14].copy_from_slice(&0x1000_1234u32.to_le_bytes());
    let file = PeBuilder::x86()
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
        .build();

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
