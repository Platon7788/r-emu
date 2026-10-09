//! Reading a PE's debug directory from a hand-built image whose every entry
//! and payload is known before the file exists.
//!
//! `tests/pe_symbolizer_host_oracle.rs` compares `read_pe_debug_directory`
//! and its memory sibling with the host's `ImageDirectoryEntryToDataEx` on
//! four shipped DLLs, which proves the readers read a real linker's layout —
//! `CODEVIEW`, `POGO`, `REPRO` and `EX_DLLCHARACTERISTICS` are all there.
//! What a shipped DLL cannot prove is the negative and the odd: a
//! `VC_FEATURE` entry (MSVC writes one for a `.exe`, not for these DLLs), an
//! entry whose payload is only in the file, a directory that is not whole
//! entries, and the two ceilings. The fixture puts each at a fixed RVA and
//! the assertion names the exact value.

mod pe_fixture;

use pe_fixture::*;
use rdex::{
    DebugEntry, DebugPayload, MAX_DEBUG_ENTRIES, MAX_DEBUG_PAYLOAD_SIZE, PdbInfo, PeImage,
    mapped_data_directory, read_pe_debug_directory, read_pe_debug_directory_from_memory,
};
// The coded refusal, through the facade (R30-CODES).
use rdex::facts::{
    DebugRange, PeDebugError, read_pe_debug_directory_from_memory_typed,
    read_pe_debug_directory_typed,
};
use remu64::Permission;
use remu64::memory::{MemoryTrait as _, OwnedMemory};

const GUID: [u8; 16] = [
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
];

fn pogo_payload() -> Vec<u8> {
    let mut bytes = 0x4C54_4347u32.to_le_bytes().to_vec();
    bytes.extend_from_slice(&TEXT_RVA.to_le_bytes());
    bytes.extend_from_slice(&0x30u32.to_le_bytes());
    bytes.extend_from_slice(b".text$mn\0\0\0\0");
    bytes.extend_from_slice(&RDATA_RVA.to_le_bytes());
    bytes.extend_from_slice(&0x100u32.to_le_bytes());
    bytes.extend_from_slice(b".rdata\0\0");
    bytes
}

fn repro_payload() -> Vec<u8> {
    let mut bytes = 32u32.to_le_bytes().to_vec();
    bytes.extend_from_slice(&[0x5a; 32]);
    bytes
}

fn vc_feature_payload() -> Vec<u8> {
    let mut bytes = Vec::new();
    for value in [0u32, 17, 17, 0, 17] {
        bytes.extend_from_slice(&value.to_le_bytes());
    }
    bytes
}

/// One of each decoded kind, one raw kind, and one entry with no payload.
fn six_entries() -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    (
        rsds_record(GUID, 7, "C:\\build\\fixture.pdb"),
        pogo_payload(),
        repro_payload(),
        vc_feature_payload(),
    )
}

fn six_entry_image() -> (Vec<u8>, DebugBlob) {
    let (rsds, pogo, repro, vc) = six_entries();
    let blob = build_debug_blob(
        RDATA_RVA,
        &[
            (2, 0x6000_0001, 0x1600, Some(&rsds)),
            (13, 0x6000_0002, 0x1650, Some(&pogo)),
            (16, 0x6000_0003, 0x1680, Some(&repro)),
            (12, 0x6000_0004, 0x16b0, Some(&vc)),
            (20, 0x6000_0005, 0x16d0, Some(&[0x81, 0, 0, 0])),
            (14, 0x6000_0006, 0x16e0, None),
        ],
    );
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    let file = Fixture::x64()
        .section(Section::text(code.finish()))
        .debug_directory(&blob)
        .build();
    (file, blob)
}

fn expected(blob: &DebugBlob) -> Vec<DebugEntry> {
    let (rsds, pogo, repro, vc) = six_entries();
    let sizes = [rsds.len(), pogo.len(), repro.len(), vc.len(), 4, 0];
    let payloads = [
        DebugPayload::CodeView(PdbInfo {
            guid: GUID,
            age: 7,
            filename: "C:\\build\\fixture.pdb".into(),
        }),
        DebugPayload::Pogo(vec![
            (TEXT_RVA, 0x30, ".text$mn".into()),
            (RDATA_RVA, 0x100, ".rdata".into()),
        ]),
        DebugPayload::Repro(vec![0x5a; 32]),
        DebugPayload::VcFeature([0, 17, 17, 0, 17]),
        DebugPayload::ExDllCharacteristics(0x81),
        DebugPayload::Other(Vec::new()),
    ];
    let kinds = [2, 13, 16, 12, 20, 14];
    let file_offsets = [0x1600, 0x1650, 0x1680, 0x16b0, 0x16d0, 0x16e0];
    (0..6)
        .map(|index| DebugEntry {
            kind: kinds[index],
            rva: blob.payload_rvas[index],
            file_offset: file_offsets[index],
            size: sizes[index] as u32,
            time_date_stamp: 0x6000_0001 + index as u32,
            payload: payloads[index].clone(),
        })
        .collect()
}

/// The image as a guest would hold it, in one writable mapping so a test
/// can corrupt one field after the fact.
fn mapped_writable(image: &PeImage) -> OwnedMemory {
    let mut memory = OwnedMemory::new();
    memory
        .map(
            image.base(),
            image.image().len(),
            Permission::READ | Permission::WRITE,
        )
        .unwrap();
    memory
        .write(image.base(), &image.image().to_flat())
        .unwrap();
    memory
}

#[test]
fn every_entry_is_read_with_its_fields_and_its_payload_decoded_by_type() {
    let (file, blob) = six_entry_image();
    let image = PeImage::load(&file).unwrap();
    let entries = read_pe_debug_directory(&image).unwrap();
    assert_eq!(entries, expected(&blob));
    assert_eq!(
        entries[5].rva, 0,
        "an entry with no mapped payload keeps AddressOfRawData = 0 and its file offset"
    );
}

#[test]
fn the_memory_reader_reads_the_mapped_image_as_the_file_reader_does() {
    let (file, _) = six_entry_image();
    let image = PeImage::load(&file).unwrap();
    let mut memory = OwnedMemory::new();
    image.map_into(&mut memory).unwrap();
    assert_eq!(
        read_pe_debug_directory_from_memory(&memory, image.base()).unwrap(),
        read_pe_debug_directory(&image).unwrap()
    );
}

#[test]
fn an_image_with_no_debug_directory_reads_as_no_entries() {
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    let file = Fixture::x64().section(Section::text(code.finish())).build();
    let image = PeImage::load(&file).unwrap();
    assert_eq!(read_pe_debug_directory(&image).unwrap(), Vec::new());
    let mut memory = OwnedMemory::new();
    image.map_into(&mut memory).unwrap();
    assert_eq!(
        read_pe_debug_directory_from_memory(&memory, image.base()).unwrap(),
        Vec::new()
    );
}

/// A PE32 image's debug directory is the same layout, read at the PE32
/// optional header's directory offset.
#[test]
fn a_pe32_image_reads_the_same_entries() {
    let rsds = rsds_record(GUID, 1, "x.pdb");
    let blob = build_debug_blob(RDATA_RVA, &[(2, 1, 2, Some(&rsds))]);
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    let file = Fixture::x86()
        .section(Section::text(code.finish()))
        .debug_directory(&blob)
        .build();
    let image = PeImage::load(&file).unwrap();
    let from_file = read_pe_debug_directory(&image).unwrap();
    assert_eq!(from_file.len(), 1);
    assert!(matches!(from_file[0].payload, DebugPayload::CodeView(ref info) if info.age == 1));
    let mut memory = OwnedMemory::new();
    image.map_into(&mut memory).unwrap();
    assert_eq!(
        read_pe_debug_directory_from_memory(&memory, image.base()).unwrap(),
        from_file
    );
}

#[test]
fn a_directory_that_is_not_whole_entries_is_refused_naming_the_entry_size() {
    let (rsds, ..) = six_entries();
    let blob = build_debug_blob(RDATA_RVA, &[(2, 1, 2, Some(&rsds))]);
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    let file = Fixture::x64()
        .section(Section::text(code.finish()))
        .section(Section::rdata(blob.bytes.clone()))
        .directory(DIRECTORY_DEBUG, blob.rva, blob.directory_size + 1)
        .build();
    let image = PeImage::load(&file).unwrap();
    let error = read_pe_debug_directory(&image).unwrap_err().to_string();
    assert!(
        error.contains("0x1d") && error.contains("28-byte"),
        "the refusal must name the declared size and the entry size: {error}"
    );
}

#[test]
fn more_entries_than_the_ceiling_are_refused_naming_it() {
    let specs: Vec<DebugSpec<'_>> = (0..=MAX_DEBUG_ENTRIES as u32)
        .map(|index| (14u32, index, 0u32, None))
        .collect();
    let blob = build_debug_blob(RDATA_RVA, &specs);
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    let file = Fixture::x64()
        .section(Section::text(code.finish()))
        .debug_directory(&blob)
        .build();
    let image = PeImage::load(&file).unwrap();
    let error = read_pe_debug_directory(&image).unwrap_err().to_string();
    assert!(
        error.contains("65 entries") && error.contains("MAX_DEBUG_ENTRIES"),
        "{error}"
    );
    let memory = mapped_writable(&image);
    let error = read_pe_debug_directory_from_memory(&memory, image.base())
        .unwrap_err()
        .to_string();
    assert!(error.contains("MAX_DEBUG_ENTRIES"), "{error}");
}

/// The two payload bounds, on the mapped image with one field rewritten:
/// a size above the cap is refused before anything is allocated, and a
/// payload that would end past `SizeOfImage` is refused naming both.
#[test]
fn a_payload_above_the_cap_or_past_the_image_is_refused_naming_the_numbers() {
    let (file, _) = six_entry_image();
    let image = PeImage::load(&file).unwrap();
    let base = image.base();
    // Entry 0's SizeOfData is at RDATA_RVA + 16.
    let size_field = base + u64::from(RDATA_RVA) + 16;

    let mut memory = mapped_writable(&image);
    memory
        .write(size_field, &(MAX_DEBUG_PAYLOAD_SIZE + 1).to_le_bytes())
        .unwrap();
    let error = read_pe_debug_directory_from_memory(&memory, base)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("entry 0")
            && error.contains("0x10001")
            && error.contains("MAX_DEBUG_PAYLOAD_SIZE"),
        "{error}"
    );

    let mut memory = mapped_writable(&image);
    memory.write(size_field, &0x3000u32.to_le_bytes()).unwrap();
    let error = read_pe_debug_directory_from_memory(&memory, base)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("entry 0")
            && error.contains("0x3000")
            && error.contains(&format!("SizeOfImage {SIZE_OF_IMAGE:#x}")),
        "{error}"
    );
}

/// A payload the memory does not hold — the page a dump did not capture —
/// is an error naming the range, never a list with that entry's payload
/// missing.
#[test]
fn a_payload_the_memory_does_not_hold_is_an_error_not_a_shorter_list() {
    let (file, _) = six_entry_image();
    let image = PeImage::load(&file).unwrap();
    let base = image.base();
    let mut memory = mapped_writable(&image);
    // Point entry 0's payload at a page the mapping does not include.
    let rva_field = base + u64::from(RDATA_RVA) + 20;
    memory.write(rva_field, &0x4800u32.to_le_bytes()).unwrap();
    memory.unmap(base + 0x4000, 0x1000).unwrap();
    let error = read_pe_debug_directory_from_memory(&memory, base).unwrap_err();
    let error = format!("{error:#}");
    assert!(
        error.contains("entry 0") && error.contains("RVA 0x4800"),
        "{error}"
    );
}

/// The debug slot is read only if the optional header declares it:
/// `NumberOfRvaAndSizes` rewritten to six leaves slot 6 undeclared, and the
/// non-zero bytes still sitting where it would be are not a directory.
#[test]
fn an_undeclared_debug_slot_is_no_directory_whatever_its_bytes_say() {
    let (file, _) = six_entry_image();
    let image = PeImage::load(&file).unwrap();
    let base = image.base();
    let mut memory = mapped_writable(&image);
    let count_field = base + Fixture::x64().directory_entry_offset(0) as u64 - 4;
    assert_eq!(memory.read_u32(count_field).unwrap(), 16);

    memory.write(count_field, &6u32.to_le_bytes()).unwrap();
    assert_eq!(mapped_data_directory(&memory, base, 6).unwrap(), None);
    assert_eq!(
        read_pe_debug_directory_from_memory(&memory, base).unwrap(),
        Vec::new()
    );

    memory.write(count_field, &7u32.to_le_bytes()).unwrap();
    assert_eq!(
        mapped_data_directory(&memory, base, 6).unwrap(),
        Some((RDATA_RVA, 6 * 28))
    );
    assert_eq!(
        read_pe_debug_directory_from_memory(&memory, base)
            .unwrap()
            .len(),
        6
    );
}

/// A declared slot with either half zero is no directory: `VirtualAddress`
/// 0 beside a non-zero `Size` is not read as six entries at RVA 0 (the
/// headers), and a `Size` of 0 beside the real RVA is no entries. Each half
/// alone decides (FACTS20 mutation sweep: `||` with `&&` in
/// `mapped_debug_slot` survived without the first case).
#[test]
fn a_debug_slot_with_either_half_zero_is_no_directory() {
    let (file, _) = six_entry_image();
    let image = PeImage::load(&file).unwrap();
    let base = image.base();
    let slot = base + Fixture::x64().directory_entry_offset(DIRECTORY_DEBUG) as u64;
    for (rva, size) in [(0u32, 6 * 28u32), (RDATA_RVA, 0)] {
        let mut memory = mapped_writable(&image);
        memory.write(slot, &rva.to_le_bytes()).unwrap();
        memory.write(slot + 4, &size.to_le_bytes()).unwrap();
        assert_eq!(
            mapped_data_directory(&memory, base, DIRECTORY_DEBUG).unwrap(),
            Some((rva, size))
        );
        assert_eq!(
            read_pe_debug_directory_from_memory_typed(&memory, base),
            Ok(Vec::new()),
            "slot ({rva:#x}, {size:#x})"
        );
    }
}

// ===========================================================================
// The symbolizer's PDB key survives an unrelated entry the public reader
// refuses the directory over (task-7 review, M1)
// ===========================================================================

/// A process holding exactly one module: the fixture, at its own base.
struct FixtureProcess {
    base: u64,
    size: u64,
}

impl rdex::ProcessTrait for FixtureProcess {
    fn get_module_by_name(&self, _name: &str) -> Option<rdex::ModuleInfo> {
        None
    }
    fn get_module_base_address(&self, _name: &str) -> Option<u64> {
        None
    }
    fn list_modules(&self) -> Vec<rdex::ModuleInfo> {
        vec![rdex::ModuleInfo {
            name: "fixture.dll".into(),
            base_address: self.base,
            size: self.size,
            path: None,
        }]
    }
    fn find_module_for_address(&self, _address: u64) -> Option<rdex::ModuleHit> {
        None
    }
    fn create_memory(&self) -> anyhow::Result<rdex::process_trait::VmMemory> {
        Ok(std::sync::Arc::new(OwnedMemory::new()))
    }
    fn get_teb_address(&self) -> anyhow::Result<u64> {
        Ok(0)
    }
    fn get_architecture(&self) -> rdex::ProcessArchitecture {
        rdex::ProcessArchitecture::X64
    }
}

fn pdb_key_of(memory: &OwnedMemory, image: &PeImage) -> Option<PdbInfo> {
    let mut symbolizer = rdex::pe_symbolizer::PeSymbolizer::new(FixtureProcess {
        base: image.base(),
        size: image.size_of_image(),
    });
    let _ = rdex::symbolizer::Symbolizer::resolve_address(&mut symbolizer, memory, image.base());
    symbolizer.get_pdb_info(image.base()).cloned()
}

/// `[RSDS, FPO]`, the FPO payload declared at 80 KiB: over
/// `MAX_DEBUG_PAYLOAD_SIZE`, and so the public reader's named refusal — while
/// the symbolizer, which asks for CodeView only, still answers the PDB key.
#[test]
fn the_symbolizer_answers_the_pdb_key_beside_an_fpo_table_over_the_cap() {
    let rsds = rsds_record(GUID, 9, "C:\\build\\fpo.pdb");
    let fpo = [0u8; 16];
    let blob = build_debug_blob(
        RDATA_RVA,
        &[(2, 1, 0x1600, Some(&rsds)), (3, 2, 0x1640, Some(&fpo))],
    );
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    let file = Fixture::x64()
        .section(Section::text(code.finish()))
        .debug_directory(&blob)
        .build();
    let image = PeImage::load(&file).unwrap();
    let base = image.base();
    let mut memory = mapped_writable(&image);
    // Entry 1's SizeOfData: 80 KiB.
    let size_field = base + u64::from(RDATA_RVA) + 28 + 16;
    memory
        .write(size_field, &0x1_4000u32.to_le_bytes())
        .unwrap();

    let error = read_pe_debug_directory_from_memory(&memory, base)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("entry 1") && error.contains("MAX_DEBUG_PAYLOAD_SIZE"),
        "{error}"
    );
    assert_eq!(
        pdb_key_of(&memory, &image),
        Some(PdbInfo {
            guid: GUID,
            age: 9,
            filename: "C:\\build\\fpo.pdb".into()
        }),
        "the PDB key is the RSDS record, and the FPO entry the public reader refuses over must not deny it"
    );
}

/// `[RSDS, POGO]` with the POGO payload on a page the memory does not hold —
/// a dump that captured the RSDS page and not the next one. The public
/// reader refuses naming the range; the symbolizer never reads that page.
#[test]
fn the_symbolizer_answers_the_pdb_key_when_a_later_payloads_page_is_absent() {
    let rsds = rsds_record(GUID, 4, "C:\\build\\absent.pdb");
    let pogo = pogo_payload();
    let blob = build_debug_blob(
        RDATA_RVA,
        &[(2, 1, 0x1600, Some(&rsds)), (13, 2, 0x1640, Some(&pogo))],
    );
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    let file = Fixture::x64()
        .section(Section::text(code.finish()))
        .debug_directory(&blob)
        .section(Section::data(pogo.clone()))
        .build();
    let image = PeImage::load(&file).unwrap();
    let base = image.base();
    let mut memory = mapped_writable(&image);
    // Point entry 1's payload at the copy in `.data`, then drop that page.
    let rva_field = base + u64::from(RDATA_RVA) + 28 + 20;
    memory.write(rva_field, &DATA_RVA.to_le_bytes()).unwrap();
    memory.unmap(base + u64::from(DATA_RVA), 0x1000).unwrap();

    let error = read_pe_debug_directory_from_memory(&memory, base).unwrap_err();
    let error = format!("{error:#}");
    assert!(
        error.contains("entry 1") && error.contains(&format!("RVA {DATA_RVA:#x}")),
        "{error}"
    );
    assert_eq!(
        pdb_key_of(&memory, &image).map(|info| info.age),
        Some(4),
        "the RSDS page is captured; the POGO page is not, and the symbolizer must not need it"
    );
}

// ===========================================================================
// R30-CODES: one coded refusal per `PeDebugError` variant, each triggered
// from bytes, through the facade
// ===========================================================================

/// The memory reader's refusal of `memory` at `base`, typed.
fn refused_in_memory(memory: &OwnedMemory, base: u64) -> PeDebugError {
    read_pe_debug_directory_from_memory_typed(memory, base)
        .expect_err("the fixture is built to be refused")
}

#[test]
fn pe0236_headers_that_are_not_a_pe_are_refused_as_headers() {
    let base = 0x7000_0000u64;
    let mut memory = OwnedMemory::new();
    memory.map(base, 0x1000, Permission::READ).unwrap();
    let error = refused_in_memory(&memory, base);
    assert!(
        matches!(error, PeDebugError::Headers { base: b, ref reason } if b == base && reason.contains("MZ")),
        "{error:?}"
    );
    assert_eq!(error.code(), "PE0236");
    // The `anyhow` door's error is the same value.
    let error = read_pe_debug_directory_from_memory(&memory, base).unwrap_err();
    assert_eq!(
        error.downcast_ref::<PeDebugError>().map(PeDebugError::code),
        Some("PE0236")
    );
}

#[test]
fn pe0237_a_directory_that_is_not_whole_entries() {
    let (rsds, ..) = six_entries();
    let blob = build_debug_blob(RDATA_RVA, &[(2, 1, 2, Some(&rsds))]);
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    let file = Fixture::x64()
        .section(Section::text(code.finish()))
        .section(Section::rdata(blob.bytes.clone()))
        .directory(DIRECTORY_DEBUG, blob.rva, blob.directory_size + 1)
        .build();
    let image = PeImage::load(&file).unwrap();
    let error = read_pe_debug_directory_typed(&image).unwrap_err();
    assert_eq!(
        error,
        PeDebugError::NotWholeEntries {
            image: "this image".into(),
            rva: blob.rva,
            size: blob.directory_size + 1,
        }
    );
    assert_eq!(error.code(), "PE0237");
    let refusal = error.to_refusal();
    assert_eq!(
        (refusal.code, refusal.severity),
        ("PE0237", rdex::facts::Severity::Refused)
    );
}

#[test]
fn pe0238_more_entries_than_the_ceiling() {
    let specs: Vec<DebugSpec<'_>> = (0..=MAX_DEBUG_ENTRIES as u32)
        .map(|index| (14u32, index, 0u32, None))
        .collect();
    let blob = build_debug_blob(RDATA_RVA, &specs);
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    let file = Fixture::x64()
        .section(Section::text(code.finish()))
        .debug_directory(&blob)
        .build();
    let image = PeImage::load(&file).unwrap();
    let error = read_pe_debug_directory_typed(&image).unwrap_err();
    assert!(
        matches!(error, PeDebugError::TooManyEntries { count, cap, .. } if count as usize == MAX_DEBUG_ENTRIES + 1 && cap == MAX_DEBUG_ENTRIES),
        "{error:?}"
    );
    assert_eq!(error.code(), "PE0238");
}

/// Entry 0 (the `RSDS` one, type 2) with its `SizeOfData` and
/// `AddressOfRawData` rewritten, in a mapped copy of the six-entry fixture.
fn six_entries_with_entry_0(size: u32, rva: u32) -> (OwnedMemory, u64) {
    let (file, _) = six_entry_image();
    let image = PeImage::load(&file).unwrap();
    let base = image.base();
    let mut memory = mapped_writable(&image);
    let entry = base + u64::from(RDATA_RVA);
    memory.write(entry + 16, &size.to_le_bytes()).unwrap();
    memory.write(entry + 20, &rva.to_le_bytes()).unwrap();
    (memory, base)
}

#[test]
fn pe0239_a_payload_whose_rva_plus_size_overflows() {
    let (memory, base) = six_entries_with_entry_0(0x200, 0xffff_ff00);
    let error = refused_in_memory(&memory, base);
    assert_eq!(
        error,
        PeDebugError::OverflowsRva {
            image: format!("the module mapped at {base:#x}"),
            range: DebugRange::Payload { index: 0, kind: 2 },
            rva: 0xffff_ff00,
            size: 0x200,
        }
    );
    assert_eq!(error.code(), "PE0239");
    assert!(
        error.to_string().contains("overflow a 32-bit RVA"),
        "{error}"
    );
}

#[test]
fn pe0240_a_payload_past_size_of_image() {
    let (memory, base) = six_entries_with_entry_0(0x3000, 0x2600);
    let error = refused_in_memory(&memory, base);
    assert!(
        matches!(error, PeDebugError::OutsideImage { range: DebugRange::Payload { index: 0, kind: 2 }, rva: 0x2600, size: 0x3000, size_of_image, .. } if size_of_image == SIZE_OF_IMAGE),
        "{error:?}"
    );
    assert_eq!(error.code(), "PE0240");
}

#[test]
fn pe0241_a_payload_above_the_ceiling() {
    let (memory, base) = six_entries_with_entry_0(MAX_DEBUG_PAYLOAD_SIZE + 1, 0x2600);
    let error = refused_in_memory(&memory, base);
    assert!(
        matches!(error, PeDebugError::PayloadAboveCeiling { index: 0, kind: 2, size, cap, .. } if size == MAX_DEBUG_PAYLOAD_SIZE + 1 && cap == MAX_DEBUG_PAYLOAD_SIZE),
        "{error:?}"
    );
    assert_eq!(error.code(), "PE0241");
}

/// The header page alone, mapped two pages below the top of the address
/// space: the directory's RVA (`RDATA_RVA`, `0x2000`) is inside
/// `SizeOfImage`, and `base + 0x2000` is 2^64.
#[test]
fn pe0242_an_entry_above_the_top_of_the_address_space() {
    let (file, _) = six_entry_image();
    let image = PeImage::load(&file).unwrap();
    let base = 0xffff_ffff_ffff_e000u64;
    let mut memory = OwnedMemory::new();
    memory
        .map(base, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    memory
        .write(base, &image.image().to_flat()[..0x1000])
        .unwrap();
    let error = refused_in_memory(&memory, base);
    assert_eq!(
        error,
        PeDebugError::RvaAboveBase {
            image: format!("the module mapped at {base:#x}"),
            range: DebugRange::Entry { index: 0 },
            base,
            rva: RDATA_RVA,
        }
    );
    assert_eq!(error.code(), "PE0242");
}

#[test]
fn pe0243_a_payload_on_a_page_the_memory_does_not_hold() {
    let (mut memory, base) = six_entries_with_entry_0(0x10, 0x4800);
    memory.unmap(base + 0x4000, 0x1000).unwrap();
    let error = refused_in_memory(&memory, base);
    assert!(
        matches!(
            error,
            PeDebugError::Unreadable {
                range: DebugRange::Payload { index: 0, kind: 2 },
                rva: 0x4800,
                size: 0x10,
                ..
            }
        ),
        "{error:?}"
    );
    assert_eq!(error.code(), "PE0243");
}

// ===========================================================================
// The three ceilings at their exact value (FACTS20 mutation sweep: `>` with
// `>=` survived at each, because every test stood one past the bound)
// ===========================================================================

/// Exactly [`MAX_DEBUG_ENTRIES`] entries are read; one more is `PE0238`
/// (`pe0238_more_entries_than_the_ceiling`).
#[test]
fn exactly_the_entry_ceiling_is_read() {
    let specs: Vec<DebugSpec<'_>> = (0..MAX_DEBUG_ENTRIES as u32)
        .map(|index| (14u32, index, 0u32, None))
        .collect();
    let blob = build_debug_blob(RDATA_RVA, &specs);
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    let file = Fixture::x64()
        .section(Section::text(code.finish()))
        .debug_directory(&blob)
        .build();
    let image = PeImage::load(&file).unwrap();
    assert_eq!(
        read_pe_debug_directory_typed(&image).map(|entries| entries.len()),
        Ok(MAX_DEBUG_ENTRIES)
    );
}

/// A payload of exactly [`MAX_DEBUG_PAYLOAD_SIZE`] bytes is under the
/// ceiling: in this `0x5000`-byte image it is refused for running past
/// `SizeOfImage` (`PE0240`), not for its size (`PE0241`).
#[test]
fn a_payload_of_exactly_the_ceiling_is_judged_by_the_image_not_the_ceiling() {
    let (memory, base) = six_entries_with_entry_0(MAX_DEBUG_PAYLOAD_SIZE, 0x2600);
    let error = refused_in_memory(&memory, base);
    assert!(
        matches!(error, PeDebugError::OutsideImage { range: DebugRange::Payload { index: 0, kind: 2 }, rva: 0x2600, size, .. } if size == MAX_DEBUG_PAYLOAD_SIZE),
        "{error:?}"
    );
    assert_eq!(error.code(), "PE0240");
}

/// A payload ending exactly at `SizeOfImage` is inside the image and is
/// read; one byte longer is `PE0240`.
#[test]
fn a_payload_ending_exactly_at_size_of_image_is_read() {
    let (memory, base) = six_entries_with_entry_0(0x10, SIZE_OF_IMAGE - 0x10);
    let entries = read_pe_debug_directory_from_memory_typed(&memory, base).unwrap();
    assert_eq!(
        (entries.len(), entries[0].rva, entries[0].size),
        (6, SIZE_OF_IMAGE - 0x10, 0x10)
    );

    let (memory, base) = six_entries_with_entry_0(0x11, SIZE_OF_IMAGE - 0x10);
    let error = refused_in_memory(&memory, base);
    assert!(
        matches!(error, PeDebugError::OutsideImage { size: 0x11, size_of_image, .. } if size_of_image == SIZE_OF_IMAGE),
        "{error:?}"
    );
}
