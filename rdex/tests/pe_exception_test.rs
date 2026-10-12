//! Reading a PE's exception directory (`.pdata`) from a hand-built image whose
//! every entry is known before the file exists.
//!
//! `read_pe_exception_directory` is walked on `kernel32.dll` in its own unit
//! test and compared entry-for-entry with the host's `RtlLookupFunctionTable`
//! in `pe_exception_host_oracle.rs`; that proves it reads a real linker's
//! table. What a real image cannot prove is the *negative* cases — a PE32
//! image that declares the directory, a size that is not a whole number of
//! entries, a table that is not sorted — because a shipped DLL has whatever
//! the linker gave it and a linker never emits those. The fixture puts each
//! shape at a fixed RVA and the assertion names the exact value.

mod pe_fixture;

use pe_fixture::*;
use rdex::{PeImage, PeRuntimeFunction, lookup_runtime_function, read_pe_exception_directory};

/// Three functions, contiguous then with a gap: `[0x1000, 0x1020)`,
/// `[0x1020, 0x1050)`, `[0x1060, 0x1070)`. The gap between the second and the
/// third is what makes "none between entries" a real case rather than an
/// address that is also some entry's `begin`.
const THREE: [(u32, u32, u32); 3] = [
    (TEXT_RVA, TEXT_RVA + 0x20, RDATA_RVA),
    (TEXT_RVA + 0x20, TEXT_RVA + 0x50, RDATA_RVA + 0x10),
    (TEXT_RVA + 0x60, TEXT_RVA + 0x70, RDATA_RVA + 0x20),
];

fn as_entries(raw: &[(u32, u32, u32)]) -> Vec<PeRuntimeFunction> {
    raw.iter()
        .map(|&(begin, end, unwind_info)| PeRuntimeFunction {
            begin,
            end,
            unwind_info,
        })
        .collect()
}

fn code() -> Vec<u8> {
    let mut code = Asm::at(TEXT_RVA);
    code.zero_eax().ret();
    code.finish()
}

fn x64_image_with_pdata(blob: &[u8]) -> Vec<u8> {
    Fixture::x64()
        .section(Section::text(code()))
        .exception_directory(PDATA_RVA, blob)
        .build()
}

#[test]
fn three_entries_are_read_back_in_file_order() {
    let file = x64_image_with_pdata(&build_exception_blob(&THREE));
    let image = PeImage::load(&file).unwrap();
    let table = read_pe_exception_directory(&image).unwrap();
    assert_eq!(table, as_entries(&THREE));
}

#[test]
fn an_image_with_no_exception_directory_reads_as_an_empty_table() {
    let file = Fixture::x64().section(Section::text(code())).build();
    let image = PeImage::load(&file).unwrap();
    assert_eq!(read_pe_exception_directory(&image).unwrap(), Vec::new());
}

/// x86 unwinds through the stack (`FS:[0]`), not through `.pdata`; a PE32
/// image that declares the directory anyway is not read, and is not an error
/// either — the same answer as an absent directory.
#[test]
fn a_pe32_image_that_declares_the_directory_reads_as_empty_and_does_not_error() {
    let file = Fixture::x86()
        .section(Section::text(code()))
        .exception_directory(PDATA_RVA, &build_exception_blob(&THREE))
        .build();
    let image = PeImage::load(&file).unwrap();
    assert!(
        image
            .data_directory(DIRECTORY_EXCEPTION)
            .is_some_and(|(_, size)| size == 36),
        "the fixture must really declare the directory, or this proves nothing"
    );
    assert_eq!(
        read_pe_exception_directory(&image).unwrap(),
        Vec::new(),
        "a PE32 image has no RUNTIME_FUNCTION table to read"
    );
}

#[test]
fn a_size_that_is_not_a_whole_number_of_entries_is_refused_naming_the_size() {
    let mut blob = build_exception_blob(&THREE);
    blob.push(0);
    let file = x64_image_with_pdata(&blob);
    let image = PeImage::load(&file).unwrap();
    let error = read_pe_exception_directory(&image)
        .expect_err("37 bytes is not a whole number of 12-byte entries")
        .to_string();
    assert!(
        error.contains("0x25") && error.contains("multiple of the 12-byte RUNTIME_FUNCTION"),
        "the refusal must name the declared size and the rule it breaks, but said: {error}"
    );
}

#[test]
fn lookup_finds_the_middle_entry_and_says_none_between_and_past_the_table() {
    let file = x64_image_with_pdata(&build_exception_blob(&THREE));
    let image = PeImage::load(&file).unwrap();
    let table = read_pe_exception_directory(&image).unwrap();
    let middle = &table[1];

    assert_eq!(
        lookup_runtime_function(&table, middle.begin),
        Some(middle),
        "begin is inside the entry"
    );
    assert_eq!(
        lookup_runtime_function(&table, middle.begin + 1),
        Some(middle),
        "begin + 1 is inside the entry"
    );
    assert_eq!(
        lookup_runtime_function(&table, middle.end - 1),
        Some(middle),
        "end - 1 is the last byte inside the entry"
    );
    assert_eq!(
        lookup_runtime_function(&table, middle.end),
        None,
        "end is one past the entry and the next entry starts later: none"
    );
    assert_eq!(
        lookup_runtime_function(&table, table[0].end),
        Some(middle),
        "the first entry's end is the middle entry's begin: contiguous functions hand over exactly there"
    );
    assert_eq!(
        lookup_runtime_function(&table, table[2].end),
        None,
        "one past the last entry: none"
    );
    assert_eq!(
        lookup_runtime_function(&table, u32::MAX),
        None,
        "far past the last entry: none"
    );
    assert_eq!(
        lookup_runtime_function(&table, table[0].begin - 1),
        None,
        "before the first entry: none"
    );
}

#[test]
fn an_unsorted_table_is_refused_naming_the_first_out_of_order_index() {
    let mut swapped = THREE;
    swapped.swap(1, 2);
    let file = x64_image_with_pdata(&build_exception_blob(&swapped));
    let image = PeImage::load(&file).unwrap();
    let error = read_pe_exception_directory(&image)
        .expect_err("entry 2 begins before entry 1")
        .to_string();
    assert!(
        error.contains("not sorted by BeginAddress")
            && error.contains("entry 2 begins at RVA 0x1020, not after entry 1's 0x1060"),
        "the refusal must name the first out-of-order index and both RVAs, but said: {error}"
    );
}

/// Two entries with the same `begin` are a tie, and a tie is an error rather
/// than a table the binary search would answer from by luck.
#[test]
fn a_duplicate_begin_is_refused_as_unsorted() {
    let duplicated = [THREE[0], THREE[0], THREE[2]];
    let file = x64_image_with_pdata(&build_exception_blob(&duplicated));
    let image = PeImage::load(&file).unwrap();
    let error = read_pe_exception_directory(&image)
        .expect_err("two entries beginning at the same RVA")
        .to_string();
    assert!(
        error.contains("entry 1 begins at RVA 0x1000, not after entry 0's 0x1000"),
        "{error}"
    );
}

// ===========================================================================
// Task ARCH-AUDIT-3a: one body over a module source. Each test here was red
// on the two bodies it replaced.
// ===========================================================================

mod one_body {
    use super::*;
    use rdex::MAX_EXCEPTION_DIRECTORY_SIZE;
    use rdex::pe_exception::{
        PeExceptionError, read_pe_exception_directory_from_memory_typed,
        read_pe_exception_directory_typed,
    };
    use remu64::memory::{MemoryTrait as _, OwnedMemory};

    fn mapped(image: &PeImage) -> OwnedMemory {
        let mut memory = OwnedMemory::new();
        image.map_into(&mut memory).unwrap();
        memory
    }

    /// E1: the ceiling on the directory's size applies to the file door
    /// too. The smallest whole table above it, inside a `SizeOfImage` that holds
    /// it, was decoded by the file door (zero fill: refused only as
    /// unsorted, after reading as far as the second entry) and refused by
    /// the memory door by its ceiling; both refuse by the ceiling now.
    #[test]
    fn the_ceiling_on_the_directory_size_applies_to_both_doors() {
        let size = (MAX_EXCEPTION_DIRECTORY_SIZE / 12 + 1) * 12;
        let file = Fixture::x64()
            .section(Section::text(code()))
            .size_of_image(0x10_0000 + size.next_multiple_of(0x1000))
            .directory(DIRECTORY_EXCEPTION, 0x10_0000, size)
            .build();
        let image = PeImage::load(&file).unwrap();
        let file_door = read_pe_exception_directory_typed(&image);
        assert!(
            matches!(file_door, Err(PeExceptionError::AboveCeiling { size: s, .. }) if s == size),
            "{file_door:?}"
        );
        let memory = mapped(&image);
        let memory_door = read_pe_exception_directory_from_memory_typed(&memory, image.base());
        assert!(
            matches!(memory_door, Err(PeExceptionError::AboveCeiling { size: s, .. }) if s == size),
            "{memory_door:?}"
        );
    }

    /// 400 entries — two pages of `.pdata` — sorted except entry 5.
    fn two_pages_unsorted_early() -> (PeImage, OwnedMemory) {
        let mut entries: Vec<(u32, u32, u32)> = (0..400u32)
            .map(|i| (TEXT_RVA + i * 4, TEXT_RVA + i * 4 + 2, RDATA_RVA))
            .collect();
        entries[5].0 = TEXT_RVA;
        let blob = build_exception_blob(&entries);
        assert!(blob.len() > 0x1000, "the table must cross a page");
        let file = Fixture::x64()
            .section(Section::text(vec![0xC3; 0x800]))
            .size_of_image(0x8000)
            .exception_directory(PDATA_RVA, &blob)
            .build();
        let image = PeImage::load(&file).unwrap();
        let memory = mapped(&image);
        (image, memory)
    }

    /// The table is unsorted at entry 5 and its second page is absent: the
    /// absent page wins on both doors. The memory door read on past the
    /// unsorted entry to refuse a page it could not see; the file door over
    /// the image read back from that memory stopped at the first unsorted
    /// entry (and read the absent page as zeros).
    #[test]
    fn an_absent_page_wins_over_an_unsorted_entry_on_both_doors() {
        let (image, mut memory) = two_pages_unsorted_early();
        let base = image.base();
        assert!(matches!(
            read_pe_exception_directory_typed(&image),
            Err(PeExceptionError::NotSorted {
                first_unsorted: 5,
                ..
            })
        ));
        memory
            .unmap(base + u64::from(PDATA_RVA) + 0x1000, 0x1000)
            .unwrap();
        let memory_door = read_pe_exception_directory_from_memory_typed(&memory, base);
        let read_back = PeImage::from_mapped_memory(&memory, base).unwrap();
        let file_door = read_pe_exception_directory_typed(&read_back);
        for (door, answer) in [("memory", &memory_door), ("file", &file_door)] {
            assert!(
                matches!(
                    answer,
                    Err(PeExceptionError::Unreadable { rva, size: 4800, .. }) if *rva == PDATA_RVA
                ),
                "the {door} door: {answer:?}"
            );
        }
    }

    /// The image of `THREE` as a guest holds it, writable, with its
    /// `IMAGE_FILE_HEADER.Machine` rewritten to `machine`.
    fn three_with_machine(machine: u16) -> (PeImage, OwnedMemory) {
        let file = x64_image_with_pdata(&build_exception_blob(&THREE));
        let image = PeImage::load(&file).unwrap();
        let base = image.base();
        let mut memory = OwnedMemory::new();
        memory
            .map(
                base,
                image.image().len(),
                remu64::Permission::READ | remu64::Permission::WRITE,
            )
            .unwrap();
        memory.write(base, &image.image().to_flat()).unwrap();
        let e_lfanew = u64::from(memory.read_u32(base + 0x3c).unwrap());
        memory
            .write(base + e_lfanew + 4, &machine.to_le_bytes())
            .unwrap();
        (image, memory)
    }

    /// The machine rule (fix round 1, O1): `.pdata` is read as 12-byte x64
    /// `RUNTIME_FUNCTION`s only when `Machine` is AMD64. A PE32+ module of
    /// any other machine — ARM64, whose entries are 8 bytes, or `0`, which
    /// no loaded image carries — is refused naming the value, by the memory
    /// door and by `mapped_exception_directory`; the file door never sees
    /// one, because the loader refuses the machine first. Until then the
    /// memory door guessed x64 from the PE32+ width and read the table.
    #[test]
    fn a_pe32_plus_module_whose_machine_is_not_amd64_is_refused_naming_it() {
        let (image, memory) = three_with_machine(0x8664);
        let base = image.base();
        assert_eq!(
            read_pe_exception_directory_from_memory_typed(&memory, base).unwrap(),
            as_entries(&THREE)
        );
        for (machine, named) in [(0xAA64u16, "0xaa64"), (0, "0x0000")] {
            let (_, memory) = three_with_machine(machine);
            for (door, answer) in [
                (
                    "read_pe_exception_directory_from_memory",
                    read_pe_exception_directory_from_memory_typed(&memory, base).map(|_| ()),
                ),
                (
                    "mapped_exception_directory",
                    rdex::pe_exception::mapped_exception_directory_typed(&memory, base).map(|_| ()),
                ),
            ] {
                let refusal = answer.expect_err(door);
                assert!(
                    matches!(refusal, PeExceptionError::UnsupportedMachine { machine: m, .. } if m == machine),
                    "{door}, Machine {machine:#x}: {refusal:?}"
                );
                assert!(
                    refusal.to_string().contains(named),
                    "{door}, Machine {machine:#x}: {refusal}"
                );
            }
            // The file door: the loader refuses the machine before any
            // reader is handed the image, from the file and read back.
            assert!(rdex::PeImage::from_mapped_memory(&memory, base).is_err());
        }
    }
}
