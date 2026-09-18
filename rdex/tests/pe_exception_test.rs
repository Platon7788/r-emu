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
