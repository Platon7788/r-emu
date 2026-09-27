//! Readers that sized a reservation by a count the file declares, each held
//! to the rule the structural guard in `xtask` states (task FUZZ, the
//! controller's addendum): a count the file declares never sizes memory
//! before the bytes it counts are present.
//!
//! The guard (`no_rdex_reader_reserves_from_a_count_the_file_declares`)
//! scans the text of every reader; this file measures, with a counting
//! allocator, that the readers the scan found reserving from a declared
//! count no longer do. Each case declares the most its reader accepts and
//! gives it almost no bytes: before the fix, each reserved the whole count
//! and then refused.

#[path = "fuzz_oracles/alloc.rs"]
mod alloc;

#[path = "pe_fixture/mod.rs"]
mod pe_fixture;

use std::sync::Mutex;

use alloc::{Counting, measure};
use remu64::memory::{MemoryTrait, OwnedMemory, Permission};

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// One measurement at a time: the counters are the process's.
static SERIAL: Mutex<()> = Mutex::new(());

/// The measurement lock, and the check that the counting allocator is this
/// binary's: without it every peak reads zero and every bound passes.
fn serial() -> std::sync::MutexGuard<'static, ()> {
    let guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    assert!(
        alloc::is_installed(),
        "the counting allocator is not this binary's: every memory bound would pass"
    );
    guard
}

/// What a refused read of a few hundred bytes may hold at its peak: the
/// error and its message, and nothing proportional to the count declared.
const PEAK: usize = 64 << 10;

const BASE: u64 = 0x1_0000_0000;

/// `bytes` at `BASE`, in a 64 KiB mapping.
fn memory_with(bytes: &[u8]) -> OwnedMemory {
    let mut memory = OwnedMemory::new();
    memory
        .map(BASE, 0x1_0000, Permission::READ | Permission::WRITE)
        .expect("map");
    memory.write(BASE, bytes).expect("write");
    memory
}

fn put32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

/// `pe_cxx_eh`, the v3 `FuncInfo`: `maxState`, `nTryBlocks` and
/// `nIPMapEntries` each at its ceiling (`MAX_CXX_EH_STATES` and siblings),
/// each map two entries short of the end of the mapping, so the third
/// entry is unreadable. Before the fix each list was reserved from its
/// count first: `maxState` alone was 65,535 unwind entries.
#[test]
fn a_cxx_eh_count_reserves_nothing_before_its_entries_are_read() {
    use rdex::pe_cxx_eh::{EH_MAGIC_NUMBER3, Layout, read_func_info3_typed};
    let _serial = serial();
    let end = 0x1_0000usize;
    for (field, count, map_field, entry) in [
        ("maxState", 0xFFFFu32, 0x08usize, 8usize),
        ("nTryBlocks", 0xFFFF, 0x10, 20),
        ("nIPMapEntries", 0xFFFF, 0x18, 8),
    ] {
        let mut image = vec![0u8; 0x400];
        let info = 0x100;
        put32(&mut image, info, EH_MAGIC_NUMBER3);
        // The count, and its map two entries short of the mapping's end.
        let count_at = info + map_field - 0x04;
        put32(&mut image, count_at, count);
        put32(&mut image, info + map_field, (end - 2 * entry) as u32);
        let memory = memory_with(&image);
        let (read, usage) =
            measure(|| read_func_info3_typed(&memory, BASE, info as u32, Layout::X64Relative));
        assert!(read.is_err(), "{field}: a map cut short is refused");
        assert!(
            usage.peak < PEAK,
            "{field} = {count} with two entries present held {} bytes at its peak: a reservation from the count the file declares",
            usage.peak
        );
    }
}

/// `apiset`, `ApiSetMap::from_memory`: a namespace header declaring
/// `MAX_APISET_MAP_SIZE` in a 64 KiB mapping. Before the fix the whole
/// 16 MiB was reserved, then the read failed.
#[test]
fn an_api_set_map_reserves_no_more_than_the_memory_gives() {
    use rdex::apiset::ApiSetMap;
    use rdex::limits::MAX_APISET_MAP_SIZE;
    let _serial = serial();
    let mut header = vec![0u8; 28];
    put32(&mut header, 0, 6);
    put32(&mut header, 4, MAX_APISET_MAP_SIZE);
    let memory = memory_with(&header);
    let (read, usage) = measure(|| ApiSetMap::from_memory_typed(&memory, BASE));
    assert!(read.is_err(), "a map past its memory is refused");
    // What the memory held is read: the 64 KiB mapping, and its growth.
    assert!(
        usage.peak < 4 * PEAK,
        "a {MAX_APISET_MAP_SIZE}-byte map declared in 64 KiB of memory held {} bytes at its peak",
        usage.peak
    );
}

/// `pe_imports_rebuild`: an IAT of `MAX_IAT_SLOTS` slots inside the
/// declared `SizeOfImage` of a module whose memory holds its headers only.
/// Before the fix the 8 MiB were reserved, then the read failed.
#[test]
fn an_iat_reserves_no_more_than_the_memory_gives() {
    use pe_fixture::{DIRECTORY_IAT, Fixture};
    use rdex::limits::MAX_IAT_SLOTS;
    use rdex::pe_imports_rebuild::rebuild_imports_from_memory_typed;
    let _serial = serial();
    let iat_size = MAX_IAT_SLOTS * 8;
    let file = Fixture::x64()
        .size_of_image(0x1000 + iat_size + 0x1000)
        .directory(DIRECTORY_IAT, 0x1000, iat_size)
        .build();
    let mut memory = OwnedMemory::new();
    memory
        .map(BASE, 0x1000, Permission::READ | Permission::WRITE)
        .expect("map the headers");
    memory
        .write(BASE, &file[..0x400])
        .expect("write the headers");
    let exports_of = |_: u64| None;
    let (read, usage) = measure(|| {
        rebuild_imports_from_memory_typed(&memory, BASE, (0x1000, iat_size), &[], &exports_of)
    });
    assert!(read.is_err(), "an IAT the memory does not hold is refused");
    assert!(
        usage.peak < PEAK,
        "an IAT of {MAX_IAT_SLOTS} slots over a module with only its headers mapped held {} bytes at its peak",
        usage.peak
    );
}

/// The headers of `file` mapped at `BASE` in one page, with `extra`
/// written at `BASE + at`: a module whose memory holds its first page and
/// nothing of the tables its directories declare past it.
fn headers_only(file: &[u8], extra: &[(u32, &[u8])]) -> OwnedMemory {
    let mut memory = OwnedMemory::new();
    memory
        .map(BASE, 0x1000, Permission::READ | Permission::WRITE)
        .expect("map the headers");
    memory
        .write(BASE, &file[..0x400])
        .expect("write the headers");
    for &(at, bytes) in extra {
        memory
            .write(BASE + u64::from(at), bytes)
            .expect("write inside the header page");
    }
    memory
}

/// `pe_exception`, the exception directory read out of guest memory
/// (`read_mapped_table`): a directory of about `MAX_EXCEPTION_DIRECTORY_SIZE`
/// inside the declared `SizeOfImage` of a module whose memory holds its
/// headers only. Before the fix the whole directory was reserved, then the
/// read failed (task FUZZ fix round 1, review I1).
#[test]
fn an_exception_directory_reserves_no_more_than_the_memory_gives() {
    use pe_fixture::{DIRECTORY_EXCEPTION, Fixture};
    use rdex::pe_exception::{
        MAX_EXCEPTION_DIRECTORY_SIZE, read_pe_exception_directory_from_memory_typed,
    };
    let _serial = serial();
    let size = MAX_EXCEPTION_DIRECTORY_SIZE / 12 * 12;
    let file = Fixture::x64()
        .size_of_image(0x1000 + size + 0x1000)
        .directory(DIRECTORY_EXCEPTION, 0x1000, size)
        .build();
    let memory = headers_only(&file, &[]);
    let (read, usage) = measure(|| read_pe_exception_directory_from_memory_typed(&memory, BASE));
    assert!(
        read.is_err(),
        "a directory the memory does not hold is refused"
    );
    assert!(
        usage.peak < PEAK,
        "a {size}-byte exception directory over a module with only its headers mapped held {} bytes at its peak",
        usage.peak
    );
}

/// `pe_exception::read_scope_table`: a `Count` of `MAX_SCOPE_RECORDS` at the
/// end of a 64 KiB mapping, so no record is readable. Before the fix the
/// 65,536 records were reserved first.
#[test]
fn a_scope_table_count_reserves_nothing_before_its_records_are_read() {
    use rdex::pe_exception::{MAX_SCOPE_RECORDS, read_scope_table};
    let _serial = serial();
    let mut bytes = vec![0u8; 0x1_0000];
    let at = 0x1_0000 - 8;
    put32(&mut bytes, at, MAX_SCOPE_RECORDS);
    let memory = memory_with(&bytes);
    let (read, usage) = measure(|| read_scope_table(&memory, BASE + at as u64));
    assert!(read.is_err(), "a scope table past its memory is refused");
    assert!(
        usage.peak < PEAK,
        "a scope table claiming {MAX_SCOPE_RECORDS} records with none readable held {} bytes at its peak",
        usage.peak
    );
}

/// `pe_exports`, the name pointer table read out of guest memory: an
/// export directory in the header page declaring `MAX_EXPORT_ENTRIES`
/// names at an RVA inside the declared `SizeOfImage` that the memory does
/// not hold. Before the fix 4 MB were reserved, then the read failed. The
/// address table's read is the same closure's twin (`read_u32s`), and the
/// ordinal table's (`read_u16s`); each reads in pieces now.
#[test]
fn an_export_table_reserves_no_more_than_the_memory_gives() {
    use pe_fixture::{DIRECTORY_EXPORT, Fixture};
    use rdex::pe_exports::{MAX_EXPORT_ENTRIES, read_pe_exports_from_memory_typed};
    let _serial = serial();
    let table = MAX_EXPORT_ENTRIES * 4;
    let directory_rva = 0xE00u32;
    let file = Fixture::x64()
        .size_of_image(0x1000 + 2 * table + 0x1000)
        .directory(DIRECTORY_EXPORT, directory_rva, 40)
        .build();
    for (what, functions, names) in [
        ("the address table", u32::from(u16::MAX), 0u32),
        ("the name pointer table", 0, MAX_EXPORT_ENTRIES),
    ] {
        let mut directory = vec![0u8; 40];
        put32(&mut directory, 12, directory_rva + 40); // Name: an empty string
        put32(&mut directory, 16, 1); // Base
        put32(&mut directory, 20, functions);
        put32(&mut directory, 24, names);
        put32(&mut directory, 28, if functions > 0 { 0x1000 } else { 0 });
        put32(&mut directory, 32, if names > 0 { 0x1000 } else { 0 });
        put32(
            &mut directory,
            36,
            if names > 0 { 0x1000 + table } else { 0 },
        );
        let memory = headers_only(
            &file,
            &[(directory_rva, &directory), (directory_rva + 40, &[0])],
        );
        let (read, usage) = measure(|| read_pe_exports_from_memory_typed(&memory, BASE));
        let refusal = read.expect_err("a table the memory does not hold is refused");
        assert!(
            refusal
                .to_string()
                .contains(&format!("the export {}", &what[4..])),
            "{what}: refused for another reason: {refusal}"
        );
        assert!(
            usage.peak < PEAK,
            "{what}: a table declared past a module's headers held {} bytes at its peak",
            usage.peak
        );
    }
}
