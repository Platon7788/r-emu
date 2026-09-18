//! The three raw-layout stream parsers in `rdex::minidump_streams` against
//! fixtures built **here**, from `minidumpapiset.h`'s offsets written out in
//! this file — not from the reader's constants, so a reader that moved a
//! field and a fixture that moved with it cannot agree by construction.
//!
//! Every offset below is `minidumpapiset.h` under `pshpack4.h` (the header
//! wraps its structs in `#include <pshpack4.h>`), computed by hand and
//! checked against the SDK 10.0.28000.0 header on 2026-09-18; the `_2`
//! tail of `MINIDUMP_SYSTEM_PERFORMANCE_INFORMATION` and the sizes the
//! writer emits (stream 13's strides, 21's 524 bytes, 22's 152) are what a
//! real dump of this project's test process measured the same day
//! (`minidump_streams_host_oracle.rs` writes it; the census counts it).
//!
//! These run on every host: nothing here needs Windows.

use rdex::{
    DynamicFunctionTable, PeRuntimeFunction, parse_function_table_stream,
    parse_process_vm_counters, parse_system_memory_info,
};

/// A byte buffer written at explicit offsets, so every field's place is a
/// number in this file. A field that does not fit is left out — that is how
/// the truncation fixtures are built: the same writes over a shorter buffer.
struct Bytes(Vec<u8>);

impl Bytes {
    fn zeroed(len: usize) -> Self {
        Bytes(vec![0; len])
    }
    fn put(&mut self, at: usize, value: &[u8]) -> &mut Self {
        if let Some(slot) = self.0.get_mut(at..at + value.len()) {
            slot.copy_from_slice(value);
        }
        self
    }
    fn u16(&mut self, at: usize, value: u16) -> &mut Self {
        self.put(at, &value.to_le_bytes())
    }
    fn u32(&mut self, at: usize, value: u32) -> &mut Self {
        self.put(at, &value.to_le_bytes())
    }
    fn u64(&mut self, at: usize, value: u64) -> &mut Self {
        self.put(at, &value.to_le_bytes())
    }
    fn i64(&mut self, at: usize, value: i64) -> &mut Self {
        self.put(at, &value.to_le_bytes())
    }
}

// ===========================================================================
// FunctionTableStream (13)
// ===========================================================================

/// `MINIDUMP_FUNCTION_TABLE_STREAM`: six `ULONG32`s.
const FTS_SIZE_OF_HEADER: usize = 0;
const FTS_SIZE_OF_DESCRIPTOR: usize = 4;
const FTS_SIZE_OF_NATIVE_DESCRIPTOR: usize = 8;
const FTS_SIZE_OF_FUNCTION_ENTRY: usize = 12;
const FTS_NUMBER_OF_DESCRIPTORS: usize = 16;
const FTS_SIZE_OF_ALIGN_PAD: usize = 20;
const FTS_SIZE: usize = 24;

/// `MINIDUMP_FUNCTION_TABLE_DESCRIPTOR`: three `ULONG64`s, two `ULONG32`s.
const FTD_MINIMUM_ADDRESS: usize = 0;
const FTD_MAXIMUM_ADDRESS: usize = 8;
const FTD_BASE_ADDRESS: usize = 16;
const FTD_ENTRY_COUNT: usize = 24;
const FTD_SIZE_OF_ALIGN_PAD: usize = 28;
const FTD_SIZE: usize = 32;

/// `ntdll`'s x64 `DYNAMIC_FUNCTION_TABLE` as the measured writer emits it:
/// `LIST_ENTRY ListEntry` (two pointers), then `PRUNTIME_FUNCTION
/// FunctionTable` at 16, then `TimeStamp`, the range, `BaseAddress`, the
/// callback, its context, the out-of-process DLL, `Type`, `EntryCount` and
/// the balanced-tree node — 136 bytes on Windows 11.
const NATIVE_FUNCTION_TABLE: usize = 16;
const NATIVE_SIZE_MEASURED: u32 = 136;

/// `RUNTIME_FUNCTION`: `BeginAddress`, `EndAddress`, `UnwindInfoAddress`.
const RF_BEGIN: usize = 0;
const RF_END: usize = 4;
const RF_UNWIND_INFO: usize = 8;
const RF_SIZE: usize = 12;

/// What the measured writer put in the header, and the pad it used to bring
/// the first descriptor to an 8-byte file offset from a stream that started
/// at one ≡ 4 mod 8.
const HEADER_PAD_MEASURED: u32 = 4;

/// The descriptor blocks of one fixture: `(min, max, base, function_table,
/// pad after the entries, entries)`.
type Block = (u64, u64, u64, u64, u32, Vec<(u32, u32, u32)>);

/// A stream 13 with the measured strides, `header_pad` after the header, the
/// given blocks, and `slack` unused bytes at the end (the writer declares
/// 60 more than it fills).
fn function_table_stream(
    strides: (u32, u32, u32),
    header_pad: u32,
    blocks: &[Block],
    slack: usize,
) -> Vec<u8> {
    let (size_of_descriptor, size_of_native, size_of_entry) = strides;
    let mut len = FTS_SIZE + header_pad as usize;
    for (_, _, _, _, pad, entries) in blocks {
        len += size_of_descriptor as usize
            + size_of_native as usize
            + entries.len() * size_of_entry as usize
            + *pad as usize;
    }
    let mut bytes = Bytes::zeroed(len + slack);
    bytes
        .u32(FTS_SIZE_OF_HEADER, FTS_SIZE as u32)
        .u32(FTS_SIZE_OF_DESCRIPTOR, size_of_descriptor)
        .u32(FTS_SIZE_OF_NATIVE_DESCRIPTOR, size_of_native)
        .u32(FTS_SIZE_OF_FUNCTION_ENTRY, size_of_entry)
        .u32(FTS_NUMBER_OF_DESCRIPTORS, blocks.len() as u32)
        .u32(FTS_SIZE_OF_ALIGN_PAD, header_pad);
    let mut at = FTS_SIZE + header_pad as usize;
    for (min, max, base, function_table, pad, entries) in blocks {
        bytes
            .u64(at + FTD_MINIMUM_ADDRESS, *min)
            .u64(at + FTD_MAXIMUM_ADDRESS, *max)
            .u64(at + FTD_BASE_ADDRESS, *base)
            .u32(at + FTD_ENTRY_COUNT, entries.len() as u32)
            .u32(at + FTD_SIZE_OF_ALIGN_PAD, *pad);
        let native = at + size_of_descriptor as usize;
        // The two list pointers are whatever the process had; the reader
        // must not care. A native descriptor declared shorter than the
        // fields (the refusal fixture) gets only what fits in its stride.
        let native_field = |bytes: &mut Bytes, offset: usize, value: u64| {
            if offset + 8 <= size_of_native as usize {
                bytes.u64(native + offset, value);
            }
        };
        native_field(&mut bytes, 0, 0xDEAD_0000_0000_0001);
        native_field(&mut bytes, 8, 0xDEAD_0000_0000_0002);
        native_field(&mut bytes, NATIVE_FUNCTION_TABLE, *function_table);
        let mut entry_at = native + size_of_native as usize;
        for (begin, end, unwind_info) in entries {
            bytes
                .u32(entry_at + RF_BEGIN, *begin)
                .u32(entry_at + RF_END, *end)
                .u32(entry_at + RF_UNWIND_INFO, *unwind_info);
            entry_at += size_of_entry as usize;
        }
        at = entry_at + *pad as usize;
    }
    assert_eq!(at, len, "the fixture's own arithmetic");
    bytes.0
}

const MEASURED_STRIDES: (u32, u32, u32) = (FTD_SIZE as u32, NATIVE_SIZE_MEASURED, RF_SIZE as u32);

fn two_tables() -> Vec<Block> {
    vec![
        (
            0x7ffa_0000_1100,
            0x7ffa_0000_1280,
            0x7ffa_0000_1000,
            0x7ffa_0000_1800,
            4,
            vec![(0x100, 0x180, 0x400), (0x200, 0x280, 0x400)],
        ),
        (
            0x2_0000_0000,
            0x2_0000_1000,
            0x2_0000_0000,
            0x2_0000_02a4,
            0,
            vec![(0x0, 0x280, 0x298)],
        ),
    ]
}

fn expected_two_tables() -> Vec<DynamicFunctionTable> {
    vec![
        DynamicFunctionTable {
            min_address: 0x7ffa_0000_1100,
            max_address: 0x7ffa_0000_1280,
            base_address: 0x7ffa_0000_1000,
            function_table: 0x7ffa_0000_1800,
            entries: vec![
                PeRuntimeFunction {
                    begin: 0x100,
                    end: 0x180,
                    unwind_info: 0x400,
                },
                PeRuntimeFunction {
                    begin: 0x200,
                    end: 0x280,
                    unwind_info: 0x400,
                },
            ],
        },
        DynamicFunctionTable {
            min_address: 0x2_0000_0000,
            max_address: 0x2_0000_1000,
            base_address: 0x2_0000_0000,
            function_table: 0x2_0000_02a4,
            entries: vec![PeRuntimeFunction {
                begin: 0x0,
                end: 0x280,
                unwind_info: 0x298,
            }],
        },
    ]
}

/// The measured shape: strides 32/136/12, a header pad of 4, per-descriptor
/// pads, and 60 bytes of slack the writer declares and does not fill.
#[test]
fn a_function_table_stream_is_read_descriptor_by_descriptor_at_the_declared_strides() {
    let bytes = function_table_stream(MEASURED_STRIDES, HEADER_PAD_MEASURED, &two_tables(), 60);
    let tables = parse_function_table_stream(&bytes).unwrap();
    assert_eq!(tables, expected_two_tables());
}

/// The strides are read, not assumed: a wider descriptor and a shorter
/// native descriptor (104 is the pre-Windows-8 `DYNAMIC_FUNCTION_TABLE`,
/// before the balanced-tree node) place the entries elsewhere, and the
/// reader follows the header there.
#[test]
fn the_descriptor_and_native_descriptor_strides_come_from_the_header() {
    let bytes = function_table_stream((40, 104, RF_SIZE as u32), 0, &two_tables(), 0);
    let tables = parse_function_table_stream(&bytes).unwrap();
    assert_eq!(tables, expected_two_tables());
}

#[test]
fn a_stream_with_no_descriptors_reads_as_no_tables() {
    let bytes = function_table_stream(MEASURED_STRIDES, HEADER_PAD_MEASURED, &[], 0);
    assert_eq!(parse_function_table_stream(&bytes).unwrap(), Vec::new());
}

/// The one stride that cannot be followed: an entry that is not twelve
/// bytes is not an x64 `RUNTIME_FUNCTION`, and the refusal names both
/// numbers.
#[test]
fn an_entry_stride_other_than_twelve_is_refused_naming_both_numbers() {
    let bytes = function_table_stream((32, 136, 16), 4, &two_tables(), 0);
    let error = parse_function_table_stream(&bytes).unwrap_err().to_string();
    assert!(
        error.contains("SizeOfFunctionEntry is 16") && error.contains("RUNTIME_FUNCTION is 12"),
        "{error}"
    );
}

/// The native descriptor is skipped by its declared size, but the reader
/// takes `FunctionTable` out of its first 24 bytes, so a stride below that
/// is refused naming both numbers.
#[test]
fn a_native_descriptor_too_short_to_hold_the_table_pointer_is_refused() {
    let bytes = function_table_stream((32, 8, 12), 4, &two_tables(), 0);
    let error = parse_function_table_stream(&bytes).unwrap_err().to_string();
    assert!(
        error.contains("SizeOfNativeDescriptor is 8") && error.contains("24 bytes"),
        "{error}"
    );
}

#[test]
fn a_descriptor_or_header_stride_below_the_struct_is_refused_naming_both_numbers() {
    let mut bytes = function_table_stream(MEASURED_STRIDES, 4, &two_tables(), 0);
    bytes[FTS_SIZE_OF_DESCRIPTOR..FTS_SIZE_OF_DESCRIPTOR + 4].copy_from_slice(&28u32.to_le_bytes());
    let error = parse_function_table_stream(&bytes).unwrap_err().to_string();
    assert!(
        error.contains("SizeOfDescriptor is 28") && error.contains("32 bytes"),
        "{error}"
    );
    let mut bytes = function_table_stream(MEASURED_STRIDES, 4, &two_tables(), 0);
    bytes[FTS_SIZE_OF_HEADER..FTS_SIZE_OF_HEADER + 4].copy_from_slice(&20u32.to_le_bytes());
    let error = parse_function_table_stream(&bytes).unwrap_err().to_string();
    assert!(
        error.contains("SizeOfHeader is 20") && error.contains("24 bytes"),
        "{error}"
    );
}

/// A stream cut inside its second descriptor's entries is refused naming
/// the descriptor, the entry and the field — not read short.
#[test]
fn a_stream_whose_entries_run_past_its_end_is_refused_by_descriptor_and_entry() {
    let full = function_table_stream(MEASURED_STRIDES, 4, &two_tables(), 0);
    let cut = &full[..full.len() - 2];
    let error = parse_function_table_stream(cut).unwrap_err().to_string();
    assert!(
        error.contains("descriptor 1, entry 0: UnwindInfoAddress"),
        "{error}"
    );
    let cut = &full[..full.len() - 6];
    let error = parse_function_table_stream(cut).unwrap_err().to_string();
    assert!(
        error.contains("descriptor 1, entry 0: EndAddress"),
        "{error}"
    );
    let error = parse_function_table_stream(&full[..FTS_SIZE - 1])
        .unwrap_err()
        .to_string();
    assert!(error.contains("SizeOfAlignPad at offset 20"), "{error}");
}

/// `EntryCount` and `NumberOfDescriptors` are the writer's claims, and a
/// damaged one that says more than the stream holds is refused rather than
/// read off the end — and refused by the bounds check, not by a failed
/// allocation: `u32::MAX` entries of twelve bytes would be a 48 GiB
/// capacity hint if the count were trusted before the bytes were.
#[test]
fn an_impossible_entry_count_is_refused() {
    for count in [0x00ff_ffffu32, u32::MAX] {
        let mut bytes = function_table_stream(MEASURED_STRIDES, 4, &two_tables(), 0);
        let first_descriptor = FTS_SIZE + HEADER_PAD_MEASURED as usize;
        bytes[first_descriptor + FTD_ENTRY_COUNT..first_descriptor + FTD_ENTRY_COUNT + 4]
            .copy_from_slice(&count.to_le_bytes());
        let error = parse_function_table_stream(&bytes).unwrap_err().to_string();
        assert!(error.contains("descriptor 0, entry"), "{error}");

        let mut bytes = function_table_stream(MEASURED_STRIDES, 4, &two_tables(), 0);
        bytes[FTS_NUMBER_OF_DESCRIPTORS..FTS_NUMBER_OF_DESCRIPTORS + 4]
            .copy_from_slice(&count.to_le_bytes());
        let error = parse_function_table_stream(&bytes).unwrap_err().to_string();
        assert!(error.contains("descriptor 2: MinimumAddress"), "{error}");
    }
}

// ===========================================================================
// SystemMemoryInfoStream (21)
// ===========================================================================

/// `MINIDUMP_SYSTEM_MEMORY_INFO_1`, pack(4).
const SMI_REVISION: usize = 0;
const SMI_FLAGS: usize = 2;
// BasicInfo at 4
const SMI_TIMER_RESOLUTION: usize = 4;
const SMI_PAGE_SIZE: usize = 8;
const SMI_NUMBER_OF_PHYSICAL_PAGES: usize = 12;
const SMI_LOWEST_PHYSICAL_PAGE_NUMBER: usize = 16;
const SMI_HIGHEST_PHYSICAL_PAGE_NUMBER: usize = 20;
const SMI_ALLOCATION_GRANULARITY: usize = 24;
const SMI_MINIMUM_USER_MODE_ADDRESS: usize = 28;
const SMI_MAXIMUM_USER_MODE_ADDRESS: usize = 36;
const SMI_ACTIVE_PROCESSORS_AFFINITY_MASK: usize = 44;
const SMI_NUMBER_OF_PROCESSORS: usize = 52;
// FileCacheInfo at 56
const SMI_FC_CURRENT_SIZE: usize = 56;
const SMI_FC_PEAK_SIZE: usize = 64;
const SMI_FC_PAGE_FAULT_COUNT: usize = 72;
const SMI_FC_MINIMUM_WORKING_SET: usize = 76;
const SMI_FC_MAXIMUM_WORKING_SET: usize = 84;
const SMI_FC_CURRENT_SIZE_INCLUDING_TRANSITION: usize = 92;
const SMI_FC_PEAK_SIZE_INCLUDING_TRANSITION: usize = 100;
const SMI_FC_TRANSITION_REPURPOSE_COUNT: usize = 108;
const SMI_FC_FLAGS: usize = 112;
// BasicPerfInfo at 116
const SMI_BP_AVAILABLE_PAGES: usize = 116;
const SMI_BP_COMMITTED_PAGES: usize = 124;
const SMI_BP_COMMIT_LIMIT: usize = 132;
const SMI_BP_PEAK_COMMITMENT: usize = 140;
// PerfInfo at 148
const SMI_PI_IDLE_PROCESS_TIME: usize = 148;
const SMI_PI_IO_READ_TRANSFER_COUNT: usize = 156;
const SMI_PI_IO_WRITE_TRANSFER_COUNT: usize = 164;
const SMI_PI_IO_OTHER_TRANSFER_COUNT: usize = 172;
const SMI_PI_IO_READ_OPERATION_COUNT: usize = 180;
const SMI_PI_IO_WRITE_OPERATION_COUNT: usize = 184;
const SMI_PI_IO_OTHER_OPERATION_COUNT: usize = 188;
const SMI_PI_AVAILABLE_PAGES: usize = 192;
const SMI_PI_COMMITTED_PAGES: usize = 196;
const SMI_PI_COMMIT_LIMIT: usize = 200;
const SMI_PI_PEAK_COMMITMENT: usize = 204;
const SMI_PI_PAGE_FAULT_COUNT: usize = 208;
const SMI_PI_COPY_ON_WRITE_COUNT: usize = 212;
const SMI_PI_TRANSITION_COUNT: usize = 216;
const SMI_PI_CACHE_TRANSITION_COUNT: usize = 220;
const SMI_PI_DEMAND_ZERO_COUNT: usize = 224;
const SMI_PI_PAGE_READ_COUNT: usize = 228;
const SMI_PI_PAGE_READ_IO_COUNT: usize = 232;
// 52 more ULONGs (CacheReadCount .. ResidentSystemDriverPage, the Cc*
// counters, CcDataPages) from 236 to 444.
const SMI_PI_CONTEXT_SWITCHES: usize = 444;
const SMI_PI_FIRST_LEVEL_TB_FILLS: usize = 448;
const SMI_PI_SECOND_LEVEL_TB_FILLS: usize = 452;
const SMI_PI_SYSTEM_CALLS: usize = 456;
const SMI_PI_CC_TOTAL_DIRTY_PAGES: usize = 460;
const SMI_PI_CC_DIRTY_PAGE_THRESHOLD: usize = 468;
const SMI_PI_RESIDENT_AVAILABLE_PAGES: usize = 476;
const SMI_PI_SHARED_COMMITTED_PAGES: usize = 484;
/// `sizeof(MINIDUMP_SYSTEM_MEMORY_INFO_1)`.
const SMI_SIZE_1: usize = 492;
// The `MINIDUMP_SYSTEM_PERFORMANCE_INFORMATION_2` tail the revision-2
// writer appends.
const SMI_PI_MDL_PAGES_ALLOCATED: usize = 492;
const SMI_PI_PFN_DATABASE_COMMITTED_PAGES: usize = 500;
const SMI_PI_SYSTEM_PAGE_TABLE_COMMITTED_PAGES: usize = 508;
const SMI_PI_CONTIGUOUS_PAGES_ALLOCATED: usize = 516;
/// What the measured writer emits at revision 2 with flags `0x3f`.
const SMI_SIZE_2_MEASURED: usize = 524;

/// The stream as the measured host wrote it, with every field given a value
/// nothing else in the fixture repeats.
fn system_memory_info(revision: u16, flags: u16, len: usize) -> Vec<u8> {
    let mut bytes = Bytes::zeroed(len);
    bytes
        .u16(SMI_REVISION, revision)
        .u16(SMI_FLAGS, flags)
        .u32(SMI_TIMER_RESOLUTION, 156_250)
        .u32(SMI_PAGE_SIZE, 4096)
        .u32(SMI_NUMBER_OF_PHYSICAL_PAGES, 16_731_664)
        .u32(SMI_LOWEST_PHYSICAL_PAGE_NUMBER, 1)
        .u32(SMI_HIGHEST_PHYSICAL_PAGE_NUMBER, 17_170_431)
        .u32(SMI_ALLOCATION_GRANULARITY, 65_536)
        .u64(SMI_MINIMUM_USER_MODE_ADDRESS, 0x10000)
        .u64(SMI_MAXIMUM_USER_MODE_ADDRESS, 0x7fff_fffe_ffff)
        .u64(SMI_ACTIVE_PROCESSORS_AFFINITY_MASK, 0xffff)
        .u32(SMI_NUMBER_OF_PROCESSORS, 16)
        .u64(SMI_FC_CURRENT_SIZE, 493_744_128)
        .u64(SMI_FC_PEAK_SIZE, 2_804_715_520)
        .u32(SMI_FC_PAGE_FAULT_COUNT, 495_655_498)
        .u64(SMI_FC_MINIMUM_WORKING_SET, 256)
        .u64(SMI_FC_MAXIMUM_WORKING_SET, 0x1_0000_0000)
        .u64(SMI_FC_CURRENT_SIZE_INCLUDING_TRANSITION, 9_786_591)
        .u64(SMI_FC_PEAK_SIZE_INCLUDING_TRANSITION, 12_749_124)
        .u32(SMI_FC_TRANSITION_REPURPOSE_COUNT, 685_983_187)
        .u32(SMI_FC_FLAGS, 0x77)
        .u64(SMI_BP_AVAILABLE_PAGES, 10_596_060)
        .u64(SMI_BP_COMMITTED_PAGES, 14_573_571)
        .u64(SMI_BP_COMMIT_LIMIT, 37_438_204)
        .u64(SMI_BP_PEAK_COMMITMENT, 31_724_475)
        .u64(SMI_PI_IDLE_PROCESS_TIME, 66_921_724_218_750)
        .u64(SMI_PI_IO_READ_TRANSFER_COUNT, 20_184_550_991_798)
        .u64(SMI_PI_IO_WRITE_TRANSFER_COUNT, 8_021_730_500_898)
        .u64(SMI_PI_IO_OTHER_TRANSFER_COUNT, 541_064_698_078)
        .u32(SMI_PI_IO_READ_OPERATION_COUNT, 2_537_557_116)
        .u32(SMI_PI_IO_WRITE_OPERATION_COUNT, 3_244_145_485)
        .u32(SMI_PI_IO_OTHER_OPERATION_COUNT, 3_723_776_759)
        .u32(SMI_PI_AVAILABLE_PAGES, 10_596_061)
        .u32(SMI_PI_COMMITTED_PAGES, 14_573_572)
        .u32(SMI_PI_COMMIT_LIMIT, 37_438_205)
        .u32(SMI_PI_PEAK_COMMITMENT, 31_724_476)
        .u32(SMI_PI_PAGE_FAULT_COUNT, 2_465_897_515)
        .u32(SMI_PI_COPY_ON_WRITE_COUNT, 1001)
        .u32(SMI_PI_TRANSITION_COUNT, 1002)
        .u32(SMI_PI_CACHE_TRANSITION_COUNT, 1003)
        .u32(SMI_PI_DEMAND_ZERO_COUNT, 1004)
        .u32(SMI_PI_PAGE_READ_COUNT, 1005)
        .u32(SMI_PI_PAGE_READ_IO_COUNT, 1006)
        .u32(SMI_PI_CONTEXT_SWITCHES, 1_580_853_310)
        .u32(SMI_PI_FIRST_LEVEL_TB_FILLS, 7)
        .u32(SMI_PI_SECOND_LEVEL_TB_FILLS, 8)
        .u32(SMI_PI_SYSTEM_CALLS, 2_744_524_930)
        .u64(SMI_PI_CC_TOTAL_DIRTY_PAGES, 6045)
        .u64(SMI_PI_CC_DIRTY_PAGE_THRESHOLD, 256_450)
        .i64(SMI_PI_RESIDENT_AVAILABLE_PAGES, -15_391_360)
        .u64(SMI_PI_SHARED_COMMITTED_PAGES, 422_330);
    // Every ULONG the reader does not re-expose is given a non-zero value
    // too, so a reader that took one of them for a neighbour would read a
    // wrong number rather than a coincidental zero.
    for at in (236..444).step_by(4) {
        bytes.u32(at, 0xCCCC_0000 | at as u32);
    }
    bytes
        .u64(SMI_PI_MDL_PAGES_ALLOCATED, 6641)
        .u64(SMI_PI_PFN_DATABASE_COMMITTED_PAGES, 197_108)
        .u64(SMI_PI_SYSTEM_PAGE_TABLE_COMMITTED_PAGES, 23_183)
        .u64(SMI_PI_CONTIGUOUS_PAGES_ALLOCATED, 36_533);
    bytes.0
}

#[test]
fn a_revision_2_system_memory_info_with_every_flag_is_read_field_for_field() {
    let info = parse_system_memory_info(&system_memory_info(2, 0x3f, SMI_SIZE_2_MEASURED)).unwrap();
    assert_eq!(info.revision, 2);
    assert_eq!(info.flags, 0x3f);
    let basic = &info.basic;
    assert_eq!(basic.timer_resolution, 156_250);
    assert_eq!(basic.page_size, 4096);
    assert_eq!(basic.number_of_physical_pages, 16_731_664);
    assert_eq!(basic.lowest_physical_page_number, 1);
    assert_eq!(basic.highest_physical_page_number, 17_170_431);
    assert_eq!(basic.allocation_granularity, 65_536);
    assert_eq!(basic.minimum_user_mode_address, 0x10000);
    assert_eq!(basic.maximum_user_mode_address, 0x7fff_fffe_ffff);
    assert_eq!(basic.active_processors_affinity_mask, 0xffff);
    assert_eq!(basic.number_of_processors, 16);
    let cache = &info.file_cache;
    assert_eq!(cache.current_size, 493_744_128);
    assert_eq!(cache.peak_size, 2_804_715_520);
    assert_eq!(cache.page_fault_count, 495_655_498);
    assert_eq!(cache.minimum_working_set, 256);
    assert_eq!(cache.maximum_working_set, 0x1_0000_0000);
    assert_eq!(cache.current_size_including_transition_in_pages, 9_786_591);
    assert_eq!(cache.peak_size_including_transition_in_pages, 12_749_124);
    assert_eq!(
        cache.transition_repurpose_count_and_flags,
        Some((685_983_187, 0x77))
    );
    let perf = info.basic_perf.as_ref().expect("flag 0x2 is set");
    assert_eq!(perf.available_pages, 10_596_060);
    assert_eq!(perf.committed_pages, 14_573_571);
    assert_eq!(perf.commit_limit, 37_438_204);
    assert_eq!(perf.peak_commitment, 31_724_475);
    let perf = &info.perf;
    assert_eq!(perf.idle_process_time, 66_921_724_218_750);
    assert_eq!(perf.io_read_transfer_count, 20_184_550_991_798);
    assert_eq!(perf.io_write_transfer_count, 8_021_730_500_898);
    assert_eq!(perf.io_other_transfer_count, 541_064_698_078);
    assert_eq!(perf.io_read_operation_count, 2_537_557_116);
    assert_eq!(perf.io_write_operation_count, 3_244_145_485);
    assert_eq!(perf.io_other_operation_count, 3_723_776_759);
    assert_eq!(perf.available_pages, 10_596_061);
    assert_eq!(perf.committed_pages, 14_573_572);
    assert_eq!(perf.commit_limit, 37_438_205);
    assert_eq!(perf.peak_commitment, 31_724_476);
    assert_eq!(perf.page_fault_count, 2_465_897_515);
    assert_eq!(perf.copy_on_write_count, 1001);
    assert_eq!(perf.transition_count, 1002);
    assert_eq!(perf.cache_transition_count, 1003);
    assert_eq!(perf.demand_zero_count, 1004);
    assert_eq!(perf.page_read_count, 1005);
    assert_eq!(perf.page_read_io_count, 1006);
    assert_eq!(perf.context_switches, 1_580_853_310);
    assert_eq!(perf.first_level_tb_fills, 7);
    assert_eq!(perf.second_level_tb_fills, 8);
    assert_eq!(perf.system_calls, 2_744_524_930);
    assert_eq!(
        perf.cc_total_dirty_pages_and_threshold,
        Some((6045, 256_450))
    );
    assert_eq!(
        perf.resident_available_and_shared_committed_pages,
        Some((-15_391_360, 422_330))
    );
    assert_eq!(
        perf.mdl_pages_allocated_and_pfn_database_committed_pages,
        Some((6641, 197_108))
    );
    assert_eq!(
        perf.system_page_table_committed_and_contiguous_pages_allocated,
        Some((23_183, 36_533))
    );
}

/// The flags gate the tails: with none set, every `Option` is `None` and
/// the 492-byte revision-1 struct is enough, whatever the revision says.
#[test]
fn a_system_memory_info_with_no_flags_exposes_no_gated_field() {
    for revision in [1u16, 2] {
        let info = parse_system_memory_info(&system_memory_info(revision, 0, SMI_SIZE_1)).unwrap();
        assert_eq!(info.revision, revision);
        assert_eq!(info.file_cache.transition_repurpose_count_and_flags, None);
        assert_eq!(info.basic_perf, None);
        assert_eq!(info.perf.cc_total_dirty_pages_and_threshold, None);
        assert_eq!(
            info.perf.resident_available_and_shared_committed_pages,
            None
        );
        assert_eq!(
            info.perf
                .mdl_pages_allocated_and_pfn_database_committed_pages,
            None
        );
        assert_eq!(
            info.perf
                .system_page_table_committed_and_contiguous_pages_allocated,
            None
        );
        // The ungated fields are still there.
        assert_eq!(info.basic.page_size, 4096);
        assert_eq!(info.perf.system_calls, 2_744_524_930);
    }
}

/// Each flag gates exactly its own pair.
#[test]
fn each_system_memory_info_flag_gates_exactly_its_own_fields() {
    let info = parse_system_memory_info(&system_memory_info(2, 0x1, SMI_SIZE_1)).unwrap();
    assert!(
        info.file_cache
            .transition_repurpose_count_and_flags
            .is_some()
    );
    assert!(info.basic_perf.is_none());
    let info = parse_system_memory_info(&system_memory_info(2, 0x2, SMI_SIZE_1)).unwrap();
    assert!(
        info.file_cache
            .transition_repurpose_count_and_flags
            .is_none()
    );
    assert!(info.basic_perf.is_some());
    assert!(info.perf.cc_total_dirty_pages_and_threshold.is_none());
    let info = parse_system_memory_info(&system_memory_info(2, 0x4, SMI_SIZE_1)).unwrap();
    assert!(info.perf.cc_total_dirty_pages_and_threshold.is_some());
    assert!(
        info.perf
            .resident_available_and_shared_committed_pages
            .is_none()
    );
    let info = parse_system_memory_info(&system_memory_info(2, 0x8, SMI_SIZE_1)).unwrap();
    assert!(
        info.perf
            .resident_available_and_shared_committed_pages
            .is_some()
    );
    assert!(
        info.perf
            .mdl_pages_allocated_and_pfn_database_committed_pages
            .is_none()
    );
    let info = parse_system_memory_info(&system_memory_info(2, 0x10, SMI_SIZE_2_MEASURED)).unwrap();
    assert!(
        info.perf
            .mdl_pages_allocated_and_pfn_database_committed_pages
            .is_some()
    );
    assert!(
        info.perf
            .system_page_table_committed_and_contiguous_pages_allocated
            .is_none()
    );
    let info = parse_system_memory_info(&system_memory_info(2, 0x20, SMI_SIZE_2_MEASURED)).unwrap();
    assert!(
        info.perf
            .system_page_table_committed_and_contiguous_pages_allocated
            .is_some()
    );
}

/// A flag that announces a tail the stream does not hold is damage, and the
/// refusal names the field and the offset.
#[test]
fn a_system_memory_info_flag_pointing_past_the_stream_is_refused_by_field() {
    let error = parse_system_memory_info(&system_memory_info(2, 0x10, SMI_SIZE_1))
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("PerfInfo.MdlPagesAllocated at offset 492"),
        "{error}"
    );
    let error = parse_system_memory_info(&system_memory_info(2, 0x20, 500))
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("PerfInfo.SystemPageTableCommittedPages at offset 508"),
        "{error}"
    );
}

#[test]
fn a_system_memory_info_shorter_than_the_struct_or_at_revision_zero_is_refused() {
    let error = parse_system_memory_info(&system_memory_info(2, 0, 400))
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("400 bytes") && error.contains("492"),
        "{error}"
    );
    let error = parse_system_memory_info(&system_memory_info(0, 0x3f, SMI_SIZE_2_MEASURED))
        .unwrap_err()
        .to_string();
    assert!(error.contains("Revision is 0"), "{error}");
    let error = parse_system_memory_info(&[]).unwrap_err().to_string();
    assert!(error.contains("Revision at offset 0"), "{error}");
}

// ===========================================================================
// ProcessVmCountersStream (22)
// ===========================================================================

/// `MINIDUMP_PROCESS_VM_COUNTERS_1`: `USHORT Revision` at 0, then
/// `ULONG PageFaultCount` at 4 (pack(4) aligns it there), then `ULONG64`s.
const PVC_REVISION: usize = 0;
/// `MINIDUMP_PROCESS_VM_COUNTERS_2` only.
const PVC_FLAGS: usize = 2;
const PVC_PAGE_FAULT_COUNT: usize = 4;
const PVC_PEAK_WORKING_SET_SIZE: usize = 8;
const PVC_WORKING_SET_SIZE: usize = 16;
const PVC_QUOTA_PEAK_PAGED_POOL_USAGE: usize = 24;
const PVC_QUOTA_PAGED_POOL_USAGE: usize = 32;
const PVC_QUOTA_PEAK_NON_PAGED_POOL_USAGE: usize = 40;
const PVC_QUOTA_NON_PAGED_POOL_USAGE: usize = 48;
const PVC_PAGEFILE_USAGE: usize = 56;
const PVC_PEAK_PAGEFILE_USAGE: usize = 64;
/// Revision 1: `PrivateUsage` follows the base set directly.
const PVC1_PRIVATE_USAGE: usize = 72;
const PVC1_SIZE: usize = 80;
/// Revision 2: the flagged tails.
const PVC2_PEAK_VIRTUAL_SIZE: usize = 72;
const PVC2_VIRTUAL_SIZE: usize = 80;
const PVC2_PRIVATE_USAGE: usize = 88;
const PVC2_PRIVATE_WORKING_SET_SIZE: usize = 96;
const PVC2_SHARED_COMMIT_USAGE: usize = 104;
const PVC2_JOB_SHARED_COMMIT_USAGE: usize = 112;
const PVC2_JOB_PRIVATE_COMMIT_USAGE: usize = 120;
const PVC2_JOB_PEAK_PRIVATE_COMMIT_USAGE: usize = 128;
const PVC2_JOB_PRIVATE_COMMIT_LIMIT: usize = 136;
const PVC2_JOB_TOTAL_COMMIT_LIMIT: usize = 144;
const PVC2_SIZE: usize = 152;

fn vm_counters_base(revision: u16, len: usize) -> Bytes {
    let mut bytes = Bytes::zeroed(len);
    bytes
        .u16(PVC_REVISION, revision)
        .u32(PVC_PAGE_FAULT_COUNT, 14_081)
        .u64(PVC_PEAK_WORKING_SET_SIZE, 0x993000)
        .u64(PVC_WORKING_SET_SIZE, 0x930000)
        .u64(PVC_QUOTA_PEAK_PAGED_POOL_USAGE, 81_704)
        .u64(PVC_QUOTA_PAGED_POOL_USAGE, 71_536)
        .u64(PVC_QUOTA_PEAK_NON_PAGED_POOL_USAGE, 9528)
        .u64(PVC_QUOTA_NON_PAGED_POOL_USAGE, 9256)
        .u64(PVC_PAGEFILE_USAGE, 0x2ec000)
        .u64(PVC_PEAK_PAGEFILE_USAGE, 0x37c000);
    bytes
}

fn vm_counters_2(flags: u16, len: usize) -> Vec<u8> {
    let mut bytes = vm_counters_base(2, len);
    bytes.u16(PVC_FLAGS, flags);
    let tail: [(usize, u64); 10] = [
        (PVC2_PEAK_VIRTUAL_SIZE, 0x1055f8000),
        (PVC2_VIRTUAL_SIZE, 0x1050c7000),
        (PVC2_PRIVATE_USAGE, 0x2ec001),
        (PVC2_PRIVATE_WORKING_SET_SIZE, 0x257000),
        (PVC2_SHARED_COMMIT_USAGE, 0x56000),
        (PVC2_JOB_SHARED_COMMIT_USAGE, 0x42e000),
        (PVC2_JOB_PRIVATE_COMMIT_USAGE, 0xf1f000),
        (PVC2_JOB_PEAK_PRIVATE_COMMIT_USAGE, 0x103239000),
        (PVC2_JOB_PRIVATE_COMMIT_LIMIT, 0x11),
        (PVC2_JOB_TOTAL_COMMIT_LIMIT, 0x12),
    ];
    for (at, value) in tail {
        bytes.u64(at, value);
    }
    bytes.0
}

fn assert_base_set(counters: &rdex::ProcessVmCounters) {
    assert_eq!(counters.page_fault_count, 14_081);
    assert_eq!(counters.peak_working_set_size, 0x993000);
    assert_eq!(counters.working_set_size, 0x930000);
    assert_eq!(counters.quota_peak_paged_pool_usage, 81_704);
    assert_eq!(counters.quota_paged_pool_usage, 71_536);
    assert_eq!(counters.quota_peak_non_paged_pool_usage, 9528);
    assert_eq!(counters.quota_non_paged_pool_usage, 9256);
    assert_eq!(counters.pagefile_usage, 0x2ec000);
    assert_eq!(counters.peak_pagefile_usage, 0x37c000);
}

#[test]
fn a_revision_2_vm_counters_with_every_flag_is_read_field_for_field() {
    let counters = parse_process_vm_counters(&vm_counters_2(0x1f, PVC2_SIZE)).unwrap();
    assert_eq!(counters.revision, 2);
    assert_base_set(&counters);
    assert_eq!(
        counters.peak_and_current_virtual_size,
        Some((0x1055f8000, 0x1050c7000))
    );
    assert_eq!(counters.private_usage, Some(0x2ec001));
    assert_eq!(
        counters.private_working_set_and_shared_commit,
        Some((0x257000, 0x56000))
    );
    let job = counters.job.expect("flag 0x10");
    assert_eq!(job.shared_commit_usage, 0x42e000);
    assert_eq!(job.private_commit_usage, 0xf1f000);
    assert_eq!(job.peak_private_commit_usage, 0x103239000);
    assert_eq!(job.private_commit_limit, 0x11);
    assert_eq!(job.total_commit_limit, 0x12);
}

/// Revision 1 has no flags and `PrivateUsage` at 72, where revision 2 has
/// `PeakVirtualSize`: the revision decides which it is.
#[test]
fn a_revision_1_vm_counters_is_read_at_its_own_layout() {
    let mut bytes = vm_counters_base(1, PVC1_SIZE);
    bytes.u64(PVC1_PRIVATE_USAGE, 0x2ec002);
    let counters = parse_process_vm_counters(&bytes.0).unwrap();
    assert_eq!(counters.revision, 1);
    assert_base_set(&counters);
    assert_eq!(counters.private_usage, Some(0x2ec002));
    assert_eq!(counters.peak_and_current_virtual_size, None);
    assert_eq!(counters.private_working_set_and_shared_commit, None);
    assert_eq!(counters.job, None);
}

/// Each revision-2 flag gates exactly its own fields, and a stream that
/// ends after the base set is enough when no flag asks for more.
#[test]
fn each_vm_counters_flag_gates_exactly_its_own_fields() {
    let counters = parse_process_vm_counters(&vm_counters_2(0x1, 72)).unwrap();
    assert_base_set(&counters);
    assert_eq!(counters.peak_and_current_virtual_size, None);
    assert_eq!(counters.private_usage, None);
    assert_eq!(counters.private_working_set_and_shared_commit, None);
    assert_eq!(counters.job, None);
    let counters = parse_process_vm_counters(&vm_counters_2(0x3, 88)).unwrap();
    assert_eq!(
        counters.peak_and_current_virtual_size,
        Some((0x1055f8000, 0x1050c7000))
    );
    assert_eq!(counters.private_usage, None);
    let counters = parse_process_vm_counters(&vm_counters_2(0x5, PVC2_SIZE)).unwrap();
    assert_eq!(counters.peak_and_current_virtual_size, None);
    assert_eq!(counters.private_usage, Some(0x2ec001));
    assert_eq!(counters.private_working_set_and_shared_commit, None);
    let counters = parse_process_vm_counters(&vm_counters_2(0x9, PVC2_SIZE)).unwrap();
    assert_eq!(counters.private_usage, None);
    assert_eq!(
        counters.private_working_set_and_shared_commit,
        Some((0x257000, 0x56000))
    );
    assert_eq!(counters.job, None);
    let counters = parse_process_vm_counters(&vm_counters_2(0x11, PVC2_SIZE)).unwrap();
    assert!(counters.job.is_some());
    assert_eq!(counters.private_working_set_and_shared_commit, None);
}

/// A revision this crate has no layout for is refused by number, and so is
/// a revision-2 stream whose flags disown the base set.
#[test]
fn an_unknown_vm_counters_revision_or_a_disowned_base_set_is_refused() {
    let bytes = vm_counters_base(3, PVC2_SIZE).0;
    let error = parse_process_vm_counters(&bytes).unwrap_err().to_string();
    assert!(
        error.contains("Revision is 3")
            && error.contains("revision 1")
            && error.contains("revision 2"),
        "{error}"
    );
    let error = parse_process_vm_counters(&vm_counters_2(0x1e, PVC2_SIZE))
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("Flags 0x1e") && error.contains("MINIDUMP_PROCESS_VM_COUNTERS (0x1)"),
        "{error}"
    );
}

/// A flag that announces a tail the stream does not hold is refused naming
/// the field and the offset.
#[test]
fn a_vm_counters_flag_pointing_past_the_stream_is_refused_by_field() {
    let error = parse_process_vm_counters(&vm_counters_2(0x1f, 128))
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("JobPeakPrivateCommitUsage at offset 128"),
        "{error}"
    );
    let error = parse_process_vm_counters(&vm_counters_2(0x1, 60))
        .unwrap_err()
        .to_string();
    assert!(error.contains("PagefileUsage at offset 56"), "{error}");
    let error = parse_process_vm_counters(&[2, 0, 1])
        .unwrap_err()
        .to_string();
    assert!(error.contains("Flags at offset 2"), "{error}");
}
