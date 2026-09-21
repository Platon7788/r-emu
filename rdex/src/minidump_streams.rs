//! The fixed layouts of three minidump streams the `minidump` crate does not
//! parse — `FunctionTableStream` (13), `SystemMemoryInfoStream` (21) and
//! `ProcessVmCountersStream` (22) — read out of the raw stream bytes.
//!
//! Every offset here is `minidumpapiset.h`'s under its `pshpack4.h`: a
//! `ULONG64` sits at the next multiple of four, not eight, which is why
//! `MinimumUserModeAddress` is at 28 and not 32. The three parsers take the
//! stream's bytes and answer with the reason when they refuse, so a caller
//! can tell "absent" from "damaged, and how"; [`MinidumpLoader`] renders both
//! as empty/`None`, because an auxiliary stream never refuses a dump the core
//! streams load, and this module is where the reason is kept.
//!
//! What the writer produces was **measured, 2026-09-18**, on dumps of this
//! project's own test process (`tests/minidump_streams_host_oracle.rs`
//! writes them) rather than taken from the header alone: stream 13's header
//! says `SizeOfHeader 24, SizeOfDescriptor 32, SizeOfNativeDescriptor 136,
//! SizeOfFunctionEntry 12`, pads every descriptor block to an 8-byte *file*
//! offset through the two `SizeOfAlignPad` fields, and declares a stream 60
//! bytes longer than its content; stream 21 is 524 bytes at `Revision 2` with
//! `Flags 0x3f` — `MINIDUMP_SYSTEM_MEMORY_INFO_2` (`_N` in the SDK, the
//! `_1` layout with `MINIDUMP_SYSTEM_PERFORMANCE_INFORMATION_2` as its
//! `PerfInfo`: 492 bytes plus the four tail fields the `0x10` and `0x20`
//! flags announce); stream 22 is 152 bytes at `Revision 2` with
//! `Flags 0x1f`, the whole of `MINIDUMP_PROCESS_VM_COUNTERS_2`.
//!
//! [`MinidumpLoader`]: crate::MinidumpLoader

use crate::pe_exception::PeRuntimeFunction;
use crate::process_trait::DynamicFunctionTable;
use anyhow::{Result, bail};

/// A little-endian cursor over a stream that names the field it could not
/// read, so a truncated stream is refused by field and offset rather than
/// by a slice panic.
struct Cursor<'a> {
    bytes: &'a [u8],
    what: &'static str,
}

impl Cursor<'_> {
    fn take<const N: usize>(&self, at: usize, field: &str) -> Result<[u8; N]> {
        match self.bytes.get(at..at.saturating_add(N)) {
            Some(slice) => Ok(slice.try_into().expect("the range is N bytes long")),
            None => bail!(
                "{}: {field} at offset {at} needs {N} bytes but the stream is {} bytes",
                self.what,
                self.bytes.len()
            ),
        }
    }
    fn u16(&self, at: usize, field: &str) -> Result<u16> {
        self.take::<2>(at, field).map(u16::from_le_bytes)
    }
    fn u32(&self, at: usize, field: &str) -> Result<u32> {
        self.take::<4>(at, field).map(u32::from_le_bytes)
    }
    fn u64(&self, at: usize, field: &str) -> Result<u64> {
        self.take::<8>(at, field).map(u64::from_le_bytes)
    }
    fn i64(&self, at: usize, field: &str) -> Result<i64> {
        self.take::<8>(at, field).map(i64::from_le_bytes)
    }
}

// ===========================================================================
// FunctionTableStream (13)
// ===========================================================================

/// `sizeof(MINIDUMP_FUNCTION_TABLE_STREAM)`: six `ULONG32`s.
const FUNCTION_TABLE_STREAM_SIZE: u32 = 24;
/// `sizeof(MINIDUMP_FUNCTION_TABLE_DESCRIPTOR)`: three `ULONG64`s and two
/// `ULONG32`s.
const FUNCTION_TABLE_DESCRIPTOR_SIZE: u32 = 32;
/// `sizeof(RUNTIME_FUNCTION)` on x64 — the only entry stride this crate can
/// index, since [`PeRuntimeFunction`] is that struct.
const X64_RUNTIME_FUNCTION_SIZE: u32 = 12;
/// How much of the native descriptor (`ntdll`'s `DYNAMIC_FUNCTION_TABLE`)
/// is read: `ListEntry` (two pointers, 16 bytes) and then `FunctionTable`
/// at 16. Those three fields have led the struct since it existed; what
/// follows (`TimeStamp`, the range, the callback, `Type`, the balanced-tree
/// node) has grown across releases — 136 bytes on Windows 11, measured — and
/// is not interpreted, because the `MINIDUMP_FUNCTION_TABLE_DESCRIPTOR`
/// beside it already carries the range, the base and the count.
const NATIVE_DESCRIPTOR_BYTES_READ: u32 = 24;
/// `DYNAMIC_FUNCTION_TABLE::FunctionTable`, after the 16-byte `LIST_ENTRY`.
const NATIVE_DESCRIPTOR_FUNCTION_TABLE_OFFSET: u32 = 16;

/// Read `FunctionTableStream` (13): `MINIDUMP_FUNCTION_TABLE_STREAM`, then
/// `NumberOfDescriptors` blocks of `MINIDUMP_FUNCTION_TABLE_DESCRIPTOR`,
/// native descriptor, `EntryCount` × `RUNTIME_FUNCTION`, alignment pad.
///
/// The strides come from the header and are not assumed: `SizeOfHeader`,
/// `SizeOfDescriptor` and `SizeOfNativeDescriptor` are how far to step, and
/// each may be larger than the struct this crate knows. `SizeOfFunctionEntry`
/// is the one that cannot be: an entry stride other than x64's twelve is a
/// table this crate cannot index, and is refused naming both numbers. The
/// padding is followed field by field — the header's `SizeOfAlignPad` after
/// the header, each descriptor's after its entries — which is how the
/// writer keeps every descriptor at an 8-byte file offset regardless of
/// where the stream itself starts (measured: the stream starts at a file
/// offset ≡ 4 mod 8 and the header pad is 4).
///
/// A stream declared longer than its descriptors fill is fine (the writer
/// over-declares by 60 bytes on the measured host); one whose descriptors
/// run past its end is refused naming the descriptor.
pub fn parse_function_table_stream(bytes: &[u8]) -> Result<Vec<DynamicFunctionTable>> {
    let cursor = Cursor {
        bytes,
        what: "FunctionTableStream (13)",
    };
    let size_of_header = cursor.u32(0, "SizeOfHeader")?;
    let size_of_descriptor = cursor.u32(4, "SizeOfDescriptor")?;
    let size_of_native_descriptor = cursor.u32(8, "SizeOfNativeDescriptor")?;
    let size_of_function_entry = cursor.u32(12, "SizeOfFunctionEntry")?;
    let number_of_descriptors = cursor.u32(16, "NumberOfDescriptors")?;
    let header_align_pad = cursor.u32(20, "SizeOfAlignPad")?;

    if size_of_header < FUNCTION_TABLE_STREAM_SIZE {
        bail!(
            "FunctionTableStream (13): SizeOfHeader is {size_of_header}, below the {FUNCTION_TABLE_STREAM_SIZE} bytes of MINIDUMP_FUNCTION_TABLE_STREAM"
        );
    }
    if size_of_descriptor < FUNCTION_TABLE_DESCRIPTOR_SIZE {
        bail!(
            "FunctionTableStream (13): SizeOfDescriptor is {size_of_descriptor}, below the {FUNCTION_TABLE_DESCRIPTOR_SIZE} bytes of MINIDUMP_FUNCTION_TABLE_DESCRIPTOR"
        );
    }
    if size_of_function_entry != X64_RUNTIME_FUNCTION_SIZE {
        bail!(
            "FunctionTableStream (13): SizeOfFunctionEntry is {size_of_function_entry}, and x64's RUNTIME_FUNCTION is {X64_RUNTIME_FUNCTION_SIZE} bytes; a table with another entry stride is not one this crate can index"
        );
    }
    if size_of_native_descriptor < NATIVE_DESCRIPTOR_BYTES_READ {
        bail!(
            "FunctionTableStream (13): SizeOfNativeDescriptor is {size_of_native_descriptor}, below the {NATIVE_DESCRIPTOR_BYTES_READ} bytes of x64's DYNAMIC_FUNCTION_TABLE that hold ListEntry and FunctionTable (136 on the measured host)"
        );
    }

    // The counts are the writer's claims: a capacity hint is capped by what
    // the stream could physically hold, so a damaged count is refused by the
    // bounds check below rather than by a failed 48 GiB allocation.
    let could_hold =
        |count: u32, stride: u32| (count as usize).min(bytes.len() / (stride.max(1) as usize));
    let mut tables = Vec::with_capacity(could_hold(
        number_of_descriptors,
        size_of_descriptor.saturating_add(size_of_native_descriptor),
    ));
    // The offsets are accumulated from the stream's own strides and pads, so
    // every step is checked and a sum that does not fit is refused by name
    // rather than wrapped — local arithmetic, holding on a 32-bit target too.
    let step = |at: usize, by: u32, what: &str| {
        at.checked_add(by as usize).ok_or_else(|| {
            anyhow::anyhow!(
                "FunctionTableStream (13): {what} of {by} bytes from offset {at} does not fit in an offset"
            )
        })
    };
    let mut at = step(
        size_of_header as usize,
        header_align_pad,
        "the header's SizeOfAlignPad",
    )?;
    for index in 0..number_of_descriptors {
        let descriptor = |field: &str| format!("descriptor {index}: {field}");
        let min_address = cursor.u64(at, &descriptor("MinimumAddress"))?;
        let max_address = cursor.u64(at + 8, &descriptor("MaximumAddress"))?;
        let base_address = cursor.u64(at + 16, &descriptor("BaseAddress"))?;
        let entry_count = cursor.u32(at + 24, &descriptor("EntryCount"))?;
        let align_pad = cursor.u32(at + 28, &descriptor("SizeOfAlignPad"))?;

        let native = step(at, size_of_descriptor, &descriptor("SizeOfDescriptor"))?;
        let function_table = cursor.u64(
            step(
                native,
                NATIVE_DESCRIPTOR_FUNCTION_TABLE_OFFSET,
                &descriptor("DYNAMIC_FUNCTION_TABLE::ListEntry"),
            )?,
            &descriptor("DYNAMIC_FUNCTION_TABLE::FunctionTable"),
        )?;

        let mut entries_at = step(
            native,
            size_of_native_descriptor,
            &descriptor("SizeOfNativeDescriptor"),
        )?;
        let mut entries = Vec::with_capacity(could_hold(entry_count, size_of_function_entry));
        for entry in 0..entry_count {
            let field = |name: &str| format!("descriptor {index}, entry {entry}: {name}");
            entries.push(PeRuntimeFunction {
                begin: cursor.u32(entries_at, &field("BeginAddress"))?,
                end: cursor.u32(entries_at + 4, &field("EndAddress"))?,
                unwind_info: cursor.u32(entries_at + 8, &field("UnwindInfoAddress"))?,
            });
            entries_at = step(
                entries_at,
                size_of_function_entry,
                &field("SizeOfFunctionEntry"),
            )?;
        }
        tables.push(DynamicFunctionTable {
            min_address,
            max_address,
            base_address,
            function_table,
            entries,
        });
        at = step(entries_at, align_pad, &descriptor("SizeOfAlignPad"))?;
    }
    Ok(tables)
}

// ===========================================================================
// SystemMemoryInfoStream (21)
// ===========================================================================

/// `MINIDUMP_SYSMEMINFO1_FILECACHE_TRANSITIONREPURPOSECOUNT_FLAGS`.
const SYSMEMINFO1_FILECACHE_TRANSITION_REPURPOSE_COUNT_FLAGS: u16 = 0x0001;
/// `MINIDUMP_SYSMEMINFO1_BASICPERF`.
const SYSMEMINFO1_BASICPERF: u16 = 0x0002;
/// `MINIDUMP_SYSMEMINFO1_PERF_CCTOTALDIRTYPAGES_CCDIRTYPAGETHRESHOLD`.
const SYSMEMINFO1_PERF_CC_TOTAL_DIRTY_PAGES: u16 = 0x0004;
/// `MINIDUMP_SYSMEMINFO1_PERF_RESIDENTAVAILABLEPAGES_SHAREDCOMMITPAGES`.
const SYSMEMINFO1_PERF_RESIDENT_AVAILABLE_PAGES: u16 = 0x0008;
/// `MINIDUMP_SYSMEMINFO1_PERF_MDLPAGESALLOCATED_PFNDATABASECOMMITTEDPAGES`.
const SYSMEMINFO1_PERF_MDL_PAGES_ALLOCATED: u16 = 0x0010;
/// `MINIDUMP_SYSMEMINFO1_PERF_SYSTEMPAGETABLECOMMITTEDPAGES_CONTIGUOUSPAGESALLOCATED`.
const SYSMEMINFO1_PERF_SYSTEM_PAGE_TABLE_COMMITTED_PAGES: u16 = 0x0020;

/// `MINIDUMP_SYSTEM_MEMORY_INFO_1` / `_2` (`SystemMemoryInfoStream`, 21):
/// what the writer read out of `NtQuerySystemInformation` about the *machine* —
/// `SystemBasicInformation`, `SystemFileCacheInformationEx`,
/// `SystemBasicPerformanceInformation`, `SystemPerformanceInformation` —
/// when the dump was taken.
///
/// The `BasicInfo` half is compared field for field with `GetSystemInfo` and
/// `GlobalMemoryStatusEx` by `tests/minidump_streams_host_oracle.rs`; the
/// counters are read, not compared, because they move between any two reads.
/// Fields that a `Flags` bit gates are `Option`s and are `None` when the bit
/// is clear; everything else is in every revision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemMemoryInfo {
    /// `Revision`: 2 on the measured host.
    pub revision: u16,
    /// `Flags`: the `MINIDUMP_SYSMEMINFO1_*` bits, kept for a caller that
    /// wants to know which tails the writer filled; the `Option`s below say
    /// the same thing.
    pub flags: u16,
    /// `BasicInfo`.
    pub basic: SystemBasicInfo,
    /// `FileCacheInfo`.
    pub file_cache: SystemFileCacheInfo,
    /// `BasicPerfInfo`, when `MINIDUMP_SYSMEMINFO1_BASICPERF` (`0x2`) is set.
    pub basic_perf: Option<SystemBasicPerformanceInfo>,
    /// `PerfInfo`.
    pub perf: SystemPerformanceInfo,
}

/// `MINIDUMP_SYSTEM_BASIC_INFORMATION`: the machine's shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemBasicInfo {
    /// `TimerResolution`, in 100 ns units.
    pub timer_resolution: u32,
    /// `PageSize`: `GetSystemInfo().dwPageSize`.
    pub page_size: u32,
    /// `NumberOfPhysicalPages`: times `page_size`,
    /// `GlobalMemoryStatusEx().ullTotalPhys` (measured equal).
    pub number_of_physical_pages: u32,
    /// `LowestPhysicalPageNumber`.
    pub lowest_physical_page_number: u32,
    /// `HighestPhysicalPageNumber`.
    pub highest_physical_page_number: u32,
    /// `AllocationGranularity`: `GetSystemInfo().dwAllocationGranularity`.
    pub allocation_granularity: u32,
    /// `MinimumUserModeAddress`: `GetSystemInfo().lpMinimumApplicationAddress`.
    pub minimum_user_mode_address: u64,
    /// `MaximumUserModeAddress`: `GetSystemInfo().lpMaximumApplicationAddress`.
    pub maximum_user_mode_address: u64,
    /// `ActiveProcessorsAffinityMask`: `GetSystemInfo().dwActiveProcessorMask`.
    pub active_processors_affinity_mask: u64,
    /// `NumberOfProcessors`: `GetSystemInfo().dwNumberOfProcessors`.
    pub number_of_processors: u32,
}

/// `MINIDUMP_SYSTEM_FILECACHE_INFORMATION`: the system cache's working set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemFileCacheInfo {
    /// `CurrentSize`, bytes.
    pub current_size: u64,
    /// `PeakSize`, bytes.
    pub peak_size: u64,
    /// `PageFaultCount`.
    pub page_fault_count: u32,
    /// `MinimumWorkingSet`, pages.
    pub minimum_working_set: u64,
    /// `MaximumWorkingSet`, pages.
    pub maximum_working_set: u64,
    /// `CurrentSizeIncludingTransitionInPages`.
    pub current_size_including_transition_in_pages: u64,
    /// `PeakSizeIncludingTransitionInPages`.
    pub peak_size_including_transition_in_pages: u64,
    /// `(TransitionRePurposeCount, Flags)`, when
    /// `MINIDUMP_SYSMEMINFO1_FILECACHE_TRANSITIONREPURPOSECOUNT_FLAGS` (`0x1`)
    /// is set.
    pub transition_repurpose_count_and_flags: Option<(u32, u32)>,
}

/// `MINIDUMP_SYSTEM_BASIC_PERFORMANCE_INFORMATION`: commit, in pages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemBasicPerformanceInfo {
    /// `AvailablePages`.
    pub available_pages: u64,
    /// `CommittedPages`.
    pub committed_pages: u64,
    /// `CommitLimit`: times the page size, what `GlobalMemoryStatusEx`
    /// reports as `ullTotalPageFile` for a process outside a job.
    pub commit_limit: u64,
    /// `PeakCommitment`.
    pub peak_commitment: u64,
}

/// `MINIDUMP_SYSTEM_PERFORMANCE_INFORMATION`, the fields this crate
/// re-exposes: the 64-bit I/O totals, the commit figures the basic block
/// repeats at 32 bits, the paging counters, and the four scheduler counters
/// at the end. The 40-odd cache-manager (`Cc*`) and pool counters between
/// are in the stream and not here; a caller that wants one reads the raw
/// stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemPerformanceInfo {
    /// `IdleProcessTime`, 100 ns units.
    pub idle_process_time: u64,
    /// `IoReadTransferCount`, bytes.
    pub io_read_transfer_count: u64,
    /// `IoWriteTransferCount`, bytes.
    pub io_write_transfer_count: u64,
    /// `IoOtherTransferCount`, bytes.
    pub io_other_transfer_count: u64,
    /// `IoReadOperationCount`.
    pub io_read_operation_count: u32,
    /// `IoWriteOperationCount`.
    pub io_write_operation_count: u32,
    /// `IoOtherOperationCount`.
    pub io_other_operation_count: u32,
    /// `AvailablePages` (32-bit; the basic block has it at 64).
    pub available_pages: u32,
    /// `CommittedPages`.
    pub committed_pages: u32,
    /// `CommitLimit`.
    pub commit_limit: u32,
    /// `PeakCommitment`.
    pub peak_commitment: u32,
    /// `PageFaultCount`, system-wide.
    pub page_fault_count: u32,
    /// `CopyOnWriteCount`.
    pub copy_on_write_count: u32,
    /// `TransitionCount`.
    pub transition_count: u32,
    /// `CacheTransitionCount`.
    pub cache_transition_count: u32,
    /// `DemandZeroCount`.
    pub demand_zero_count: u32,
    /// `PageReadCount`.
    pub page_read_count: u32,
    /// `PageReadIoCount`.
    pub page_read_io_count: u32,
    /// `ContextSwitches`.
    pub context_switches: u32,
    /// `FirstLevelTbFills`.
    pub first_level_tb_fills: u32,
    /// `SecondLevelTbFills`.
    pub second_level_tb_fills: u32,
    /// `SystemCalls`.
    pub system_calls: u32,
    /// `(CcTotalDirtyPages, CcDirtyPageThreshold)`, when flag `0x4` is set.
    pub cc_total_dirty_pages_and_threshold: Option<(u64, u64)>,
    /// `(ResidentAvailablePages, SharedCommittedPages)`, when flag `0x8` is
    /// set. The first is signed in the header.
    pub resident_available_and_shared_committed_pages: Option<(i64, u64)>,
    /// `(MdlPagesAllocated, PfnDatabaseCommittedPages)` — the first pair of
    /// `MINIDUMP_SYSTEM_PERFORMANCE_INFORMATION_2`'s tail, past the 492 bytes
    /// of `MINIDUMP_SYSTEM_MEMORY_INFO_1` — when flag `0x10` is set.
    pub mdl_pages_allocated_and_pfn_database_committed_pages: Option<(u64, u64)>,
    /// `(SystemPageTableCommittedPages, ContiguousPagesAllocated)`, the
    /// second pair of that tail, when flag `0x20` is set.
    pub system_page_table_committed_and_contiguous_pages_allocated: Option<(u64, u64)>,
}

/// `sizeof(MINIDUMP_SYSTEM_MEMORY_INFO_1)`, the fixed part every revision
/// has: header 4, `BasicInfo` 52, `FileCacheInfo` 60, `BasicPerfInfo` 32,
/// `PerfInfo` 344.
const SYSTEM_MEMORY_INFO_1_SIZE: usize = 492;

/// Read `SystemMemoryInfoStream` (21) as `MINIDUMP_SYSTEM_MEMORY_INFO_1` or
/// `_2`.
///
/// The SDK declares both (`_2`, aliased `_N`, is `_1` with
/// `MINIDUMP_SYSTEM_PERFORMANCE_INFORMATION_2` as its `PerfInfo` — the same
/// 492 bytes and then four more `ULONGLONG`s), and the writer emits
/// `Revision 2`. The two share every offset, and which of the four tail
/// fields are present is what the `0x10` and `0x20` flags say, so the
/// revision is not what decides the layout — the flags are. Revision 0 is
/// refused as not a value any writer produced; anything else is read by the
/// flags, which is exactly the `_2` layout.
pub fn parse_system_memory_info(bytes: &[u8]) -> Result<SystemMemoryInfo> {
    let cursor = Cursor {
        bytes,
        what: "SystemMemoryInfoStream (21)",
    };
    let revision = cursor.u16(0, "Revision")?;
    if revision == 0 {
        bail!(
            "SystemMemoryInfoStream (21): Revision is 0; MINIDUMP_SYSTEM_MEMORY_INFO_1 is revision 1 and the measured writer emits 2"
        );
    }
    if bytes.len() < SYSTEM_MEMORY_INFO_1_SIZE {
        bail!(
            "SystemMemoryInfoStream (21): the stream is {} bytes and MINIDUMP_SYSTEM_MEMORY_INFO_1 is {SYSTEM_MEMORY_INFO_1_SIZE}",
            bytes.len()
        );
    }
    let flags = cursor.u16(2, "Flags")?;
    let has = |bit: u16| flags & bit != 0;

    let basic = SystemBasicInfo {
        timer_resolution: cursor.u32(4, "BasicInfo.TimerResolution")?,
        page_size: cursor.u32(8, "BasicInfo.PageSize")?,
        number_of_physical_pages: cursor.u32(12, "BasicInfo.NumberOfPhysicalPages")?,
        lowest_physical_page_number: cursor.u32(16, "BasicInfo.LowestPhysicalPageNumber")?,
        highest_physical_page_number: cursor.u32(20, "BasicInfo.HighestPhysicalPageNumber")?,
        allocation_granularity: cursor.u32(24, "BasicInfo.AllocationGranularity")?,
        minimum_user_mode_address: cursor.u64(28, "BasicInfo.MinimumUserModeAddress")?,
        maximum_user_mode_address: cursor.u64(36, "BasicInfo.MaximumUserModeAddress")?,
        active_processors_affinity_mask: cursor
            .u64(44, "BasicInfo.ActiveProcessorsAffinityMask")?,
        number_of_processors: cursor.u32(52, "BasicInfo.NumberOfProcessors")?,
    };
    let file_cache = SystemFileCacheInfo {
        current_size: cursor.u64(56, "FileCacheInfo.CurrentSize")?,
        peak_size: cursor.u64(64, "FileCacheInfo.PeakSize")?,
        page_fault_count: cursor.u32(72, "FileCacheInfo.PageFaultCount")?,
        minimum_working_set: cursor.u64(76, "FileCacheInfo.MinimumWorkingSet")?,
        maximum_working_set: cursor.u64(84, "FileCacheInfo.MaximumWorkingSet")?,
        current_size_including_transition_in_pages: cursor
            .u64(92, "FileCacheInfo.CurrentSizeIncludingTransitionInPages")?,
        peak_size_including_transition_in_pages: cursor
            .u64(100, "FileCacheInfo.PeakSizeIncludingTransitionInPages")?,
        transition_repurpose_count_and_flags: has(
            SYSMEMINFO1_FILECACHE_TRANSITION_REPURPOSE_COUNT_FLAGS,
        )
        .then(|| {
            Ok::<_, anyhow::Error>((
                cursor.u32(108, "FileCacheInfo.TransitionRePurposeCount")?,
                cursor.u32(112, "FileCacheInfo.Flags")?,
            ))
        })
        .transpose()?,
    };
    let basic_perf = has(SYSMEMINFO1_BASICPERF)
        .then(|| {
            Ok::<_, anyhow::Error>(SystemBasicPerformanceInfo {
                available_pages: cursor.u64(116, "BasicPerfInfo.AvailablePages")?,
                committed_pages: cursor.u64(124, "BasicPerfInfo.CommittedPages")?,
                commit_limit: cursor.u64(132, "BasicPerfInfo.CommitLimit")?,
                peak_commitment: cursor.u64(140, "BasicPerfInfo.PeakCommitment")?,
            })
        })
        .transpose()?;
    let pair_u64 = |bit: u16, at: usize, first: &str, second: &str| {
        has(bit)
            .then(|| Ok::<_, anyhow::Error>((cursor.u64(at, first)?, cursor.u64(at + 8, second)?)))
            .transpose()
    };
    let perf = SystemPerformanceInfo {
        idle_process_time: cursor.u64(148, "PerfInfo.IdleProcessTime")?,
        io_read_transfer_count: cursor.u64(156, "PerfInfo.IoReadTransferCount")?,
        io_write_transfer_count: cursor.u64(164, "PerfInfo.IoWriteTransferCount")?,
        io_other_transfer_count: cursor.u64(172, "PerfInfo.IoOtherTransferCount")?,
        io_read_operation_count: cursor.u32(180, "PerfInfo.IoReadOperationCount")?,
        io_write_operation_count: cursor.u32(184, "PerfInfo.IoWriteOperationCount")?,
        io_other_operation_count: cursor.u32(188, "PerfInfo.IoOtherOperationCount")?,
        available_pages: cursor.u32(192, "PerfInfo.AvailablePages")?,
        committed_pages: cursor.u32(196, "PerfInfo.CommittedPages")?,
        commit_limit: cursor.u32(200, "PerfInfo.CommitLimit")?,
        peak_commitment: cursor.u32(204, "PerfInfo.PeakCommitment")?,
        page_fault_count: cursor.u32(208, "PerfInfo.PageFaultCount")?,
        copy_on_write_count: cursor.u32(212, "PerfInfo.CopyOnWriteCount")?,
        transition_count: cursor.u32(216, "PerfInfo.TransitionCount")?,
        cache_transition_count: cursor.u32(220, "PerfInfo.CacheTransitionCount")?,
        demand_zero_count: cursor.u32(224, "PerfInfo.DemandZeroCount")?,
        page_read_count: cursor.u32(228, "PerfInfo.PageReadCount")?,
        page_read_io_count: cursor.u32(232, "PerfInfo.PageReadIoCount")?,
        context_switches: cursor.u32(444, "PerfInfo.ContextSwitches")?,
        first_level_tb_fills: cursor.u32(448, "PerfInfo.FirstLevelTbFills")?,
        second_level_tb_fills: cursor.u32(452, "PerfInfo.SecondLevelTbFills")?,
        system_calls: cursor.u32(456, "PerfInfo.SystemCalls")?,
        cc_total_dirty_pages_and_threshold: pair_u64(
            SYSMEMINFO1_PERF_CC_TOTAL_DIRTY_PAGES,
            460,
            "PerfInfo.CcTotalDirtyPages",
            "PerfInfo.CcDirtyPageThreshold",
        )?,
        resident_available_and_shared_committed_pages: has(
            SYSMEMINFO1_PERF_RESIDENT_AVAILABLE_PAGES,
        )
        .then(|| {
            Ok::<_, anyhow::Error>((
                cursor.i64(476, "PerfInfo.ResidentAvailablePages")?,
                cursor.u64(484, "PerfInfo.SharedCommittedPages")?,
            ))
        })
        .transpose()?,
        mdl_pages_allocated_and_pfn_database_committed_pages: pair_u64(
            SYSMEMINFO1_PERF_MDL_PAGES_ALLOCATED,
            492,
            "PerfInfo.MdlPagesAllocated",
            "PerfInfo.PfnDatabaseCommittedPages",
        )?,
        system_page_table_committed_and_contiguous_pages_allocated: pair_u64(
            SYSMEMINFO1_PERF_SYSTEM_PAGE_TABLE_COMMITTED_PAGES,
            508,
            "PerfInfo.SystemPageTableCommittedPages",
            "PerfInfo.ContiguousPagesAllocated",
        )?,
    };
    Ok(SystemMemoryInfo {
        revision,
        flags,
        basic,
        file_cache,
        basic_perf,
        perf,
    })
}

// ===========================================================================
// ProcessVmCountersStream (22)
// ===========================================================================

/// `MINIDUMP_PROCESS_VM_COUNTERS`: the base set is valid.
const PROCESS_VM_COUNTERS: u16 = 0x0001;
/// `MINIDUMP_PROCESS_VM_COUNTERS_VIRTUALSIZE`.
const PROCESS_VM_COUNTERS_VIRTUALSIZE: u16 = 0x0002;
/// `MINIDUMP_PROCESS_VM_COUNTERS_EX`.
const PROCESS_VM_COUNTERS_EX: u16 = 0x0004;
/// `MINIDUMP_PROCESS_VM_COUNTERS_EX2`.
const PROCESS_VM_COUNTERS_EX2: u16 = 0x0008;
/// `MINIDUMP_PROCESS_VM_COUNTERS_JOB`.
const PROCESS_VM_COUNTERS_JOB: u16 = 0x0010;

/// `MINIDUMP_PROCESS_VM_COUNTERS_1` / `_2` (`ProcessVmCountersStream`, 22):
/// the process's `VM_COUNTERS_EX2` as the writer read them — what
/// `GetProcessMemoryInfo` reports, plus the virtual size and job commit that
/// API does not.
///
/// The base set is in both revisions; revision 1 also carries
/// `PrivateUsage`, and revision 2 carries each tail only when its `Flags`
/// bit says so — those are `Option`s here. Compared with the process that
/// wrote the dump by `tests/minidump_streams_host_oracle.rs`: the monotone
/// counters (page faults, the peaks) sit between the host's reads before
/// and after the dump.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessVmCounters {
    /// `Revision`: 1 or 2.
    pub revision: u16,
    /// `PageFaultCount`.
    pub page_fault_count: u32,
    /// `PeakWorkingSetSize`, bytes.
    pub peak_working_set_size: u64,
    /// `WorkingSetSize`, bytes.
    pub working_set_size: u64,
    /// `QuotaPeakPagedPoolUsage`.
    pub quota_peak_paged_pool_usage: u64,
    /// `QuotaPagedPoolUsage`.
    pub quota_paged_pool_usage: u64,
    /// `QuotaPeakNonPagedPoolUsage`.
    pub quota_peak_non_paged_pool_usage: u64,
    /// `QuotaNonPagedPoolUsage`.
    pub quota_non_paged_pool_usage: u64,
    /// `PagefileUsage`: the process's commit charge.
    pub pagefile_usage: u64,
    /// `PeakPagefileUsage`.
    pub peak_pagefile_usage: u64,
    /// `(PeakVirtualSize, VirtualSize)`: revision 2 with
    /// `MINIDUMP_PROCESS_VM_COUNTERS_VIRTUALSIZE` (`0x2`).
    pub peak_and_current_virtual_size: Option<(u64, u64)>,
    /// `PrivateUsage`: every revision-1 stream, and revision 2 with
    /// `MINIDUMP_PROCESS_VM_COUNTERS_EX` (`0x4`).
    pub private_usage: Option<u64>,
    /// `(PrivateWorkingSetSize, SharedCommitUsage)`: revision 2 with
    /// `MINIDUMP_PROCESS_VM_COUNTERS_EX2` (`0x8`).
    pub private_working_set_and_shared_commit: Option<(u64, u64)>,
    /// The job's commit figures: revision 2 with
    /// `MINIDUMP_PROCESS_VM_COUNTERS_JOB` (`0x10`). Zeros for a process in
    /// no job, as on the measured host.
    pub job: Option<JobCommitUsage>,
}

/// The `Job*` tail of `MINIDUMP_PROCESS_VM_COUNTERS_2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobCommitUsage {
    /// `JobSharedCommitUsage`.
    pub shared_commit_usage: u64,
    /// `JobPrivateCommitUsage`.
    pub private_commit_usage: u64,
    /// `JobPeakPrivateCommitUsage`.
    pub peak_private_commit_usage: u64,
    /// `JobPrivateCommitLimit`.
    pub private_commit_limit: u64,
    /// `JobTotalCommitLimit`.
    pub total_commit_limit: u64,
}

/// Read `ProcessVmCountersStream` (22).
///
/// The revision decides the layout: revision 1 is
/// `MINIDUMP_PROCESS_VM_COUNTERS_1` (80 bytes, `PrivateUsage` at 72 and no
/// flags); revision 2 is `MINIDUMP_PROCESS_VM_COUNTERS_2` (up to 152) whose
/// `Flags` say which tails were written — and whose base set is itself
/// gated by `MINIDUMP_PROCESS_VM_COUNTERS` (`0x1`), so a revision-2 stream
/// without that bit has no counters to report and is refused by name. Any
/// other revision is refused rather than read at a guessed layout.
pub fn parse_process_vm_counters(bytes: &[u8]) -> Result<ProcessVmCounters> {
    let cursor = Cursor {
        bytes,
        what: "ProcessVmCountersStream (22)",
    };
    let revision = cursor.u16(0, "Revision")?;
    let flags = match revision {
        // Revision 1 has no flags: everything it defines is present.
        1 => PROCESS_VM_COUNTERS | PROCESS_VM_COUNTERS_EX,
        2 => cursor.u16(2, "Flags")?,
        other => bail!(
            "ProcessVmCountersStream (22): Revision is {other}; this crate reads MINIDUMP_PROCESS_VM_COUNTERS_1 (revision 1) and _2 (revision 2)"
        ),
    };
    if flags & PROCESS_VM_COUNTERS == 0 {
        bail!(
            "ProcessVmCountersStream (22): revision {revision} with Flags {flags:#x} lacks MINIDUMP_PROCESS_VM_COUNTERS ({PROCESS_VM_COUNTERS:#x}), so the writer says the counters themselves are not valid"
        );
    }
    let has = |bit: u16| flags & bit != 0;
    let base = ProcessVmCounters {
        revision,
        page_fault_count: cursor.u32(4, "PageFaultCount")?,
        peak_working_set_size: cursor.u64(8, "PeakWorkingSetSize")?,
        working_set_size: cursor.u64(16, "WorkingSetSize")?,
        quota_peak_paged_pool_usage: cursor.u64(24, "QuotaPeakPagedPoolUsage")?,
        quota_paged_pool_usage: cursor.u64(32, "QuotaPagedPoolUsage")?,
        quota_peak_non_paged_pool_usage: cursor.u64(40, "QuotaPeakNonPagedPoolUsage")?,
        quota_non_paged_pool_usage: cursor.u64(48, "QuotaNonPagedPoolUsage")?,
        pagefile_usage: cursor.u64(56, "PagefileUsage")?,
        peak_pagefile_usage: cursor.u64(64, "PeakPagefileUsage")?,
        peak_and_current_virtual_size: None,
        private_usage: None,
        private_working_set_and_shared_commit: None,
        job: None,
    };
    if revision == 1 {
        return Ok(ProcessVmCounters {
            private_usage: Some(cursor.u64(72, "PrivateUsage")?),
            ..base
        });
    }
    Ok(ProcessVmCounters {
        peak_and_current_virtual_size: has(PROCESS_VM_COUNTERS_VIRTUALSIZE)
            .then(|| {
                Ok::<_, anyhow::Error>((
                    cursor.u64(72, "PeakVirtualSize")?,
                    cursor.u64(80, "VirtualSize")?,
                ))
            })
            .transpose()?,
        private_usage: has(PROCESS_VM_COUNTERS_EX)
            .then(|| cursor.u64(88, "PrivateUsage"))
            .transpose()?,
        private_working_set_and_shared_commit: has(PROCESS_VM_COUNTERS_EX2)
            .then(|| {
                Ok::<_, anyhow::Error>((
                    cursor.u64(96, "PrivateWorkingSetSize")?,
                    cursor.u64(104, "SharedCommitUsage")?,
                ))
            })
            .transpose()?,
        job: has(PROCESS_VM_COUNTERS_JOB)
            .then(|| {
                Ok::<_, anyhow::Error>(JobCommitUsage {
                    shared_commit_usage: cursor.u64(112, "JobSharedCommitUsage")?,
                    private_commit_usage: cursor.u64(120, "JobPrivateCommitUsage")?,
                    peak_private_commit_usage: cursor.u64(128, "JobPeakPrivateCommitUsage")?,
                    private_commit_limit: cursor.u64(136, "JobPrivateCommitLimit")?,
                    total_commit_limit: cursor.u64(144, "JobTotalCommitLimit")?,
                })
            })
            .transpose()?,
        ..base
    })
}

// ===========================================================================
// MiscInfoStream (15) — wave 6 task 8, VectRE item 23
// ===========================================================================

/// `MINIDUMP_MISC1_PROCESS_ID`: `ProcessId` is valid.
pub const MINIDUMP_MISC1_PROCESS_ID: u32 = 0x0000_0001;
/// `MINIDUMP_MISC1_PROCESS_TIMES`: the three process times are valid.
pub const MINIDUMP_MISC1_PROCESS_TIMES: u32 = 0x0000_0002;
/// `MINIDUMP_MISC1_PROCESSOR_POWER_INFO`: the five processor power fields
/// of `MINIDUMP_MISC_INFO_2` are valid.
pub const MINIDUMP_MISC1_PROCESSOR_POWER_INFO: u32 = 0x0000_0004;
/// `MINIDUMP_MISC3_PROCESS_INTEGRITY`: `ProcessIntegrityLevel` is valid.
pub const MINIDUMP_MISC3_PROCESS_INTEGRITY: u32 = 0x0000_0010;
/// `MINIDUMP_MISC3_PROCESS_EXECUTE_FLAGS`: `ProcessExecuteFlags` is valid.
pub const MINIDUMP_MISC3_PROCESS_EXECUTE_FLAGS: u32 = 0x0000_0020;
/// `MINIDUMP_MISC3_PROTECTED_PROCESS`: `ProtectedProcess` is valid.
pub const MINIDUMP_MISC3_PROTECTED_PROCESS: u32 = 0x0000_0080;

/// `sizeof(MINIDUMP_MISC_INFO)`: `SizeOfInfo`, `Flags1`, `ProcessId` and
/// the three times.
const MISC_INFO_1_SIZE: u32 = 24;
/// `sizeof(MINIDUMP_MISC_INFO_2)`: the first plus five processor fields.
const MISC_INFO_2_SIZE: u32 = 44;
/// `MINIDUMP_MISC_INFO_3` reaches `ProtectedProcess` at 52; the rest of it
/// is the time zone, which this reader does not take.
const MISC_INFO_3_PROTECTED_PROCESS_END: u32 = 56;

/// What the writer recorded about the *process* — `MiscInfoStream` (15),
/// `MINIDUMP_MISC_INFO` through `_5` by its own `SizeOfInfo`. Every field
/// is `Some` only when `Flags1` carries the bit the header documents for it
/// **and** `SizeOfInfo` reaches it: a writer that clears the bit is saying
/// the value is not valid, and a zero there is not a process id.
///
/// The times are what `minidumpapiset.h` says they are — **seconds**, not
/// `FILETIME`s: `ProcessCreateTime` is a `time_t` (seconds since
/// 1970-01-01 UTC), `ProcessUserTime` and `ProcessKernelTime` are whole
/// seconds of CPU time. Measured against `GetProcessTimes` on this
/// process by `tests/minidump_streams_host_oracle.rs`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct MiscInfo {
    /// `SizeOfInfo`: which revision the writer wrote (24, 44, 232, 832,
    /// 1364 bytes for `_1` … `_5`).
    pub size_of_info: u32,
    /// `Flags1`, as written.
    pub flags: u32,
    /// `ProcessId`, under `MINIDUMP_MISC1_PROCESS_ID`.
    pub process_id: Option<u32>,
    /// `ProcessCreateTime`, seconds since 1970, under
    /// `MINIDUMP_MISC1_PROCESS_TIMES`.
    pub create_time: Option<u32>,
    /// `ProcessUserTime`, whole seconds, under `MINIDUMP_MISC1_PROCESS_TIMES`.
    pub user_time: Option<u32>,
    /// `ProcessKernelTime`, whole seconds, under
    /// `MINIDUMP_MISC1_PROCESS_TIMES`.
    pub kernel_time: Option<u32>,
    /// `ProcessorMaxMhz` (`_2`+), under `MINIDUMP_MISC1_PROCESSOR_POWER_INFO`.
    pub processor_max_mhz: Option<u32>,
    /// `ProcessorCurrentMhz` (`_2`+), under the same bit.
    pub processor_current_mhz: Option<u32>,
    /// `ProcessIntegrityLevel` (`_3`+): the mandatory-label RID
    /// (`0x2000` medium, `0x3000` high), under
    /// `MINIDUMP_MISC3_PROCESS_INTEGRITY`.
    pub process_integrity_level: Option<u32>,
    /// `ProcessExecuteFlags` (`_3`+): the DEP flags, under
    /// `MINIDUMP_MISC3_PROCESS_EXECUTE_FLAGS`.
    pub process_execute_flags: Option<u32>,
    /// `ProtectedProcess` (`_3`+), non-zero for a protected process, under
    /// `MINIDUMP_MISC3_PROTECTED_PROCESS`.
    pub protected_process: Option<bool>,
}

/// [`MiscInfo`] out of a `MiscInfoStream`'s raw bytes.
///
/// `SizeOfInfo` decides how far the structure reaches, and it must be at
/// least `MINIDUMP_MISC_INFO`'s 24 bytes and no larger than the stream:
/// a header that claims more than the stream holds is refused naming both
/// numbers rather than read short. A field whose flag is clear is `None`
/// even when its bytes are there.
pub fn parse_misc_info(bytes: &[u8]) -> Result<MiscInfo> {
    let cursor = Cursor {
        bytes,
        what: "MiscInfoStream (15)",
    };
    let size_of_info = cursor.u32(0, "SizeOfInfo")?;
    if size_of_info < MISC_INFO_1_SIZE {
        bail!(
            "MiscInfoStream (15): SizeOfInfo is {size_of_info}, smaller than MINIDUMP_MISC_INFO's {MISC_INFO_1_SIZE} bytes"
        );
    }
    if size_of_info as usize > bytes.len() {
        bail!(
            "MiscInfoStream (15): SizeOfInfo says {size_of_info} bytes but the stream is {} bytes",
            bytes.len()
        );
    }
    let flags = cursor.u32(4, "Flags1")?;
    let field = |bit: u32, reaches: u32, at: usize, name: &str| -> Result<Option<u32>> {
        if flags & bit == 0 || size_of_info < reaches {
            return Ok(None);
        }
        cursor.u32(at, name).map(Some)
    };
    Ok(MiscInfo {
        size_of_info,
        flags,
        process_id: field(MINIDUMP_MISC1_PROCESS_ID, MISC_INFO_1_SIZE, 8, "ProcessId")?,
        create_time: field(
            MINIDUMP_MISC1_PROCESS_TIMES,
            MISC_INFO_1_SIZE,
            12,
            "ProcessCreateTime",
        )?,
        user_time: field(
            MINIDUMP_MISC1_PROCESS_TIMES,
            MISC_INFO_1_SIZE,
            16,
            "ProcessUserTime",
        )?,
        kernel_time: field(
            MINIDUMP_MISC1_PROCESS_TIMES,
            MISC_INFO_1_SIZE,
            20,
            "ProcessKernelTime",
        )?,
        processor_max_mhz: field(
            MINIDUMP_MISC1_PROCESSOR_POWER_INFO,
            MISC_INFO_2_SIZE,
            24,
            "ProcessorMaxMhz",
        )?,
        processor_current_mhz: field(
            MINIDUMP_MISC1_PROCESSOR_POWER_INFO,
            MISC_INFO_2_SIZE,
            28,
            "ProcessorCurrentMhz",
        )?,
        process_integrity_level: field(
            MINIDUMP_MISC3_PROCESS_INTEGRITY,
            MISC_INFO_3_PROTECTED_PROCESS_END,
            44,
            "ProcessIntegrityLevel",
        )?,
        process_execute_flags: field(
            MINIDUMP_MISC3_PROCESS_EXECUTE_FLAGS,
            MISC_INFO_3_PROTECTED_PROCESS_END,
            48,
            "ProcessExecuteFlags",
        )?,
        protected_process: field(
            MINIDUMP_MISC3_PROTECTED_PROCESS,
            MISC_INFO_3_PROTECTED_PROCESS_END,
            52,
            "ProtectedProcess",
        )?
        .map(|value| value != 0),
    })
}

// ===========================================================================
// CommentStreamA (10) / CommentStreamW (11) — wave 6 task 8, VectRE item 23
// ===========================================================================

/// The text of a `CommentStreamA` (10): the stream's bytes up to the first
/// NUL (or all of them), which must be UTF-8.
///
/// `MiniDumpWriteDump` never writes this stream itself; a caller hands it
/// in as a `MINIDUMP_USER_STREAM`, and the "A" is the writer's ANSI code
/// page, which the dump does not record. So bytes that are not UTF-8 are
/// refused naming the offset of the first bad byte rather than decoded
/// under a code page guessed here — a comment in CP1251 read as Latin-1 is
/// a wrong answer that looks right. Above
/// [`MAX_COMMENT_STREAM_SIZE`](crate::limits::MAX_COMMENT_STREAM_SIZE) it
/// is refused by size.
pub fn parse_comment_stream_a(bytes: &[u8]) -> Result<String> {
    check_comment_size(bytes, "CommentStreamA (10)")?;
    let text = bytes.split(|&b| b == 0).next().unwrap_or(&[]);
    match std::str::from_utf8(text) {
        Ok(text) => Ok(text.to_string()),
        Err(error) => bail!(
            "CommentStreamA (10): byte {} is not UTF-8, and the ANSI code page the writer used is not in the dump; refusing to decode it under a guessed one",
            error.valid_up_to()
        ),
    }
}

/// The text of a `CommentStreamW` (11): UTF-16LE up to the first NUL unit
/// (or all of it). An odd length or an unpaired surrogate is refused by
/// name; above [`MAX_COMMENT_STREAM_SIZE`](crate::limits::MAX_COMMENT_STREAM_SIZE)
/// the stream is refused by size.
pub fn parse_comment_stream_w(bytes: &[u8]) -> Result<String> {
    check_comment_size(bytes, "CommentStreamW (11)")?;
    if !bytes.len().is_multiple_of(2) {
        bail!(
            "CommentStreamW (11): {} bytes is not a whole number of UTF-16 units",
            bytes.len()
        );
    }
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .take_while(|&unit| unit != 0)
        .collect();
    String::from_utf16(&units).map_err(|_| {
        anyhow::anyhow!("CommentStreamW (11): the text holds an unpaired UTF-16 surrogate")
    })
}

/// The one ceiling both comment readers share.
fn check_comment_size(bytes: &[u8], what: &str) -> Result<()> {
    use crate::limits::MAX_COMMENT_STREAM_SIZE;
    if bytes.len() > MAX_COMMENT_STREAM_SIZE {
        bail!(
            "{what}: {} bytes is above MAX_COMMENT_STREAM_SIZE ({MAX_COMMENT_STREAM_SIZE})",
            bytes.len()
        );
    }
    Ok(())
}

#[cfg(test)]
mod task8_tests {
    use super::*;

    fn misc(size: u32, flags: u32, words: &[u32]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&size.to_le_bytes());
        bytes.extend_from_slice(&flags.to_le_bytes());
        for word in words {
            bytes.extend_from_slice(&word.to_le_bytes());
        }
        bytes.resize(size as usize, 0);
        bytes
    }

    /// The flag decides, not the bytes: a process id is in the stream at
    /// offset 8 either way, and with `MINIDUMP_MISC1_PROCESS_ID` clear it is
    /// not a process id.
    #[test]
    fn a_field_whose_flag_is_clear_is_none_even_when_its_bytes_are_there() {
        let clear = parse_misc_info(&misc(24, MINIDUMP_MISC1_PROCESS_TIMES, &[4242, 1, 2, 3]))
            .expect("a well-formed MINIDUMP_MISC_INFO");
        assert_eq!(clear.process_id, None, "the PROCESS_ID bit is clear");
        assert_eq!(clear.create_time, Some(1));
        assert_eq!(clear.user_time, Some(2));
        assert_eq!(clear.kernel_time, Some(3));
        let set = parse_misc_info(&misc(24, MINIDUMP_MISC1_PROCESS_ID, &[4242, 1, 2, 3]))
            .expect("a well-formed MINIDUMP_MISC_INFO");
        assert_eq!(set.process_id, Some(4242));
        assert_eq!(set.create_time, None, "the PROCESS_TIMES bit is clear");
    }

    /// `SizeOfInfo` bounds what is read: a `_1` structure with every flag
    /// set has no processor or protected-process fields to give.
    #[test]
    fn size_of_info_bounds_the_fields_and_a_short_stream_is_refused() {
        let info = parse_misc_info(&misc(24, 0xff, &[7, 1, 2, 3])).expect("well-formed");
        assert_eq!(info.processor_max_mhz, None);
        assert_eq!(info.protected_process, None);
        let three = parse_misc_info(&misc(
            232,
            MINIDUMP_MISC3_PROTECTED_PROCESS | MINIDUMP_MISC1_PROCESSOR_POWER_INFO,
            &[7, 1, 2, 3, 3000, 2500, 0, 0, 0, 0x2000, 0, 1],
        ))
        .expect("well-formed");
        assert_eq!(three.processor_max_mhz, Some(3000));
        assert_eq!(three.processor_current_mhz, Some(2500));
        assert_eq!(three.protected_process, Some(true));
        assert_eq!(three.process_integrity_level, None, "its bit is clear");
        let mut short = misc(44, 0, &[]);
        short.truncate(30);
        let error = parse_misc_info(&short).unwrap_err().to_string();
        assert!(error.contains("SizeOfInfo says 44"), "{error}");
        let tiny = parse_misc_info(&misc(20, 0, &[])).unwrap_err().to_string();
        assert!(tiny.contains("smaller than"), "{tiny}");
    }

    #[test]
    fn comment_streams_decode_to_the_first_nul_and_refuse_what_they_cannot_name() {
        assert_eq!(
            parse_comment_stream_a(b"crash in level 3\0junk").unwrap(),
            "crash in level 3"
        );
        assert!(parse_comment_stream_a(b"\xcf\xf0\xe8\0").is_err());
        let wide: Vec<u8> = "\u{41f}\u{440}\u{438}\u{0}x"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(
            parse_comment_stream_w(&wide).unwrap(),
            "\u{41f}\u{440}\u{438}"
        );
        assert!(parse_comment_stream_w(&[0x41]).is_err(), "odd length");
        assert!(
            parse_comment_stream_w(&[0x00, 0xd8, 0x41, 0x00]).is_err(),
            "lone surrogate"
        );
        let huge = vec![b'a'; crate::limits::MAX_COMMENT_STREAM_SIZE + 1];
        assert!(
            parse_comment_stream_a(&huge)
                .unwrap_err()
                .to_string()
                .contains("MAX_COMMENT_STREAM_SIZE")
        );
    }
}
