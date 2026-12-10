//! ORC-1a, the cross-capture oracle: task ARCH-AUDIT-2a1's acceptance.
//!
//! One parked witness process is captured three ways while every one of its
//! threads is suspended, and the three process snapshots must agree:
//!
//! * **C1, live**: `VirtualQueryEx` over the whole address space, every
//!   committed page without `PAGE_GUARD` or `PAGE_NOACCESS` read through
//!   `ReadProcessMemory` a page at a time (an unreadable page is a hole, named
//!   by page and OS error, never zeros) and written to a piece file; modules
//!   from `K32EnumProcessModulesEx`, threads with their TEBs, stacks and
//!   contexts, both PEBs from `NtQueryInformationProcess` — then
//!   `PieceMemory::map` → `SnapshotParts` → `ProcessSnapshot::from_parts`.
//!   The live capture is a piece list: it goes through R37.1's own door.
//! * **C2**: `MiniDumpWithFullMemory | MiniDumpWithFullMemoryInfo |
//!   MiniDumpWithThreadInfo`, then `of_minidump`.
//! * **C3**: `MiniDumpNormal | MiniDumpWithFullMemoryInfo`, then
//!   `of_minidump` with default `DiskImageOptions` (this host's own files).
//!
//! The witness is `cxx_fixture/src/loaded_image.c`'s `rdex_park` in a
//! `rundll32.exe` child: an IAT, a delay import resolved by a call, TLS,
//! `/GS`, `/guard:cf`, 2a0's set of system DLLs loaded, a few heap objects,
//! and sixteen bytes of its own `.rdata` inverted behind `VirtualProtect` (the
//! positive control). Two legs: **x64** (`System32\rundll32.exe`, the 64-bit
//! writer: `dump_fixture::write_dump_of`), and **x86** (the WoW64 child,
//! dumped by a **32-bit** writer — `peb_teb_witness.exe` built for x86 — so
//! the dump is the 32-bit view).
//!
//! The criteria A1..A6 are in the brief (`task-arch-audit-2a1-brief-v2.md`,
//! "ORC-1a"); each is a function below, its floors and zero-caps beside it.
//!
//! Gate: `RDEX_REQUIRE_CROSS_CAPTURE_ORACLE=1`; Windows x86-64 with the
//! compilers for both widths. The x86 leg not built is a failure under it,
//! not a skip.

mod cxx_fixture;
#[allow(unused_imports)]
mod dump_fixture;
mod expected_modified;
#[cfg(all(windows, target_arch = "x86_64"))]
mod peb_teb_witness;
mod shared_tmp;

const STRICT: &str = "RDEX_REQUIRE_CROSS_CAPTURE_ORACLE";

#[cfg(not(all(windows, target_arch = "x86_64")))]
#[test]
fn the_cross_capture_oracle_needs_a_windows_x86_64_host() {
    assert!(dump_fixture::skip_unless_windows_x64(STRICT));
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod host {
    use std::collections::{BTreeMap, BTreeSet};
    use std::ffi::c_void;
    use std::io::Write;
    use std::path::PathBuf;
    use std::process::Command;

    use rdex::origin::{InitialKind, LoaderWrittenKind, Origin, OriginSet, OriginSpan};
    use rdex::piece_memory::{AddressWidth, Piece, PieceMemory};
    use rdex::process_snapshot::{
        ModulePart, ProcessSnapshot, RegionKind, RegionState, SnapshotParts, SnapshotRegion,
        ThreadPart,
    };
    use rdex::{DiskImageOptions, MinidumpLoader, PeImage, ProcessArchitecture};
    use remu64::Permission;
    use remu64::memory::{MemoryTrait, Stretch};

    use super::STRICT;
    use crate::cxx_fixture::{self, Target};
    use crate::dump_fixture::{
        self, MINIDUMP_NORMAL, MINIDUMP_WITH_FULL_MEMORY, MINIDUMP_WITH_FULL_MEMORY_INFO,
        MINIDUMP_WITH_THREAD_INFO,
    };
    use crate::expected_modified::{EXPECTED_MODIFIED, Within, export_address_table};

    type Handle = *mut c_void;

    #[allow(non_snake_case, dead_code)]
    mod ffi {
        use super::Handle;
        use std::ffi::c_void;

        #[repr(C)]
        #[derive(Default, Clone, Copy)]
        pub struct MemoryBasicInformation {
            pub base_address: u64,
            pub allocation_base: u64,
            pub allocation_protect: u32,
            pub partition_id: u16,
            pub _pad: u16,
            pub region_size: u64,
            pub state: u32,
            pub protect: u32,
            pub kind: u32,
            pub _pad2: u32,
        }

        #[repr(C)]
        #[derive(Default, Clone, Copy)]
        pub struct ModuleInfo {
            pub base: u64,
            pub size: u32,
            pub entry: u64,
        }

        #[repr(C)]
        pub struct ThreadEntry32 {
            pub size: u32,
            pub usage: u32,
            pub thread_id: u32,
            pub owner_process_id: u32,
            pub base_priority: i32,
            pub delta_priority: i32,
            pub flags: u32,
        }

        #[repr(C)]
        #[derive(Default)]
        pub struct ThreadBasicInformation {
            pub exit_status: i32,
            pub teb: u64,
            pub process: u64,
            pub thread: u64,
            pub affinity: u64,
            pub priority: i32,
            pub base_priority: i32,
        }

        #[repr(C)]
        #[derive(Default)]
        pub struct ProcessBasicInformation {
            pub exit_status: i64,
            pub peb: u64,
            pub affinity: u64,
            pub base_priority: u64,
            pub unique_process_id: u64,
            pub parent: u64,
        }

        /// `CONTEXT` (x64): 0x4d0 bytes, 16-aligned.
        #[repr(C, align(16))]
        pub struct Context(pub [u8; 0x4d0]);

        unsafe extern "system" {
            pub fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
            pub fn OpenThread(access: u32, inherit: i32, tid: u32) -> Handle;
            pub fn CloseHandle(handle: Handle) -> i32;
            pub fn GetLastError() -> u32;
            pub fn CreateEventW(
                attributes: *mut c_void,
                manual: i32,
                initial: i32,
                name: *const u16,
            ) -> Handle;
            pub fn SetEvent(event: Handle) -> i32;
            pub fn WaitForSingleObject(handle: Handle, milliseconds: u32) -> u32;
            pub fn ReadProcessMemory(
                process: Handle,
                address: *const c_void,
                buffer: *mut c_void,
                size: usize,
                read: *mut usize,
            ) -> i32;
            pub fn VirtualQueryEx(
                process: Handle,
                address: *const c_void,
                info: *mut MemoryBasicInformation,
                length: usize,
            ) -> usize;
            pub fn K32EnumProcessModulesEx(
                process: Handle,
                modules: *mut Handle,
                size: u32,
                needed: *mut u32,
                filter: u32,
            ) -> i32;
            pub fn K32GetModuleInformation(
                process: Handle,
                module: Handle,
                info: *mut ModuleInfo,
                size: u32,
            ) -> i32;
            pub fn K32GetMappedFileNameW(
                process: Handle,
                address: *const c_void,
                name: *mut u16,
                size: u32,
            ) -> u32;
            pub fn K32GetModuleFileNameExW(
                process: Handle,
                module: Handle,
                name: *mut u16,
                size: u32,
            ) -> u32;
            pub fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> Handle;
            pub fn Thread32First(snapshot: Handle, entry: *mut ThreadEntry32) -> i32;
            pub fn Thread32Next(snapshot: Handle, entry: *mut ThreadEntry32) -> i32;
            pub fn SuspendThread(thread: Handle) -> u32;
            pub fn ResumeThread(thread: Handle) -> u32;
            pub fn GetThreadContext(thread: Handle, context: *mut Context) -> i32;
            pub fn Wow64GetThreadContext(thread: Handle, context: *mut u8) -> i32;
            pub fn TerminateProcess(process: Handle, code: u32) -> i32;
            pub fn GetModuleHandleW(name: *const u16) -> Handle;
            pub fn GetProcAddress(module: Handle, name: *const u8) -> *const c_void;
        }

        /// `RM_PROCESS_INFO` (restartmanager.h).
        #[repr(C)]
        pub struct RmProcessInfo {
            pub process_id: u32,
            pub start_time: [u32; 2],
            pub app_name: [u16; 256],
            pub service_short_name: [u16; 64],
            pub application_type: u32,
            pub app_status: u32,
            pub ts_session_id: u32,
            pub restartable: i32,
        }

        #[link(name = "rstrtmgr")]
        unsafe extern "system" {
            pub fn RmStartSession(session: *mut u32, flags: u32, key: *mut u16) -> u32;
            pub fn RmRegisterResources(
                session: u32,
                files: u32,
                file_names: *const *const u16,
                applications: u32,
                unique: *const c_void,
                services: u32,
                service_names: *const *const u16,
            ) -> u32;
            pub fn RmGetList(
                session: u32,
                needed: *mut u32,
                count: *mut u32,
                info: *mut RmProcessInfo,
                reasons: *mut u32,
            ) -> u32;
            pub fn RmEndSession(session: u32) -> u32;
        }

        #[link(name = "ntdll")]
        unsafe extern "system" {
            pub fn NtQueryInformationThread(
                thread: Handle,
                class: u32,
                info: *mut c_void,
                length: u32,
                returned: *mut u32,
            ) -> i32;
            pub fn NtQueryInformationProcess(
                process: Handle,
                class: u32,
                info: *mut c_void,
                length: u32,
                returned: *mut u32,
            ) -> i32;
        }
    }

    const PROCESS_ALL_ACCESS: u32 = 0x001F_FFFF;
    const THREAD_ACCESS: u32 = 0x0002 | 0x0008 | 0x0040;
    const TH32CS_SNAPTHREAD: u32 = 0x4;
    const MEM_COMMIT: u32 = 0x1000;
    const MEM_RESERVE: u32 = 0x2000;
    const MEM_FREE: u32 = 0x1_0000;
    const PAGE_NOACCESS: u32 = 0x01;
    const PAGE_GUARD: u32 = 0x100;
    const PAGE: u64 = 0x1000;
    /// `GetMappedFileNameW`'s answer for a view of no file.
    const ERROR_FILE_INVALID: u32 = 1006;
    /// `KUSER_SHARED_DATA`, mapped at one address in every process.
    const KUSER_SHARED_DATA: u64 = 0x7ffe_0000;
    /// The 2a0 set of system DLLs the witness loads.
    const WIDENING: [&str; 4] = ["mshtml.dll", "dbghelp.dll", "winhttp.dll", "d3d11.dll"];
    const FIXTURE_LINK: &[&str] = &["/DELAYLOAD:version.dll", "version.lib", "delayimp.lib"];
    /// The positive control: `rdex_rdata_mark[16..32]`, inverted by the witness.
    const CONTROL_OFFSET: u32 = 16;
    const CONTROL_LEN: u32 = 16;

    fn last_error() -> u32 {
        // SAFETY: no arguments.
        unsafe { ffi::GetLastError() }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    // =======================================================================
    // A1: captured bytes agree, but where a VOLATILE row says otherwise
    // =======================================================================

    /// Which addresses a [`Volatile`] row covers.
    #[derive(Clone, Copy)]
    enum Rule {
        /// A fixed range.
        Range(u64, u64),
        /// A region the full dump's memory map says is `MEM_MAPPED` and
        /// `PAGE_READONLY`, and that has **no backing file**: the live
        /// process's `GetMappedFileNameW` names none, so it is a view of a
        /// pagefile-backed shared section, not of a file (review B I6: the
        /// row covered every read-only view, `*.nls` included).
        UnnamedMappedReadOnly,
        /// From a WoW64 thread's 64-bit stack base (`TEB64.NtTib.StackBase`,
        /// read live by C1) to the next page boundary: the thread's
        /// `WOW64_CPURESERVED` area, which WoW64 keeps above the 64-bit stack.
        Wow64CpuArea,
        /// One of the shared mappings of [`SharedRegion`] (win32k's GUI
        /// mappings and the kernel's CFG bitmap), **named** by the pointer
        /// the process keeps to it (task XCAP-VOLATILE): the allocation holding
        /// that pointer in C1's map, an unnamed `MEM_MAPPED` view, and
        /// `PAGE_READONLY` in C2's. Never by address alone.
        Shared(SharedRegion),
    }

    /// The shared mappings other processes and the kernel write, each named
    /// by a pointer the process itself keeps to it (task XCAP-VOLATILE).
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
    enum SharedRegion {
        /// The desktop heap: the allocation holding a thread's
        /// `Win32ClientInfo.pDeskInfo`.
        DesktopHeap,
        /// The USER handle table: the allocation holding
        /// `user32!gSharedInfo.aheList`.
        UserHandleTable,
        /// The GDI handle table: the allocation holding
        /// `PEB.GdiSharedHandleTable`.
        GdiHandleTable,
        /// The Control Flow Guard bitmap of the leg's world: the allocation
        /// whose base and size are a word pair of the child's
        /// `ntdll!LdrSystemDllInitBlock` (`CfgBitMap`/`CfgBitMapSize`, or
        /// the WoW64 pair), read live at C1. Its row was accepted by the
        /// controller's ruling of 2026-10-18. Its writer is not reproduced:
        /// loading fresh DLLs did not do it (ticket CFG-WRITER).
        CfgBitmap,
    }

    impl SharedRegion {
        const ALL: [SharedRegion; 4] = [
            SharedRegion::DesktopHeap,
            SharedRegion::UserHandleTable,
            SharedRegion::GdiHandleTable,
            SharedRegion::CfgBitmap,
        ];

        fn name(self) -> &'static str {
            match self {
                SharedRegion::DesktopHeap => "the desktop heap",
                SharedRegion::UserHandleTable => "win32k's USER handle table",
                SharedRegion::GdiHandleTable => "win32k's GDI handle table",
                SharedRegion::CfgBitmap => "the CFG bitmap",
            }
        }

        /// Whether committed pages may appear at the end of this region
        /// between C1 and C2, inside its reservation (A2). Only where it was
        /// measured, beside a process creating and destroying windows, menus
        /// and brushes (task XCAP-VOLATILE, 2026-10-17): the desktop heap
        /// (one page, both legs, in a pilot of 3 runs) and the USER handle
        /// table (one page, both legs, in 1 run of 30). The GDI handle table
        /// was never seen to grow, so it may not; nor may the CFG bitmap.
        fn may_grow(self) -> bool {
            matches!(
                self,
                SharedRegion::DesktopHeap | SharedRegion::UserHandleTable
            )
        }

        /// The most pages A2 may see appear at its end in one leg.
        fn growth_cap_pages(self) -> u64 {
            if self.may_grow() { GROWTH_CAP_PAGES } else { 0 }
        }
    }

    /// One named shared mapping in C1's map.
    #[derive(Clone, Copy, Debug)]
    struct NamedAllocation {
        region: SharedRegion,
        /// Its `AllocationBase`.
        base: u64,
        /// `[start, end)`: every C1 row of the allocation, reserved included.
        start: u64,
        end: u64,
    }

    /// A2's rule for a [`SharedRegion::may_grow`] region: `[start, end)` was
    /// reserved in `allocation` at C1, directly after C1's committed part of
    /// it, and is committed, mapped and `PAGE_READONLY` in the same
    /// allocation in C2's map. Anything else is named as the reason it is
    /// not growth.
    fn growth_at_end(
        c1_rows: &[SnapshotRegion],
        c2_rows: &[SnapshotRegion],
        allocation: u64,
        start: u64,
        end: u64,
    ) -> Result<(), String> {
        let covered =
            |rows: &[SnapshotRegion], what: &str, ok: &dyn Fn(&SnapshotRegion) -> bool| {
                let mut at = start;
                while at < end {
                    let Some(row) = row_at(Some(rows), at) else {
                        return Err(format!("{what} has no row at {at:#x}"));
                    };
                    if row.allocation_base != Some(allocation) {
                        return Err(format!(
                            "{what}'s row at {at:#x} is of allocation {:x?}, not {allocation:#x}",
                            row.allocation_base
                        ));
                    }
                    if !ok(row) {
                        return Err(format!(
                            "{what}'s row at {at:#x} is {}",
                            row_phrase(Some(row))
                        ));
                    }
                    at = row.base + row.size;
                }
                Ok(())
            };
        covered(c1_rows, "C1", &|r| r.state == RegionState::Reserved)?;
        covered(c2_rows, "C2", &|r| {
            r.state == RegionState::Committed
                && r.kind == Some(RegionKind::Mapped)
                && r.protect == Some(0x02)
        })?;
        match start
            .checked_sub(1)
            .and_then(|before| row_at(Some(c1_rows), before))
        {
            Some(row)
                if row.allocation_base == Some(allocation)
                    && row.state == RegionState::Committed => {}
            other => {
                return Err(format!(
                    "not at the end of C1's committed part of the allocation: the row before is {}",
                    row_phrase(other)
                ));
            }
        }
        // The end of the committed part, not of one committed island: no
        // committed C1 row of the allocation lies after the range (review M5).
        match c1_rows.iter().find(|r| {
            r.allocation_base == Some(allocation)
                && r.state == RegionState::Committed
                && r.base >= end
        }) {
            Some(later) => Err(format!(
                "not at the end of C1's committed part of the allocation: C1 holds it committed further on, {}",
                row_phrase(Some(later))
            )),
            None => Ok(()),
        }
    }

    /// A range two captures may disagree in, with why (measured 2026-10-16;
    /// each row's runs are counted and printed, a row no run matches is
    /// printed, not failed).
    struct Volatile {
        rule: Rule,
        evidence: &'static str,
        written_by: &'static str,
        /// The most differing bytes the row may excuse in one leg, over the
        /// three pairs (review B I6: counted in bytes, capped near the
        /// measured figure).
        cap_bytes: u64,
        /// The longest single run of differing bytes the row may excuse.
        ///
        /// Fix round 2: what the writers outside the process change is a few
        /// bytes at a time, so a long run is a defect. But an offset error
        /// does **not** always differ in long runs. Measured by task
        /// XCAP-VOLATILE: heap-like data served a page late differs field by
        /// field, in runs under 256. For such a region it is the byte cap,
        /// not this limit, that holds an offset error out.
        max_run_bytes: u64,
    }

    const VOLATILE: &[Volatile] = &[
        Volatile {
            rule: Rule::Range(KUSER_SHARED_DATA, KUSER_SHARED_DATA + PAGE),
            evidence: "KUSER_SHARED_DATA: InterruptTime, SystemTime, TickCount and their kin, updated by the kernel every clock tick whatever the process's threads do (18 runs x64, 20 x86 on the first run)",
            written_by: "the kernel's clock interrupt",
            cap_bytes: VOLATILE_CAP_KUSER,
            max_run_bytes: VOLATILE_CAP_KUSER,
        },
        // The four named shared mappings (win32k's three GUI mappings and
        // the kernel's CFG bitmap) come before the unnamed row, so a run in
        // one of them is counted there and only there.
        Volatile {
            rule: Rule::Shared(SharedRegion::DesktopHeap),
            evidence: DESKTOP_HEAP_EVIDENCE,
            written_by: "win32k, for every process on the desktop that creates or destroys a window or menu",
            cap_bytes: VOLATILE_CAP_DESKTOP_HEAP,
            max_run_bytes: VOLATILE_MAX_RUN_DESKTOP_HEAP,
        },
        Volatile {
            rule: Rule::Shared(SharedRegion::UserHandleTable),
            evidence: USER_TABLE_EVIDENCE,
            written_by: "win32k, for every USER object any process of the session creates or destroys",
            cap_bytes: VOLATILE_CAP_USER_TABLE,
            max_run_bytes: VOLATILE_MAX_RUN_MAPPED,
        },
        Volatile {
            rule: Rule::Shared(SharedRegion::GdiHandleTable),
            evidence: GDI_TABLE_EVIDENCE,
            written_by: "win32k, for every GDI object any process of the session creates or deletes",
            cap_bytes: VOLATILE_CAP_GDI_TABLE,
            max_run_bytes: VOLATILE_MAX_RUN_MAPPED,
        },
        Volatile {
            rule: Rule::Shared(SharedRegion::CfgBitmap),
            evidence: CFG_BITMAP_EVIDENCE,
            written_by: "the kernel, through the CFG bitmap's shared section (the writer is not yet named: ticket CFG-WRITER)",
            cap_bytes: VOLATILE_CAP_CFG_BITMAP,
            max_run_bytes: VOLATILE_MAX_RUN_CFG_BITMAP,
        },
        Volatile {
            rule: Rule::UnnamedMappedReadOnly,
            evidence: "views of pagefile-backed shared sections mapped PAGE_READONLY into the process change while every thread of the process is suspended: the process cannot write them, so their writer is outside it. Measured (2a1 and its fix round 1): regions of 0x2f000, 0x181000 and 0x1f5000 bytes in both legs (win32k's and csrss's shared GUI state, mapped read-only into every GUI process). Since task XCAP-VOLATILE, win32k's three GUI mappings and the CFG bitmap have rows of their own before this one, so this row no longer sees their bytes. A view of a file (GetMappedFileNameW names one: the *.nls tables, the locale data) is not in this row",
            written_by: "another process or the kernel, through the shared section",
            cap_bytes: VOLATILE_CAP_MAPPED,
            max_run_bytes: VOLATILE_MAX_RUN_MAPPED,
        },
        Volatile {
            rule: Rule::Wow64CpuArea,
            evidence: "x86 leg only, the first run: in each WoW64 thread, between its 64-bit stack base (TEB64.NtTib.StackBase, e.g. 0x2faf4c0) and the page boundary above it, a flag word goes 02 to 03 and context words appear between the live read and the full dump; the WoW64 CPU area (WOW64_CPURESERVED) sits there, and both the live capture and the 32-bit writer read every thread's context, which goes through it",
            written_by: "the thread-context reads of the captures themselves (Wow64GetThreadContext, the writer's GetThreadContext), through WoW64",
            cap_bytes: VOLATILE_CAP_WOW64_CPU,
            max_run_bytes: VOLATILE_CAP_WOW64_CPU,
        },
    ];

    /// The caps, in differing bytes per leg over the three pairs, set at fix
    /// round 1 from its runs of 2026-10-16: `KUSER_SHARED_DATA` 45 to 56
    /// bytes; the shared sections 519 (x86) and 647 (x64); the WoW64 CPU
    /// area 24 (x86). Each cap is a few times the figure: the clock and the
    /// GUI state move with what the rest of the machine does. It was
    /// believed that a defect in how a mapped region is served (an offset
    /// error) differs in whole pages, far past these. Task XCAP-VOLATILE
    /// measured that this does not hold for heap-like data.
    ///
    /// Fix round 2: the shared sections' total moves with the load on the
    /// rest of the machine: 2,472 bytes on the x86 leg of the merged gate's
    /// run (2026-10-16), beside the other census siblings and VectRE's
    /// gates, against a cap of 2,048. So that row's total was raised to four
    /// pages, and its longest run was limited to 256 bytes, a sixteenth of a
    /// page (every measured run so far is a few bytes: 283 runs held 629
    /// bytes). That limit catches an offset error that differs in long
    /// runs. One in heap-like data differs in short runs, which only the
    /// 16 KiB total catches (task XCAP-VOLATILE).
    const VOLATILE_CAP_KUSER: u64 = 256;
    const VOLATILE_CAP_MAPPED: u64 = 16 * 1024;
    const VOLATILE_MAX_RUN_MAPPED: u64 = 256;
    const VOLATILE_CAP_WOW64_CPU: u64 = 128;

    /// Task XCAP-VOLATILE (2026-10-17): win32k's three shared GUI mappings,
    /// each named by the pointer the process keeps to it, have their own
    /// rows and caps. The unnamed row keeps its 16 KiB.
    ///
    /// Measured over 30 runs per condition, both legs:
    /// - Idle desktop: desktop heap 130 to 1,114 bytes, USER table 1 to
    ///   159, GDI table 0 to 129.
    /// - Beside a helper creating and destroying 500 windows, menus and
    ///   brushes per round, without pause: the desktop heap 76,054 to
    ///   174,182 bytes (184,079 in the 30 runs after this row), the USER
    ///   table 2,754 to 12,207, the GDI table 1,988
    ///   to 7,709. The longest run was 37 bytes; 30 of 30 runs were red on
    ///   the code before this row.
    ///
    /// Each cap is about one and a half times the worst churn figure.
    ///
    /// For the desktop heap, the cap is what holds an offset error out, not
    /// the longest run. A page-late desktop heap differs in 1,128,323 bytes,
    /// with no run over 256, which is 4.3 times this cap
    /// (`an_offset_error_in_the_desktop_heap_is_red_despite_its_row`). A
    /// helper churning about six times harder than this one would reach it.
    ///
    /// The other rows, each served a page late in its own region (review
    /// I3, measured 2026-10-19 on x64, one run each):
    /// - the USER table differs in 46,891 bytes with no run over 256, which
    ///   is only 2.3 times its 20 KiB cap; the cap is all that holds it;
    /// - the GDI table differs in 212,797 bytes, 17 times its cap, and also
    ///   in runs over 256;
    /// - the CFG bitmap differs in 57,803 bytes (10 runs of 10 on its
    ///   most-changed piece; 57,423 on the first measurement) with no run
    ///   over a page,
    ///   12.5 times its cap.
    ///
    /// A page-late error confined to part of a region differs in
    /// proportionally fewer bytes. An error in under about a third of the
    /// USER table's committed pages would stay under its cap.
    const DESKTOP_HEAP_EVIDENCE: &str = "the desktop heap (the unnamed read-only view holding a thread's Win32ClientInfo.pDeskInfo): win32k writes its window, menu and class objects for every process on the desktop. Measured 2026-10-17 over 30 runs each: 130 to 1,114 bytes idle, 76,054 to 174,182 beside a helper creating and destroying 500 windows, menus and brushes per round (184,079 at most in the 30 churn runs after this row), runs of at most 37 bytes; one run of 400 bytes on 2026-12-10 with the owner at the desktop";
    const USER_TABLE_EVIDENCE: &str = "win32k's USER handle table (the unnamed read-only view holding user32!gSharedInfo.aheList): an entry is written for every USER object any process of the session creates or destroys. Measured 2026-10-17 over 30 runs each: 1 to 159 bytes idle, 2,754 to 12,207 beside the churn helper";
    const GDI_TABLE_EVIDENCE: &str = "win32k's GDI handle table (the unnamed read-only view at PEB.GdiSharedHandleTable): an entry is written for every GDI object any process of the session creates or deletes. Measured 2026-10-17 over 30 runs each: 0 to 129 bytes idle, 1,988 to 7,709 beside the churn helper";
    const VOLATILE_CAP_DESKTOP_HEAP: u64 = 256 * 1024;
    /// The desktop heap's longest run: a page. The row's 256 was the shared
    /// sections' limit, and the desktop heap broke it on 2026-12-10: one run
    /// of 400 bytes, in the gate's `x64-populated-honest` capture, while the
    /// owner worked at the desktop (a browser and a chat client open), with
    /// win32k writing one object for another process whole. Here the limit
    /// holds nothing out: an offset error in the desktop heap differs in
    /// short runs and is red by the byte cap
    /// (`an_offset_error_in_the_desktop_heap_is_red_despite_its_row`), and a
    /// whole page served from the wrong place is past this limit too.
    const VOLATILE_MAX_RUN_DESKTOP_HEAP: u64 = 4096;
    const VOLATILE_CAP_USER_TABLE: u64 = 20 * 1024;
    const VOLATILE_CAP_GDI_TABLE: u64 = 12 * 1024;
    /// The CFG bitmap (task XCAP-VOLATILE fix round 1, the controller's
    /// ruling of 2026-10-18).
    ///
    /// Measured on x64: about 9 red runs in 300 under every condition, idle
    /// included. Single runs were 384 to 3,072 bytes, 0x400-aligned. The
    /// worst x64 total known is 3,072 bytes, the one run of `idle-19`
    /// (2026-10-17); gate 3's three runs held 2,368. The cap is 1.5 times
    /// 3,072. The x86 leg's WoW64 bitmap has never differed by a run over
    /// 256 bytes, and it gets the same row by ruling, not by measurement
    /// (review M3).
    ///
    /// The 3,072 figure's logs were deleted before the ruling (review M6).
    /// Every run now prints each row's bytes per mapping, so the next CFG
    /// red states its total, and the cap can be re-derived from it.
    ///
    /// The bitmap is sparse. Its page-late control injects into the piece
    /// a page-late serving changes most, and requires more than the cap's
    /// bytes changed, or fails by name. An offset error confined to its zero
    /// pages is invisible to a byte comparison; that residual is accepted.
    ///
    /// The run limit is one page: a run longer than a page is still red
    /// (`a_cfg_bitmap_run_longer_than_a_page_is_red`). A run across A1's
    /// chunk edge counts whole (`a_run_across_a_chunk_edge_is_one_run`).
    const CFG_BITMAP_EVIDENCE: &str = "the CFG bitmap (the mapped allocation whose base and size are the child's ntdll!LdrSystemDllInitBlock CfgBitMap pair, x64 +0xb8, the WoW64 leg +0xc8): the process is parked and the pages are read-only to it, so their writer is outside the process; an offset error in rdex's reader would show in the regions no row excuses, and one in serving this region is caught by the byte cap: served a page late it differs in 57,803 bytes against 4,608 (2026-10-19). An offset error confined to the bitmap's zero pages is undetectable by byte comparison, and that is accepted: a zero page served late is the same zeros and carries no information. Measured 2026-10-17 and 18: about 9 x64 runs in 300 differ here, under every condition, in single runs of 384 to 3,072 bytes, 0x400-aligned. x86: by ruling; no run over 256 bytes observed";
    const VOLATILE_CAP_CFG_BITMAP: u64 = 3072 * 3 / 2;
    const VOLATILE_MAX_RUN_CFG_BITMAP: u64 = PAGE;
    /// A2: the most pages one leg may see committed at the end of a region
    /// that may grow. Measured 2026-10-17: one page in every case beside the
    /// churn helper. The gatelock run's failure (`gl-p2.log:2056`) had 11
    /// pages at the end of a span C2 saw as 0x24c000 bytes. The cap is a
    /// little over twice that.
    const GROWTH_CAP_PAGES: u64 = 24;

    /// The `VOLATILE` row covering `address`, if any.
    fn volatile_row(c: &Captures, address: u64) -> Option<usize> {
        VOLATILE.iter().position(|row| match row.rule {
            Rule::Range(start, end) => start <= address && address < end,
            Rule::UnnamedMappedReadOnly => unnamed_read_only_view(c, address),
            Rule::Wow64CpuArea => c
                .stack64_bases
                .iter()
                .any(|&base| base <= address && address < base.next_multiple_of(PAGE)),
            Rule::Shared(region) => {
                named_region_at(c, address) == Some(region) && unnamed_read_only_view(c, address)
            }
        })
    }

    /// `address` is in a view C1 found to be of no file, and C2's map says
    /// it is `MEM_MAPPED` and `PAGE_READONLY`.
    fn unnamed_read_only_view(c: &Captures, address: u64) -> bool {
        c.unnamed_mapped
            .iter()
            .any(|&(start, end)| start <= address && address < end)
            && row_at(c.c2.regions(), address)
                .is_some_and(|r| r.kind == Some(RegionKind::Mapped) && r.protect == Some(0x02))
    }

    /// The named shared mapping whose C1 allocation holds `address`.
    fn named_region_at(c: &Captures, address: u64) -> Option<SharedRegion> {
        c.named
            .iter()
            .find(|n| n.start <= address && address < n.end)
            .map(|n| n.region)
    }

    // =======================================================================
    // The witness and its captures
    // =======================================================================

    /// One leg: which width, and where its rundll32 and system DLLs live.
    #[derive(Clone, Copy)]
    struct Leg {
        label: &'static str,
        x86: bool,
    }

    impl Leg {
        fn system(self) -> &'static str {
            if self.x86 {
                r"C:\Windows\SysWOW64"
            } else {
                r"C:\Windows\System32"
            }
        }
        fn width(self) -> AddressWidth {
            if self.x86 {
                AddressWidth::Bits32
            } else {
                AddressWidth::Bits64
            }
        }
        fn architecture(self) -> ProcessArchitecture {
            if self.x86 {
                ProcessArchitecture::X86
            } else {
                ProcessArchitecture::X64
            }
        }
        /// One past the highest address C1 walks.
        fn top(self) -> u64 {
            if self.x86 { 1 << 32 } else { 0x7fff_ffff_0000 }
        }
    }

    /// What one leg captured, and what could not be.
    struct Captures {
        c1: ProcessSnapshot,
        c2: ProcessSnapshot,
        c3: ProcessSnapshot,
        loader2: MinidumpLoader<'static>,
        loader3: MinidumpLoader<'static>,
        /// The thread ids the child had, suspended.
        threads: Vec<u32>,
        /// Live pages C1 could not read: `(page, OS error)`.
        unreadable: Vec<(u64, u32)>,
        /// Threads whose context could not be read, named.
        contexts_failed: Vec<String>,
        /// The witness DLL's base and the control's RVA.
        witness_base: u64,
        control_rva: u32,
        witness_dll: PathBuf,
        /// x86 leg: each thread's 64-bit stack base (`TEB64.NtTib.StackBase`).
        stack64_bases: Vec<u64>,
        /// The live process's `MEM_MAPPED` regions with no backing file
        /// (`GetMappedFileNameW` names none): views of shared sections.
        unnamed_mapped: Vec<(u64, u64)>,
        /// The live memory map walked again after C3 was written, before the
        /// child is released (task XCAP-VOLATILE): with C1's walk and the two
        /// dumps' memory-info lists, each region's state at every capture's
        /// moment.
        after: Vec<SnapshotRegion>,
        /// The pointers C1's bytes give to shared mappings, which name them.
        known: Vec<KnownPointer>,
        /// The reads of those pointers that could not be made, and the
        /// namings that failed (cap 0).
        known_unmeasured: Vec<String>,
        /// The shared GUI mappings named in C1's map.
        named: Vec<NamedAllocation>,
    }

    /// A negative control: C1 built with one piece served a page late.
    #[derive(Clone, Copy)]
    enum Injection {
        /// The piece holding the process heap (`PEB.ProcessHeap`): no
        /// VOLATILE row covers it.
        NonVolatile,
        /// The first piece C1 holds of a named shared mapping.
        Named(SharedRegion),
        /// The first `len` bytes of that piece inverted in C1, every byte
        /// changed: one run of exactly `len` differing bytes, the shape an
        /// outside writer leaves (an observed CFG red replayed, or one a
        /// byte past the row's run limit).
        Invert(SharedRegion, u64),
    }

    // =======================================================================
    // Which mapping a region is (task XCAP-VOLATILE)
    // =======================================================================

    /// A pointer the process itself keeps to a shared mapping, read from
    /// C1's bytes: the mapping whose allocation holds it is named by it.
    struct KnownPointer {
        what: String,
        value: u64,
        /// The VOLATILE row the mapping it names has, if any.
        region: Option<SharedRegion>,
    }

    /// PEB fields that point at mappings, by world: `(name, offset in the
    /// 64-bit PEB, offset in the 32-bit PEB)`.
    const PEB_MAPPINGS: [(&str, u64, u64); 8] = [
        ("ApiSetMap", 0x68, 0x38),
        (
            "ReadOnlySharedMemoryBase (csrss's shared section)",
            0x88,
            0x4c,
        ),
        ("SharedData", 0x90, 0x50),
        ("ReadOnlyStaticServerData", 0x98, 0x54),
        ("AnsiCodePageData", 0xa0, 0x58),
        ("OemCodePageData", 0xa8, 0x5c),
        ("UnicodeCaseTableData", 0xb0, 0x60),
        (
            "GdiSharedHandleTable (win32k's GDI handle table)",
            0xf8,
            0x94,
        ),
    ];

    /// user32's `gSharedInfo` (`SHAREDINFO`) fields that point into
    /// win32k's shared section, in words: `psi`, `aheList`, `pDispInfo`.
    const SHARED_INFO_FIELDS: [(&str, u64); 3] = [
        ("user32!gSharedInfo.psi (win32k's SERVERINFO)", 0),
        ("user32!gSharedInfo.aheList (win32k's USER handle table)", 1),
        ("user32!gSharedInfo.pDispInfo (win32k's DISPLAYINFO)", 3),
    ];

    /// The pointers C1's bytes give to shared mappings, and every read that
    /// could not be made (the "could not measure" bucket, cap 0).
    fn known_pointers(c1: &ProcessSnapshot, x86: bool) -> (Vec<KnownPointer>, Vec<String>) {
        let memory = c1.memory(OriginSet::CURRENT);
        let read = |at: u64, word: u64| -> Option<u64> {
            let mut bytes = [0u8; 8];
            memory.read(at, &mut bytes[..word as usize]).ok()?;
            Some(u64::from_le_bytes(bytes))
        };
        let mut known = Vec::new();
        let mut unmeasured = Vec::new();
        let blocks = c1.environment_blocks();
        let mut worlds = vec![(64u64, blocks.peb64())];
        if x86 {
            worlds.push((32, blocks.peb32()));
        }
        for (width, peb) in worlds {
            let Some(peb) = peb else {
                unmeasured.push(format!("the {width}-bit PEB is not proven in C1"));
                continue;
            };
            for (name, at64, at32) in PEB_MAPPINGS {
                let (at, word) = if width == 64 { (at64, 8) } else { (at32, 4) };
                match read(peb + at, word) {
                    Some(0) => {}
                    Some(value) => known.push(KnownPointer {
                        what: format!("PEB{width}.{name}"),
                        value,
                        region: name
                            .starts_with("GdiSharedHandleTable")
                            .then_some(SharedRegion::GdiHandleTable),
                    }),
                    None => unmeasured.push(format!("PEB{width}+{at:#x} ({name}) unreadable")),
                }
            }
        }
        // user32's gSharedInfo. Its fields are 64-bit words in both worlds:
        // the WoW64 user32 keeps win32k's 64-bit layout (measured 2026-10-17:
        // read as 32-bit words, the x86 leg's `psi` was followed by a zero
        // high half where `aheList` was expected).
        let word = 8;
        match c1
            .modules()
            .iter()
            .find(|m| m.name.eq_ignore_ascii_case("user32.dll"))
        {
            None => unmeasured.push("user32.dll is not among C1's modules".into()),
            Some(user32) => match rdex::read_pe_exports_from_memory(&memory, user32.base) {
                Err(error) => unmeasured.push(format!("user32's exports: {error:#}")),
                Ok(exports) => {
                    let shared = exports.iter().find_map(|export| {
                        match (export.names().any(|n| n == "gSharedInfo"), &export.target) {
                            (true, rdex::PeExportTarget::Address { rva }) => {
                                Some(user32.base + u64::from(*rva))
                            }
                            _ => None,
                        }
                    });
                    match shared {
                        None => unmeasured.push("user32 exports no gSharedInfo".into()),
                        Some(at) => {
                            for (name, index) in SHARED_INFO_FIELDS {
                                match read(at + index * word, word) {
                                    Some(0) => {}
                                    Some(value) => known.push(KnownPointer {
                                        what: name.to_string(),
                                        value,
                                        region: (index == 1)
                                            .then_some(SharedRegion::UserHandleTable),
                                    }),
                                    None => unmeasured.push(format!("{name} unreadable")),
                                }
                            }
                        }
                    }
                }
            },
        }
        // The desktop heap: each thread's CLIENTINFO.pDeskInfo, in the TEB's
        // Win32ClientInfo (64-bit TEB +0x800, field +0x20; 32-bit TEB +0x6cc,
        // field +0x18). Null for a thread that never called USER.
        for thread in c1.threads() {
            let mut tebs = Vec::new();
            if x86 {
                tebs.extend(thread.teb64.map(|t| (t, 0x820u64, 8u64, "TEB64")));
                tebs.extend(thread.teb.map(|t| (t, 0x6e4u64, 4u64, "TEB32")));
            } else {
                tebs.extend(thread.teb.map(|t| (t, 0x820u64, 8u64, "TEB64")));
            }
            for (teb, at, word, which) in tebs {
                match read(teb + at, word) {
                    Some(0) => {}
                    Some(value) => known.push(KnownPointer {
                        what: format!(
                            "the desktop heap ({which} Win32ClientInfo.pDeskInfo, thread {})",
                            thread.id
                        ),
                        value,
                        region: Some(SharedRegion::DesktopHeap),
                    }),
                    None => unmeasured.push(format!(
                        "thread {}'s {which} Win32ClientInfo.pDeskInfo unreadable",
                        thread.id
                    )),
                }
            }
        }
        (known, unmeasured)
    }

    /// `ntdll!LdrSystemDllInitBlock` (`PS_SYSTEM_DLL_INIT_BLOCK`) is at one
    /// address in every process of a boot, as ntdll is. So its address is
    /// taken from this process's ntdll and the child's copy is read live.
    /// Its first word is its size. Its `CfgBitMap`/`CfgBitMapSize` (and
    /// the WoW64 pair) are a base and a size side by side. Measured
    /// 2026-10-17 in explorer.exe: `+0xb8` 0x7df5cd7c0000, `+0xc0`
    /// 0x200_0000_0000, the exact extent of that allocation. The pair is
    /// matched against C1's map rather than read at a fixed offset, so a
    /// layout change shows up as a failed naming (cap 0), not a wrong one.
    const INIT_BLOCK_MAX: usize = 0x400;

    fn cfg_bitmap_pointers(
        process: Handle,
        c1: &ProcessSnapshot,
    ) -> (Vec<KnownPointer>, Vec<String>) {
        let ntdll = wide("ntdll.dll");
        // SAFETY: a NUL-terminated module name and export name.
        let block = unsafe {
            ffi::GetProcAddress(
                ffi::GetModuleHandleW(ntdll.as_ptr()),
                c"LdrSystemDllInitBlock".as_ptr().cast(),
            )
        } as u64;
        if block == 0 {
            return (
                Vec::new(),
                vec!["ntdll exports no LdrSystemDllInitBlock".into()],
            );
        }
        let mut head = [0u8; 4];
        if let Err(error) = read_live(process, block, &mut head) {
            return (
                Vec::new(),
                vec![format!(
                    "the child's LdrSystemDllInitBlock at {block:#x}: OS error {error}"
                )],
            );
        }
        let size = (u32::from_le_bytes(head) as usize).min(INIT_BLOCK_MAX) & !7;
        let mut bytes = vec![0u8; size];
        if let Err(error) = read_live(process, block, &mut bytes) {
            return (
                Vec::new(),
                vec![format!(
                    "the child's LdrSystemDllInitBlock {block:#x}+{size:#x}: OS error {error}"
                )],
            );
        }
        let words: Vec<u64> = bytes
            .as_chunks::<8>()
            .0
            .iter()
            .map(|w| u64::from_le_bytes(*w))
            .collect();
        let mut known = Vec::new();
        for (i, pair) in words.windows(2).enumerate() {
            let (base, len) = (pair[0], pair[1]);
            if base == 0 || len == 0 {
                continue;
            }
            let mapped = row_at(c1.regions(), base).is_some_and(|r| {
                r.allocation_base == Some(base) && r.kind == Some(RegionKind::Mapped)
            });
            if mapped && allocation_extent(c1.regions(), base) == Some((base, base + len)) {
                known.push(KnownPointer {
                    what: format!(
                        "ntdll!LdrSystemDllInitBlock+{:#x} (a CFG bitmap, its size {len:#x} the next word)",
                        i * 8
                    ),
                    value: base,
                    region: Some(SharedRegion::CfgBitmap),
                });
            }
        }
        let unmeasured = if known.is_empty() {
            vec![format!(
                "no word pair of the child's LdrSystemDllInitBlock ({size:#x} bytes) is the base and size of a mapped allocation in C1's map"
            )]
        } else {
            Vec::new()
        };
        (known, unmeasured)
    }

    /// The named shared mappings in C1's map: for each known pointer that
    /// names a [`SharedRegion`], the allocation holding it, which must be a
    /// `MEM_MAPPED` allocation with a view C1 found to be of no file. A
    /// pointer that lands anywhere else is a naming that failed, pushed to
    /// `unmeasured` (cap 0).
    fn named_allocations(
        c1: &ProcessSnapshot,
        known: &[KnownPointer],
        unnamed_mapped: &[(u64, u64)],
        unmeasured: &mut Vec<String>,
    ) -> Vec<NamedAllocation> {
        let mut named: Vec<NamedAllocation> = Vec::new();
        for pointer in known {
            let Some(region) = pointer.region else {
                continue;
            };
            let row = row_at(c1.regions(), pointer.value);
            let Some((base, (start, end))) = row
                .filter(|r| r.kind == Some(RegionKind::Mapped))
                .and_then(|r| r.allocation_base)
                .and_then(|base| Some((base, allocation_extent(c1.regions(), base)?)))
            else {
                unmeasured.push(format!(
                    "{} = {:#x} names {}, and C1's row there is not of a mapped allocation: {}",
                    pointer.what,
                    pointer.value,
                    region.name(),
                    row_phrase(row)
                ));
                continue;
            };
            if !unnamed_mapped.iter().any(|&(s, e)| start <= s && e <= end) {
                unmeasured.push(format!(
                    "{} = {:#x} names {}, and its allocation {base:#x} holds no view of no file",
                    pointer.what,
                    pointer.value,
                    region.name()
                ));
                continue;
            }
            match named.iter().find(|n| n.base == base) {
                Some(n) if n.region == region => {}
                Some(n) => unmeasured.push(format!(
                    "the allocation {base:#x} is named both {} and {}",
                    n.region.name(),
                    region.name()
                )),
                None => named.push(NamedAllocation {
                    region,
                    base,
                    start,
                    end,
                }),
            }
        }
        named
    }

    /// The row of `rows` holding `address`.
    fn row_at(rows: Option<&[SnapshotRegion]>, address: u64) -> Option<&SnapshotRegion> {
        rows?
            .iter()
            .find(|r| r.base <= address && address < r.base + r.size)
    }

    /// `[first, end)` of the allocation `base` in `rows`: every row of it.
    fn allocation_extent(rows: Option<&[SnapshotRegion]>, base: u64) -> Option<(u64, u64)> {
        let rows: Vec<&SnapshotRegion> = rows?
            .iter()
            .filter(|r| r.allocation_base == Some(base))
            .collect();
        Some((
            rows.iter().map(|r| r.base).min()?,
            rows.iter().map(|r| r.base + r.size).max()?,
        ))
    }

    fn row_phrase(row: Option<&SnapshotRegion>) -> String {
        match row {
            Some(row) => format!(
                "{:#x}+{:#x} {:?} {:?} protect {:x?} allocation {:x?}",
                row.base, row.size, row.state, row.kind, row.protect, row.allocation_base
            ),
            None => "no row".into(),
        }
    }

    /// The allocation holding `address` (by C2's map, else C1's, else the
    /// walk after), with its extent in that map.
    fn allocation_of(c: &Captures, address: u64) -> Option<(u64, u64, u64)> {
        for rows in [c.c2.regions(), c.c1.regions(), Some(&c.after[..])] {
            if let Some(base) = row_at(rows, address).and_then(|r| r.allocation_base)
                && let Some((start, end)) = allocation_extent(rows, base)
            {
                return Some((base, start, end));
            }
        }
        None
    }

    /// The known pointers that land in the allocation holding `address`.
    fn names_of(c: &Captures, address: u64) -> Vec<String> {
        let Some((_, start, end)) = allocation_of(c, address) else {
            return Vec::new();
        };
        c.known
            .iter()
            .filter(|k| start <= k.value && k.value < end)
            .map(|k| format!("{} = {:#x}", k.what, k.value))
            .collect()
    }

    /// Which mapping `address` is, and its pages' state at every capture's
    /// moment: C1's walk, C2's and C3's memory-info lists, the walk after.
    fn describe(c: &Captures, address: u64) -> String {
        let names = names_of(c, address);
        let unnamed = c
            .unnamed_mapped
            .iter()
            .any(|&(s, e)| s <= address && address < e);
        format!(
            "{address:#x} is {}; allocation {}; GetMappedFileNameW at C1: {}; C1 {}; C2 {}; C3 {}; after {}",
            if names.is_empty() {
                "named by no known pointer".to_string()
            } else {
                names.join(", ")
            },
            match allocation_of(c, address) {
                Some((base, start, end)) => format!("{base:#x} spanning [{start:#x}, {end:#x})"),
                None => "unknown".into(),
            },
            if unnamed {
                "no file (ERROR_FILE_INVALID)"
            } else {
                "not an unnamed committed view"
            },
            row_phrase(row_at(c.c1.regions(), address)),
            row_phrase(row_at(c.c2.regions(), address)),
            row_phrase(row_at(c.c3.regions(), address)),
            row_phrase(row_at(Some(&c.after[..]), address)),
        )
    }

    /// The live memory map, rows only (no bytes read).
    fn query_map(process: Handle, top: u64) -> Vec<SnapshotRegion> {
        let mut rows = Vec::new();
        let mut at = 0u64;
        while at < top {
            let mut info = ffi::MemoryBasicInformation::default();
            // SAFETY: a live process handle and an out-parameter of the size passed.
            let got = unsafe {
                ffi::VirtualQueryEx(
                    process,
                    at as usize as *const c_void,
                    &mut info,
                    std::mem::size_of::<ffi::MemoryBasicInformation>(),
                )
            };
            if got == 0 || info.region_size == 0 {
                break;
            }
            let end = info.base_address.saturating_add(info.region_size).min(top);
            let state = match info.state {
                MEM_COMMIT => RegionState::Committed,
                MEM_RESERVE => RegionState::Reserved,
                _ => RegionState::Free,
            };
            let mut row = SnapshotRegion::new(info.base_address, end - info.base_address, state);
            if info.state != MEM_FREE {
                row = row
                    .protect(info.protect)
                    .allocation_base(info.allocation_base);
                row = match info.kind {
                    0x100_0000 => row.kind(RegionKind::Image),
                    0x4_0000 => row.kind(RegionKind::Mapped),
                    0x2_0000 => row.kind(RegionKind::Private),
                    _ => row,
                };
            }
            rows.push(row);
            at = end;
        }
        rows
    }

    fn fixture(target: Target) -> Result<PathBuf, String> {
        cxx_fixture::build("loaded_image.c", target.with_flags(&[], FIXTURE_LINK))
            .map(|built| built.dll)
            .map_err(|skip| {
                skip.require(STRICT);
                "the witness DLL could not be built here".to_string()
            })
    }

    /// `peb_teb_witness.exe` built for x86: the 32-bit writer, from the
    /// builder `peb_teb_host_oracle` uses, so one exe lives under one cache
    /// (`peb-teb-witness-staged/x86-<key>`), outside every swept prefix.
    fn writer32() -> Result<PathBuf, String> {
        crate::peb_teb_witness::build("i686-pc-windows-msvc", "x86")
    }

    /// The child, released and killed on drop.
    struct Child {
        child: std::process::Child,
        process: Handle,
        done: Handle,
        threads: Vec<Handle>,
    }

    impl Drop for Child {
        fn drop(&mut self) {
            // SAFETY: handles this test opened, each closed once here.
            unsafe {
                for &thread in &self.threads {
                    ffi::ResumeThread(thread);
                    ffi::CloseHandle(thread);
                }
                ffi::SetEvent(self.done);
                ffi::TerminateProcess(self.process, 0);
            }
            let _ = self.child.kill();
            let _ = self.child.wait();
            // SAFETY: as above.
            unsafe {
                ffi::CloseHandle(self.process);
                ffi::CloseHandle(self.done);
            }
        }
    }

    fn event(name: &str) -> Handle {
        let name = wide(name);
        // SAFETY: a NUL-terminated name; manual reset, not signalled.
        let event = unsafe { ffi::CreateEventW(std::ptr::null_mut(), 1, 0, name.as_ptr()) };
        assert!(!event.is_null(), "CreateEventW: OS error {}", last_error());
        event
    }

    fn read_live(process: Handle, address: u64, buffer: &mut [u8]) -> Result<(), u32> {
        let mut read = 0usize;
        // SAFETY: a live process handle and a buffer of the length passed.
        let ok = unsafe {
            ffi::ReadProcessMemory(
                process,
                address as usize as *const c_void,
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut read,
            )
        };
        if ok != 0 && read == buffer.len() {
            Ok(())
        } else {
            Err(last_error())
        }
    }

    /// Which processes hold `path` open, by the Restart Manager, as a phrase.
    /// Used when `PieceMemory::map` refuses the live capture's piece file as
    /// held for writing (PE0275), to name the holder (task XCAP-VOLATILE:
    /// that refusal was seen 2 times in 90 runs on 2026-10-18, its holder
    /// unnamed).
    fn holders_of(path: &std::path::Path) -> String {
        let mut session = 0u32;
        let mut key = [0u16; 33];
        // SAFETY: out-parameters of the documented sizes (CCH_RM_SESSION_KEY + 1).
        let started = unsafe { ffi::RmStartSession(&mut session, 0, key.as_mut_ptr()) };
        if started != 0 {
            return format!("the Restart Manager would not start (error {started})");
        }
        let name = wide(&path.to_string_lossy());
        let names = [name.as_ptr()];
        // SAFETY: one NUL-terminated path, alive for the call.
        let registered = unsafe {
            ffi::RmRegisterResources(
                session,
                1,
                names.as_ptr(),
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
            )
        };
        let out;
        if registered != 0 {
            out = format!("RmRegisterResources failed (error {registered})");
        } else {
            let mut infos: Vec<ffi::RmProcessInfo> = (0..16)
                .map(|_| ffi::RmProcessInfo {
                    process_id: 0,
                    start_time: [0; 2],
                    app_name: [0; 256],
                    service_short_name: [0; 64],
                    application_type: 0,
                    app_status: 0,
                    ts_session_id: 0,
                    restartable: 0,
                })
                .collect();
            let (mut needed, mut count, mut reasons) = (0u32, infos.len() as u32, 0u32);
            // SAFETY: a buffer of `count` entries.
            let listed = unsafe {
                ffi::RmGetList(
                    session,
                    &mut needed,
                    &mut count,
                    infos.as_mut_ptr(),
                    &mut reasons,
                )
            };
            if listed != 0 {
                out = format!("RmGetList failed (error {listed}, {needed} holders)");
            } else if count == 0 {
                out = "no process holds it now".into();
            } else {
                let held: Vec<String> = infos[..count as usize]
                    .iter()
                    .map(|i| {
                        let end = i.app_name.iter().position(|&c| c == 0).unwrap_or(256);
                        format!(
                            "pid {} ({})",
                            i.process_id,
                            String::from_utf16_lossy(&i.app_name[..end])
                        )
                    })
                    .collect();
                out = format!("held by {}", held.join(", "));
            }
        }
        // SAFETY: the session started above, ended once.
        unsafe { ffi::RmEndSession(session) };
        out
    }

    /// `PieceMemory::map`'s refusal as text, naming the piece file's holders
    /// when the refusal is PE0275.
    fn map_refusal(error: impl std::fmt::Display, pieces: &std::path::Path) -> String {
        let text = error.to_string();
        if text.contains("PE0275") {
            format!("{text}; {}: {}", pieces.display(), holders_of(pieces))
        } else {
            text
        }
    }

    /// The module paths a 64-bit querier gets for a WoW64 process's 32-bit
    /// system modules are under `System32` (the redirector's rule, applied
    /// by hand: `loaded_image_host_oracle.rs`'s `mapped_file`).
    fn mapped_file(path: &str, x86: bool) -> String {
        let system = r"c:\windows\system32\";
        if x86 && path.len() > system.len() && path[..system.len()].eq_ignore_ascii_case(system) {
            format!(r"C:\Windows\SysWOW64\{}", &path[system.len()..])
        } else {
            path.to_string()
        }
    }

    /// The ids of process `pid`'s threads, by a toolhelp snapshot.
    fn child_threads(pid: u32) -> Vec<u32> {
        // SAFETY: a snapshot of every thread of the system.
        let snapshot = unsafe { ffi::CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
        let mut entry = ffi::ThreadEntry32 {
            size: std::mem::size_of::<ffi::ThreadEntry32>() as u32,
            usage: 0,
            thread_id: 0,
            owner_process_id: 0,
            base_priority: 0,
            delta_priority: 0,
            flags: 0,
        };
        let mut tids = Vec::new();
        // SAFETY: the snapshot and an entry of the declared size.
        let mut more = unsafe { ffi::Thread32First(snapshot, &mut entry) } != 0;
        while more {
            if entry.owner_process_id == pid {
                tids.push(entry.thread_id);
            }
            // SAFETY: as above.
            more = unsafe { ffi::Thread32Next(snapshot, &mut entry) } != 0;
        }
        // SAFETY: the snapshot, closed once.
        unsafe { ffi::CloseHandle(snapshot) };
        tids
    }

    fn capture(leg: Leg, inject: Option<Injection>) -> Result<Captures, String> {
        let populate_gui = matches!(
            inject,
            Some(Injection::Named(
                SharedRegion::UserHandleTable | SharedRegion::DesktopHeap
            ))
        );
        capture_with_population(leg, inject, populate_gui)
    }

    fn capture_with_population(
        leg: Leg,
        inject: Option<Injection>,
        populate_gui: bool,
    ) -> Result<Captures, String> {
        // Our opt-in GUI population must not appear or disappear during a
        // sibling test's captures of the same desktop. Child is dropped
        // before this guard, on both successful and early-error paths.
        static CAPTURE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _capture_guard = CAPTURE_LOCK
            .lock()
            .map_err(|_| "the cross-capture fixture lock was poisoned".to_string())?;
        // Nor during those of another run of this test, in another worktree:
        // both populate the one desktop heap.
        let (_machine_guard, _) = crate::dump_fixture::writer_mutex::take(
            r"Global\remu64-cross-capture",
            crate::dump_fixture::writer_mutex::TIMEOUT,
        )?;

        let dll = fixture(if leg.x86 {
            Target::MSVC_X86
        } else {
            Target::MSVC_X64
        })?;
        let writer32 = if leg.x86 { Some(writer32()?) } else { None };
        let dir = crate::dump_fixture::dump_directory("cross-capture-").join(leg.label);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let tag = format!("rdex-cross-capture-{}-{}", leg.label, std::process::id());
        let ready = event(&format!("{tag}-ready"));
        let done = event(&format!("{tag}-done"));
        let mut arguments = vec![format!("{tag}-ready"), format!("{tag}-done")];
        if populate_gui {
            arguments.push("--xcap-populate-gui".into());
        }
        arguments.extend(
            WIDENING
                .iter()
                .map(|name| format!(r"{}\{name}", leg.system())),
        );
        let rundll32 = format!(r"{}\rundll32.exe", leg.system());
        let child = Command::new(&rundll32)
            .arg(format!("{},rdex_park", dll.display()))
            .args(&arguments)
            .spawn()
            .map_err(|e| format!("starting {rundll32}: {e}"))?;
        let pid = child.id();
        // SAFETY: a pid this test just started.
        let process = unsafe { ffi::OpenProcess(PROCESS_ALL_ACCESS, 0, pid) };
        assert!(
            !process.is_null(),
            "OpenProcess({pid}): OS error {}",
            last_error()
        );
        let mut child = Child {
            child,
            process,
            done,
            threads: Vec::new(),
        };
        // SAFETY: an event this test created.
        let waited = unsafe { ffi::WaitForSingleObject(ready, 120_000) };
        // SAFETY: as above, closed once.
        unsafe { ffi::CloseHandle(ready) };
        if waited != 0 {
            return Err(format!(
                "the {} child never signalled ready (wait {waited:#x}, status {:?}; exit 2..7 is rdex_park's own refusal; exit 8 is GUI-population API/allocation failure)",
                leg.label,
                child.child.try_wait()
            ));
        }

        // Every thread suspended: toolhelp snapshots of the child's threads,
        // repeated until one finds no thread that is not suspended yet
        // (review B M4: a thread the loader's pool starts after the first
        // snapshot would run on through the captures). A thread that exits
        // between a snapshot and its OpenThread is passed over.
        let mut suspended: Vec<(u32, Handle)> = Vec::new();
        let mut settled = false;
        for _ in 0..16 {
            let new: Vec<u32> = child_threads(pid)
                .into_iter()
                .filter(|tid| !suspended.iter().any(|(t, _)| t == tid))
                .collect();
            if new.is_empty() {
                settled = true;
                break;
            }
            for tid in new {
                // SAFETY: a thread of the child.
                let thread = unsafe { ffi::OpenThread(THREAD_ACCESS, 0, tid) };
                if thread.is_null() {
                    continue;
                }
                // SAFETY: as above.
                let count = unsafe { ffi::SuspendThread(thread) };
                assert_ne!(
                    count,
                    u32::MAX,
                    "SuspendThread({tid}): OS error {}",
                    last_error()
                );
                child.threads.push(thread);
                suspended.push((tid, thread));
            }
        }
        if !settled {
            return Err(format!(
                "the {} child kept starting threads through 16 snapshots",
                leg.label
            ));
        }
        suspended.sort_unstable_by_key(|(tid, _)| *tid);
        let tids: Vec<u32> = suspended.iter().map(|(tid, _)| *tid).collect();
        let thread_handles: Vec<Handle> = suspended.iter().map(|(_, h)| *h).collect();

        let files = DiskImageOptions::searching().nt_symbol_path(false);
        // ---- C1, live ----
        let pieces_path = dir.join("live.pieces");
        let mut pieces_file = std::fs::File::create(&pieces_path).map_err(|e| e.to_string())?;
        let mut pieces = Vec::new();
        let mut regions = Vec::new();
        let mut unreadable = Vec::new();
        let mut unnamed_mapped = Vec::new();
        let mut offset = 0u64;
        let mut at = 0u64;
        while at < leg.top() {
            let mut info = ffi::MemoryBasicInformation::default();
            // SAFETY: a live process handle and an out-parameter of the size passed.
            let got = unsafe {
                ffi::VirtualQueryEx(
                    process,
                    at as usize as *const c_void,
                    &mut info,
                    std::mem::size_of::<ffi::MemoryBasicInformation>(),
                )
            };
            if got == 0 || info.region_size == 0 {
                break;
            }
            let end = info
                .base_address
                .saturating_add(info.region_size)
                .min(leg.top());
            let state = match info.state {
                MEM_COMMIT => RegionState::Committed,
                MEM_RESERVE => RegionState::Reserved,
                _ => RegionState::Free,
            };
            let mut row = SnapshotRegion::new(info.base_address, end - info.base_address, state);
            if info.state != MEM_FREE {
                row = row
                    .protect(info.protect)
                    .allocation_base(info.allocation_base);
                row = match info.kind {
                    0x100_0000 => row.kind(RegionKind::Image),
                    0x4_0000 => row.kind(RegionKind::Mapped),
                    0x2_0000 => row.kind(RegionKind::Private),
                    _ => row,
                };
            }
            if info.state == MEM_COMMIT && info.kind == 0x4_0000 {
                let mut name = vec![0u16; 1024];
                // SAFETY: a live process handle and a buffer of the length passed.
                let len = unsafe {
                    ffi::K32GetMappedFileNameW(
                        process,
                        info.base_address as usize as *const c_void,
                        name.as_mut_ptr(),
                        1024,
                    )
                };
                // Only "this view is of no file" (ERROR_FILE_INVALID, 1006)
                // makes it unnamed (review 2a1 fix 1 m12); any other failure
                // fails the capture, named.
                if len == 0 {
                    match last_error() {
                        ERROR_FILE_INVALID => unnamed_mapped.push((info.base_address, end)),
                        error => {
                            return Err(format!(
                                "GetMappedFileNameW of the mapped view at {:#x} failed with OS error {error}, not ERROR_FILE_INVALID",
                                info.base_address
                            ));
                        }
                    }
                }
            }
            regions.push(row);
            if info.state == MEM_COMMIT
                && info.protect & (PAGE_GUARD | PAGE_NOACCESS) == 0
                && info.protect != 0
            {
                let mut page = info.base_address;
                let mut run: Option<(u64, u64)> = None;
                let mut buffer = vec![0u8; PAGE as usize];
                while page < end {
                    match read_live(process, page, &mut buffer) {
                        Ok(()) => {
                            pieces_file.write_all(&buffer).map_err(|e| e.to_string())?;
                            run = Some(match run {
                                Some((start, file_at)) => (start, file_at),
                                None => (page, offset),
                            });
                            offset += PAGE;
                        }
                        Err(error) => {
                            unreadable.push((page, error));
                            if let Some((start, file_at)) = run.take() {
                                pieces.push(Piece::new(
                                    start,
                                    page - start,
                                    &pieces_path,
                                    file_at,
                                    Permission::READ,
                                ));
                            }
                        }
                    }
                    page += PAGE;
                }
                if let Some((start, file_at)) = run {
                    pieces.push(Piece::new(
                        start,
                        end - start,
                        &pieces_path,
                        file_at,
                        Permission::READ,
                    ));
                }
            }
            at = end;
        }
        drop(pieces_file);
        // Kept for an injected C1 (task XCAP-VOLATILE's negative controls),
        // built again from the same parts with one piece served wrong.
        let honest_pieces = pieces.clone();
        let honest_regions = regions.clone();
        let mut module_parts = Vec::new();
        let mut thread_parts = Vec::new();
        let mut parts = SnapshotParts::new(leg.architecture(), leg.width())
            .memory(
                PieceMemory::map(pieces, leg.width()).map_err(|e| map_refusal(e, &pieces_path))?,
            )
            .regions(regions)
            .files(files.clone());
        // Modules.
        let mut handles = vec![std::ptr::null_mut::<c_void>(); 1024];
        let mut needed = 0u32;
        let filter = 3;
        // SAFETY: a buffer of the size passed.
        let ok = unsafe {
            ffi::K32EnumProcessModulesEx(
                process,
                handles.as_mut_ptr(),
                (handles.len() * 8) as u32,
                &mut needed,
                filter,
            )
        };
        assert!(
            ok != 0,
            "K32EnumProcessModulesEx: OS error {}",
            last_error()
        );
        handles.truncate((needed / 8) as usize);
        let mut witness_base = 0;
        for &module in &handles {
            let mut info = ffi::ModuleInfo::default();
            // SAFETY: a module handle of the child and an out-parameter of the size passed.
            let ok = unsafe {
                ffi::K32GetModuleInformation(
                    process,
                    module,
                    &mut info,
                    std::mem::size_of::<ffi::ModuleInfo>() as u32,
                )
            };
            assert!(
                ok != 0,
                "K32GetModuleInformation: OS error {}",
                last_error()
            );
            let mut name = vec![0u16; 1024];
            // SAFETY: a buffer of the length passed.
            let len =
                unsafe { ffi::K32GetModuleFileNameExW(process, module, name.as_mut_ptr(), 1024) };
            // The redirector's rule applies to a 32-bit image only (wow64cpu.dll,
            // 64-bit, is listed below 4 GiB too).
            let mut header = [0u8; 0x400];
            let is_pe32 = read_live(process, info.base, &mut header).is_ok() && {
                let e_lfanew = u32::from_le_bytes(header[0x3c..0x40].try_into().unwrap()) as usize;
                header.get(e_lfanew + 4..e_lfanew + 6) == Some(&[0x4c, 0x01][..])
            };
            let path = mapped_file(
                &String::from_utf16_lossy(&name[..len as usize]),
                leg.x86 && is_pe32,
            );
            let file_name = path.rsplit('\\').next().unwrap_or(&path).to_string();
            // The x86 leg is the 32-bit view: every module below 4 GiB, as the
            // 32-bit writer lists them (wow64cpu.dll, 64-bit, among them).
            if leg.x86 && info.base + u64::from(info.size) > leg.top() {
                continue;
            }
            if file_name.eq_ignore_ascii_case("loaded_image.dll") {
                witness_base = info.base;
            }
            // MODULEINFO.EntryPoint is the loader entry's own EntryPoint: the
            // independent truth A6 holds C2's loader-list read to (VectRE's
            // amendment 1, review A I8).
            let module = ModulePart::new(info.base, u64::from(info.size), file_name)
                .recorded_path(path)
                .entry_point(info.entry);
            module_parts.push(module.clone());
            parts = parts.module(module);
        }
        // Threads: TEBs, stacks, contexts.
        let mut contexts_failed = Vec::new();
        let mut stack64_bases = Vec::new();
        for (index, &tid) in tids.iter().enumerate() {
            let thread = thread_handles[index];
            let mut basic = ffi::ThreadBasicInformation::default();
            // SAFETY: a thread handle and an out-parameter of the size passed.
            let status = unsafe {
                ffi::NtQueryInformationThread(
                    thread,
                    0,
                    (&mut basic as *mut ffi::ThreadBasicInformation).cast(),
                    std::mem::size_of::<ffi::ThreadBasicInformation>() as u32,
                    std::ptr::null_mut(),
                )
            };
            assert_eq!(status, 0, "NtQueryInformationThread({tid})");
            let teb64 = basic.teb;
            if leg.x86 {
                let mut base64 = [0u8; 8];
                if read_live(process, teb64 + 8, &mut base64).is_ok() {
                    stack64_bases.push(u64::from_le_bytes(base64));
                }
            }
            let (teb, base_at, limit_at, word) = if leg.x86 {
                (
                    teb64 + 0x2000,
                    teb64 + 0x2000 + 4,
                    teb64 + 0x2000 + 8,
                    4usize,
                )
            } else {
                (teb64, teb64 + 8, teb64 + 0x10, 8usize)
            };
            let mut word_bytes = [0u8; 8];
            let read_word = |at: u64, bytes: &mut [u8; 8]| -> Option<u64> {
                read_live(process, at, &mut bytes[..word]).ok()?;
                Some(u64::from_le_bytes(*bytes) & if word == 4 { 0xffff_ffff } else { u64::MAX })
            };
            let high = read_word(base_at, &mut word_bytes);
            let low = read_word(limit_at, &mut word_bytes);
            let mut part = ThreadPart::new(tid).teb(teb);
            if leg.x86 {
                part = part.teb64(teb64);
            }
            if let (Some(low), Some(high)) = (low, high) {
                part = part.stack(low, high);
            }
            let context_ok = if leg.x86 {
                let mut context = vec![0u8; 0x2cc];
                context[..4].copy_from_slice(&0x0001_0007u32.to_le_bytes());
                // SAFETY: a WoW64 thread handle and a WOW64_CONTEXT-sized buffer.
                unsafe { ffi::Wow64GetThreadContext(thread, context.as_mut_ptr()) != 0 }
            } else {
                let mut context = ffi::Context([0; 0x4d0]);
                context.0[0x30..0x34].copy_from_slice(&0x0010_000Bu32.to_le_bytes());
                // SAFETY: a thread handle and a live 16-aligned CONTEXT.
                unsafe { ffi::GetThreadContext(thread, &mut context) != 0 }
            };
            if !context_ok {
                contexts_failed.push(format!("thread {tid}: OS error {}", last_error()));
            }
            thread_parts.push(part.clone());
            parts = parts.thread(part);
        }
        // PEBs.
        let mut basic = ffi::ProcessBasicInformation::default();
        // SAFETY: the child's handle and an out-parameter of the size passed.
        let status = unsafe {
            ffi::NtQueryInformationProcess(
                process,
                0,
                (&mut basic as *mut ffi::ProcessBasicInformation).cast(),
                std::mem::size_of::<ffi::ProcessBasicInformation>() as u32,
                std::ptr::null_mut(),
            )
        };
        assert_eq!(
            status, 0,
            "NtQueryInformationProcess(ProcessBasicInformation)"
        );
        let mut peb32 = 0u64;
        // SAFETY: as above.
        let status = unsafe {
            ffi::NtQueryInformationProcess(
                process,
                26,
                (&mut peb32 as *mut u64).cast(),
                8,
                std::ptr::null_mut(),
            )
        };
        assert_eq!(
            status, 0,
            "NtQueryInformationProcess(ProcessWow64Information)"
        );
        parts = parts.declared_environment_blocks((peb32 != 0).then_some(peb32), Some(basic.peb));
        let mut c1 = ProcessSnapshot::from_parts(parts).map_err(|e| e.to_string())?;
        let (mut known, mut known_unmeasured) = known_pointers(&c1, leg.x86);
        let (cfg, cfg_unmeasured) = cfg_bitmap_pointers(process, &c1);
        known.extend(cfg);
        known_unmeasured.extend(cfg_unmeasured);
        let named = named_allocations(&c1, &known, &unnamed_mapped, &mut known_unmeasured);
        // C1 again from the same parts, with `pieces` in place of the honest
        // ones: the negative controls' one door.
        let rebuild_c1 = |pieces: Vec<Piece>| -> Result<ProcessSnapshot, String> {
            let mut parts = SnapshotParts::new(leg.architecture(), leg.width())
                .memory(
                    PieceMemory::map(pieces, leg.width())
                        .map_err(|e| map_refusal(e, &pieces_path))?,
                )
                .regions(honest_regions.clone())
                .files(files.clone());
            for module in &module_parts {
                parts = parts.module(module.clone());
            }
            for thread in &thread_parts {
                parts = parts.thread(thread.clone());
            }
            parts =
                parts.declared_environment_blocks((peb32 != 0).then_some(peb32), Some(basic.peb));
            ProcessSnapshot::from_parts(parts).map_err(|e| e.to_string())
        };
        // An `Injection::Invert` waits for C2: `(piece index, bytes)`.
        let mut deferred_invert: Option<(usize, u64)> = None;
        if let Some(injection) = inject {
            // One piece served from one page further into the piece file:
            // the offset error a VOLATILE row must not hide.
            let target = match injection {
                Injection::NonVolatile => {
                    let heap_at = if leg.x86 {
                        (peb32, 0x18, 4)
                    } else {
                        (basic.peb, 0x30, 8)
                    };
                    let mut word = [0u8; 8];
                    read_live(process, heap_at.0 + heap_at.1, &mut word[..heap_at.2])
                        .map_err(|e| format!("reading PEB.ProcessHeap: OS error {e}"))?;
                    u64::from_le_bytes(word)
                }
                Injection::Invert(region, _) => {
                    let n = named.iter().find(|n| n.region == region).ok_or_else(|| {
                        format!("{} was not named, so nothing to inject into", region.name())
                    })?;
                    honest_pieces
                        .iter()
                        .find(|p| n.start <= p.base && p.base < n.end && p.len >= 2 * PAGE)
                        .map(|p| p.base)
                        .ok_or_else(|| {
                            format!("C1 holds no piece of two pages in {}", region.name())
                        })?
                }
                // The piece of the region that a page-late serving changes
                // most. The first piece of a sparse region (the CFG bitmap)
                // can be zeros whose page-late copy is the same zeros: an
                // offset error that changes nothing, which no check can or
                // need see (review fix: the first-piece choice left the CFG
                // control green in one gate).
                Injection::Named(region) => {
                    let n = named.iter().find(|n| n.region == region).ok_or_else(|| {
                        format!("{} was not named, so nothing to inject into", region.name())
                    })?;
                    let file = std::fs::read(&pieces_path).map_err(|e| e.to_string())?;
                    let changed = |p: &Piece| -> usize {
                        let at = p.offset as usize;
                        let len = p.len as usize;
                        let late = file.get(at + PAGE as usize..at + PAGE as usize + len);
                        late.map_or(0, |late| {
                            late.iter()
                                .zip(&file[at..at + len])
                                .filter(|(a, b)| a != b)
                                .count()
                        })
                    };
                    // The floor: the page-late copy must change more bytes
                    // than the row's cap, so that the control asks something
                    // the cap can answer. A capture with no such piece is a
                    // failure by name, not a pass.
                    let floor = VOLATILE
                        .iter()
                        .find(|row| matches!(row.rule, Rule::Shared(r) if r == region))
                        .map_or(0, |row| row.cap_bytes as usize)
                        + 1;
                    let (bytes, base) = honest_pieces
                        .iter()
                        .filter(|p| n.start <= p.base && p.base < n.end && p.len >= 2 * PAGE)
                        .map(|p| (changed(p), p.base))
                        .max()
                        .unwrap_or((0, 0));
                    if bytes < floor {
                        return Err(format!(
                            "no piece of {} in C1 changes at least {floor} bytes when served a page late (the most is {bytes}), so this capture cannot hold the row's cap to an offset error",
                            region.name()
                        ));
                    }
                    base
                }
            };
            let mut pieces = honest_pieces.clone();
            let index = pieces
                .iter()
                .position(|p| p.base <= target && target < p.base + p.len)
                .ok_or_else(|| format!("no piece holds the injection target {target:#x}"))?;
            let piece = &pieces[index];
            if let Injection::Invert(_, len) = injection {
                if len > piece.len {
                    return Err(format!(
                        "the piece at {:#x}+{:#x} is shorter than the {len} bytes to invert",
                        piece.base, piece.len
                    ));
                }
                // Applied after C2, against C2's own bytes (ticket
                // XCAP-CFG-FLAKE): inverting C1's bytes made a run against C2
                // only where C2 still held C1's bytes, and the CFG bitmap's
                // writer changes exactly that place, so the run could split
                // or vanish.
                deferred_invert = Some((index, len));
            } else {
                if piece.len < 2 * PAGE || piece.offset + piece.len + PAGE > offset {
                    return Err(format!(
                        "the piece at {:#x}+{:#x} cannot be served a page late",
                        piece.base, piece.len
                    ));
                }
                pieces[index] = Piece::new(
                    piece.base,
                    piece.len,
                    &pieces_path,
                    piece.offset + PAGE,
                    Permission::READ,
                );
            }
            if deferred_invert.is_none() {
                c1 = rebuild_c1(pieces)?;
            }
        }

        // ---- C2 and C3 ----
        let full = dir.join("full.dmp");
        let normal = dir.join("normal.dmp");
        match &writer32 {
            None => {
                dump_fixture::write_dump_of(
                    process,
                    pid,
                    &full,
                    MINIDUMP_WITH_FULL_MEMORY
                        | MINIDUMP_WITH_FULL_MEMORY_INFO
                        | MINIDUMP_WITH_THREAD_INFO,
                );
                dump_fixture::write_dump_of(
                    process,
                    pid,
                    &normal,
                    MINIDUMP_NORMAL | MINIDUMP_WITH_FULL_MEMORY_INFO,
                );
            }
            Some(writer) => {
                for (path, kind) in [(&full, "full"), (&normal, "normal-info")] {
                    let go_name = format!("Local\\{tag}-go-{kind}");
                    let go = event(&go_name);
                    // SAFETY: an event this test created.
                    unsafe { ffi::SetEvent(go) };
                    let status = Command::new(writer)
                        .arg("--dump")
                        .arg(pid.to_string())
                        .arg(path)
                        .arg(&go_name)
                        .arg(kind)
                        .status()
                        .map_err(|e| format!("the 32-bit writer: {e}"))?;
                    // SAFETY: as above, closed once.
                    unsafe { ffi::CloseHandle(go) };
                    if !status.success() {
                        return Err(format!("the 32-bit writer exited {status} writing {kind}"));
                    }
                }
            }
        }
        let loader2 = MinidumpLoader::load(&full)
            .map(|loader| {
                loader.with_disk_images(rdex::minidump_modules::DiskImageOptions::searching())
            })
            .map_err(|e| format!("{e:#}"))?;
        let loader3 = MinidumpLoader::load(&normal)
            .map(|loader| {
                loader.with_disk_images(rdex::minidump_modules::DiskImageOptions::searching())
            })
            .map_err(|e| format!("{e:#}"))?;
        let c2 = loader2.snapshot(&files).map_err(|e| e.to_string())?;
        let c3 = loader3
            .snapshot(&DiskImageOptions::searching())
            .map_err(|e| e.to_string())?;
        // Review B M10: each dump is the leg's view (the x86 leg's writer is
        // 32-bit, so its dumps are X86 at Bits32).
        for (what, snapshot) in [("C2", &c2), ("C3", &c3)] {
            if snapshot.architecture() != leg.architecture()
                || snapshot.address_width() != leg.width()
            {
                return Err(format!(
                    "{what} of the {} leg is a {:?} dump at {:?}",
                    leg.label,
                    snapshot.architecture(),
                    snapshot.address_width()
                ));
            }
        }
        if let Some((index, len)) = deferred_invert {
            // C1's bytes there become C2's inverted: every one of the `len`
            // bytes differs from the capture A1 compares, whatever wrote
            // between the captures (ticket XCAP-CFG-FLAKE).
            let piece = &honest_pieces[index];
            let mut theirs = vec![0u8; len as usize];
            c2.memory(OriginSet::CURRENT)
                .read(piece.base, &mut theirs)
                .map_err(|e| {
                    format!(
                        "C2 does not hold the {len} bytes at {:#x} to invert against: {e:?}",
                        piece.base
                    )
                })?;
            let all = std::fs::read(&pieces_path).map_err(|e| e.to_string())?;
            let mut bytes =
                all[piece.offset as usize..(piece.offset + piece.len) as usize].to_vec();
            // What the old injection (C1's own bytes inverted) would have met:
            // bytes C2 already holds changed, and of those, exactly inverted,
            // where an inversion of C1's would equal C2 and cut the run.
            let changed = bytes.iter().zip(&theirs).filter(|(a, b)| a != b).count();
            let cancelled = bytes
                .iter()
                .zip(&theirs)
                .filter(|(a, b)| **b == !**a)
                .count();
            eprintln!(
                "{}: injecting {len} bytes at {:#x}: C2 already differs from C1 in {changed} of them, {cancelled} of them exactly inverted",
                leg.label, piece.base
            );
            for (mine, &other) in bytes.iter_mut().zip(&theirs) {
                *mine = !other;
            }
            let inverted = dir.join("live-inverted.pieces");
            std::fs::write(&inverted, &bytes).map_err(|e| e.to_string())?;
            let mut pieces = honest_pieces.clone();
            pieces[index] = Piece::new(piece.base, piece.len, &inverted, 0, Permission::READ);
            c1 = rebuild_c1(pieces)?;
            // The floored precondition: the injection changed every byte it
            // names against C2, read back through the rebuilt C1.
            let mut mine = vec![0u8; len as usize];
            c1.memory(OriginSet::CURRENT)
                .read(piece.base, &mut mine)
                .map_err(|e| format!("the injected C1 does not answer {:#x}: {e:?}", piece.base))?;
            let differing = mine.iter().zip(&theirs).filter(|(a, b)| a != b).count() as u64;
            if differing < len {
                return Err(format!(
                    "the injection at {:#x} changed {differing} of its {len} bytes against C2 (floor {len})",
                    piece.base
                ));
            }
        }
        let after = query_map(process, leg.top());
        drop(child);

        let image = PeImage::load_at(
            &std::fs::read(&dll).map_err(|e| e.to_string())?,
            witness_base,
        )
        .map_err(|e| format!("{e:#}"))?;
        let mark = rdex::read_pe_exports(&image)
            .map_err(|e| format!("{e:#}"))?
            .into_iter()
            .find(|export| export.names().any(|name| name == "rdex_rdata_mark"))
            .ok_or("the witness exports rdex_rdata_mark")?;
        let control_rva = match mark.target {
            rdex::PeExportTarget::Address { rva } => rva + CONTROL_OFFSET,
            other => return Err(format!("rdex_rdata_mark is {other:?}")),
        };
        Ok(Captures {
            c1,
            c2,
            c3,
            loader2,
            loader3,
            threads: tids,
            unreadable,
            contexts_failed,
            witness_base,
            control_rva,
            witness_dll: dll,
            stack64_bases,
            unnamed_mapped,
            after,
            known,
            known_unmeasured,
            named,
        })
    }

    // =======================================================================
    // The criteria
    // =======================================================================

    /// What a leg found, for the floors, the caps and the print.
    #[derive(Default)]
    struct Report {
        failures: Vec<String>,
        notes: Vec<String>,
        a1_bytes: u64,
        a1_volatile_hits: Vec<usize>,
        /// Differing bytes each VOLATILE row excused.
        a1_volatile_bytes: Vec<u64>,
        /// The longest run each VOLATILE row excused (fix round 2).
        a1_volatile_longest: Vec<u64>,
        /// Per VOLATILE row and allocation base: runs, bytes, and the first
        /// differing address (task XCAP-VOLATILE: which mapping took them).
        a1_volatile_by_allocation: BTreeMap<(usize, u64), (u64, u64, u64)>,
        /// Each run a named row excused: `(pair, row, address, length)`
        /// (ticket XCAP-CFG-FLAKE: which pair a run came from). Printed
        /// through [`notable_runs`].
        a1_named_runs: Vec<(String, usize, u64, u64)>,
        /// A2: pages committed at the end of a named region after C1, by
        /// region (task XCAP-VOLATILE), capped per region.
        a2_growth_pages: BTreeMap<SharedRegion, u64>,
        a3_bytes: u64,
        a4_differing: BTreeMap<String, u64>,
        a5_spans: BTreeMap<String, usize>,
        modules: usize,
        threads: usize,
        control_found: bool,
        /// A6 reader answers equal on both sides and saying something: an
        /// answer with at least one item (review 2a1 fix 1 m1: what the
        /// floor holds).
        readers_equal: usize,
        /// A6 reader answers equal and empty (`Ok([])`) or both refused:
        /// agreement on nothing, counted apart and capped, never floored.
        readers_equal_trivial: usize,
        /// Of those, both refused (cap: [`Floors::readers_both_refused_cap`]).
        readers_both_refused: usize,
        /// A6 C3 refusals naming an address IMAGE does not accept (cap 0,
        /// review 2a1 fix 1 m1: measured 0 on both legs).
        readers_refused_by_origin: usize,
        /// A6 PEB comparisons made (review 2a1 fix 1 m2), floored.
        peb_comparisons: usize,
        /// A3: per module whose file was found, the captured bytes C3's
        /// origin table calls `NoFile`, which A3 cannot compare (review 2a1
        /// fix 1 N1): the file stands in for nothing there. Cap 0 per
        /// module.
        a3_no_file_under_a_file: BTreeMap<String, u64>,
        /// A3: differing bytes each EXPECTED_MODIFIED row excused (review
        /// 2a1 fix 1 m3), capped per row.
        a3_expected_modified_bytes: Vec<u64>,
        /// The readers' time, all modules, both captures.
        readers_time: std::time::Duration,
        /// A3 runs `Modified` that an `EXPECTED_MODIFIED` row excused.
        a3_expected_modified: usize,
        /// Modules whose export address table A3 found rewritten where an
        /// EXPECTED_MODIFIED row says so, by base.
        eat_modified: BTreeSet<u64>,
        /// A6 reader answers that differ where an EXPECTED_MODIFIED row
        /// names the rewrite (cap: one per module in `eat_modified`).
        readers_excused: usize,
        /// A5: C3 `Captured` spans checked against the dump's own memory
        /// lists (review B M1).
        a5_c3_raw_held: usize,
        /// A6: loader entry points C2 or C3 gave equal to C1's.
        entry_points_equal: usize,
        /// A6: modules whose entry point C2 or C3 does not know, with a
        /// PE0278 naming why, by capture.
        entry_points_unknown: BTreeMap<String, usize>,
        /// A6: thread stacks whose captured low bound lies inside C1's.
        stack_low_bounds_held: usize,
        /// A6: call stacks equal on C2 and C3 with at least one frame.
        walks_with_frames: usize,
        /// A6: call stacks `call_stack_of` refuses on 32-bit, on both.
        walks_not_measurable_x86: usize,
    }

    /// `[start, end)` of `a` and `b`, intersected.
    fn intersect(a: &[(u64, u64)], b: &[(u64, u64)]) -> Vec<(u64, u64)> {
        let (mut i, mut j) = (0, 0);
        let mut out = Vec::new();
        while i < a.len() && j < b.len() {
            let start = a[i].0.max(b[j].0);
            let end = a[i].1.min(b[j].1);
            if start < end {
                out.push((start, end));
            }
            if a[i].1 < b[j].1 {
                i += 1;
            } else {
                j += 1;
            }
        }
        out
    }

    /// `a` minus `b`.
    fn subtract(a: &[(u64, u64)], b: &[(u64, u64)]) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        for &(start, end) in a {
            let mut at = start;
            for &(s, e) in b.iter().filter(|&&(s, e)| s < end && start < e) {
                if at < s {
                    out.push((at, s));
                }
                at = at.max(e);
            }
            if at < end {
                out.push((at, end));
            }
        }
        out
    }

    fn read_all(
        snapshot: &ProcessSnapshot,
        set: OriginSet,
        start: u64,
        end: u64,
    ) -> Option<Vec<u8>> {
        let mut bytes = vec![0u8; (end - start) as usize];
        snapshot.memory(set).read(start, &mut bytes).ok()?;
        Some(bytes)
    }

    /// The memory-map row of `snapshot` holding `address`, as a phrase.
    fn region_of(snapshot: &ProcessSnapshot, address: u64) -> String {
        let row = snapshot.regions().and_then(|rows| {
            rows.iter()
                .find(|r| r.base <= address && address < r.base + r.size)
        });
        let module = snapshot
            .modules()
            .iter()
            .find(|m| m.base <= address && address < m.base + m.size)
            .map(|m| m.name.clone());
        match row {
            Some(row) => format!(
                "region {:#x}+{:#x} {:?} {:?} protect {:x?} allocation {:x?} module {module:?}",
                row.base, row.size, row.state, row.kind, row.protect, row.allocation_base
            ),
            None => format!("no region; module {module:?}"),
        }
    }

    /// C2's row and module for `address`, then which mapping it is and its
    /// state at every capture (task XCAP-VOLATILE: a red names the region's
    /// kind, not only its address).
    fn region_and_mapping(c: &Captures, address: u64) -> String {
        format!("{}; {}", region_of(&c.c2, address), describe(c, address))
    }

    /// A1: wherever two captures both hold bytes, the bytes are equal, but in
    /// a [`VOLATILE`] row.
    fn a1(c: &Captures, report: &mut Report) {
        report.a1_volatile_hits = vec![0; VOLATILE.len()];
        report.a1_volatile_bytes = vec![0; VOLATILE.len()];
        report.a1_volatile_longest = vec![0; VOLATILE.len()];
        let named = [("C1", &c.c1), ("C2", &c.c2), ("C3", &c.c3)];
        for (i, j) in [(0, 1), (0, 2), (1, 2)] {
            let both = intersect(named[i].1.captured_ranges(), named[j].1.captured_ranges());
            for (start, end) in both {
                let mut unreadable = Vec::new();
                let runs = differing_runs(
                    start,
                    end,
                    A1_CHUNK,
                    |at, stop| {
                        Some((
                            read_all(named[i].1, OriginSet::CURRENT, at, stop)?,
                            read_all(named[j].1, OriginSet::CURRENT, at, stop)?,
                        ))
                    },
                    &mut unreadable,
                );
                for (at, stop) in unreadable {
                    report.failures.push(format!(
                        "A1: [{at:#x}, {stop:#x}) is captured by {} and {} and a CURRENT read of it failed",
                        named[i].0, named[j].0
                    ));
                }
                report.a1_bytes += runs.compared;
                for run in runs.runs {
                    {
                        let address = run.address;
                        match volatile_row(c, address) {
                            Some(row) => {
                                let run = run.len;
                                report.a1_volatile_hits[row] += 1;
                                report.a1_volatile_bytes[row] += run;
                                report.a1_volatile_longest[row] =
                                    report.a1_volatile_longest[row].max(run);
                                let allocation =
                                    allocation_of(c, address).map_or(0, |(base, _, _)| base);
                                let tally = report
                                    .a1_volatile_by_allocation
                                    .entry((row, allocation))
                                    .or_insert((0, 0, address));
                                tally.0 += 1;
                                tally.1 += run;
                                if matches!(VOLATILE[row].rule, Rule::Shared(_)) {
                                    report.a1_named_runs.push((
                                        format!("{}/{}", named[i].0, named[j].0),
                                        row,
                                        address,
                                        run,
                                    ));
                                }
                                if run > VOLATILE[row].max_run_bytes {
                                    report.failures.push(format!(
                                        "A1: {} and {} differ in one run of {run} bytes at {address:#x} ({}), longer than the VOLATILE row's {} for one run: {}",
                                        named[i].0,
                                        named[j].0,
                                        region_and_mapping(c, address),
                                        VOLATILE[row].max_run_bytes,
                                        VOLATILE[row].evidence
                                    ));
                                }
                            }
                            None => report.failures.push(format!(
                                "A1: {} and {} differ at [{address:#x}, {:#x}) ({}): {:02x?} against {:02x?}",
                                named[i].0,
                                named[j].0,
                                address + run.len,
                                region_and_mapping(c, address),
                                run.first_x,
                                run.first_y
                            )),
                        }
                    }
                }
            }
        }
    }

    /// A1 compares in chunks of this many bytes.
    const A1_CHUNK: u64 = 0x10_0000;

    /// One run of differing bytes: its address, its length, and its first
    /// (at most 16) bytes on each side.
    #[derive(Debug, PartialEq)]
    struct DiffRun {
        address: u64,
        len: u64,
        first_x: Vec<u8>,
        first_y: Vec<u8>,
    }

    /// What [`differing_runs`] found over a range.
    struct Runs {
        runs: Vec<DiffRun>,
        /// Bytes compared.
        compared: u64,
    }

    /// The runs of differing bytes over `[start, end)`, read `chunk` bytes at
    /// a time by `read` (both sides, or `None` where a side cannot be read,
    /// pushed to `unreadable`).
    fn differing_runs(
        start: u64,
        end: u64,
        chunk: u64,
        mut read: impl FnMut(u64, u64) -> Option<(Vec<u8>, Vec<u8>)>,
        unreadable: &mut Vec<(u64, u64)>,
    ) -> Runs {
        let mut out = Runs {
            runs: Vec::new(),
            compared: 0,
        };
        let mut at = start;
        while at < end {
            let stop = (at + chunk).min(end);
            let Some((x, y)) = read(at, stop) else {
                unreadable.push((at, stop));
                at = stop;
                continue;
            };
            out.compared += x.len() as u64;
            let mut k = if x == y { x.len() } else { 0 };
            while k < x.len() {
                if x[k] == y[k] {
                    k += 1;
                    continue;
                }
                let run_start = k;
                while k < x.len() && x[k] != y[k] {
                    k += 1;
                }
                // A run that began in the chunk before and reached its edge
                // goes on here: one run, not two (review M1).
                if run_start == 0
                    && let Some(open) = out.runs.last_mut()
                    && open.address + open.len == at
                {
                    open.len += k as u64;
                    continue;
                }
                out.runs.push(DiffRun {
                    address: at + run_start as u64,
                    len: (k - run_start) as u64,
                    first_x: x[run_start..k.min(run_start + 16)].to_vec(),
                    first_y: y[run_start..k.min(run_start + 16)].to_vec(),
                });
            }
            at = stop;
        }
        out
    }

    /// A run that crosses a chunk edge is one run (review M1): an 8 KiB run
    /// straddling an edge reads as one run of 8,192 bytes, not two of
    /// 4,096 that a one-page run limit would let through.
    #[test]
    fn a_run_across_a_chunk_edge_is_one_run() {
        let (start, chunk) = (0x7ff5_bc00_0000u64, 0x1000u64);
        let x = vec![0u8; 0x4000];
        let mut y = x.clone();
        for byte in &mut y[0x800..0x2800] {
            *byte = 0xff;
        }
        let mut unreadable = Vec::new();
        let runs = differing_runs(
            start,
            start + 0x4000,
            chunk,
            |at, stop| {
                let range = (at - start) as usize..(stop - start) as usize;
                Some((x[range.clone()].to_vec(), y[range].to_vec()))
            },
            &mut unreadable,
        );
        assert!(unreadable.is_empty());
        assert_eq!(runs.compared, 0x4000);
        assert_eq!(
            runs.runs,
            [DiffRun {
                address: start + 0x800,
                len: 8192,
                first_x: vec![0; 16],
                first_y: vec![0xff; 16],
            }]
        );
    }

    /// A2: C3's captured bytes are C2's; C1's and C2's are the same set.
    fn a2(c: &Captures, report: &mut Report) {
        let outside = subtract(c.c3.captured_ranges(), c.c2.captured_ranges());
        for (start, end) in outside {
            report.failures.push(format!(
                "A2: C3 captured [{start:#x}, {end:#x}), which C2 did not"
            ));
        }
        for (what, a, b) in [
            ("C1 not C2", c.c1.captured_ranges(), c.c2.captured_ranges()),
            ("C2 not C1", c.c2.captured_ranges(), c.c1.captured_ranges()),
        ] {
            for (start, end) in subtract(a, b) {
                // Growth at the end of a named region that may grow (task
                // XCAP-VOLATILE): pages committed after C1, inside the
                // reservation C1 saw. Counted and capped, never silent.
                let growth = (what == "C2 not C1")
                    .then(|| {
                        c.named
                            .iter()
                            .find(|n| n.region.may_grow() && n.start <= start && end <= n.end)
                    })
                    .flatten()
                    .map(|n| {
                        let rows = (c.c1.regions(), c.c2.regions());
                        let verdict = match rows {
                            (Some(c1_rows), Some(c2_rows)) => {
                                growth_at_end(c1_rows, c2_rows, n.base, start, end)
                            }
                            _ => Err("a capture has no memory map".to_string()),
                        };
                        (n.region, verdict)
                    });
                let why_not = match growth {
                    Some((region, Ok(()))) => {
                        *report.a2_growth_pages.entry(region).or_default() += (end - start) / PAGE;
                        report.notes.push(format!(
                            "A2: [{start:#x}, {end:#x}) was committed at the end of {} after C1: {}",
                            region.name(),
                            describe(c, start)
                        ));
                        continue;
                    }
                    Some((region, Err(why))) => {
                        format!(" (in {}, and not growth at its end: {why})", region.name())
                    }
                    None => String::new(),
                };
                report.failures.push(format!(
                    "A2: [{start:#x}, {end:#x}) is captured by {what}{why_not}: {:?} in C2's map; first page: {}; last page: {}",
                    c.c2.origin_at(start),
                    describe(c, start),
                    describe(c, end - 1)
                ));
            }
        }
        // A live page C1 could not read that the full dump holds (cap 0).
        for &(page, error) in &c.unreadable {
            if c.c2.origin_at(page).origin == Origin::Captured {
                report.failures.push(format!(
                    "A2: the live page {page:#x} was unreadable (OS error {error}) and the full dump holds it"
                ));
            }
        }
    }

    /// The ranges a dump's `MemoryListStream` and `Memory64ListStream` hold,
    /// read through the `minidump` crate, sorted and merged.
    fn dump_memory_lists(loader: &MinidumpLoader<'static>) -> Vec<(u64, u64)> {
        let dump = loader.get_dump();
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        if let Ok(list) = dump.get_stream::<minidump::MinidumpMemoryList>() {
            ranges.extend(
                list.iter()
                    .map(|m| (m.base_address, m.base_address + m.size)),
            );
        }
        if let Ok(list) = dump.get_stream::<minidump::MinidumpMemory64List>() {
            ranges.extend(
                list.iter()
                    .map(|m| (m.base_address, m.base_address + m.size)),
            );
        }
        ranges.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::new();
        for (start, end) in ranges {
            match merged.last_mut() {
                Some(last) if start <= last.1 => last.1 = last.1.max(end),
                _ => merged.push((start, end)),
            }
        }
        merged
    }

    /// Every origin span of `[start, end)` in `snapshot`.
    fn spans(snapshot: &ProcessSnapshot, start: u64, end: u64) -> Vec<OriginSpan> {
        let mut out = Vec::new();
        let mut at = start;
        while at < end {
            let span = snapshot.origin_at(at);
            if span.end <= at {
                break;
            }
            out.push(span);
            at = span.end;
        }
        out
    }

    /// A3 and A4: C3's inferred bytes are C2's but where 2a0's classifier
    /// says `Modified` and a row of `EXPECTED_MODIFIED` names it (or it is
    /// the positive control); C3's initial bytes may differ, counted per kind.
    ///
    /// Nothing passes silently (review B I2): a classifier error is a
    /// failure; a run the classifier calls anything but `modified` over a
    /// span the origin table calls `FileInferred` or `ZeroFill` is a
    /// disagreement between the two, a failure; a span that could not be
    /// read on either side is counted as "could not compare", cap 0. A C3
    /// module with no file is counted and named, cap 0 (review B I3: the
    /// x86 leg's were the WoW64 `System32` paths, searched under `SysWOW64`
    /// by the snapshot since fix round 1). A module whose file is found and
    /// whose table calls captured bytes `NoFile` (its loader-written ranges
    /// could not be derived, or a chunk the file does not hold) has those
    /// bytes counted per module, cap 0 (review 2a1 fix 1 N1: they were
    /// skipped). The bytes each `EXPECTED_MODIFIED` row excuses are summed
    /// and held to the row's `cap_bytes` (m3).
    fn a3_a4(c: &Captures, leg: Leg, report: &mut Report) {
        report.a3_expected_modified_bytes = vec![0; EXPECTED_MODIFIED.len()];
        let captured2 = c.c2.captured_ranges().to_vec();
        for module in c.c3.modules() {
            let base = module.base;
            let image =
                c.c3.module_file(base, &rdex::cancel::ReadOptions::new())
                    .ok()
                    .flatten();
            let Some(image) = image else {
                report.failures.push(format!(
                    "A3: {} at {base:#x} has no file in C3 (cap 0): {:?}",
                    module.name,
                    module.file_outcome_if_searched()
                ));
                continue;
            };
            let name = module.name.to_ascii_lowercase();
            for span in spans(&c.c3, base, base + module.size) {
                for (start, end) in intersect(&[(span.start, span.end)], &captured2) {
                    // A file was found and its table stands it in for none
                    // of these bytes (its loader-written ranges could not be
                    // derived, or a chunk the file does not hold): A3 cannot
                    // compare them, so they are counted, never skipped
                    // (review 2a1 fix 1 N1).
                    if span.origin == Origin::NoFile {
                        *report
                            .a3_no_file_under_a_file
                            .entry(name.clone())
                            .or_default() += end - start;
                        continue;
                    }
                    let bearing = matches!(
                        span.origin,
                        Origin::FileInferred | Origin::ZeroFill | Origin::FileInitial(_)
                    );
                    if !bearing {
                        continue;
                    }
                    let (c3_bytes, c2_bytes) = match (
                        read_all(&c.c3, OriginSet::IMAGE, start, end),
                        read_all(&c.c2, OriginSet::CURRENT, start, end),
                    ) {
                        (Some(c3_bytes), Some(c2_bytes)) => (c3_bytes, c2_bytes),
                        (c3_read, c2_read) => {
                            report.failures.push(format!(
                                "A3: could not compare {name} [{start:#x}, {end:#x}) ({:?}; cap 0): C3 IMAGE read {}, C2 CURRENT read {}",
                                span.origin,
                                if c3_read.is_some() { "ok" } else { "failed" },
                                if c2_read.is_some() { "ok" } else { "failed" }
                            ));
                            continue;
                        }
                    };
                    match span.origin {
                        Origin::FileInferred | Origin::ZeroFill => {
                            report.a3_bytes += c3_bytes.len() as u64;
                            if c3_bytes == c2_bytes {
                                continue;
                            }
                            let rva = (start - base) as u32;
                            let runs = match rdex::classify_differences_for_oracle(
                                image, base, rva, &c2_bytes,
                            ) {
                                Ok(runs) => runs,
                                Err(error) => {
                                    report.failures.push(format!(
                                        "A3: the classifier refused {name} RVA {rva:#x}+{:#x}, whose bytes differ: {error:#}",
                                        c3_bytes.len()
                                    ));
                                    continue;
                                }
                            };
                            if runs.is_empty() {
                                report.failures.push(format!(
                                    "A3: {name} RVA {rva:#x}+{:#x} differs between C3 and C2 and the classifier found no run",
                                    c3_bytes.len()
                                ));
                            }
                            for (run_rva, len, verdict) in runs {
                                let section = image
                                    .sections()
                                    .iter()
                                    .find(|s| s.rva <= run_rva && run_rva < s.rva + s.mapped_size)
                                    .map(|s| s.name.clone())
                                    .unwrap_or_default();
                                if verdict != "modified" {
                                    report.failures.push(format!(
                                        "A3: C3's origin table calls {name} RVA {run_rva:#x}+{len:#x} ({section}) {:?} and the classifier calls its difference from C2 \"{verdict}\": the two disagree",
                                        span.origin
                                    ));
                                    continue;
                                }
                                let is_control = base == c.witness_base
                                    && run_rva >= c.control_rva
                                    && run_rva + len <= c.control_rva + CONTROL_LEN;
                                if is_control {
                                    report.control_found = true;
                                    continue;
                                }
                                let eat = export_address_table(image);
                                let named = EXPECTED_MODIFIED.iter().position(|row| {
                                    row.is_64_bit != leg.x86
                                        && row.module == name
                                        && row.section == section
                                        && match row.within {
                                            Within::Section => true,
                                            Within::ExportAddressTable => {
                                                eat.as_ref().is_some_and(|eat| {
                                                    eat.start <= run_rva as usize
                                                        && (run_rva + len) as usize <= eat.end
                                                })
                                            }
                                        }
                                });
                                if let Some(index) = named {
                                    let row = &EXPECTED_MODIFIED[index];
                                    report.a3_expected_modified += 1;
                                    report.a3_expected_modified_bytes[index] += u64::from(len);
                                    if matches!(row.within, Within::ExportAddressTable) {
                                        report.eat_modified.insert(base);
                                    }
                                } else {
                                    report.failures.push(format!(
                                        "A3: C3 infers {name} RVA {run_rva:#x}+{len:#x} ({section}) from the file, and C2 holds other bytes there that no EXPECTED_MODIFIED row names"
                                    ));
                                }
                            }
                        }
                        Origin::FileInitial(kind) => {
                            let differing = c3_bytes
                                .iter()
                                .zip(&c2_bytes)
                                .filter(|(a, b)| a != b)
                                .count() as u64;
                            let key = match kind {
                                InitialKind::Writable => "Writable".to_string(),
                                InitialKind::LoaderWritten(lw) => {
                                    format!("LoaderWritten({})", lw.name())
                                }
                                other => format!("{other:?}"),
                            };
                            *report.a4_differing.entry(key).or_default() += differing;
                        }
                        _ => {}
                    }
                }
            }
        }
        if !report.control_found {
            report.failures.push(format!(
                "A3: the positive control (loaded_image.dll RVA {:#x}+16, inverted by the witness) was not found Modified",
                c.control_rva
            ));
        }
        let iat = report
            .a4_differing
            .get(&format!("LoaderWritten({})", LoaderWrittenKind::Iat.name()))
            .copied()
            .unwrap_or(0);
        let writable = report.a4_differing.get("Writable").copied().unwrap_or(0);
        if iat == 0 || writable == 0 {
            report.failures.push(format!(
                "A4 floor: {iat} differing IAT bytes and {writable} differing writable bytes; at least one of each"
            ));
        }
    }

    const PRESETS: [(&str, OriginSet); 3] = [
        ("CURRENT", OriginSet::CURRENT),
        ("IMAGE_STATIC", OriginSet::IMAGE_STATIC),
        ("IMAGE", OriginSet::IMAGE),
    ];

    fn class(origin: Origin) -> String {
        match origin {
            Origin::FileInitial(InitialKind::LoaderWritten(_)) => {
                "FileInitial(LoaderWritten)".into()
            }
            Origin::ProducerEdit(_) => "ProducerEdit".into(),
            other => format!("{other:?}"),
        }
    }

    /// A5: in every module and across the whole memory map, a read succeeds
    /// exactly when the set accepts the span's origin, and `stretch_at` says
    /// the same.
    fn a5(c: &Captures, leg: Leg, report: &mut Report) {
        for (label, snapshot) in [("C1", &c.c1), ("C2", &c.c2), ("C3", &c.c3)] {
            let mut ranges: Vec<(u64, u64)> = snapshot
                .modules()
                .iter()
                .map(|m| (m.base, m.base + m.size))
                .collect();
            if let Some(rows) = snapshot.regions() {
                ranges.extend(
                    rows.iter()
                        .map(|r| (r.base, (r.base + r.size).min(leg.top()))),
                );
            }
            let mut seen = BTreeSet::new();
            for (start, end) in ranges {
                for span in spans(snapshot, start, end) {
                    if !seen.insert((span.start, span.end)) {
                        continue;
                    }
                    *report.a5_spans.entry(class(span.origin)).or_default() += 1;
                    let stop = span.end.min(span.start + (4 << 20));
                    for (name, set) in PRESETS {
                        let accepted = set.accepts(span.origin);
                        let memory = snapshot.memory(set);
                        let mut byte = [0u8; 1];
                        let first = memory.read(span.start, &mut byte).is_ok();
                        let last = memory.read(stop - 1, &mut byte).is_ok();
                        let mut whole = vec![0u8; (stop - span.start) as usize];
                        let all = memory.read(span.start, &mut whole).is_ok();
                        let (held, stretch_end) = match memory.stretch_at(span.start) {
                            Stretch::Held { end } | Stretch::Zero { end } => (true, end),
                            Stretch::Absent { end } => (false, end),
                            _ => (false, u64::MAX),
                        };
                        if first != accepted
                            || last != accepted
                            || all != accepted
                            || held != accepted
                            || stretch_end > span.end
                        {
                            report.failures.push(format!(
                                "A5 {label}: [{:#x}, {:#x}) is {:?}; {name} reads {first}/{last}/{all}, stretch {held} to {stretch_end:#x}",
                                span.start, span.end, span.origin
                            ));
                        }
                    }
                }
            }
        }
        // CURRENT on C3 answers no byte outside C3's captured ranges, held
        // to the dump's own memory lists read here, not to the snapshot's
        // `captured_ranges` (review B M1: that check agreed with itself).
        let raw = dump_memory_lists(&c.loader3);
        let mut seen = BTreeSet::new();
        let mut ranges: Vec<(u64, u64)> =
            c.c3.modules()
                .iter()
                .map(|m| (m.base, m.base + m.size))
                .collect();
        if let Some(rows) = c.c3.regions() {
            ranges.extend(
                rows.iter()
                    .map(|r| (r.base, (r.base + r.size).min(leg.top()))),
            );
        }
        for (start, end) in ranges {
            for span in spans(&c.c3, start, end) {
                if !OriginSet::CURRENT.accepts(span.origin) || !seen.insert(span.start) {
                    continue;
                }
                report.a5_c3_raw_held += 1;
                if !subtract(&[(span.start, span.end)], &raw).is_empty() {
                    report.failures.push(format!(
                        "A5 C3: CURRENT answers [{:#x}, {:#x}) ({:?}), which the dump's memory lists do not hold",
                        span.start, span.end, span.origin
                    ));
                }
            }
        }
        if report.a5_c3_raw_held == 0 {
            report.failures.push(
                "A5 C3: no span CURRENT answers was checked against the dump's memory lists".into(),
            );
        }
        for class in [
            "Captured",
            "FileInferred",
            "FileInitial(Writable)",
            "FileInitial(LoaderWritten)",
            "ZeroFill",
            "Reserved",
            "NotCaptured",
            "Free",
        ] {
            if report.a5_spans.get(class).copied().unwrap_or(0) == 0 {
                report
                    .failures
                    .push(format!("A5 floor: no span of {class}"));
            }
        }
    }

    /// Every `0x…` number in `text`.
    fn hex_numbers(text: &str) -> Vec<u64> {
        let mut out = Vec::new();
        let bytes = text.as_bytes();
        let mut at = 0;
        while at + 2 < bytes.len() {
            if bytes[at] == b'0' && bytes[at + 1] == b'x' {
                let digits: String = text[at + 2..]
                    .chars()
                    .take_while(char::is_ascii_hexdigit)
                    .collect();
                if let Ok(value) = u64::from_str_radix(&digits, 16) {
                    out.push(value);
                }
                at += 2 + digits.len();
            } else {
                at += 1;
            }
        }
        out
    }

    /// A reader's answer as text, or its refusal's.
    type Answer = Result<String, String>;

    /// Per thread id: its TEB and its stack `[low, high)`.
    type ThreadFacts = BTreeMap<u32, (Option<u64>, Option<(u64, u64)>)>;

    /// A reader's answer as text: its `Debug` when it answered, its error
    /// chain when it refused.
    fn answer<T: std::fmt::Debug>(result: anyhow::Result<T>) -> Answer {
        result
            .map(|value| format!("{value:?}"))
            .map_err(|error| format!("{error:#}"))
    }

    /// A6: modules (and their loader entry points), threads (ids, TEBs and
    /// both stack bounds), PEBs, call stacks and readers agree.
    fn a6(c: &Captures, leg: Leg, report: &mut Report) {
        let modules = |s: &ProcessSnapshot| -> BTreeSet<(u64, u64, String)> {
            s.modules()
                .iter()
                .map(|m| (m.base, m.size, m.name.to_ascii_lowercase()))
                .collect()
        };
        let (m1, m2, m3) = (modules(&c.c1), modules(&c.c2), modules(&c.c3));
        report.modules = m1.len();
        for (what, a, b) in [("C1/C2", &m1, &m2), ("C2/C3", &m2, &m3)] {
            for missing in a.symmetric_difference(b) {
                let side = if a.contains(missing) {
                    "the first only"
                } else {
                    "the second only"
                };
                report.failures.push(format!(
                    "A6: the module lists {what} differ in {missing:x?} ({side})"
                ));
            }
        }
        // The loader's entry point (VectRE's amendment 1, review A I8): C1's
        // is MODULEINFO.EntryPoint, the loader entry's own; C2 and C3 read the
        // captured loader list. Equal where both know it; where C2 or C3 does
        // not, a PE0278 names the module (a 64-bit module of a WoW64 process
        // is in the 64-bit list only; a Normal dump does not capture the
        // list).
        for module in c.c1.modules() {
            let Some(truth) = module.entry_point else {
                report.failures.push(format!(
                    "A6: C1 has no entry point for {} (MODULEINFO gives one)",
                    module.name
                ));
                continue;
            };
            for (what, other) in [("C2", &c.c2), ("C3", &c.c3)] {
                match other.module_at(module.base).and_then(|m| m.entry_point) {
                    Some(point) if point == truth => report.entry_points_equal += 1,
                    Some(point) => report.failures.push(format!(
                        "A6: {}'s loader entry point: C1 {truth:#x}, {what} {point:#x}",
                        module.name
                    )),
                    None => {
                        // The note must be about the entry point, not any
                        // PE0278 of the module (review 2a1 fix 1 m1).
                        let noted = other.diagnostics().by_code("PE0278").iter().any(|n| {
                            (n.subject.eq_ignore_ascii_case(&module.name)
                                || n.subject == "loader entry points")
                                && n.message.contains("SnapshotModule::entry_point is None")
                        });
                        if noted {
                            *report
                                .entry_points_unknown
                                .entry(what.to_string())
                                .or_default() += 1;
                        } else {
                            report.failures.push(format!(
                                "A6: {what} has no entry point for {} and no PE0278 says why",
                                module.name
                            ));
                        }
                    }
                }
            }
        }
        let threads = |s: &ProcessSnapshot| -> ThreadFacts {
            s.threads()
                .iter()
                .map(|t| (t.id, (t.teb, t.stack)))
                .collect()
        };
        let (t1, t2, t3) = (threads(&c.c1), threads(&c.c2), threads(&c.c3));
        report.threads = t1.len();
        let ids = |t: &ThreadFacts| t.keys().copied().collect::<Vec<_>>();
        if ids(&t1) != c.threads || ids(&t2) != c.threads || ids(&t3) != c.threads {
            report.failures.push(format!(
                "A6: thread ids C1 {:?} C2 {:?} C3 {:?}, suspended {:?}",
                ids(&t1),
                ids(&t2),
                ids(&t3),
                c.threads
            ));
        }
        // Both stack bounds (review B I5): C1's from the TEB's NtTib, the
        // dumps' from the thread list's stack descriptor, which a writer
        // takes from the thread's current stack pointer up to the TEB's
        // StackBase. So the high bounds are equal; a dump's low bound is the
        // captured stack's start, at or above the TEB's StackLimit and below
        // the high bound.
        for (id, (teb, stack)) in &t1 {
            for (what, other) in [("C2", &t2), ("C3", &t3)] {
                let Some((teb_other, stack_other)) = other.get(id) else {
                    continue;
                };
                let high = stack.map(|(_, high)| high);
                let high_other = stack_other.map(|(_, high)| high);
                if teb != teb_other || high != high_other {
                    report.failures.push(format!(
                        "A6: thread {id}: C1 TEB {teb:x?} stack {stack:x?}, {what} TEB {teb_other:x?} stack {stack_other:x?}"
                    ));
                    continue;
                }
                match (stack, stack_other) {
                    (Some((limit, high)), Some((low, _))) if *limit <= *low && low < high => {
                        report.stack_low_bounds_held += 1
                    }
                    _ => report.failures.push(format!(
                        "A6: thread {id}: C1 stack {stack:x?} (TEB StackLimit to StackBase), {what} stack {stack_other:x?}: the captured stack does not start inside the TEB's"
                    )),
                }
            }
        }
        // PEBs where proven.
        let (b1, b2, b3) = (
            c.c1.environment_blocks(),
            c.c2.environment_blocks(),
            c.c3.environment_blocks(),
        );
        // C1 and C2 prove every world the leg has (review 2a1 fix 1 m2): the
        // 64-bit one on both legs, the 32-bit one on x86.
        for (what, blocks) in [("C1", b1), ("C2", b2)] {
            let mut wanted = vec![("64", blocks.peb64())];
            if leg.x86 {
                wanted.push(("32", blocks.peb32()));
            }
            for (width, peb) in wanted {
                if peb.is_none() {
                    report.failures.push(format!(
                        "A6: {what} does not prove the {width}-bit PEB: {:?}",
                        if width == "64" {
                            format!("{:?}", blocks.bits64)
                        } else {
                            format!("{:?}", blocks.bits32)
                        }
                    ));
                }
            }
        }
        for (what, a, b) in [
            ("C1/C2 32", b1.peb32(), b2.peb32()),
            ("C1/C2 64", b1.peb64(), b2.peb64()),
            ("C2/C3 32", b2.peb32(), b3.peb32()),
            ("C2/C3 64", b2.peb64(), b3.peb64()),
        ] {
            if let (Some(a), Some(b)) = (a, b) {
                report.peb_comparisons += 1;
                if a != b {
                    report
                        .failures
                        .push(format!("A6: the PEBs {what} differ: {a:#x} against {b:#x}"));
                }
            }
        }
        // Call stacks, the old door, C2 against C3 (review B I4): equal walks
        // with at least one frame are counted and floored; on the x86 leg
        // `call_stack_of` refuses 32-bit, which is counted as "not
        // measurable", never as agreement; any other refusal is a failure.
        for &tid in &c.threads {
            let walk = |loader: &MinidumpLoader<'static>| -> Result<Vec<(u64, u64)>, String> {
                loader
                    .call_stack_of(tid, 64)
                    .map(|frames| frames.iter().map(|f| (f.rip, f.rsp)).collect())
                    .map_err(|error| format!("{error:#}"))
            };
            match (walk(&c.loader2), walk(&c.loader3)) {
                (Ok(s2), Ok(s3)) if s2 == s3 && !s2.is_empty() => report.walks_with_frames += 1,
                (Ok(s2), Ok(s3)) if s2 == s3 => report.failures.push(format!(
                    "A6: thread {tid}'s call stack is empty on both captures"
                )),
                (Err(e2), Err(e3))
                    if leg.x86
                        && e2.contains("x86 has no .pdata")
                        && e3.contains("x86 has no .pdata") =>
                {
                    report.walks_not_measurable_x86 += 1
                }
                (s2, s3) => report.failures.push(format!(
                    "A6: thread {tid}'s call stack: C2 {s2:x?}, C3 {s3:x?}"
                )),
            }
        }
        // Readers over IMAGE, C3 against C2: equal, or C3 refuses naming an
        // address of the module whose origin IMAGE does not accept (review B
        // I3: the error is kept and read, not thrown away).
        for module in c.c2.modules() {
            let base = module.base;
            let (m2, m3) = (c.c2.memory(OriginSet::IMAGE), c.c3.memory(OriginSet::IMAGE));
            let started = std::time::Instant::now();
            let fingerprint = |m: &dyn MemoryTrait| {
                answer(
                    rdex::FunctionMap::of_mapped_memory(m, base, None).map(|map| map.fingerprint()),
                )
            };
            let answers: Vec<(&str, Answer, Answer)> = vec![
                (
                    "exports",
                    answer(rdex::read_pe_exports_from_memory(&m2, base)),
                    answer(rdex::read_pe_exports_from_memory(&m3, base)),
                ),
                (
                    "imports",
                    answer(rdex::read_pe_imports_from_memory(&m2, base)),
                    answer(rdex::read_pe_imports_from_memory(&m3, base)),
                ),
                (
                    "delay imports",
                    answer(rdex::read_pe_delay_imports_from_memory(&m2, base)),
                    answer(rdex::read_pe_delay_imports_from_memory(&m3, base)),
                ),
                (
                    ".pdata",
                    answer(rdex::read_pe_exception_directory_from_memory(&m2, base)),
                    answer(rdex::read_pe_exception_directory_from_memory(&m3, base)),
                ),
                (
                    "function-map fingerprint",
                    fingerprint(&m2),
                    fingerprint(&m3),
                ),
            ];
            report.readers_time += started.elapsed();
            for (reader, a, b) in answers {
                match (&a, &b) {
                    // Agreement on nothing (review 2a1 fix 1 m1): both
                    // refused, or both answered an empty list.
                    (Err(_), Err(_)) if a == b => {
                        report.readers_equal_trivial += 1;
                        report.readers_both_refused += 1;
                    }
                    (Ok(text), _) if a == b && text == "[]" => report.readers_equal_trivial += 1,
                    (a, b) if a == b => report.readers_equal += 1,
                    // The process rewrote the module's export address table,
                    // an EXPECTED_MODIFIED row A3 excused here: C2's exports
                    // read the rewritten slots, C3's the file's.
                    (Ok(_), Ok(_))
                        if reader == "exports" && report.eat_modified.contains(&base) =>
                    {
                        report.notes.push(format!(
                            "A6: the exports of {} differ where EXPECTED_MODIFIED names its export address table rewritten",
                            module.name
                        ));
                        report.readers_excused += 1;
                    }
                    (_, Err(refusal)) => {
                        let names_a_refused_origin = hex_numbers(refusal).into_iter().any(|at| {
                            base <= at
                                && at < base + module.size
                                && !OriginSet::IMAGE.accepts(c.c3.origin_at(at).origin)
                        });
                        if names_a_refused_origin {
                            report.readers_refused_by_origin += 1;
                        } else {
                            report.failures.push(format!(
                                "A6: C3's {reader} of {} at {base:#x} refused without naming an address IMAGE does not accept: {refusal}",
                                module.name
                            ));
                        }
                    }
                    _ => report.failures.push(format!(
                        "A6: the {reader} of {} at {base:#x} differ, C2 against C3 over IMAGE",
                        module.name
                    )),
                }
            }
        }
    }

    /// The named shared mappings' own floor and caps (task XCAP-VOLATILE):
    /// every [`SharedRegion`] named in C1 at least once (the floor: the
    /// region was seen, so its rows and its growth rule were live); the
    /// pointers that name them all read and every naming made (the "could
    /// not measure" bucket, cap 0); and the pages A2 saw appear at a
    /// region's end within its cap.
    fn named_floors_and_caps(c: &Captures, report: &mut Report) {
        if !c.known_unmeasured.is_empty() {
            report.failures.push(format!(
                "the pointers that name shared mappings could not all be read or placed (cap 0): {:?}",
                c.known_unmeasured
            ));
        }
        for region in SharedRegion::ALL {
            if !c.named.iter().any(|n| n.region == region) {
                report.failures.push(format!(
                    "named-region floor: {} was not named in C1's map (floor 1)",
                    region.name()
                ));
            }
        }
        let over = growth_over_cap(&report.a2_growth_pages);
        report.failures.extend(over);
    }

    /// Row `index`'s excused runs and bytes per allocation, each named.
    fn volatile_by_allocation(c: &Captures, report: &Report, index: usize) -> Vec<String> {
        report
            .a1_volatile_by_allocation
            .iter()
            .filter(|((row, _), _)| *row == index)
            .map(|((_, base), (runs, bytes, first))| {
                format!(
                    "allocation {base:#x}: {runs} runs, {bytes} bytes; {}",
                    describe(c, *first)
                )
            })
            .collect()
    }

    /// The VOLATILE rows' byte caps (review B I6), one check that the legs
    /// and the negative controls both call (review I2: the controls held a
    /// copy of it): a failure for each row that excused more differing bytes
    /// than its cap, with the bytes per mapping.
    fn volatile_cap_failures(c: &Captures, report: &Report) -> Vec<String> {
        VOLATILE
            .iter()
            .zip(&report.a1_volatile_bytes)
            .enumerate()
            .filter(|(_, (row, bytes))| **bytes > row.cap_bytes)
            .map(|(index, (row, bytes))| {
                format!(
                    "A1: a VOLATILE row excused {bytes} differing bytes, cap {}, by mapping: [{}]: {}",
                    row.cap_bytes,
                    volatile_by_allocation(c, report, index).join(" | "),
                    row.evidence
                )
            })
            .collect()
    }

    /// A2's growth caps: a failure for each region with more pages committed
    /// at its end after C1 than [`SharedRegion::growth_cap_pages`] allows (0
    /// for a region that may not grow).
    fn growth_over_cap(growth: &BTreeMap<SharedRegion, u64>) -> Vec<String> {
        growth
            .iter()
            .filter(|&(region, &pages)| pages > region.growth_cap_pages())
            .map(|(region, pages)| {
                format!(
                    "A2: {pages} pages were committed at the end of {} after C1, cap {}",
                    region.name(),
                    region.growth_cap_pages()
                )
            })
            .collect()
    }

    /// The growth caps bite (task XCAP-VOLATILE fix round 1, the controller's
    /// probe: disabling the check left every test green). A region that may
    /// grow is red one page past [`GROWTH_CAP_PAGES`] and not at it; a region
    /// that may not grow is red at one page.
    #[test]
    fn growth_past_its_cap_is_red_and_a_region_that_may_not_grow_is_red_at_one_page() {
        let at = |region, pages| growth_over_cap(&BTreeMap::from([(region, pages)]));
        assert!(at(SharedRegion::DesktopHeap, GROWTH_CAP_PAGES).is_empty());
        assert_eq!(
            at(SharedRegion::DesktopHeap, GROWTH_CAP_PAGES + 1),
            [format!(
                "A2: {} pages were committed at the end of the desktop heap after C1, cap {GROWTH_CAP_PAGES}",
                GROWTH_CAP_PAGES + 1
            )]
        );
        assert_eq!(
            at(SharedRegion::UserHandleTable, GROWTH_CAP_PAGES + 1).len(),
            1
        );
        for region in [SharedRegion::GdiHandleTable, SharedRegion::CfgBitmap] {
            assert_eq!(
                at(region, 1),
                [format!(
                    "A2: 1 pages were committed at the end of {} after C1, cap 0",
                    region.name()
                )]
            );
        }
    }

    fn run_leg(leg: Leg) {
        if dump_fixture::skip_unless_windows_x64(STRICT) {
            return;
        }
        let captures = match capture(leg, None) {
            Ok(captures) => captures,
            Err(why) => {
                // Captures that failed (cap 0): a failure, named, under the
                // strict variable; a skip otherwise.
                if std::env::var(STRICT).as_deref() == Ok("1") {
                    panic!("{}: the captures failed: {why}", leg.label);
                }
                eprintln!("skipping the {} leg: {why}", leg.label);
                return;
            }
        };
        let mut report = Report::default();
        a1(&captures, &mut report);
        a2(&captures, &mut report);
        a3_a4(&captures, leg, &mut report);
        a5(&captures, leg, &mut report);
        a6(&captures, leg, &mut report);
        if !captures.contexts_failed.is_empty() {
            report.failures.push(format!(
                "threads whose context could not be read (cap 0): {:?}",
                captures.contexts_failed
            ));
        }
        for module in captures.c1.modules() {
            if captures
                .c1
                .module_file(module.base, &rdex::cancel::ReadOptions::new())
                .ok()
                .flatten()
                .is_none()
            {
                report.failures.push(format!(
                    "a module whose file could not be read (cap 0): {} at {:#x}: {:?}",
                    module.name,
                    module.base,
                    module.file_outcome_if_searched()
                ));
            }
        }
        // A module whose file is found and stands in for none of some of its
        // bytes (review 2a1 fix 1 N1): `module_file` answers `Some`, so the
        // zero-caps above and A3's do not see it. Every capture, cap 0 per
        // module, with the module's own PE0278 as the reason.
        for (what, snapshot) in [
            ("C1", &captures.c1),
            ("C2", &captures.c2),
            ("C3", &captures.c3),
        ] {
            for module in snapshot.modules() {
                let found = snapshot
                    .module_file(module.base, &rdex::cancel::ReadOptions::new())
                    .ok()
                    .flatten()
                    .is_some();
                if !found {
                    continue;
                }
                let bytes: u64 = spans(snapshot, module.base, module.base + module.size)
                    .iter()
                    .filter(|span| span.origin == Origin::NoFile)
                    .map(|span| span.end - span.start)
                    .sum();
                if bytes > 0 {
                    let why: Vec<String> = snapshot
                        .module_diagnostics(module.base)
                        .map(|d| {
                            d.by_code("PE0278")
                                .iter()
                                .map(|n| n.message.clone())
                                .collect()
                        })
                        .unwrap_or_default();
                    report.failures.push(format!(
                        "{what}: {} at {:#x} has a file and {bytes:#x} bytes of it are NoFile, the file standing in for none of them (cap 0): {why:?}",
                        module.name, module.base
                    ));
                }
            }
        }
        for (module, bytes) in &report.a3_no_file_under_a_file {
            report.failures.push(format!(
                "A3: {bytes:#x} captured bytes of {module} are NoFile under a found file and could not be compared (cap 0)"
            ));
        }
        for (row, &bytes) in EXPECTED_MODIFIED
            .iter()
            .zip(&report.a3_expected_modified_bytes)
        {
            if bytes > row.cap_bytes {
                report.failures.push(format!(
                    "A3: the EXPECTED_MODIFIED row {} {} excused {bytes} bytes, cap {} (review 2a1 fix 1 m3)",
                    row.module, row.section, row.cap_bytes
                ));
            }
        }
        if report.readers_refused_by_origin > 0 {
            report.failures.push(format!(
                "A6: {} reader refusals named an address IMAGE does not accept, cap 0 (measured 0 on both legs at fix round 1)",
                report.readers_refused_by_origin
            ));
        }
        let floors = Floors::of(leg);
        if report.readers_equal_trivial > floors.readers_on_nothing_cap {
            report.failures.push(format!(
                "A6: {} reader answers agree on nothing (both empty or both refused), cap {}",
                report.readers_equal_trivial, floors.readers_on_nothing_cap
            ));
        }
        if report.readers_both_refused > floors.readers_both_refused_cap {
            report.failures.push(format!(
                "A6: {} reader answers refused on both sides, cap {}",
                report.readers_both_refused, floors.readers_both_refused_cap
            ));
        }
        for (what, cap) in [
            ("C2", floors.entry_points_unknown_c2_cap),
            ("C3", report.modules),
        ] {
            let unknown = report.entry_points_unknown.get(what).copied().unwrap_or(0);
            if unknown > cap {
                report.failures.push(format!(
                    "A6: {unknown} loader entry points {what} does not know, cap {cap}"
                ));
            }
        }
        // The VOLATILE rows' caps, in bytes (review B I6).
        for index in 0..VOLATILE.len() {
            for line in volatile_by_allocation(&captures, &report, index) {
                eprintln!("{}: VOLATILE row {index} by mapping: {line}", leg.label);
            }
        }
        let cap_failures = volatile_cap_failures(&captures, &report);
        report.failures.extend(cap_failures);
        named_floors_and_caps(&captures, &mut report);
        eprintln!(
            "{}: known pointers: {}",
            leg.label,
            captures
                .known
                .iter()
                .map(|k| format!("{} = {:#x}", k.what, k.value))
                .collect::<Vec<_>>()
                .join(", ")
        );
        eprintln!(
            "{}: named shared mappings {:x?}; A2 pages committed at a named region's end after C1 {:?}",
            leg.label, captures.named, report.a2_growth_pages
        );
        eprintln!(
            "{}: CFG runs and runs of 256 bytes or more (pair, row, address, length): {:x?}",
            leg.label,
            notable_runs(&report.a1_named_runs)
        );
        // The x86 call stacks not measurable: at most every thread, and none
        // on the x64 leg (review B I4).
        if report.readers_excused > report.eat_modified.len() {
            report.failures.push(format!(
                "A6: {} reader answers excused by EXPECTED_MODIFIED, cap {} (one per module whose EAT A3 found rewritten)",
                report.readers_excused,
                report.eat_modified.len()
            ));
        }
        let cap = if leg.x86 { captures.threads.len() } else { 0 };
        if report.walks_not_measurable_x86 > cap {
            report.failures.push(format!(
                "A6: {} call stacks not measurable, cap {cap}",
                report.walks_not_measurable_x86
            ));
        }
        eprintln!(
            "{}: A1 {} bytes compared, volatile rows hit {:?} runs / {:?} bytes (longest run {:?}); A3 {} inferred bytes compared, {} runs excused by EXPECTED_MODIFIED, control {}; A4 differing initial bytes {:?}; A5 spans {:?}, C3 captured spans held to the dump's own memory lists {}; A6 modules {}, threads {}, entry points equal {} (unknown, noted {:?}), stack low bounds held {}, walks with frames {}, not measurable (x86 refuses) {}; PEB comparisons {}; readers equal {} (and on nothing {}, of them both refused {}), refused by origin {}, excused by EXPECTED_MODIFIED {} ({:?}); A3 bytes excused per EXPECTED_MODIFIED row {:?}, NoFile under a found file {:?}; witness {}",
            leg.label,
            report.a1_bytes,
            report.a1_volatile_hits,
            report.a1_volatile_bytes,
            report.a1_volatile_longest,
            report.a3_bytes,
            report.a3_expected_modified,
            report.control_found,
            report.a4_differing,
            report.a5_spans,
            report.a5_c3_raw_held,
            report.modules,
            report.threads,
            report.entry_points_equal,
            report.entry_points_unknown,
            report.stack_low_bounds_held,
            report.walks_with_frames,
            report.walks_not_measurable_x86,
            report.peb_comparisons,
            report.readers_equal,
            report.readers_equal_trivial,
            report.readers_both_refused,
            report.readers_refused_by_origin,
            report.readers_excused,
            report.readers_time,
            report.a3_expected_modified_bytes,
            report.a3_no_file_under_a_file,
            captures.witness_dll.display()
        );
        for (row, &hits) in VOLATILE.iter().zip(&report.a1_volatile_hits) {
            let rule = match row.rule {
                Rule::Range(start, end) => format!("[{start:#x}, {end:#x})"),
                Rule::UnnamedMappedReadOnly => {
                    "MEM_MAPPED PAGE_READONLY views with no backing file".to_string()
                }
                Rule::Wow64CpuArea => "the WoW64 CPU area".to_string(),
                Rule::Shared(region) => region.name().to_string(),
            };
            eprintln!(
                "{}: VOLATILE {rule}: {hits} runs ({}; written by {})",
                leg.label, row.evidence, row.written_by
            );
        }
        for note in &report.notes {
            eprintln!("{}: NOTE {note}", leg.label);
        }
        assert!(
            report.failures.is_empty(),
            "{}: {} failures:\n{}",
            leg.label,
            report.failures.len(),
            report.failures.join("\n")
        );
        let held = [
            (
                "PEB comparisons",
                report.peb_comparisons as u64,
                floors.peb_comparisons,
            ),
            ("A1 bytes compared", report.a1_bytes, floors.a1_bytes),
            (
                "A3 inferred bytes compared",
                report.a3_bytes,
                floors.a3_bytes,
            ),
            ("modules", report.modules as u64, floors.modules),
            ("threads", report.threads as u64, floors.threads),
            (
                "loader entry points equal",
                report.entry_points_equal as u64,
                floors.entry_points_equal,
            ),
            (
                "stack low bounds held",
                report.stack_low_bounds_held as u64,
                floors.stack_low_bounds_held,
            ),
            (
                "call stacks with frames",
                report.walks_with_frames as u64,
                floors.walks_with_frames,
            ),
            (
                "reader answers equal",
                report.readers_equal as u64,
                floors.readers_equal,
            ),
        ];
        let under: Vec<String> = held
            .iter()
            .filter(|(_, got, floor)| got < floor)
            .map(|(what, got, floor)| format!("{what}: {got}, floor {floor}"))
            .collect();
        assert!(
            under.is_empty(),
            "{}: under the floors:\n{}",
            leg.label,
            under.join("\n")
        );
    }

    /// Floors, each the measured number at the first green, held below it.
    struct Floors {
        a1_bytes: u64,
        a3_bytes: u64,
        modules: u64,
        threads: u64,
        entry_points_equal: u64,
        stack_low_bounds_held: u64,
        walks_with_frames: u64,
        readers_equal: u64,
        peb_comparisons: u64,
        /// A cap, not a floor: reader answers refused by both C2 and C3.
        readers_both_refused_cap: usize,
        /// A cap: reader answers equal on nothing (empty or both refused).
        readers_on_nothing_cap: usize,
        /// A cap: modules whose loader entry point C2 does not know.
        entry_points_unknown_c2_cap: usize,
    }

    impl Floors {
        /// Measured 2026-10-16 at the first green: x64 94,988,896 bytes in A1,
        /// 43 modules, 4 threads; x86 82,784,720 bytes, 47 modules, 4 threads.
        /// The floors sit a little below: the system DLLs' sizes move with
        /// Windows updates. Threads (review B M4): the four were rundll32's
        /// main thread parked in `rdex_park` and the loader's thread-pool
        /// workers, which exit on an idle timeout, so the floor is the main
        /// thread and one worker. Fix round 1 (2026-10-16, two runs): A3
        /// compared 79,833,464 bytes x64 and 64,694,044 x86 (126,016 before
        /// the SysWOW64 search); loader entry points equal 43 x64, 46 x86 (C1
        /// against C2; C3's Normal dump holds no loader list); stack low
        /// bounds held 8 each (4 threads, C2 and C3); call stacks with frames
        /// 4 x64 (x86: `call_stack_of` refuses 32-bit, counted apart); reader
        /// answers equal 215 x64, 234 x86 (five readers per module). Each
        /// floor sits below its figure by what a Windows update or a thread
        /// pool worker leaving can move.
        ///
        /// Fix round 2 (2026-10-16, review 2a1 fix 1 m1, m2): reader answers
        /// equal now count only answers that say something; equal and empty
        /// (`Ok([])`) or both refused are counted apart. Measured: x64 205
        /// saying something, 10 on nothing, 0 both refused; x86 177, 57, 0.
        /// The floor sits about 7% below; both-refused is capped at its 0;
        /// agreement on nothing at x64 16, x86 64 (on x86, `.pdata` is empty
        /// for every one of the 47 modules, and a few delay-import lists),
        /// so that a reader that starts answering empty everywhere is seen.
        /// PEB comparisons: x64 1 (C1/C2 64; C3's Normal dump proves no
        /// PEB), x86 2 (C1/C2 32 and 64), each the worlds the leg has, so
        /// the floor is the figure. C2's unknown loader entry points: x64 0,
        /// x86 1 (the 64-bit module of the WoW64 process), capped there.
        fn of(leg: Leg) -> Floors {
            if leg.x86 {
                Floors {
                    a1_bytes: 70_000_000,
                    a3_bytes: 55_000_000,
                    modules: 44,
                    threads: 2,
                    entry_points_equal: 42,
                    stack_low_bounds_held: 4,
                    walks_with_frames: 0,
                    readers_equal: 165,
                    peb_comparisons: 2,
                    readers_both_refused_cap: 0,
                    readers_on_nothing_cap: 64,
                    entry_points_unknown_c2_cap: 1,
                }
            } else {
                Floors {
                    a1_bytes: 80_000_000,
                    a3_bytes: 70_000_000,
                    modules: 40,
                    threads: 2,
                    entry_points_equal: 40,
                    stack_low_bounds_held: 4,
                    walks_with_frames: 2,
                    readers_equal: 190,
                    peb_comparisons: 1,
                    readers_both_refused_cap: 0,
                    readers_on_nothing_cap: 16,
                    entry_points_unknown_c2_cap: 0,
                }
            }
        }
    }
    #[test]
    fn x64_three_captures_of_one_parked_process_agree() {
        run_leg(Leg {
            label: "x64",
            x86: false,
        });
    }

    #[test]
    fn x86_three_captures_of_one_parked_wow64_process_agree() {
        run_leg(Leg {
            label: "x86",
            x86: true,
        });
    }

    // =======================================================================
    // Task XCAP-VOLATILE's negative controls
    // =======================================================================

    /// A1's and A2's failures, with the VOLATILE rows' byte caps, for the x64
    /// leg captured with `injection`; `None` where the host skips.
    fn injected(label: &'static str, injection: Injection) -> Option<Vec<String>> {
        injected_with_runs(label, injection).map(|(failures, _)| failures)
    }

    /// [`injected`], with the runs the named rows excused (`(pair, row,
    /// address, length)`).
    #[allow(clippy::type_complexity)]
    fn injected_with_runs(
        label: &'static str,
        injection: Injection,
    ) -> Option<(Vec<String>, Vec<(String, usize, u64, u64)>)> {
        if dump_fixture::skip_unless_windows_x64(STRICT) {
            return None;
        }
        let leg = Leg { label, x86: false };
        let captures = match capture(leg, Some(injection)) {
            Ok(captures) => captures,
            Err(why) => {
                if std::env::var(STRICT).as_deref() == Ok("1") {
                    panic!("{label}: the captures failed: {why}");
                }
                eprintln!("skipping {label}: {why}");
                return None;
            }
        };
        let mut report = Report::default();
        a1(&captures, &mut report);
        a2(&captures, &mut report);
        named_floors_and_caps(&captures, &mut report);
        let cap_failures = volatile_cap_failures(&captures, &report);
        report.failures.extend(cap_failures);
        // What each row took, so a control's red or green can be read
        // against the real churn of its run (ticket XCAP-CFG-FLAKE).
        for (index, row) in VOLATILE.iter().enumerate() {
            if report.a1_volatile_hits[index] > 0 {
                eprintln!(
                    "{label}: VOLATILE row {index} ({}) {} runs, {} bytes, longest {}; by mapping: {:?}",
                    match row.rule {
                        Rule::Shared(region) => region.name(),
                        _ => "unnamed or fixed",
                    },
                    report.a1_volatile_hits[index],
                    report.a1_volatile_bytes[index],
                    report.a1_volatile_longest[index],
                    report
                        .a1_volatile_by_allocation
                        .iter()
                        .filter(|((r, _), _)| *r == index)
                        .map(|((_, base), (runs, bytes, first))| (*base, *runs, *bytes, *first))
                        .collect::<Vec<_>>()
                );
            }
        }
        eprintln!(
            "{label}: CFG runs and runs of 256 bytes or more (pair, row, address, length): {:x?}",
            notable_runs(&report.a1_named_runs)
        );
        Some((report.failures, report.a1_named_runs))
    }

    /// The runs worth printing: every run of the CFG row (rare, and the
    /// subject of ticket XCAP-CFG-FLAKE) and any run of 256 bytes or more.
    fn notable_runs(runs: &[(String, usize, u64, u64)]) -> Vec<&(String, usize, u64, u64)> {
        runs.iter()
            .filter(|(_, row, _, len)| {
                matches!(VOLATILE[*row].rule, Rule::Shared(SharedRegion::CfgBitmap)) || *len >= 256
            })
            .collect()
    }

    /// `region` served a page late (review I3) is red in its own row: by the
    /// row's longest run, or by its byte cap ([`volatile_cap_failures`]).
    fn assert_page_late_is_red(label: &'static str, region: SharedRegion) {
        let Some(failures) = injected(label, Injection::Named(region)) else {
            return;
        };
        let row = VOLATILE
            .iter()
            .find(|row| matches!(row.rule, Rule::Shared(r) if r == region))
            .expect("every named region has its row");
        let by_run = |f: &&String| {
            f.starts_with("A1: C1 and C2 differ in one run")
                && f.contains(&format!(
                    "longer than the VOLATILE row's {} for one run: {}",
                    row.max_run_bytes, row.evidence
                ))
        };
        let by_cap = |f: &&String| is_cap_red(f, row.cap_bytes, row.evidence);
        let (runs, caps) = (
            failures.iter().filter(by_run).count(),
            failures.iter().filter(by_cap).count(),
        );
        eprintln!(
            "{label}: {} page late: {runs} runs over the row's limit, {caps} cap failures: {:?}",
            region.name(),
            failures.iter().filter(by_cap).collect::<Vec<_>>()
        );
        assert!(
            runs + caps > 0,
            "{} served a page late was refused neither by its row's longest run nor by its byte cap: {failures:#?}",
            region.name()
        );
    }

    /// Owning stable objects must not merely create churn above a cap.
    /// The same populated witness without a source displacement stays green.
    #[test]
    fn a_populated_gui_capture_is_stable_without_an_offset_error() {
        if dump_fixture::skip_unless_windows_x64(STRICT) {
            return;
        }
        let leg = Leg {
            label: "x64-populated-honest",
            x86: false,
        };
        let captures = capture_with_population(leg, None, true)
            .unwrap_or_else(|why| panic!("populated honest capture failed: {why}"));
        let mut report = Report::default();
        a1(&captures, &mut report);
        a2(&captures, &mut report);
        named_floors_and_caps(&captures, &mut report);
        let cap_failures = volatile_cap_failures(&captures, &report);
        report.failures.extend(cap_failures);
        assert!(
            report.failures.is_empty(),
            "honest populated capture: {:#?}",
            report.failures
        );
    }

    #[test]
    fn an_offset_error_in_the_user_handle_table_is_red_despite_its_row() {
        assert_page_late_is_red("x64-offset-user-table", SharedRegion::UserHandleTable);
    }

    #[test]
    fn an_offset_error_in_the_gdi_handle_table_is_red_despite_its_row() {
        assert_page_late_is_red("x64-offset-gdi-table", SharedRegion::GdiHandleTable);
    }

    #[test]
    fn an_offset_error_in_the_cfg_bitmap_is_red_despite_its_row() {
        assert_page_late_is_red("x64-offset-cfg-bitmap", SharedRegion::CfgBitmap);
    }

    /// `failure` is [`volatile_cap_failures`]'s message for the row whose cap
    /// is `cap` and whose evidence is `evidence`.
    fn is_cap_red(failure: &str, cap: u64, evidence: &str) -> bool {
        failure.starts_with("A1: a VOLATILE row excused ")
            && failure.contains(&format!(" differing bytes, cap {cap}, by mapping: ["))
            && failure.ends_with(&format!("]: {evidence}"))
    }

    /// The process heap served a page late: no row covers it, so A1 names
    /// the difference.
    #[test]
    fn an_offset_error_in_the_process_heap_is_red() {
        let Some(failures) = injected("x64-offset-heap", Injection::NonVolatile) else {
            return;
        };
        assert!(
            failures
                .iter()
                .any(|f| f.starts_with("A1: C1 and C2 differ at [")),
            "an offset error in the process heap was not seen as a difference A1 names: {failures:#?}"
        );
    }

    /// The desktop heap served a page late is still red, despite its own
    /// row. Measured 2026-10-17: a page-late desktop heap differs in about
    /// 1.1 MB, all in short runs, none over 256 bytes, since heap pages
    /// differ field by field. So the row's longest-run limit does **not**
    /// see it. The row's byte cap does: 1,128,323 bytes against 262,144.
    /// The worst churn reading was 184,079. Either signal is enough here.
    #[test]
    fn an_offset_error_in_the_desktop_heap_is_red_despite_its_row() {
        let Some(failures) = injected(
            "x64-offset-desktop-heap",
            Injection::Named(SharedRegion::DesktopHeap),
        ) else {
            return;
        };
        assert!(
            failures
                .iter()
                .any(|f| (f.starts_with("A1: C1 and C2 differ in one run")
                    && f.contains("is the desktop heap ("))
                    || is_cap_red(f, VOLATILE_CAP_DESKTOP_HEAP, DESKTOP_HEAP_EVIDENCE)),
            "an offset error in the desktop heap was refused neither by its row's longest run nor by its byte cap: {failures:#?}"
        );
    }

    /// An observed CFG red replayed (task XCAP-VOLATILE fix round 1): one
    /// run of 3,072 bytes in the CFG bitmap, the longest seen
    /// (`idle-19`, 2026-10-17). The CFG row excuses it: no run-limit
    /// refusal, and the run is in the row, whole.
    ///
    /// Ticket XCAP-CFG-FLAKE: real CFG churn in the same capture adds to the
    /// row's total (2a2's gate: 3,072 injected + 3,072 real = 6,144 against
    /// the 4,608 cap). That total is the production cap's question, measured
    /// on the legs. This test therefore allows a CFG cap failure only when the
    /// real churn beside the injected run exceeds the cap's headroom over it,
    /// and prints that churn. Any other failure is red.
    #[test]
    fn an_observed_cfg_bitmap_run_is_excused_by_its_row() {
        const RUN: u64 = 3072;
        let Some((failures, runs)) = injected_with_runs(
            "x64-cfg-observed-run",
            Injection::Invert(SharedRegion::CfgBitmap, RUN),
        ) else {
            return;
        };
        let row = VOLATILE
            .iter()
            .position(|row| matches!(row.rule, Rule::Shared(SharedRegion::CfgBitmap)))
            .expect("the CFG row");
        let cfg: Vec<_> = runs.iter().filter(|(_, r, _, _)| *r == row).collect();
        // The injected run: in C1/C2, at least RUN long.
        let injected_run = cfg
            .iter()
            .find(|(pair, _, _, len)| pair == "C1/C2" && *len >= RUN);
        assert!(
            injected_run.is_some(),
            "the injected {RUN}-byte run is not among the CFG row's runs: {cfg:x?}; failures {failures:#?}"
        );
        let real: u64 =
            cfg.iter().map(|(_, _, _, len)| len).sum::<u64>() - injected_run.map_or(0, |r| r.3);
        let others: Vec<&String> = failures
            .iter()
            .filter(|f| !is_cap_red(f, VOLATILE_CAP_CFG_BITMAP, CFG_BITMAP_EVIDENCE))
            .collect();
        assert!(
            others.is_empty(),
            "a {RUN}-byte run in the CFG bitmap, the longest observed, was not excused: {others:#?}"
        );
        if failures.len() > others.len() {
            assert!(
                real > VOLATILE_CAP_CFG_BITMAP - RUN,
                "the CFG cap refused a {RUN}-byte run with only {real} bytes of real churn beside it: {failures:#?}"
            );
            eprintln!(
                "x64-cfg-observed-run: real CFG churn of {real} bytes beside the injected run took the row over its cap; the cap's question, not this test's"
            );
        }
    }

    /// One byte past the CFG row's one-page run limit is red.
    #[test]
    fn a_cfg_bitmap_run_longer_than_a_page_is_red() {
        let Some(failures) = injected(
            "x64-cfg-long-run",
            Injection::Invert(SharedRegion::CfgBitmap, PAGE + 1),
        ) else {
            return;
        };
        assert!(
            failures.iter().any(
                |f| f.starts_with("A1: C1 and C2 differ in one run of 4097 bytes")
                    && f.contains("is ntdll!LdrSystemDllInitBlock+0xb8 (a CFG bitmap")
            ),
            "a 4,097-byte run in the CFG bitmap was not red by the run limit: {failures:#?}"
        );
    }

    fn row(
        base: u64,
        size: u64,
        state: RegionState,
        protect: u32,
        allocation: u64,
    ) -> SnapshotRegion {
        SnapshotRegion::new(base, size, state)
            .kind(RegionKind::Mapped)
            .protect(protect)
            .allocation_base(allocation)
    }

    /// A2's growth rule, on maps written here: growth at the end of the
    /// committed part, inside the reservation, is growth; anything else is
    /// named as not.
    #[test]
    fn growth_is_only_pages_committed_at_the_end_inside_the_reservation() {
        use RegionState::{Committed, Reserved};
        let a = 0x30a_0000;
        let c1 = [
            row(a, 0x35_2000, Committed, 0x02, a),
            row(a + 0x35_2000, 0x010a_f000, Reserved, 0, a),
            row(a + 0x0140_1000, 0x1000, Committed, 0x04, 0x044a_1000),
        ];
        let c2 = [
            row(a, 0x35_3000, Committed, 0x02, a),
            row(a + 0x35_3000, 0x010a_e000, Reserved, 0, a),
            row(a + 0x0140_1000, 0x1000, Committed, 0x04, 0x044a_1000),
        ];
        // The measured case: the next page.
        assert_eq!(
            growth_at_end(&c1, &c2, a, a + 0x35_2000, a + 0x35_3000),
            Ok(())
        );
        // Not at the end: a page after a reserved gap, committed in C2, so
        // only the "at the end" clause can refuse it (review I1).
        let c2_gap = [
            row(a, 0x35_2000, Committed, 0x02, a),
            row(a + 0x35_2000, 0x1000, Reserved, 0, a),
            row(a + 0x35_3000, 0x1000, Committed, 0x02, a),
            row(a + 0x35_4000, 0x010a_d000, Reserved, 0, a),
            row(a + 0x0140_1000, 0x1000, Committed, 0x04, 0x044a_1000),
        ];
        let gap = growth_at_end(&c1, &c2_gap, a, a + 0x35_3000, a + 0x35_4000);
        assert!(
            gap.as_ref()
                .is_err_and(|e| e.contains("not at the end of C1's committed part")),
            "{gap:?}"
        );
        // Not at the end either: right after a committed row, but C1 holds
        // committed pages of the allocation further on (review M5).
        let c1_island = [
            row(a, 0x35_2000, Committed, 0x02, a),
            row(a + 0x35_2000, 0xe000, Reserved, 0, a),
            row(a + 0x36_0000, 0x1000, Committed, 0x02, a),
            row(a + 0x36_1000, 0x010a_0000, Reserved, 0, a),
            row(a + 0x0140_1000, 0x1000, Committed, 0x04, 0x044a_1000),
        ];
        let island = growth_at_end(&c1_island, &c2, a, a + 0x35_2000, a + 0x35_3000);
        assert!(
            island
                .as_ref()
                .is_err_and(|e| e.contains("committed further on")),
            "{island:?}"
        );
        // Pages C1 already held committed are not growth.
        let held = growth_at_end(&c1, &c2, a, a + 0x35_1000, a + 0x35_3000);
        assert!(held.unwrap_err().contains("C1's row"));
        // Past the reservation, into another allocation.
        let past = growth_at_end(&c1, &c2, a, a + 0x0140_1000, a + 0x0140_2000);
        assert!(past.unwrap_err().contains("not 0x30a0000"));
        // Committed writable in C2: not the read-only view.
        let mut c2_writable = c2.clone();
        c2_writable[0] = row(a, 0x35_3000, Committed, 0x04, a);
        let writable = growth_at_end(&c1, &c2_writable, a, a + 0x35_2000, a + 0x35_3000);
        assert!(writable.unwrap_err().contains("C2's row"));
        // Still reserved in C2: nothing appeared.
        let none = growth_at_end(&c1, &c1, a, a + 0x35_2000, a + 0x35_3000);
        assert!(none.unwrap_err().contains("C2's row"));
        // Committed and read-only in C2 but Private, not the mapped view
        // (controller's probe: the kind clause had no case).
        let mut c2_private = c2.clone();
        c2_private[0] = SnapshotRegion::new(a, 0x35_3000, Committed)
            .kind(RegionKind::Private)
            .protect(0x02)
            .allocation_base(a);
        let private = growth_at_end(&c1, &c2_private, a, a + 0x35_2000, a + 0x35_3000);
        assert!(
            private.as_ref().is_err_and(|e| e.contains("C2's row")),
            "{private:?}"
        );
    }
}
