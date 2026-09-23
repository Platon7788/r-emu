//! A differential oracle for eight minidump streams `rdex` used to ignore —
//! `ThreadNamesStream` (24) and `UnloadedModuleListStream` (14) since
//! hardening wave 3, `FunctionTableStream` (13), `ThreadInfoListStream`
//! (17), `SystemMemoryInfoStream` (21) and `ProcessVmCountersStream` (22)
//! since wave 4 task 7, and `HandleDataStream` (12) and `TokenStream` (19)
//! since wave 4 task 8 — against the process that wrote them.
//!
//! # The layer this compares — a failure here is not an `Engine` bug
//!
//! Same rule as `minidump_host_oracle.rs`: the reference is the host machine
//! layer, and a red case is a loader defect. Nothing here executes an
//! instruction.
//!
//! # Why this exists
//!
//! Both streams were `ignored` rows in `structure_census.rs`, present in the
//! fixture dumps, and both are answers `rdex` made up in their absence: a
//! trace named threads by id only, and an address inside a module the process
//! had already unloaded resolved to nothing. Each stream is one the writer
//! computes from the same process this test controls, which is what makes the
//! comparison possible without a fixture anyone hand-wrote:
//!
//! - **Thread names.** This test's own thread calls `SetThreadDescription` on
//!   itself and then reads the description *back* with
//!   `GetThreadDescription`, so the expected value is what the OS kept rather
//!   than what was asked for — the same discipline `minidump_host_oracle.rs`
//!   uses for `SetThreadContext`. The dump must name that thread id with that
//!   string.
//! - **Unloaded modules.** `LoadLibraryW("winhttp.dll")` — an image this test
//!   process does not otherwise hold, and one already in the PE oracles'
//!   reference list — records the returned `HMODULE` (the base) and then
//!   `FreeLibrary`s it. `GetModuleHandleW` is asked afterwards and must answer
//!   null: the host says the image is gone. The dump, written with
//!   `MiniDumpWithUnloadedModules`, must then list `winhttp.dll` at that base
//!   with the `SizeOfImage` the file on disk declares (read through
//!   `PeImage::load`, which is the crate's own PE reader and a different code
//!   path from the dump), and must *not* list it among the loaded modules.
//!
//! The second half is written for the direction that matters: the test that
//! proved it looks at the unloaded list rather than the loaded one is the
//! rule-3 probe that dropped the `FreeLibrary` — the unloaded entry vanished
//! and the loaded-module assertion went red naming `winhttp.dll` as still
//! present (quoted in the wave-3 task-5 report).
//!
//! The wave-4 four, in the same discipline — each expected value is read
//! back from the host, and the counters that move are bracketed by a read
//! before the dump and one after:
//!
//! - **Dynamic function tables (13).** The fixture `VirtualAlloc`s a page,
//!   writes two two-entry `RUNTIME_FUNCTION` arrays into it, each with a gap
//!   between its entries and with ranges that do not overlap, and registers
//!   both with `RtlAddFunctionTable` over the page. The host's own
//!   `RtlLookupFunctionEntry` is then asked about nine addresses — inside
//!   each table's entries, at their ends, in the gaps, between, below and
//!   above the ranges — and its answers (the pointer, and what it wrote to
//!   `*ImageBase`) are the reference for two things: the loader's
//!   `dynamic_function_tables()` must list the tables at that base with
//!   those array addresses and those entries, and the
//!   `RtlLookupFunctionEntry` **shim**, run out of the dump through its
//!   trampoline exactly as `unwind_host_oracle.rs` runs it, must answer each
//!   probe with the host's pointer and the host's `*ImageBase`. The
//!   dump is of this process, so the pointers are comparable as numbers,
//!   not as offsets. The page is offered to the writer so the guest can read
//!   the entry at the returned address.
//!
//!   The two tables used to **overlap** (the second's range inside the
//!   first's), to measure what the host does with that. There is nothing to
//!   measure: ntdll keeps dynamic tables in a tree ordered by range, and with
//!   overlapping ranges the answer depends on the tree's shape, which depends
//!   on every other table in the process — the system DLLs', at bases chosen
//!   once per boot. After the reboot of 2026-09-23 the host answered NULL for
//!   the first table's own second entry, and the fixture failed on every
//!   test that used it (wave 6 task BAND; `host-oracle-diagnosis.md`). So the
//!   host is never asked a question while two tables overlap, and a fixture
//!   that fails after registering deletes what it registered, so one failure
//!   does not change the next attempt's tree.
//! - **Thread info (17).** This thread's Win32 start address
//!   (`NtQueryInformationThread(ThreadQuerySetWin32StartAddress)`), its
//!   `GetThreadTimes` quartet read before and after the dump, and the
//!   process affinity mask. The dump's entry for this thread has that start
//!   address, that creation time exactly, a zero exit time, kernel and user
//!   times between the two host reads, and that affinity. No thread in that
//!   dump carries `MINIDUMP_THREAD_INFO_WRITING_THREAD`: since wave 6 task G1
//!   it is written by a helper process (`dump_fixture::write_self` says why),
//!   so the thread that called `MiniDumpWriteDump` is not in it. The flag is
//!   compared on the dump whose writer *is* in it — the helper's dump of
//!   itself (`dump_fixture::write_helper_self_dump`): exactly one thread
//!   carries it, and it is the thread id the helper reported as its writer
//!   (G1 fix round 1; before G1 this thread was the writer and carried it).
//! - **System memory info (21).** The basic block against `GetSystemInfo`
//!   (page size, allocation granularity, the user-mode address range, the
//!   processor count and mask) and `GlobalMemoryStatusEx` (physical pages
//!   times page size is `ullTotalPhys`; the commit limit times page size is
//!   `ullTotalPageFile`, bracketed, since the pagefile can grow).
//! - **Process VM counters (22).** `GetProcessMemoryInfo` before and after:
//!   the page-fault count and every peak are monotone and must sit between
//!   the two reads; the working set is not monotone (the OS may trim it) and
//!   is held to its own peak instead — the brief asked for a bracket on it
//!   and the bracket is not a property the counter has.
//!
//! Which flag produces which stream was **measured** rather than assumed: a
//! second dump written `MiniDumpNormal` alone carries 13, 21 and 22 and not
//! 17, which needs `MiniDumpWithThreadInfo`; the fixture asserts both.
//!
//! # Host requirements
//!
//! **Windows on x86-64**: the reference is `dbghelp` and `kernel32`.
//! `RDEX_REQUIRE_MINIDUMP_STREAMS_ORACLE=1` turns the skip into a failure, and
//! `xtask`'s gate sets it. `SetThreadDescription` / `GetThreadDescription`
//! are Windows 10 1607+ exports; on an older host the thread-name half skips
//! (under the strict variable, panics naming the missing export) while the
//! unloaded-module half still runs.
//!
//! The process state — the named thread, the load/free, the dump — is built
//! once in a `OnceLock` on whichever test thread gets there first, so the
//! thread that is named is the thread that writes the dump and is alive in
//! it. The dump lives in a per-run directory under `CARGO_TARGET_TMPDIR`; see
//! `dump_fixture::dump_directory`.
//!
//! # `unsafe`
//!
//! `rdex/src` stays `#![deny(unsafe_code)]`; `tests/` is a separate crate and
//! calling the host is the point of this file.

mod dump_fixture;

/// The strict-mode variable. `cargo xtask gate` sets it; `xtask` has a test
/// that derives `ORACLE_STRICT_ENV` from the sources and fails if a name
/// referenced under `rdex/tests/` is not carried there.
const REQUIRE_MINIDUMP_STREAMS_ORACLE: &str = "RDEX_REQUIRE_MINIDUMP_STREAMS_ORACLE";

/// Whether this machine can run the comparisons below at all: the shared gate
/// in `dump_fixture`, under this file's own strict variable.
///
/// Carries an `allow` for the host builds where nothing calls it: on a Windows
/// x86-64 host the module-level `#[cfg]` has already decided.
#[cfg_attr(all(windows, target_arch = "x86_64"), allow(dead_code))]
fn host_can_run_the_oracle() -> bool {
    !dump_fixture::skip_unless_windows_x64(REQUIRE_MINIDUMP_STREAMS_ORACLE)
}

/// On a host that cannot run the oracle, the only thing left to check is that
/// the gate says so, rather than the cases silently not existing.
#[cfg(not(all(windows, target_arch = "x86_64")))]
#[test]
fn the_minidump_streams_oracle_needs_a_windows_x86_64_host() {
    assert!(
        !host_can_run_the_oracle(),
        "this build is not Windows on x86-64, so the gate must refuse"
    );
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod oracle {
    /// Nothing reads this. It ties this module's `#[cfg]` to the gate that
    /// claims these comparisons are running: the `const _` at the end of the
    /// file names this path under the gate's own condition, so a host the gate
    /// says can run the oracle whose comparisons are nonetheless not compiled
    /// is a named build error rather than a binary that reports `ok` having
    /// compared nothing.
    pub(super) const COMPILED: () = ();

    use iced_x86::code_asm::*;
    use rdex::minidump_loader::MinidumpLoader;
    use rdex::{ArgumentType, FunctionExecutor, PeImage, PeRuntimeFunction};
    use remu64::Permission;
    use remu64::memory::MemoryTrait as _;
    use std::ffi::c_void;
    use std::path::PathBuf;
    use std::sync::OnceLock;

    use super::REQUIRE_MINIDUMP_STREAMS_ORACLE;
    use super::dump_fixture::{
        self, Handle, MINIDUMP_NORMAL, MINIDUMP_WITH_THREAD_INFO, MINIDUMP_WITH_UNLOADED_MODULES,
        wide, write_dump, write_dump_with_user_streams, write_helper_self_dump,
    };

    // =======================================================================
    // The reference: this host's kernel32 and dbghelp.
    // =======================================================================

    /// The genuine Windows API, declared here for the same reason the other
    /// oracles declare theirs. The two thread description exports are
    /// resolved at run time instead (see [`optional_export`]) because a
    /// pre-1607 host does not have them, and `NtQueryInformationThread` is
    /// resolved out of `ntdll` because no import library the toolchain links
    /// carries it.
    #[allow(non_snake_case)]
    mod win32 {
        pub use crate::dump_fixture::win32::{GetCurrentProcess, GetProcAddress, LoadLibraryW};

        use super::Handle;
        use std::ffi::c_void;

        /// `FILETIME`: two `DWORD`s, low first.
        #[repr(C)]
        #[derive(Clone, Copy, Default)]
        pub struct FileTime {
            pub low: u32,
            pub high: u32,
        }

        impl FileTime {
            pub fn as_u64(self) -> u64 {
                u64::from(self.low) | (u64::from(self.high) << 32)
            }
        }

        /// `SYSTEM_INFO` (`sysinfoapi.h`), natural alignment: 48 bytes on x64.
        #[repr(C)]
        #[derive(Clone, Copy, Default)]
        pub struct SystemInfo {
            pub oem_id: u32,
            pub page_size: u32,
            pub minimum_application_address: u64,
            pub maximum_application_address: u64,
            pub active_processor_mask: u64,
            pub number_of_processors: u32,
            pub processor_type: u32,
            pub allocation_granularity: u32,
            pub processor_level: u16,
            pub processor_revision: u16,
        }

        /// `MEMORYSTATUSEX`: 64 bytes.
        #[repr(C)]
        #[derive(Clone, Copy, Default, Debug)]
        pub struct MemoryStatusEx {
            pub length: u32,
            pub memory_load: u32,
            pub total_phys: u64,
            pub avail_phys: u64,
            pub total_page_file: u64,
            pub avail_page_file: u64,
            pub total_virtual: u64,
            pub avail_virtual: u64,
            pub avail_extended_virtual: u64,
        }

        /// `PROCESS_MEMORY_COUNTERS_EX` (`psapi.h`): 80 bytes on x64.
        #[repr(C)]
        #[derive(Clone, Copy, Default, Debug)]
        pub struct ProcessMemoryCountersEx {
            pub cb: u32,
            pub page_fault_count: u32,
            pub peak_working_set_size: u64,
            pub working_set_size: u64,
            pub quota_peak_paged_pool_usage: u64,
            pub quota_paged_pool_usage: u64,
            pub quota_peak_non_paged_pool_usage: u64,
            pub quota_non_paged_pool_usage: u64,
            pub pagefile_usage: u64,
            pub peak_pagefile_usage: u64,
            pub private_usage: u64,
        }

        /// `RUNTIME_FUNCTION`, as `RtlAddFunctionTable` takes it.
        #[repr(C)]
        #[derive(Clone, Copy)]
        pub struct RuntimeFunction {
            pub begin: u32,
            pub end: u32,
            pub unwind_info: u32,
        }

        const _: () = assert!(std::mem::size_of::<SystemInfo>() == 48);
        const _: () = assert!(std::mem::size_of::<MemoryStatusEx>() == 64);
        const _: () = assert!(std::mem::size_of::<ProcessMemoryCountersEx>() == 80);
        const _: () = assert!(std::mem::size_of::<RuntimeFunction>() == 12);

        pub const MEM_COMMIT: u32 = 0x1000;
        pub const MEM_RESERVE: u32 = 0x2000;
        pub const PAGE_READWRITE: u32 = 0x04;
        /// `THREADINFOCLASS::ThreadQuerySetWin32StartAddress`.
        pub const THREAD_QUERY_SET_WIN32_START_ADDRESS: u32 = 9;

        /// `NTSTATUS NtQueryInformationThread(HANDLE, THREADINFOCLASS, PVOID, ULONG, PULONG)`.
        pub type NtQueryInformationThreadFn =
            unsafe extern "system" fn(Handle, u32, *mut c_void, u32, *mut u32) -> i32;

        unsafe extern "system" {
            pub fn GetCurrentThread() -> Handle;
            pub fn GetCurrentThreadId() -> u32;
            pub fn GetModuleHandleW(name: *const u16) -> Handle;
            pub fn FreeLibrary(module: Handle) -> i32;
            pub fn LocalFree(memory: *mut c_void) -> *mut c_void;
            pub fn VirtualAlloc(
                address: *mut c_void,
                size: usize,
                allocation_type: u32,
                protect: u32,
            ) -> *mut c_void;
            pub fn RtlAddFunctionTable(
                table: *const RuntimeFunction,
                entry_count: u32,
                base_address: u64,
            ) -> u8;
            pub fn RtlDeleteFunctionTable(table: *const RuntimeFunction) -> u8;
            pub fn RtlLookupFunctionEntry(
                control_pc: u64,
                image_base: *mut u64,
                history_table: *mut c_void,
            ) -> *const RuntimeFunction;
            pub fn GetThreadTimes(
                thread: Handle,
                creation: *mut FileTime,
                exit: *mut FileTime,
                kernel: *mut FileTime,
                user: *mut FileTime,
            ) -> i32;
            pub fn GetProcessTimes(
                process: Handle,
                creation: *mut FileTime,
                exit: *mut FileTime,
                kernel: *mut FileTime,
                user: *mut FileTime,
            ) -> i32;
            pub fn GetCurrentProcessId() -> u32;
            pub fn GetProcessAffinityMask(
                process: Handle,
                process_mask: *mut u64,
                system_mask: *mut u64,
            ) -> i32;
            pub fn GetSystemInfo(info: *mut SystemInfo);
            pub fn GlobalMemoryStatusEx(status: *mut MemoryStatusEx) -> i32;
            pub fn K32GetProcessMemoryInfo(
                process: Handle,
                counters: *mut ProcessMemoryCountersEx,
                cb: u32,
            ) -> i32;
        }
    }

    /// `SetThreadDescription(HANDLE, PCWSTR) -> HRESULT`.
    type SetThreadDescriptionFn = extern "system" fn(Handle, *const u16) -> i32;
    /// `GetThreadDescription(HANDLE, PWSTR*) -> HRESULT`; the string is the
    /// caller's to `LocalFree`.
    type GetThreadDescriptionFn = extern "system" fn(Handle, *mut *mut u16) -> i32;

    /// An export out of a system DLL that a supported host may lack: null when
    /// it is missing, unlike `dump_fixture::system_export`, which asserts.
    fn optional_export(dll: &str, name: &std::ffi::CStr) -> *const c_void {
        let wide_name = wide(dll);
        // SAFETY: both names are NUL-terminated by construction; the module
        // handle is checked before use.
        unsafe {
            let module = win32::LoadLibraryW(wide_name.as_ptr());
            assert!(!module.is_null(), "this host has no {dll}");
            win32::GetProcAddress(module, name.as_ptr() as *const u8)
        }
    }

    /// The description this test gives its own thread.
    const THREAD_DESCRIPTION: &str = "rdex-oracle-thread";

    /// The image this test loads and frees. Nothing in a test process holds
    /// `winhttp.dll` on its own — no crate here links it and `dbghelp` does not
    /// pull it in — which is what lets `FreeLibrary` genuinely unload it; the
    /// `GetModuleHandleW` check in [`Fixture::build`] is what proves that on
    /// the host running the test rather than assuming it.
    const UNLOADED_DLL: &str = "winhttp.dll";
    const UNLOADED_DLL_PATH: &str = "C:\\Windows\\System32\\winhttp.dll";

    /// The dynamic function tables the fixture registers, laid out inside
    /// one `VirtualAlloc`ed page with the page as both tables' base: the
    /// first `RUNTIME_FUNCTION` array at [`TABLE_OFFSET`], the second at
    /// [`SECOND_TABLE_OFFSET`], every entry's `UNWIND_INFO` at
    /// [`UNWIND_INFO_OFFSET`] (version 1, no flags, no prologue, no codes —
    /// the smallest valid one).
    ///
    /// The first table's entries cover `0x100..0x180` and `0x200..0x280` of
    /// the page with a gap between them, so that "inside the table's range
    /// but inside no entry" is an address that exists. The second table,
    /// registered after the first over the same base, covers `0x2c0..0x2e0`
    /// and `0x320..0x340`, with a gap of its own: two tables at one base, the
    /// second listed after the first, and a range **above** the first's
    /// rather than inside it.
    ///
    /// It used to sit inside it (`0x1b0..0x230`), to measure what the host
    /// does with overlapping dynamic ranges. The host's answer there is not a
    /// property of the host but of the shape of its range-ordered tree of
    /// every dynamic table in the process, and a reboot changed it — see the
    /// module docs. The ranges are therefore disjoint, with `0x280..0x2c0`
    /// between them, so no probe below depends on anything but these two
    /// tables.
    const TABLE_OFFSET: u64 = 0x800;
    const SECOND_TABLE_OFFSET: u64 = 0x900;
    const UNWIND_INFO_OFFSET: u64 = 0x400;
    const TABLE_ENTRIES: [win32::RuntimeFunction; 2] = [
        win32::RuntimeFunction {
            begin: 0x100,
            end: 0x180,
            unwind_info: UNWIND_INFO_OFFSET as u32,
        },
        win32::RuntimeFunction {
            begin: 0x200,
            end: 0x280,
            unwind_info: UNWIND_INFO_OFFSET as u32,
        },
    ];
    const SECOND_TABLE_ENTRIES: [win32::RuntimeFunction; 2] = [
        win32::RuntimeFunction {
            begin: 0x2c0,
            end: 0x2e0,
            unwind_info: UNWIND_INFO_OFFSET as u32,
        },
        win32::RuntimeFunction {
            begin: 0x320,
            end: 0x340,
            unwind_info: UNWIND_INFO_OFFSET as u32,
        },
    ];
    /// `MINIDUMP_THREAD_INFO_WRITING_THREAD`.
    const THREAD_INFO_WRITING_THREAD: u32 = 0x2;

    /// One `RtlLookupFunctionEntry` question and the host's answer to it.
    #[derive(Debug, Clone, Copy)]
    struct HostLookup {
        what: &'static str,
        control_pc: u64,
        /// The pointer the host returned, as a number; zero for `NULL`.
        entry: u64,
        /// `*ImageBase` after the call — [`IMAGE_BASE_SENTINEL`] when the
        /// host left it alone.
        image_base: u64,
    }

    /// A value no side could produce as an image base, written into the
    /// out-parameter before every call on both sides, so "left alone" is an
    /// observation. The same sentinel `unwind_host_oracle.rs` uses.
    const IMAGE_BASE_SENTINEL: u64 = 0xD00D_D00D_D00D_D00D;

    /// The host reads that bracket the dump: everything monotone is read
    /// before and after, so the dump's value has an interval to sit in.
    #[derive(Debug, Clone, Copy)]
    struct HostReads {
        /// `GetThreadTimes` of this thread: creation, exit, kernel, user.
        thread_times: [u64; 4],
        /// `GetProcessTimes` of this process: creation, exit, kernel, user
        /// (wave 6 task 8, the misc-info comparison).
        process_times: [u64; 4],
        memory_status: win32::MemoryStatusEx,
        process_memory: win32::ProcessMemoryCountersEx,
    }

    /// What this test did to the process before writing the dump, as the host
    /// reported it back.
    struct Fixture {
        dump: PathBuf,
        /// A second dump, `MiniDumpNormal` alone, for the measurement of which
        /// flag produces stream 17.
        normal_dump: PathBuf,
        /// The dump helper's dump of **itself**, `MiniDumpWithThreadInfo`: the
        /// one dump here whose writing thread is in it (fix round 1, #2).
        helper_dump: PathBuf,
        /// The helper thread that called `MiniDumpWriteDump` for
        /// [`Fixture::helper_dump`], by its own `GetCurrentThreadId`.
        helper_writer: u32,
        /// The thread that named itself and asked for the dump.
        thread_id: u32,
        /// What `GetThreadDescription` handed back after `SetThreadDescription`;
        /// `None` when the host has neither export.
        thread_description: Option<String>,
        /// The `HMODULE` `LoadLibraryW` returned, which is the image base.
        unloaded_base: u64,
        /// `SizeOfImage` out of the file's optional header, via `PeImage`.
        unloaded_size: u64,
        /// The page both dynamic function tables were registered over, which is
        /// also their `BaseAddress`.
        table_page: u64,
        /// The host's `RtlLookupFunctionEntry` answers for the nine table probes,
        /// plus one for a stack address.
        host_lookups: Vec<HostLookup>,
        /// `ThreadQuerySetWin32StartAddress` of this thread.
        thread_start_address: u64,
        /// `GetProcessAffinityMask`'s process mask.
        process_affinity: u64,
        system_info: win32::SystemInfo,
        before: HostReads,
        after: HostReads,
    }

    impl Fixture {
        fn build() -> Fixture {
            // --- the thread name, set and read back through the host ---
            let thread_description = name_this_thread();

            // --- the dynamic function tables, registered and asked back ---
            // Deleted by `tables` if anything below panics before the dumps
            // are written, so a failed build leaves no table behind to change
            // the next attempt's tree (see `RegisteredTables`).
            let (tables, host_lookups) = register_function_table();
            let table_page = tables.page;

            // --- this thread's start address and affinity ---
            let thread_start_address = win32_start_address_of_this_thread();
            let process_affinity = {
                let mut process_mask = 0u64;
                let mut system_mask = 0u64;
                // SAFETY: the pseudo-handle is always valid; both outs are
                // live locals.
                let ok = unsafe {
                    win32::GetProcessAffinityMask(
                        win32::GetCurrentProcess(),
                        &mut process_mask,
                        &mut system_mask,
                    )
                };
                assert_ne!(ok, 0, "GetProcessAffinityMask failed");
                process_mask
            };
            let mut system_info = win32::SystemInfo::default();
            // SAFETY: a live out-parameter of the documented size.
            unsafe { win32::GetSystemInfo(&mut system_info) };

            // --- the load and the free ---
            let dll = wide(UNLOADED_DLL);
            // SAFETY: host calls with a NUL-terminated name; the handle is
            // checked before it is freed.
            let unloaded_base = unsafe {
                assert!(
                    win32::GetModuleHandleW(dll.as_ptr()).is_null(),
                    "{UNLOADED_DLL} is already loaded in this test process, so freeing it once cannot unload it and the unloaded-module comparison has no reference"
                );
                let module = win32::LoadLibraryW(dll.as_ptr());
                assert!(!module.is_null(), "LoadLibraryW({UNLOADED_DLL}) failed");
                let base = module as u64;
                assert_ne!(
                    win32::FreeLibrary(module),
                    0,
                    "FreeLibrary({UNLOADED_DLL}) failed"
                );
                assert!(
                    win32::GetModuleHandleW(dll.as_ptr()).is_null(),
                    "the host still reports {UNLOADED_DLL} loaded after FreeLibrary, so there is nothing for the dump's unloaded-module list to record"
                );
                base
            };
            let file = std::fs::read(UNLOADED_DLL_PATH)
                .unwrap_or_else(|error| panic!("reading {UNLOADED_DLL_PATH}: {error}"));
            let unloaded_size = PeImage::load(&file)
                .unwrap_or_else(|error| panic!("PeImage::load({UNLOADED_DLL_PATH}): {error:#}"))
                .size_of_image();

            // --- the dump, by the thread that named itself ---
            // SAFETY: a host call with no arguments.
            let thread_id = unsafe { win32::GetCurrentThreadId() };
            let directory = dump_fixture::dump_directory("rdex-minidump-streams-oracle-");
            let dump = directory.join("streams.dmp");
            let before = host_reads();
            // The two comment streams ride along as user streams (wave 6 task
            // 8): no writer produces them on its own.
            write_dump_with_user_streams(
                &dump,
                MINIDUMP_NORMAL | MINIDUMP_WITH_UNLOADED_MODULES | MINIDUMP_WITH_THREAD_INFO,
                vec![(table_page, 0x1000)],
                &comment_streams(),
            );
            let after = host_reads();
            // And one with no flag at all, for the measurement of which flag
            // brings which stream.
            let normal_dump = directory.join("normal.dmp");
            write_dump(&normal_dump, MINIDUMP_NORMAL, Vec::new());
            // Both dumps hold the tables; nothing else in this binary should.
            tables.delete();
            // And the helper's dump of itself, whose writer is in it, for the
            // WRITING_THREAD flag the two dumps above cannot carry.
            let helper_dump = directory.join("helper-self.dmp");
            let helper_writer =
                write_helper_self_dump(&helper_dump, MINIDUMP_NORMAL | MINIDUMP_WITH_THREAD_INFO);

            Fixture {
                dump,
                normal_dump,
                helper_dump,
                helper_writer,
                thread_id,
                thread_description,
                unloaded_base,
                unloaded_size,
                table_page,
                host_lookups,
                thread_start_address,
                process_affinity,
                system_info,
                before,
                after,
            }
        }

        fn loader(&self) -> MinidumpLoader<'static> {
            MinidumpLoader::load(&self.dump).expect("the dump this test wrote must load")
        }
    }

    /// `SetThreadDescription` on the calling thread, then `GetThreadDescription`
    /// to learn what the OS kept. `None` on a host without the exports — a
    /// skip under the lenient default, a panic naming the export under the
    /// strict variable, the same rule `dump_fixture` applies to the host as a
    /// whole.
    fn name_this_thread() -> Option<String> {
        let set = optional_export("kernel32.dll", c"SetThreadDescription");
        let get = optional_export("kernel32.dll", c"GetThreadDescription");
        for (name, address) in [("SetThreadDescription", set), ("GetThreadDescription", get)] {
            if address.is_null() {
                assert!(
                    std::env::var(REQUIRE_MINIDUMP_STREAMS_ORACLE).as_deref() != Ok("1"),
                    "{REQUIRE_MINIDUMP_STREAMS_ORACLE}=1 but this host's kernel32 does not export {name} (Windows 10 1607+), so the thread-name comparison did not run"
                );
                eprintln!(
                    "skipping the thread-name comparison: this host's kernel32 does not export {name}"
                );
                return None;
            }
        }
        // SAFETY: the signatures are the ones `processthreadsapi.h` declares;
        // the description is NUL-terminated by construction; the string
        // `GetThreadDescription` allocates is read up to its terminator and
        // then handed back to `LocalFree`.
        unsafe {
            let set: SetThreadDescriptionFn = std::mem::transmute(set);
            let get: GetThreadDescriptionFn = std::mem::transmute(get);
            let description = wide(THREAD_DESCRIPTION);
            let hr = set(win32::GetCurrentThread(), description.as_ptr());
            assert!(hr >= 0, "SetThreadDescription failed: {hr:#x}");
            let mut out: *mut u16 = std::ptr::null_mut();
            let hr = get(win32::GetCurrentThread(), &mut out);
            assert!(hr >= 0, "GetThreadDescription failed: {hr:#x}");
            assert!(
                !out.is_null(),
                "GetThreadDescription succeeded with a null string"
            );
            let mut len = 0usize;
            while *out.add(len) != 0 {
                len += 1;
            }
            let kept = String::from_utf16(std::slice::from_raw_parts(out, len))
                .expect("a thread description the OS kept is valid UTF-16");
            win32::LocalFree(out.cast());
            Some(kept)
        }
    }

    /// How many probes [`register_function_table`] asks the host about, so
    /// the shim test can refuse a run that compared fewer.
    const PROBES: usize = 10;

    /// The dynamic function tables registered over the fixture's page.
    ///
    /// Dropping this deletes every table still registered, which is what a
    /// panic between the registration and the dumps does: before wave 6 task
    /// BAND a failed `Fixture::build` leaked both tables, the `OnceLock` let
    /// the next test run `build` again on a new page, and each retry asked
    /// the host about a tree holding every earlier attempt's tables — so one
    /// root failure became up to eighteen, a different number each run. The
    /// normal path is [`delete`](Self::delete), which asserts the host agreed.
    ///
    /// **The unwind path is argued, not exercised.** With the tables' ranges
    /// disjoint, no build fails on the hosts this has run on, so nothing in
    /// this binary makes `Drop` delete a table; that it does is read off the
    /// code above, not measured. Exercising it would need a build that is made
    /// to panic after registering and a second one that observes the first
    /// one's tables gone, which a `OnceLock` fixture shared by 28 tests does
    /// not give a clean place for.
    struct RegisteredTables {
        /// The page both tables are registered over, and their base.
        page: u64,
        /// The offsets, in the page, of the arrays still registered.
        registered: Vec<u64>,
    }

    impl RegisteredTables {
        /// `RtlDeleteFunctionTable` for every table, once the dumps hold them,
        /// asserting each one was still registered.
        fn delete(mut self) {
            for offset in std::mem::take(&mut self.registered) {
                // SAFETY: the pointer is the one `RtlAddFunctionTable` was
                // handed and the table is still registered.
                let ok = unsafe {
                    win32::RtlDeleteFunctionTable(
                        (self.page + offset) as *const win32::RuntimeFunction,
                    )
                };
                assert_ne!(
                    ok,
                    0,
                    "RtlDeleteFunctionTable refused the table at {:#x}",
                    self.page + offset
                );
            }
        }
    }

    impl Drop for RegisteredTables {
        fn drop(&mut self) {
            // Only a table `delete` did not reach gets here, which means the
            // fixture is unwinding: no assertion, because a panic inside a
            // panic aborts the test binary and loses the first message.
            for offset in self.registered.drain(..) {
                // SAFETY: as in `delete`.
                unsafe {
                    win32::RtlDeleteFunctionTable(
                        (self.page + offset) as *const win32::RuntimeFunction,
                    );
                }
            }
        }
    }

    /// A page of this process with two `RUNTIME_FUNCTION` tables in it,
    /// both registered with `RtlAddFunctionTable` over the page, with ranges
    /// that do not overlap (see [`SECOND_TABLE_ENTRIES`]), and the host's own
    /// `RtlLookupFunctionEntry` answers about them. The page is never freed;
    /// the tables are deleted by [`RegisteredTables`] — on the normal path
    /// once the dumps are written, and on the way out of a panic otherwise —
    /// so nothing else in this binary sees them.
    fn register_function_table() -> (RegisteredTables, Vec<HostLookup>) {
        // SAFETY: a fresh committed page; every write below is inside it.
        let page = unsafe {
            let page = win32::VirtualAlloc(
                std::ptr::null_mut(),
                0x1000,
                win32::MEM_COMMIT | win32::MEM_RESERVE,
                win32::PAGE_READWRITE,
            );
            assert!(!page.is_null(), "VirtualAlloc(0x1000) failed");
            let page = page as u64;
            // UNWIND_INFO: Version 1 in the low three bits, no flags, no
            // prologue, no codes, no frame register.
            std::ptr::write_bytes((page + UNWIND_INFO_OFFSET) as *mut u8, 0, 8);
            *((page + UNWIND_INFO_OFFSET) as *mut u8) = 1;
            page
        };
        let mut tables = RegisteredTables {
            page,
            registered: Vec::new(),
        };
        for (offset, entries) in [
            (TABLE_OFFSET, &TABLE_ENTRIES[..]),
            (SECOND_TABLE_OFFSET, &SECOND_TABLE_ENTRIES[..]),
        ] {
            // SAFETY: the array is written inside the page allocated above,
            // and the page outlives the registration.
            let ok = unsafe {
                let table = (page + offset) as *mut win32::RuntimeFunction;
                for (index, entry) in entries.iter().enumerate() {
                    table.add(index).write(*entry);
                }
                win32::RtlAddFunctionTable(table, entries.len() as u32, page)
            };
            assert_ne!(
                ok,
                0,
                "RtlAddFunctionTable refused the table at {:#x}",
                page + offset
            );
            tables.registered.push(offset);
        }

        let probes: [(&'static str, u64); PROBES - 1] = [
            ("inside entry 0 of the first table", page + 0x104),
            ("last byte of entry 1 of the first table", page + 0x27f),
            ("inside entry 0 of the second table", page + 0x2c4),
            ("last byte of entry 1 of the second table", page + 0x33f),
            (
                "first byte past entry 0 of the first table (its end)",
                page + 0x180,
            ),
            (
                "the first table's MaximumAddress itself, between the two ranges",
                page + 0x280,
            ),
            ("in the second table's gap", page + 0x300),
            ("below both ranges", page + 0x50),
            ("above both ranges", page + 0x380),
        ];
        let mut lookups: Vec<HostLookup> = probes
            .iter()
            .map(|&(what, control_pc)| host_lookup(what, control_pc))
            .collect();
        // The premise: the host's answers for the four entry probes are
        // pointers into the array this test registered for that entry, with
        // *this* page as the base. If they are not, the tables were not
        // registered the way the test believes, and nothing below compares
        // what it claims to.
        for (lookup, expected) in lookups.iter().zip([
            page + TABLE_OFFSET,
            page + TABLE_OFFSET + 12,
            page + SECOND_TABLE_OFFSET,
            page + SECOND_TABLE_OFFSET + 12,
        ]) {
            assert_eq!(
                lookup.entry, expected,
                "the host's RtlLookupFunctionEntry({:#x}) ({}) returned {:#x}, not the entry this test registered at {expected:#x}",
                lookup.control_pc, lookup.what, lookup.entry
            );
            assert_eq!(
                lookup.image_base, page,
                "the host wrote {:#x} to *ImageBase for {} rather than the registered base {page:#x}",
                lookup.image_base, lookup.what
            );
        }
        // A stack address: in no module and in no table, on both sides.
        let local = 0u64;
        lookups.push(host_lookup(
            "a stack address",
            std::ptr::addr_of!(local) as u64,
        ));
        assert_eq!(lookups.len(), PROBES);
        eprintln!(
            "minidump streams oracle (host RtlLookupFunctionEntry, page {page:#x}): {}",
            lookups
                .iter()
                .map(|h| format!(
                    "{} -> {}{}",
                    h.what,
                    if h.entry == 0 {
                        "NULL".to_string()
                    } else {
                        format!("{:#x} (page+{:#x})", h.entry, h.entry - page)
                    },
                    if h.image_base == IMAGE_BASE_SENTINEL {
                        ", *ImageBase untouched"
                    } else {
                        ", *ImageBase written"
                    }
                ))
                .collect::<Vec<_>>()
                .join("; ")
        );
        (tables, lookups)
    }

    /// `RtlLookupFunctionEntry(control_pc, &slot, NULL)` on the host, with the
    /// slot holding the sentinel on entry.
    fn host_lookup(what: &'static str, control_pc: u64) -> HostLookup {
        let mut image_base = IMAGE_BASE_SENTINEL;
        // SAFETY: the function only searches for the address; the out-pointer
        // is a live local; a null history table is the documented "none".
        let entry = unsafe {
            win32::RtlLookupFunctionEntry(control_pc, &mut image_base, std::ptr::null_mut())
        };
        HostLookup {
            what,
            control_pc,
            entry: entry as u64,
            image_base,
        }
    }

    /// `NtQueryInformationThread(GetCurrentThread(), ThreadQuerySetWin32StartAddress)`:
    /// what `MiniDumpWithThreadInfo` records as `StartAddress`.
    fn win32_start_address_of_this_thread() -> u64 {
        let query = optional_export("ntdll.dll", c"NtQueryInformationThread");
        assert!(
            !query.is_null(),
            "this host's ntdll does not export NtQueryInformationThread"
        );
        // SAFETY: the export has the documented signature; the out buffer is
        // a live 8-byte local and its size is passed.
        unsafe {
            let query: win32::NtQueryInformationThreadFn = std::mem::transmute(query);
            let mut start = 0u64;
            let mut returned = 0u32;
            let status = query(
                win32::GetCurrentThread(),
                win32::THREAD_QUERY_SET_WIN32_START_ADDRESS,
                (&mut start as *mut u64).cast(),
                8,
                &mut returned,
            );
            assert_eq!(
                status, 0,
                "NtQueryInformationThread(ThreadQuerySetWin32StartAddress) failed: {status:#x}"
            );
            start
        }
    }

    /// Every host counter the dump's streams are compared with, read in one
    /// go so a "before" and an "after" are each one moment.
    fn host_reads() -> HostReads {
        let mut times = [win32::FileTime::default(); 4];
        let mut process_times = [win32::FileTime::default(); 4];
        let mut memory_status = win32::MemoryStatusEx {
            length: std::mem::size_of::<win32::MemoryStatusEx>() as u32,
            ..Default::default()
        };
        let mut process_memory = win32::ProcessMemoryCountersEx {
            cb: std::mem::size_of::<win32::ProcessMemoryCountersEx>() as u32,
            ..Default::default()
        };
        // SAFETY: pseudo-handles and live out-parameters of the sizes the
        // structs declare.
        unsafe {
            let [creation, exit, kernel, user] = &mut times;
            assert_ne!(
                win32::GetThreadTimes(win32::GetCurrentThread(), creation, exit, kernel, user),
                0,
                "GetThreadTimes failed"
            );
            let [creation, exit, kernel, user] = &mut process_times;
            assert_ne!(
                win32::GetProcessTimes(win32::GetCurrentProcess(), creation, exit, kernel, user),
                0,
                "GetProcessTimes failed"
            );
            assert_ne!(
                win32::GlobalMemoryStatusEx(&mut memory_status),
                0,
                "GlobalMemoryStatusEx failed"
            );
            assert_ne!(
                win32::K32GetProcessMemoryInfo(
                    win32::GetCurrentProcess(),
                    &mut process_memory,
                    process_memory.cb,
                ),
                0,
                "K32GetProcessMemoryInfo failed"
            );
        }
        HostReads {
            thread_times: times.map(win32::FileTime::as_u64),
            process_times: process_times.map(win32::FileTime::as_u64),
            memory_status,
            process_memory,
        }
    }

    /// The comment texts the dump carries — Cyrillic in the wide one, so a
    /// reader that narrowed it would be caught.
    const COMMENT_A: &str = "rdex oracle: the ANSI comment stream";
    const COMMENT_W: &str =
        "rdex oracle: \u{448}\u{438}\u{440}\u{43e}\u{43a}\u{438}\u{439} comment";
    /// `CommentStreamA` and `CommentStreamW`, as `MINIDUMP_STREAM_TYPE`s.
    const COMMENT_STREAM_A: u32 = 10;
    const COMMENT_STREAM_W: u32 = 11;

    /// The two comment streams as user-stream buffers, NUL-terminated as a
    /// crash reporter writes them.
    fn comment_streams() -> Vec<(u32, Vec<u8>)> {
        let mut ansi = COMMENT_A.as_bytes().to_vec();
        ansi.push(0);
        let wide: Vec<u8> = COMMENT_W
            .encode_utf16()
            .chain(std::iter::once(0))
            .flat_map(u16::to_le_bytes)
            .collect();
        vec![(COMMENT_STREAM_A, ansi), (COMMENT_STREAM_W, wide)]
    }

    /// `FILETIME` (100 ns since 1601) to seconds since 1970, truncated —
    /// the `time_t` `MINIDUMP_MISC_INFO::ProcessCreateTime` holds.
    fn filetime_to_unix_seconds(filetime: u64) -> u64 {
        const EPOCH_DIFFERENCE_SECONDS: u64 = 11_644_473_600;
        filetime / 10_000_000 - EPOCH_DIFFERENCE_SECONDS
    }

    /// Stream 15 against the process: its id exactly, its creation time to
    /// the second, and the user and kernel times — whole seconds — between
    /// what `GetProcessTimes` said before and after the dump (wave 6 task 8,
    /// VectRE item 23). And which revision and flags this host's writer
    /// uses, measured rather than assumed.
    #[test]
    fn the_misc_info_is_this_process_by_its_id_and_its_times() {
        let fixture = fixture();
        let info = fixture
            .loader()
            .misc_info()
            .expect("every dump dbghelp writes carries MiscInfoStream");
        // SAFETY: a host call with no arguments.
        let pid = unsafe { win32::GetCurrentProcessId() };
        assert_eq!(info.process_id, Some(pid));
        assert_eq!(
            info.create_time,
            Some(filetime_to_unix_seconds(fixture.before.process_times[0]) as u32),
            "ProcessCreateTime is the process's creation time in whole seconds since 1970"
        );
        for (name, value, index) in [("user", info.user_time, 3), ("kernel", info.kernel_time, 2)] {
            let value = u64::from(value.unwrap_or_else(|| panic!("{name} time present")));
            let low = fixture.before.process_times[index] / 10_000_000;
            let high = fixture.after.process_times[index].div_ceil(10_000_000);
            assert!(
                low <= value && value <= high,
                "Process{name}Time {value}s is not between the host's {low}s and {high}s"
            );
        }
        assert!(
            info.size_of_info >= 232,
            "a modern writer writes MINIDUMP_MISC_INFO_3 or later; this one wrote {} bytes",
            info.size_of_info
        );
        assert_eq!(
            info.protected_process,
            Some(false),
            "a test process is not protected"
        );
        assert!(
            info.processor_max_mhz.is_some_and(|mhz| mhz > 0),
            "{info:?}"
        );
    }

    /// One comment stream with its error rendered: absent, text, or why not.
    type Comment = Option<Result<String, String>>;

    /// `comments()` with its errors rendered, so the two shapes compare.
    fn comments_of(loader: &MinidumpLoader<'_>) -> (Comment, Comment) {
        let (a, w) = loader.comments();
        let render = |side: Option<anyhow::Result<String>>| {
            side.map(|result| result.map_err(|error| error.to_string()))
        };
        (render(a), render(w))
    }

    /// Streams 10 and 11 as the host's `dbghelp` wrote them: the test hands
    /// `MiniDumpWriteDump` the two comments as user streams, the writer
    /// puts them in the file, and the loader reads the file — to the NUL.
    /// Absent is `None`; present and not text is a named `Err`, never the
    /// `None` of absence (review M8): an ANSI comment in CP1251, which is
    /// not UTF-8, written through the same writer.
    #[test]
    fn the_comment_streams_the_writer_was_handed_read_back_as_written() {
        let fixture = fixture();
        assert_eq!(
            comments_of(&fixture.loader()),
            (
                Some(Ok(COMMENT_A.to_string())),
                Some(Ok(COMMENT_W.to_string()))
            )
        );
        let normal = MinidumpLoader::load(&fixture.normal_dump).expect("loads");
        assert_eq!(comments_of(&normal), (None, None), "absent is None");

        let cp1251 = fixture.dump.with_file_name("cp1251-comment.dmp");
        write_dump_with_user_streams(
            &cp1251,
            MINIDUMP_NORMAL,
            Vec::new(),
            &[(
                COMMENT_STREAM_A,
                vec![0xcf, 0xf0, 0xe8, 0xe2, 0xe5, 0xf2, 0],
            )],
        );
        let loader = MinidumpLoader::load(&cp1251).expect("loads");
        let (ansi, wide) = comments_of(&loader);
        assert_eq!(wide, None);
        let error = ansi
            .expect("the ANSI stream is present")
            .expect_err("CP1251 bytes are not UTF-8");
        assert!(error.contains("not UTF-8"), "{error}");
    }

    static FIXTURE: OnceLock<Fixture> = OnceLock::new();

    fn fixture() -> &'static Fixture {
        FIXTURE.get_or_init(Fixture::build)
    }

    // =======================================================================
    // ThreadNamesStream (24)
    // =======================================================================

    /// The thread that named itself and then wrote the dump is named in the
    /// dump, by its own id, with the string the OS kept.
    #[test]
    fn the_thread_this_test_named_is_named_in_the_dump_with_the_description_the_host_kept() {
        let fixture = fixture();
        let Some(expected) = fixture.thread_description.as_deref() else {
            return; // the skip was printed, or the strict panic raised, in `name_this_thread`
        };
        assert_eq!(
            expected, THREAD_DESCRIPTION,
            "the host kept a different description than was set; the comparison below is against what it kept, but a rewrite is worth knowing about"
        );
        let loader = fixture.loader();
        let names = loader.thread_names();
        let found: Vec<&str> = names
            .iter()
            .filter(|(tid, _)| *tid == fixture.thread_id)
            .map(|(_, name)| name.as_str())
            .collect();
        assert_eq!(
            found,
            vec![expected],
            "thread_names() must name thread {:#x} exactly once as {expected:?}; the dump's whole thread-name list is {names:?}",
            fixture.thread_id
        );
        // Every named thread is a thread the dump lists: the names stream is
        // written from the same enumeration as the thread list, and a name
        // for a thread that is not in the dump would be a name for nothing.
        // Vacuous today — `thread_names` walks `thread_ids` and looks each
        // up, so it cannot report an id the list lacks; kept for the
        // implementation that iterates the stream itself, where it is not.
        let ids = loader.thread_ids();
        for (tid, name) in &names {
            assert!(
                ids.contains(tid),
                "thread_names() reports {tid:#x} as {name:?} but the dump's thread list {ids:x?} has no such thread"
            );
        }
    }

    // =======================================================================
    // UnloadedModuleListStream (14)
    // =======================================================================

    /// The image this test loaded and freed is in the dump's unloaded-module
    /// list at the base `LoadLibraryW` returned and the `SizeOfImage` the
    /// file declares — and is *not* in the loaded-module list, which is what
    /// distinguishes reading stream 14 from reading stream 4.
    #[test]
    fn the_dll_this_test_loaded_and_freed_is_in_the_unloaded_list_at_its_base_and_size() {
        let fixture = fixture();
        let loader = fixture.loader();

        let loaded = loader.list_modules();
        let still_loaded: Vec<&(String, u64, u64)> = loaded
            .iter()
            .filter(|(name, _, _)| name.to_ascii_lowercase().ends_with(UNLOADED_DLL))
            .collect();
        assert!(
            still_loaded.is_empty(),
            "the host said {UNLOADED_DLL} was unloaded before the dump, but the dump's loaded-module list carries it: {still_loaded:x?}"
        );

        let unloaded = loader.unloaded_modules();
        let matches: Vec<&(String, u64, u64)> = unloaded
            .iter()
            .filter(|(name, _, _)| name.to_ascii_lowercase().ends_with(UNLOADED_DLL))
            .collect();
        assert!(
            !matches.is_empty(),
            "the dump's unloaded-module list does not name {UNLOADED_DLL}, which this test loaded at {:#x} and freed before writing it; the list is {unloaded:x?}",
            fixture.unloaded_base
        );
        let at_base: Vec<&(String, u64, u64)> = matches
            .iter()
            .copied()
            .filter(|(_, base, _)| *base == fixture.unloaded_base)
            .collect();
        assert_eq!(
            at_base.len(),
            1,
            "{UNLOADED_DLL} must appear in the unloaded list exactly once at the base LoadLibraryW returned, {:#x}; the entries that name it are {matches:x?}",
            fixture.unloaded_base
        );
        let (_, _, size) = at_base[0];
        assert_eq!(
            *size, fixture.unloaded_size,
            "the unloaded entry for {UNLOADED_DLL} carries size {size:#x} but the file's optional header declares SizeOfImage {:#x}",
            fixture.unloaded_size
        );

        // An unloaded module is not a module: the address resolves to nothing,
        // which is the answer that stays unchanged until something needs the
        // other one.
        assert_eq!(
            loader.find_module_for_address(fixture.unloaded_base),
            None,
            "find_module_for_address must not resolve an address inside an unloaded image"
        );
    }

    /// The other direction: an image the process still holds is not reported
    /// as unloaded. `kernel32.dll` cannot be unloaded from a live process.
    #[test]
    fn a_module_the_process_still_holds_is_not_in_the_unloaded_list() {
        let loader = fixture().loader();
        let unloaded = loader.unloaded_modules();
        let wrongly_unloaded: Vec<_> = unloaded
            .iter()
            .filter(|(name, _, _)| name.to_ascii_lowercase().ends_with("kernel32.dll"))
            .collect();
        assert!(
            wrongly_unloaded.is_empty(),
            "kernel32.dll is loaded for the life of the process and the dump's unloaded list must not carry it: {wrongly_unloaded:x?}"
        );
        assert!(
            loader
                .list_modules()
                .iter()
                .any(|(name, _, _)| name.to_ascii_lowercase().ends_with("kernel32.dll")),
            "the loaded-module list must carry kernel32.dll"
        );
    }

    // =======================================================================
    // FunctionTableStream (13)
    // =======================================================================

    /// The two tables this test registered are in the dump, each at the
    /// page it was registered over, with the range `RtlAddFunctionTable`
    /// computed from its entries, its array's own address, and its entries
    /// as written — the second **after** the first, which is the order the
    /// host walks them and the order the shim keeps. Every other table the
    /// process had passes the invariant the shim relies on — its entries lie
    /// inside its range.
    #[test]
    fn the_function_tables_this_test_registered_are_in_the_dump_with_their_ranges_and_entries() {
        let fixture = fixture();
        let loader = fixture.loader();
        let tables = loader.dynamic_function_tables();
        let page = fixture.table_page;
        let ours: Vec<usize> = (0..tables.len())
            .filter(|&index| tables[index].base_address == page)
            .collect();
        assert_eq!(
            ours.len(),
            2,
            "dynamic_function_tables() must list the two tables registered over {page:#x}; the {} tables it lists have bases {:x?}",
            tables.len(),
            tables.iter().map(|t| t.base_address).collect::<Vec<_>>()
        );
        let as_pe = |entries: &[win32::RuntimeFunction]| -> Vec<PeRuntimeFunction> {
            entries
                .iter()
                .map(|entry| PeRuntimeFunction {
                    begin: entry.begin,
                    end: entry.end,
                    unwind_info: entry.unwind_info,
                })
                .collect()
        };
        for (which, index, offset, entries, range) in [
            (
                "first",
                ours[0],
                TABLE_OFFSET,
                &TABLE_ENTRIES[..],
                (0x100, 0x280),
            ),
            (
                "second",
                ours[1],
                SECOND_TABLE_OFFSET,
                &SECOND_TABLE_ENTRIES[..],
                (0x2c0, 0x340),
            ),
        ] {
            let table = &tables[index];
            assert_eq!(
                table.function_table,
                page + offset,
                "the {which} table's FunctionTable pointer must be the array this test handed RtlAddFunctionTable; the dump lists the two tables at {page:#x} in the order {:x?}",
                ours.iter()
                    .map(|&i| tables[i].function_table)
                    .collect::<Vec<_>>()
            );
            assert_eq!(
                table.entries,
                as_pe(entries),
                "the entries of the {which} table are not the ones this test wrote"
            );
            // Measured: `RtlAddFunctionTable` records the range as base plus
            // the first entry's begin to base plus the last entry's end. The
            // host's own answers say the same thing from the other side —
            // "below both ranges" and "above both ranges" are NULL there.
            assert_eq!(
                (table.min_address, table.max_address),
                (page + range.0, page + range.1),
                "the {which} table's range is not the one RtlAddFunctionTable computes from the entries"
            );
        }
        let mut entries_checked = 0usize;
        for table in &tables {
            for entry in &table.entries {
                let begin = table.base_address + u64::from(entry.begin);
                let end = table.base_address + u64::from(entry.end);
                assert!(
                    table.min_address <= begin && end <= table.max_address && begin < end,
                    "the table at {:#x} spans {:#x}..{:#x} but holds an entry {begin:#x}..{end:#x} outside it",
                    table.base_address,
                    table.min_address,
                    table.max_address
                );
                entries_checked += 1;
            }
        }
        eprintln!(
            "minidump streams oracle (function tables): {} tables with {entries_checked} entries; ours at {page:#x} are listed at indices {ours:?}, the first spanning {:#x}..{:#x} with its array at {:#x}",
            tables.len(),
            tables[ours[0]].min_address,
            tables[ours[0]].max_address,
            tables[ours[0]].function_table
        );
    }

    /// The `ProcessTrait` impl on `&MinidumpLoader` forwards
    /// `dynamic_function_tables` rather than leaving it to the trait's
    /// "none" default: asked through that impl, the borrowed loader answers
    /// the owner's tables. (`FunctionExecutor::new(loader)` coerces to the
    /// owner's impl, so nothing else exercises the forwarding one.)
    #[test]
    fn the_borrowed_loader_forwards_the_dynamic_function_tables() {
        use rdex::ProcessTrait;
        let fixture = fixture();
        let loader = fixture.loader();
        let owned = ProcessTrait::dynamic_function_tables(&loader);
        let borrowed =
            <&MinidumpLoader<'static> as ProcessTrait>::dynamic_function_tables(&&loader);
        assert!(
            owned
                .iter()
                .any(|table| table.base_address == fixture.table_page),
            "the owner's impl must answer the registered tables"
        );
        assert_eq!(
            borrowed, owned,
            "the &MinidumpLoader impl must forward dynamic_function_tables, not answer the trait default"
        );
    }

    /// Where the forwarding thunk and the `*ImageBase` slot are mapped in the
    /// guest: two pages the dump did not capture and no module owns, found
    /// by asking the loader rather than assumed.
    fn free_pages(loader: &MinidumpLoader<'static>) -> (u64, u64) {
        let captured = loader.captured_ranges();
        let modules = loader.list_modules();
        let free = |address: u64| {
            !captured
                .iter()
                .any(|&(start, end)| address < end && address + 0x1000 > start)
                && !modules
                    .iter()
                    .any(|(_, base, size)| address < base + size && address + 0x1000 > *base)
        };
        let mut candidates = (0..64u64)
            .map(|index| 0x2_0000_0000 + index * 0x10_0000)
            .filter(|&address| free(address));
        let code = candidates.next().expect("a free page for the thunk");
        let slot = candidates.next().expect("a free page for the slot");
        (code, slot)
    }

    /// The shim, run out of the dump through its trampoline — the way
    /// `unwind_host_oracle.rs` runs it — answers every probe with the host's
    /// pointer and the host's `*ImageBase`: the entry inside the registered
    /// array for an address inside an entry of either table (with
    /// `*ImageBase` written), and `NULL` with the slot untouched for the
    /// gaps, between, outside the ranges and for a stack address. The
    /// comparison is numeric, since the dump is of this process.
    #[test]
    fn the_shim_answers_a_control_pc_in_the_registered_table_as_the_host_did() {
        let fixture = fixture();
        // The executor borrows the process for its lifetime; one leaked
        // loader per test binary.
        let loader: &'static MinidumpLoader<'static> = Box::leak(Box::new(fixture.loader()));
        let (code, slot) = free_pages(loader);
        let mut executor = FunctionExecutor::new(loader)
            .unwrap_or_else(|error| panic!("FunctionExecutor::new over the dump: {error:#}"));
        executor
            .install_windows_environment()
            .unwrap_or_else(|error| panic!("install_windows_environment: {error:#}"));
        let target = executor
            .windows_environment()
            .expect("installed")
            .trampoline("RtlLookupFunctionEntry")
            .expect("RtlLookupFunctionEntry is registered by default");
        let memory = &mut executor.vm_context.engine.memory;
        memory.map(code, 0x1000, Permission::ALL).unwrap();
        memory
            .map(slot, 0x1000, Permission::READ | Permission::WRITE)
            .unwrap();
        let thunk = {
            let mut assembler = CodeAssembler::new(64).unwrap();
            assembler.sub(rsp, 0x28).unwrap();
            assembler.mov(rax, target).unwrap();
            assembler.call(rax).unwrap();
            assembler.add(rsp, 0x28).unwrap();
            assembler.ret().unwrap();
            assembler.assemble(code).unwrap()
        };
        memory.write(code, &thunk).unwrap();

        let mut compared = 0usize;
        for host in &fixture.host_lookups {
            executor
                .vm_context
                .engine
                .memory
                .write_u64(slot, IMAGE_BASE_SENTINEL)
                .unwrap();
            executor
                .execute_function(
                    code,
                    vec![
                        ArgumentType::Integer(host.control_pc),
                        ArgumentType::Pointer(slot),
                        ArgumentType::Pointer(0),
                    ],
                )
                .unwrap_or_else(|error| {
                    panic!(
                        "the RtlLookupFunctionEntry shim failed for {:#x} ({}): {error}",
                        host.control_pc, host.what
                    )
                });
            let returned = executor.get_return_value();
            let image_base = executor.vm_context.engine.memory.read_u64(slot).unwrap();
            assert_eq!(
                returned, host.entry,
                "{} ({:#x}): the host's RtlLookupFunctionEntry returned {:#x} and the shim, out of the dump, returned {returned:#x}",
                host.what, host.control_pc, host.entry
            );
            assert_eq!(
                image_base, host.image_base,
                "{} ({:#x}): after the call the host's *ImageBase held {:#x} and the shim's {image_base:#x} (the sentinel is {IMAGE_BASE_SENTINEL:#x})",
                host.what, host.control_pc, host.image_base
            );
            if returned != 0 {
                // The twelve bytes at the returned address are the entry —
                // readable out of the dump because the page was offered to
                // the writer.
                let mut bytes = [0u8; 12];
                executor
                    .vm_context
                    .engine
                    .memory
                    .read(returned, &mut bytes)
                    .unwrap_or_else(|error| {
                        panic!(
                            "the entry at {returned:#x} is not readable out of the dump: {error}"
                        )
                    });
                let field = |at: usize| {
                    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
                };
                let rva = u32::try_from(host.control_pc - fixture.table_page).unwrap();
                assert!(
                    field(0) <= rva && rva < field(4),
                    "{}: the entry at {returned:#x} is {:#x}..{:#x} and does not contain RVA {rva:#x}",
                    host.what,
                    field(0),
                    field(4)
                );
            }
            compared += 1;
        }
        assert_eq!(
            compared, PROBES,
            "nine probes on the tables and one stack address"
        );
        eprintln!(
            "minidump streams oracle (shim over the dump): {compared} RtlLookupFunctionEntry probes agreed with the host: {}",
            fixture
                .host_lookups
                .iter()
                .map(|h| format!(
                    "{} -> {}{}",
                    h.what,
                    if h.entry == 0 {
                        "NULL".to_string()
                    } else {
                        format!("{:#x}", h.entry)
                    },
                    if h.image_base == IMAGE_BASE_SENTINEL {
                        ", *ImageBase untouched"
                    } else {
                        ", *ImageBase written"
                    }
                ))
                .collect::<Vec<_>>()
                .join("; ")
        );
    }

    // =======================================================================
    // ThreadInfoListStream (17)
    // =======================================================================

    /// This thread's `MINIDUMP_THREAD_INFO` is what the host says about it:
    /// the Win32 start address, the creation time exactly, no exit, kernel
    /// and user times between the reads before and after the dump, the
    /// process's affinity, and the writer's own flag for the writing thread.
    #[test]
    fn this_threads_info_in_the_dump_is_what_the_host_reports() {
        let fixture = fixture();
        let loader = fixture.loader();
        let infos = loader.thread_info();
        let ids = loader.thread_ids();
        assert_eq!(
            infos.len(),
            ids.len(),
            "MiniDumpWithThreadInfo writes one MINIDUMP_THREAD_INFO per thread in the thread list"
        );
        for (info, id) in infos.iter().zip(&ids) {
            assert_eq!(
                info.thread_id, *id,
                "thread_info() is in the thread list's order"
            );
        }
        let ours: Vec<_> = infos
            .iter()
            .filter(|info| info.thread_id == fixture.thread_id)
            .collect();
        assert_eq!(
            ours.len(),
            1,
            "thread {:#x} must have exactly one MINIDUMP_THREAD_INFO; the dump's are {infos:#x?}",
            fixture.thread_id
        );
        let ours = ours[0];
        assert_eq!(
            ours.start_address, fixture.thread_start_address,
            "the dump's StartAddress for thread {:#x} is {:#x}; NtQueryInformationThread(ThreadQuerySetWin32StartAddress) says {:#x}",
            fixture.thread_id, ours.start_address, fixture.thread_start_address
        );
        let [created, exited, kernel_before, user_before] = fixture.before.thread_times;
        let [_, _, kernel_after, user_after] = fixture.after.thread_times;
        assert_eq!(
            ours.create_time, created,
            "the dump's CreateTime is {} and GetThreadTimes' creation time is {created}",
            ours.create_time
        );
        assert_eq!(exited, 0, "this thread has not exited");
        assert_eq!(ours.exit_time, 0, "the dump says this live thread exited");
        assert!(
            (kernel_before..=kernel_after).contains(&ours.kernel_time),
            "the dump's KernelTime {} is not between the host's reads {kernel_before} and {kernel_after}",
            ours.kernel_time
        );
        assert!(
            (user_before..=user_after).contains(&ours.user_time),
            "the dump's UserTime {} is not between the host's reads {user_before} and {user_after}",
            ours.user_time
        );
        assert_eq!(
            ours.affinity, fixture.process_affinity,
            "the dump's Affinity for this thread is {:#x}; GetProcessAffinityMask says {:#x} and nothing narrowed this thread's",
            ours.affinity, fixture.process_affinity
        );
        // The writer is a helper process (wave 6 task G1), so the thread
        // that called MiniDumpWriteDump is in the helper, not in this dump.
        // Until G1 this thread was the writer and the flag was on it.
        assert_eq!(
            ours.dump_flags & THREAD_INFO_WRITING_THREAD,
            0,
            "this thread only asked a helper process for the dump, yet its DumpFlags {:#x} carry MINIDUMP_THREAD_INFO_WRITING_THREAD",
            ours.dump_flags
        );
        let writers: Vec<_> = infos
            .iter()
            .filter(|info| info.dump_flags & THREAD_INFO_WRITING_THREAD != 0)
            .map(|info| info.thread_id)
            .collect();
        assert!(
            writers.is_empty(),
            "a dump written from another process has no writing thread in it, but threads {writers:#x?} carry MINIDUMP_THREAD_INFO_WRITING_THREAD"
        );
        eprintln!(
            "minidump streams oracle (thread info): {} threads; this one starts at {:#x}, created {}, kernel {}..{}..{}, user {}..{}..{}, affinity {:#x}, flags {:#x}",
            infos.len(),
            ours.start_address,
            ours.create_time,
            kernel_before,
            ours.kernel_time,
            kernel_after,
            user_before,
            ours.user_time,
            user_after,
            ours.affinity,
            ours.dump_flags
        );
    }

    /// `MINIDUMP_THREAD_INFO_WRITING_THREAD` is decoded from real host data:
    /// in the dump helper's dump of itself, the thread the helper reported as
    /// the one that called `MiniDumpWriteDump` — by its own
    /// `GetCurrentThreadId` — carries the flag, and no other thread does
    /// (G1 fix round 1, #2: the self-dumps above are written from another
    /// process, so their writer is not in them and "no thread carries it"
    /// alone would pass a loader that decoded no flag at all).
    #[test]
    fn the_writing_thread_carries_its_flag_in_a_dump_its_writer_is_in() {
        let fixture = fixture();
        let loader = MinidumpLoader::load(&fixture.helper_dump)
            .expect("the dump helper's dump of itself loads");
        let infos = loader.thread_info();
        assert!(
            !infos.is_empty(),
            "the helper's dump was written with MiniDumpWithThreadInfo but carries no thread info"
        );
        let writer = infos
            .iter()
            .find(|info| info.thread_id == fixture.helper_writer)
            .unwrap_or_else(|| {
                panic!(
                    "the helper's writing thread {:#x} is not in its own dump's thread info: {infos:#x?}",
                    fixture.helper_writer
                )
            });
        assert_ne!(
            writer.dump_flags & THREAD_INFO_WRITING_THREAD,
            0,
            "thread {:#x} called MiniDumpWriteDump and its DumpFlags {:#x} lack MINIDUMP_THREAD_INFO_WRITING_THREAD",
            fixture.helper_writer,
            writer.dump_flags
        );
        let writers: Vec<_> = infos
            .iter()
            .filter(|info| info.dump_flags & THREAD_INFO_WRITING_THREAD != 0)
            .map(|info| info.thread_id)
            .collect();
        assert_eq!(
            writers,
            vec![fixture.helper_writer],
            "exactly one thread wrote the dump"
        );
        eprintln!(
            "minidump streams oracle (writing thread): {} threads in the helper's dump of itself; the writer {:#x} carries flags {:#x}",
            infos.len(),
            fixture.helper_writer,
            writer.dump_flags
        );
    }

    /// Which flag brings which stream, measured: `MiniDumpNormal` alone
    /// carries 13, 21 and 22 and not 17.
    #[test]
    fn a_normal_dump_carries_the_three_unconditional_streams_and_no_thread_info() {
        let fixture = fixture();
        let normal = MinidumpLoader::load(&fixture.normal_dump).expect("the normal dump loads");
        assert!(
            normal.thread_info().is_empty(),
            "a MiniDumpNormal dump carries no ThreadInfoListStream; MiniDumpWithThreadInfo is what brings it"
        );
        assert!(
            !normal.dynamic_function_tables().is_empty(),
            "FunctionTableStream is written without any flag"
        );
        assert!(
            normal.system_memory_info().is_some(),
            "SystemMemoryInfoStream is written without any flag"
        );
        assert!(
            normal.process_vm_counters().is_some(),
            "ProcessVmCountersStream is written without any flag"
        );
        assert!(
            !fixture.loader().thread_info().is_empty(),
            "the dump written with MiniDumpWithThreadInfo carries the stream"
        );
    }

    // =======================================================================
    // SystemMemoryInfoStream (21)
    // =======================================================================

    /// The basic block is `GetSystemInfo` and `GlobalMemoryStatusEx`, field
    /// for field; the commit limit is bracketed because the pagefile can
    /// grow between the reads.
    #[test]
    fn the_system_memory_info_is_what_the_host_reports() {
        let fixture = fixture();
        let info = fixture
            .loader()
            .system_memory_info()
            .expect("the dump carries SystemMemoryInfoStream");
        let host = &fixture.system_info;
        let basic = &info.basic;
        assert_eq!(basic.page_size, host.page_size, "PageSize");
        assert_eq!(
            basic.allocation_granularity, host.allocation_granularity,
            "AllocationGranularity"
        );
        assert_eq!(
            basic.minimum_user_mode_address, host.minimum_application_address,
            "MinimumUserModeAddress"
        );
        assert_eq!(
            basic.maximum_user_mode_address, host.maximum_application_address,
            "MaximumUserModeAddress"
        );
        assert_eq!(
            basic.active_processors_affinity_mask, host.active_processor_mask,
            "ActiveProcessorsAffinityMask"
        );
        assert_eq!(
            basic.number_of_processors, host.number_of_processors,
            "NumberOfProcessors"
        );
        let physical = u64::from(basic.number_of_physical_pages) * u64::from(basic.page_size);
        assert_eq!(
            physical, fixture.before.memory_status.total_phys,
            "NumberOfPhysicalPages × PageSize is {physical} and GlobalMemoryStatusEx's ullTotalPhys is {}",
            fixture.before.memory_status.total_phys
        );
        let perf = info
            .basic_perf
            .as_ref()
            .expect("the measured writer sets MINIDUMP_SYSMEMINFO1_BASICPERF");
        let commit_limit = perf.commit_limit * u64::from(basic.page_size);
        let (low, high) = (
            fixture
                .before
                .memory_status
                .total_page_file
                .min(fixture.after.memory_status.total_page_file),
            fixture
                .before
                .memory_status
                .total_page_file
                .max(fixture.after.memory_status.total_page_file),
        );
        assert!(
            (low..=high).contains(&commit_limit),
            "CommitLimit × PageSize is {commit_limit}; GlobalMemoryStatusEx's ullTotalPageFile was {low}..{high} around the dump"
        );
        assert!(
            perf.available_pages <= u64::from(basic.number_of_physical_pages),
            "more pages available than physical"
        );
        assert_eq!(
            u64::from(info.perf.commit_limit),
            perf.commit_limit,
            "the 32-bit CommitLimit in PerfInfo repeats the 64-bit one in BasicPerfInfo"
        );
        eprintln!(
            "minidump streams oracle (system memory info): revision {} flags {:#x}; page {} × {} pages = {physical} bytes physical, {} processors mask {:#x}, user mode {:#x}..{:#x}, commit limit {commit_limit} (host {low}..{high})",
            info.revision,
            info.flags,
            basic.page_size,
            basic.number_of_physical_pages,
            basic.number_of_processors,
            basic.active_processors_affinity_mask,
            basic.minimum_user_mode_address,
            basic.maximum_user_mode_address
        );
    }

    // =======================================================================
    // ProcessVmCountersStream (22)
    // =======================================================================

    /// The monotone counters sit between `GetProcessMemoryInfo`'s reads
    /// before and after the dump; the current values are held to their
    /// peaks.
    #[test]
    fn the_process_vm_counters_are_bracketed_by_the_hosts_reads() {
        let fixture = fixture();
        let counters = fixture
            .loader()
            .process_vm_counters()
            .expect("the dump carries ProcessVmCountersStream");
        let before = &fixture.before.process_memory;
        let after = &fixture.after.process_memory;
        let bracketed = |what: &str, value: u64, low: u64, high: u64| {
            assert!(
                low <= high,
                "{what}: the host's own reads went backwards, {low} then {high}"
            );
            assert!(
                (low..=high).contains(&value),
                "{what}: the dump says {value}, the host read {low} before the dump and {high} after"
            );
        };
        bracketed(
            "PageFaultCount",
            u64::from(counters.page_fault_count),
            u64::from(before.page_fault_count),
            u64::from(after.page_fault_count),
        );
        bracketed(
            "PeakWorkingSetSize",
            counters.peak_working_set_size,
            before.peak_working_set_size,
            after.peak_working_set_size,
        );
        bracketed(
            "PeakPagefileUsage",
            counters.peak_pagefile_usage,
            before.peak_pagefile_usage,
            after.peak_pagefile_usage,
        );
        bracketed(
            "QuotaPeakPagedPoolUsage",
            counters.quota_peak_paged_pool_usage,
            before.quota_peak_paged_pool_usage,
            after.quota_peak_paged_pool_usage,
        );
        bracketed(
            "QuotaPeakNonPagedPoolUsage",
            counters.quota_peak_non_paged_pool_usage,
            before.quota_peak_non_paged_pool_usage,
            after.quota_peak_non_paged_pool_usage,
        );
        assert!(
            counters.working_set_size > 0
                && counters.working_set_size <= counters.peak_working_set_size,
            "WorkingSetSize {} is not within (0, PeakWorkingSetSize {}]",
            counters.working_set_size,
            counters.peak_working_set_size
        );
        assert!(
            counters.pagefile_usage <= counters.peak_pagefile_usage,
            "PagefileUsage above its peak"
        );
        assert!(
            counters.quota_paged_pool_usage <= counters.quota_peak_paged_pool_usage
                && counters.quota_non_paged_pool_usage <= counters.quota_peak_non_paged_pool_usage,
            "a pool quota above its peak"
        );
        // Windows reports PrivateUsage as the commit charge, which is
        // PagefileUsage — on both sides.
        assert_eq!(
            before.private_usage, before.pagefile_usage,
            "the host's own PrivateUsage is its PagefileUsage"
        );
        assert_eq!(
            counters.private_usage,
            Some(counters.pagefile_usage),
            "the dump's PrivateUsage is its PagefileUsage, as the host's is"
        );
        let (peak_virtual, virtual_size) = counters
            .peak_and_current_virtual_size
            .expect("the measured writer sets MINIDUMP_PROCESS_VM_COUNTERS_VIRTUALSIZE");
        assert!(
            virtual_size <= peak_virtual && counters.working_set_size <= virtual_size,
            "VirtualSize {virtual_size} is not between the working set and PeakVirtualSize {peak_virtual}"
        );
        eprintln!(
            "minidump streams oracle (VM counters): revision {}; page faults {}..{}..{}, peak working set {}..{}..{}, working set {}, commit {} (peak {}), virtual {virtual_size} (peak {peak_virtual}), private working set {:?}, job {:?}",
            counters.revision,
            before.page_fault_count,
            counters.page_fault_count,
            after.page_fault_count,
            before.peak_working_set_size,
            counters.peak_working_set_size,
            after.peak_working_set_size,
            counters.working_set_size,
            counters.pagefile_usage,
            counters.peak_pagefile_usage,
            counters.private_working_set_and_shared_commit,
            counters.job
        );
    }

    // =======================================================================
    // The tolerance: an auxiliary stream that cannot be read is not a
    // reason to refuse the dump
    // =======================================================================

    /// `MinidumpLoader::load` refuses a dump whose *core* streams — thread
    /// list, module list, the memory lists — are present but unreadable,
    /// because every later query renders "corrupt" as "none" and an empty
    /// module list or memory list is the dangerous reading. Streams 24 and
    /// 14 are auxiliary: a trace that cannot name its threads, or an unload
    /// list that is missing, costs a label, not the dump. VectRE loads
    /// analysts' real dumps through `load`, and one odd record in either
    /// stream (the `minidump` crate refuses an unloaded-module entry whose
    /// `SizeOfImage` is zero, for instance) must not make the whole file
    /// unusable. The controller ruled it in hardening wave 3 task 5, and
    /// these two tests pin it in the direction nothing pinned before: the
    /// first draft refused, and both were red against it.
    ///
    /// The damage is made the way `minidump_host_oracle.rs` damages its
    /// module list: the stream's own leading count is overwritten with a
    /// value the stream is far too small to hold, so every byte is present
    /// and only the structure is wrong; the offset is found by walking the
    /// dump's own stream directory.
    mod damaged {
        use super::{MinidumpLoader, UNLOADED_DLL, fixture};
        use std::path::PathBuf;

        /// A copy of the fixture dump with the `u32` at `offset` bytes into
        /// stream `stream_type` overwritten — by an impossible count, or by
        /// a value the reader must refuse. Deleted on drop; the directory is
        /// this binary's own.
        struct Damaged {
            path: PathBuf,
        }

        impl Damaged {
            fn with_impossible_count(tag: &str, stream_type: u32, offset: usize) -> Self {
                Self::with_u32(tag, stream_type, offset, 0x00ff_ffff)
            }

            fn with_u32(tag: &str, stream_type: u32, offset: usize, value: u32) -> Self {
                let fixture = fixture();
                let mut bytes = std::fs::read(&fixture.dump).unwrap();
                let stream_count = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
                let directory_rva = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
                let mut patched = false;
                for index in 0..stream_count {
                    let entry = directory_rva + index * 12;
                    let ty = u32::from_le_bytes(bytes[entry..entry + 4].try_into().unwrap());
                    if ty != stream_type {
                        continue;
                    }
                    let rva = u32::from_le_bytes(bytes[entry + 8..entry + 12].try_into().unwrap())
                        as usize;
                    bytes[rva + offset..rva + offset + 4].copy_from_slice(&value.to_le_bytes());
                    patched = true;
                    break;
                }
                assert!(
                    patched,
                    "the fixture dump carries stream type {stream_type}"
                );
                let path = fixture
                    .dump
                    .parent()
                    .unwrap()
                    .join(format!("damaged-{tag}.dmp"));
                std::fs::write(&path, &bytes).unwrap();
                Damaged { path }
            }
        }

        impl Drop for Damaged {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.path);
            }
        }

        /// `ThreadNamesStream` (24): `MINIDUMP_THREAD_NAME_LIST` begins with
        /// `NumberOfThreadNames`.
        #[test]
        fn a_thread_names_stream_that_cannot_be_parsed_loads_and_reads_as_no_names() {
            let damaged = Damaged::with_impossible_count("thread-names", 24, 0);
            let loader = match MinidumpLoader::load(&damaged.path) {
                Ok(loader) => loader,
                Err(error) => panic!(
                    "a dump whose thread-names stream cannot be parsed was refused, which makes an analyst's dump unusable over a label: {error:#}"
                ),
            };
            assert_eq!(
                loader.thread_names(),
                Vec::<(u32, String)>::new(),
                "an unreadable thread-names stream must read as no names"
            );
            // Only that stream is affected: the thread list still lists this
            // binary's threads and the unload list still names the DLL.
            assert!(
                !loader.thread_ids().is_empty(),
                "the thread list is untouched and must still be read"
            );
            assert!(
                loader
                    .unloaded_modules()
                    .iter()
                    .any(|(name, _, _)| name.to_ascii_lowercase().ends_with(UNLOADED_DLL)),
                "the unloaded-module stream is untouched and must still name {UNLOADED_DLL}"
            );
        }

        /// `UnloadedModuleListStream` (14): `MINIDUMP_UNLOADED_MODULE_LIST` is
        /// `SizeOfHeader`, `SizeOfEntry`, then `NumberOfEntries` at 8.
        #[test]
        fn an_unloaded_module_list_that_cannot_be_parsed_loads_and_reads_as_no_unloads() {
            let damaged = Damaged::with_impossible_count("unloaded-modules", 14, 8);
            let loader = match MinidumpLoader::load(&damaged.path) {
                Ok(loader) => loader,
                Err(error) => panic!(
                    "a dump whose unloaded-module stream cannot be parsed was refused, which makes an analyst's dump unusable over an unload record: {error:#}"
                ),
            };
            assert_eq!(
                loader.unloaded_modules(),
                Vec::<(String, u64, u64)>::new(),
                "an unreadable unloaded-module stream must read as no unloads"
            );
            assert!(
                !loader.list_modules().is_empty(),
                "the module list is untouched and must still be read"
            );
            if let Some(expected) = fixture().thread_description.as_deref() {
                assert!(
                    loader
                        .thread_names()
                        .iter()
                        .any(|(tid, name)| *tid == fixture().thread_id && name == expected),
                    "the thread-names stream is untouched and must still name this test's thread"
                );
            }
        }

        /// What every damaged-stream case below checks besides its own
        /// stream: the dump loads, and the three other wave-4 streams and
        /// the core ones still read.
        fn loads_with_the_rest_intact(damaged: &Damaged, what: &str) -> MinidumpLoader<'static> {
            let loader = match MinidumpLoader::load(&damaged.path) {
                Ok(loader) => loader,
                Err(error) => panic!(
                    "a dump whose {what} cannot be parsed was refused, which makes an analyst's dump unusable over an auxiliary stream: {error:#}"
                ),
            };
            assert!(
                !loader.thread_ids().is_empty(),
                "the thread list is untouched and must still be read"
            );
            assert!(
                !loader.list_modules().is_empty(),
                "the module list is untouched and must still be read"
            );
            loader
        }

        /// `FunctionTableStream` (13): `SizeOfFunctionEntry` at 12 made
        /// impossible — the reader refuses a stride that is not twelve.
        #[test]
        fn a_function_table_stream_that_cannot_be_parsed_loads_and_reads_as_no_tables() {
            let damaged = Damaged::with_impossible_count("function-table", 13, 12);
            let loader = loads_with_the_rest_intact(&damaged, "function-table stream");
            assert_eq!(
                loader.dynamic_function_tables(),
                Vec::new(),
                "an unreadable function-table stream must read as no tables"
            );
            assert!(!loader.thread_info().is_empty());
            assert!(loader.system_memory_info().is_some());
            assert!(loader.process_vm_counters().is_some());
        }

        /// `ThreadInfoListStream` (17): `MINIDUMP_THREAD_INFO_LIST` is
        /// `SizeOfHeader`, `SizeOfEntry`, then `NumberOfEntries` at 8.
        #[test]
        fn a_thread_info_stream_that_cannot_be_parsed_loads_and_reads_as_no_info() {
            let damaged = Damaged::with_impossible_count("thread-info", 17, 8);
            let loader = loads_with_the_rest_intact(&damaged, "thread-info stream");
            assert_eq!(
                loader.thread_info(),
                Vec::new(),
                "an unreadable thread-info stream must read as no thread info"
            );
            assert!(!loader.dynamic_function_tables().is_empty());
            assert!(loader.system_memory_info().is_some());
            assert!(loader.process_vm_counters().is_some());
        }

        /// `SystemMemoryInfoStream` (21): `Revision` and `Flags` at 0 zeroed —
        /// revision 0 is a value no writer produced and the reader refuses it.
        #[test]
        fn a_system_memory_info_stream_that_cannot_be_parsed_loads_and_reads_as_none() {
            let damaged = Damaged::with_u32("system-memory-info", 21, 0, 0);
            let loader = loads_with_the_rest_intact(&damaged, "system-memory-info stream");
            assert_eq!(
                loader.system_memory_info(),
                None,
                "an unreadable system-memory-info stream must read as none"
            );
            assert!(!loader.dynamic_function_tables().is_empty());
            assert!(!loader.thread_info().is_empty());
            assert!(loader.process_vm_counters().is_some());
        }

        /// `ProcessVmCountersStream` (22): `Revision` at 0 made impossible
        /// (65535) — the reader knows revisions 1 and 2 and refuses by number.
        #[test]
        fn a_process_vm_counters_stream_that_cannot_be_parsed_loads_and_reads_as_none() {
            let damaged = Damaged::with_impossible_count("process-vm-counters", 22, 0);
            let loader = loads_with_the_rest_intact(&damaged, "process-VM-counters stream");
            assert_eq!(
                loader.process_vm_counters(),
                None,
                "an unreadable process-VM-counters stream must read as none"
            );
            assert!(!loader.dynamic_function_tables().is_empty());
            assert!(!loader.thread_info().is_empty());
            assert!(loader.system_memory_info().is_some());
        }
    }
}

// The comparisons this file's gate claims are running must actually be
// compiled. The condition below is the gate's own, so the two cannot drift.
#[cfg(all(windows, target_arch = "x86_64"))]
const _: &[()] = &[oracle::COMPILED];

// ===========================================================================
// HandleDataStream (12) and TokenStream (19) — hardening wave 4, task 8
// ===========================================================================
//
// The last two streams `rdex` ignored by name, compared with the process that
// wrote them the same way the two above are: the reference is what this test
// itself created and what the host's own query functions say about it.
//
// - **Handles.** This test creates a named event, a named mutex and a named
//   semaphore, and asks `NtQueryObject` for each handle's type name, object
//   name and granted access — the kernel's own answers, not the strings the
//   test passed in (the object name comes back as the NT path
//   `\Sessions\<n>\BaseNamedObjects\<name>`, and that is what the dump must
//   say). The dump, written with `MiniDumpWithHandleData`, must list each
//   handle exactly once with those values. A fourth, inheritable event pins a
//   measurement the object-table seed relies on: the descriptor's
//   `Attributes` word is zero even for a handle `GetHandleInformation` reports
//   as `HANDLE_FLAG_INHERIT`, so nothing seeds per-handle flags from it.
// - **The token.** `GetTokenInformation(TokenUser)` and `(TokenGroups)` on
//   this process's own token, the SIDs rendered by `ConvertSidToStringSidW`,
//   are what the dump written with `MiniDumpWithTokenInformation` must carry
//   — the user SID, its attributes, and every group in order with its
//   attributes — and the element header's `TokenId` must be this process's
//   id, which is the measurement the reader's doc records.
// - **Which flag brings which stream** is measured rather than assumed: three
//   dumps, one per flag and one `MiniDumpNormal`, and each stream is present
//   in exactly the dump whose flag names it.
// - **The seed.** An executor over the handle dump, with the Windows
//   environment installed, must hold the event at the dump's own handle value
//   as a live event under its Win32 name, the mutex and semaphore likewise,
//   and a `File` handle out of the same table as a foreign object that names
//   its type. Rule-3 probe: with the seed call removed from
//   `install_windows_environment`, the first assertion of that test is the
//   red one.
//
// Same host requirements and the same strict variable as the module above;
// the two fixtures are independent so that neither module's process state
// (a thread description, a freed DLL) is a precondition of the other's.

#[cfg(all(windows, target_arch = "x86_64"))]
mod handles_and_token {
    /// Ties this module's `#[cfg]` to the gate, as `oracle::COMPILED` does.
    pub(super) const COMPILED: () = ();

    use rdex::FunctionExecutor;
    use rdex::minidump_loader::MinidumpLoader;
    use rdex::process_trait::HandleEntry;
    use rdex::winapi::object::{HandleStatus, ObjectKind};
    use std::ffi::c_void;
    use std::path::PathBuf;
    use std::sync::OnceLock;

    use super::dump_fixture::{
        self, Handle, MINIDUMP_NORMAL, MINIDUMP_WITH_HANDLE_DATA,
        MINIDUMP_WITH_PROCESS_THREAD_DATA, MINIDUMP_WITH_TOKEN_INFORMATION, wide, write_dump,
    };

    /// What every one of this module's three dumps carries besides the one
    /// flag under test.
    ///
    /// `MiniDumpWithProcessThreadData` (0x100) adds the PEB and every
    /// thread's TEB to the memory list and **no stream** — pinned below by
    /// comparing each dump's directory with the plain one's. It is here for
    /// the fixture's own sanity floor: `write_dump` refuses a dump under
    /// 16 KiB as a short write, and a `MiniDumpNormal` (or token-only) dump
    /// of this test process is about 13.4 KiB when few test threads are
    /// alive at the moment the `OnceLock` builds the fixture and larger when
    /// more are, so without this the result depended on which test thread
    /// got there first (measured: 2 of 3 default runs red, `--test-threads=1`
    /// green). One TEB is several KiB, so the floor is cleared with one
    /// thread alive.
    const BASE: u32 = MINIDUMP_NORMAL | MINIDUMP_WITH_PROCESS_THREAD_DATA;

    /// The genuine Windows API this module's reference is built from.
    #[allow(non_snake_case)]
    mod win32 {
        use super::Handle;
        use std::ffi::c_void;

        unsafe extern "system" {
            pub fn GetCurrentProcess() -> Handle;
            pub fn GetCurrentProcessId() -> u32;
            pub fn GetLastError() -> u32;
            pub fn CreateEventW(
                attributes: *const SecurityAttributes,
                manual_reset: i32,
                initial_state: i32,
                name: *const u16,
            ) -> Handle;
            pub fn CreateMutexW(
                attributes: *const SecurityAttributes,
                initial_owner: i32,
                name: *const u16,
            ) -> Handle;
            pub fn CreateSemaphoreW(
                attributes: *const SecurityAttributes,
                initial: i32,
                maximum: i32,
                name: *const u16,
            ) -> Handle;
            pub fn GetHandleInformation(handle: Handle, flags: *mut u32) -> i32;
            pub fn LocalFree(memory: *mut c_void) -> *mut c_void;
        }

        #[link(name = "advapi32")]
        unsafe extern "system" {
            pub fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> i32;
            pub fn GetTokenInformation(
                token: Handle,
                class: u32,
                information: *mut c_void,
                length: u32,
                returned: *mut u32,
            ) -> i32;
            pub fn ConvertSidToStringSidW(sid: *const c_void, text: *mut *mut u16) -> i32;
        }

        #[link(name = "ntdll")]
        unsafe extern "system" {
            pub fn NtQueryObject(
                handle: Handle,
                class: u32,
                information: *mut c_void,
                length: u32,
                returned: *mut u32,
            ) -> i32;
        }

        /// `SECURITY_ATTRIBUTES`: `nLength`, `lpSecurityDescriptor`,
        /// `bInheritHandle`.
        #[repr(C)]
        pub struct SecurityAttributes {
            pub length: u32,
            pub security_descriptor: *mut c_void,
            pub inherit_handle: i32,
        }
    }

    /// `OBJECT_INFORMATION_CLASS`.
    const OBJECT_BASIC_INFORMATION: u32 = 0;
    const OBJECT_NAME_INFORMATION: u32 = 1;
    const OBJECT_TYPE_INFORMATION: u32 = 2;
    /// `sizeof(OBJECT_BASIC_INFORMATION)`, which the class insists on exactly.
    const OBJECT_BASIC_INFORMATION_SIZE: u32 = 56;
    /// `TOKEN_INFORMATION_CLASS`.
    const TOKEN_USER: u32 = 1;
    const TOKEN_GROUPS: u32 = 2;
    /// `TOKEN_QUERY`.
    const TOKEN_QUERY: u32 = 0x0008;
    /// `HANDLE_FLAG_INHERIT`.
    const HANDLE_FLAG_INHERIT: u32 = 0x1;

    const EVENT_NAME: &str = "rdex-streams-oracle-event";
    const MUTEX_NAME: &str = "rdex-streams-oracle-mutex";
    const SEMAPHORE_NAME: &str = "rdex-streams-oracle-semaphore";

    /// One handle this test created and what the host says about it.
    struct HostHandle {
        handle: u64,
        /// `NtQueryObject(ObjectTypeInformation)`.
        type_name: String,
        /// `NtQueryObject(ObjectNameInformation)`: the NT path.
        object_name: String,
        /// `NtQueryObject(ObjectBasicInformation).GrantedAccess`.
        granted_access: u32,
    }

    struct Fixture {
        handles_dump: PathBuf,
        token_dump: PathBuf,
        normal_dump: PathBuf,
        event: HostHandle,
        mutex: HostHandle,
        semaphore: HostHandle,
        /// The unnamed inheritable event, and what `GetHandleInformation`
        /// says about it.
        inheritable: u64,
        inheritable_flags: u32,
        process_id: u32,
        user_sid: String,
        user_attributes: u32,
        groups: Vec<(String, u32)>,
    }

    /// The `UNICODE_STRING` at the head of an `OBJECT_*_INFORMATION` buffer:
    /// `Length` (bytes) at 0, `Buffer` at 8.
    fn unicode_string_at_head(buffer: &[u8]) -> String {
        let length = u16::from_le_bytes([buffer[0], buffer[1]]) as usize;
        let pointer = u64::from_le_bytes(buffer[8..16].try_into().unwrap());
        let offset = (pointer - buffer.as_ptr() as u64) as usize;
        let units: Vec<u16> = buffer[offset..offset + length]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        String::from_utf16(&units).expect("the kernel's own strings are valid UTF-16")
    }

    /// What the host says about `handle`, through `NtQueryObject`.
    fn describe(handle: Handle) -> HostHandle {
        let mut buffer = vec![0u8; 1024];
        let mut returned = 0u32;
        // SAFETY: host calls with a buffer of the stated length; every
        // status is checked before the buffer is read, and the strings the
        // kernel writes point into that same buffer.
        unsafe {
            let status = win32::NtQueryObject(
                handle,
                OBJECT_TYPE_INFORMATION,
                buffer.as_mut_ptr().cast(),
                buffer.len() as u32,
                &mut returned,
            );
            assert_eq!(
                status, 0,
                "NtQueryObject(ObjectTypeInformation): {status:#x}"
            );
            let type_name = unicode_string_at_head(&buffer);

            let status = win32::NtQueryObject(
                handle,
                OBJECT_NAME_INFORMATION,
                buffer.as_mut_ptr().cast(),
                buffer.len() as u32,
                &mut returned,
            );
            assert_eq!(
                status, 0,
                "NtQueryObject(ObjectNameInformation): {status:#x}"
            );
            let object_name = unicode_string_at_head(&buffer);

            let status = win32::NtQueryObject(
                handle,
                OBJECT_BASIC_INFORMATION,
                buffer.as_mut_ptr().cast(),
                OBJECT_BASIC_INFORMATION_SIZE,
                &mut returned,
            );
            assert_eq!(
                status, 0,
                "NtQueryObject(ObjectBasicInformation): {status:#x}"
            );
            // OBJECT_BASIC_INFORMATION { Attributes @0, GrantedAccess @4, … }.
            let granted_access = u32::from_le_bytes(buffer[4..8].try_into().unwrap());

            HostHandle {
                handle: handle as u64,
                type_name,
                object_name,
                granted_access,
            }
        }
    }

    /// `ConvertSidToStringSidW` of the SID at `sid`.
    fn sid_string(sid: *const c_void) -> String {
        // SAFETY: `sid` is a SID the host just wrote; the string the host
        // allocates is read to its terminator and handed back to LocalFree.
        unsafe {
            let mut text: *mut u16 = std::ptr::null_mut();
            assert_ne!(
                win32::ConvertSidToStringSidW(sid, &mut text),
                0,
                "ConvertSidToStringSidW failed: {}",
                win32::GetLastError()
            );
            let mut length = 0;
            while *text.add(length) != 0 {
                length += 1;
            }
            let rendered =
                String::from_utf16(std::slice::from_raw_parts(text, length)).expect("ASCII");
            win32::LocalFree(text.cast());
            rendered
        }
    }

    /// This process's token user and groups, as the host renders them.
    fn host_token() -> (String, u32, Vec<(String, u32)>) {
        // SAFETY: host calls; every buffer is sized by the call that fills
        // it, and every pointer read out of a buffer points into that
        // buffer, as `GetTokenInformation` documents.
        unsafe {
            let mut token: Handle = std::ptr::null_mut();
            assert_ne!(
                win32::OpenProcessToken(win32::GetCurrentProcess(), TOKEN_QUERY, &mut token),
                0,
                "OpenProcessToken failed: {}",
                win32::GetLastError()
            );
            let query = |class: u32| -> Vec<u8> {
                let mut needed = 0u32;
                win32::GetTokenInformation(token, class, std::ptr::null_mut(), 0, &mut needed);
                let mut buffer = vec![0u8; needed as usize];
                assert_ne!(
                    win32::GetTokenInformation(
                        token,
                        class,
                        buffer.as_mut_ptr().cast(),
                        needed,
                        &mut needed
                    ),
                    0,
                    "GetTokenInformation({class}) failed: {}",
                    win32::GetLastError()
                );
                buffer
            };
            // TOKEN_USER { SID_AND_ATTRIBUTES User } with the 64-bit
            // SID_AND_ATTRIBUTES { PSID Sid @0, DWORD Attributes @8 }.
            let user = query(TOKEN_USER);
            let sid = u64::from_le_bytes(user[..8].try_into().unwrap()) as *const c_void;
            let user_sid = sid_string(sid);
            let user_attributes = u32::from_le_bytes(user[8..12].try_into().unwrap());
            // TOKEN_GROUPS { DWORD GroupCount @0, SID_AND_ATTRIBUTES Groups[]
            // @8 }, sixteen bytes each.
            let groups_buffer = query(TOKEN_GROUPS);
            let count = u32::from_le_bytes(groups_buffer[..4].try_into().unwrap()) as usize;
            let groups = (0..count)
                .map(|index| {
                    let at = 8 + index * 16;
                    let sid = u64::from_le_bytes(groups_buffer[at..at + 8].try_into().unwrap())
                        as *const c_void;
                    let attributes =
                        u32::from_le_bytes(groups_buffer[at + 8..at + 12].try_into().unwrap());
                    (sid_string(sid), attributes)
                })
                .collect();
            (user_sid, user_attributes, groups)
        }
    }

    impl Fixture {
        fn build() -> Fixture {
            let event_name = wide(EVENT_NAME);
            let mutex_name = wide(MUTEX_NAME);
            let semaphore_name = wide(SEMAPHORE_NAME);
            let inheritable_attributes = win32::SecurityAttributes {
                length: std::mem::size_of::<win32::SecurityAttributes>() as u32,
                security_descriptor: std::ptr::null_mut(),
                inherit_handle: 1,
            };
            // SAFETY: host calls with NUL-terminated names and a fully
            // initialised SECURITY_ATTRIBUTES; every handle is checked. The
            // handles are deliberately never closed: they must be in the
            // process's table when the dump is written, and `OnceLock` keeps
            // the fixture for the life of the binary.
            let (event, mutex, semaphore, inheritable, inheritable_flags) = unsafe {
                let event = win32::CreateEventW(std::ptr::null(), 1, 0, event_name.as_ptr());
                assert!(!event.is_null(), "CreateEventW: {}", win32::GetLastError());
                let mutex = win32::CreateMutexW(std::ptr::null(), 0, mutex_name.as_ptr());
                assert!(!mutex.is_null(), "CreateMutexW: {}", win32::GetLastError());
                let semaphore =
                    win32::CreateSemaphoreW(std::ptr::null(), 1, 3, semaphore_name.as_ptr());
                assert!(
                    !semaphore.is_null(),
                    "CreateSemaphoreW: {}",
                    win32::GetLastError()
                );
                let inheritable =
                    win32::CreateEventW(&inheritable_attributes, 0, 1, std::ptr::null());
                assert!(
                    !inheritable.is_null(),
                    "CreateEventW (inheritable): {}",
                    win32::GetLastError()
                );
                let mut flags = 0u32;
                assert_ne!(win32::GetHandleInformation(inheritable, &mut flags), 0);
                assert_eq!(
                    flags, HANDLE_FLAG_INHERIT,
                    "the host must report the inheritable event as HANDLE_FLAG_INHERIT, or the attributes measurement below compares nothing"
                );
                (event, mutex, semaphore, inheritable as u64, flags)
            };
            let event = describe(event);
            let mutex = describe(mutex);
            let semaphore = describe(semaphore);
            // SAFETY: a host call with no arguments.
            let process_id = unsafe { win32::GetCurrentProcessId() };
            let (user_sid, user_attributes, groups) = host_token();

            let directory = dump_fixture::dump_directory("rdex-minidump-streams-oracle-t8-");
            let handles_dump = directory.join("handles.dmp");
            let token_dump = directory.join("token.dmp");
            let normal_dump = directory.join("normal.dmp");
            write_dump(&handles_dump, BASE | MINIDUMP_WITH_HANDLE_DATA, Vec::new());
            write_dump(
                &token_dump,
                BASE | MINIDUMP_WITH_TOKEN_INFORMATION,
                Vec::new(),
            );
            write_dump(&normal_dump, BASE, Vec::new());

            Fixture {
                handles_dump,
                token_dump,
                normal_dump,
                event,
                mutex,
                semaphore,
                inheritable,
                inheritable_flags,
                process_id,
                user_sid,
                user_attributes,
                groups,
            }
        }
    }

    static FIXTURE: OnceLock<Fixture> = OnceLock::new();

    fn fixture() -> &'static Fixture {
        FIXTURE.get_or_init(Fixture::build)
    }

    fn load(path: &PathBuf) -> MinidumpLoader<'static> {
        MinidumpLoader::load(path).expect("the dump this test wrote must load")
    }

    /// The stream types a dump's directory names.
    fn stream_types(loader: &MinidumpLoader<'_>) -> Vec<u32> {
        let mut types: Vec<u32> = loader
            .get_dump()
            .all_streams()
            .map(|directory| directory.stream_type)
            .collect();
        types.sort_unstable();
        types
    }

    /// `MiniDumpWithHandleData` brings stream 12 and not 19;
    /// `MiniDumpWithTokenInformation` brings 19 and not 12; the base flags
    /// alone bring neither, and both accessors answer their absent value on
    /// that dump. Stated as set differences against the plain dump, so the
    /// [`BASE`] flag is also measured to add no stream of its own: each
    /// flag's dump is the plain dump's directory plus exactly its one stream.
    #[test]
    fn each_stream_comes_from_its_own_dump_type_flag_and_neither_from_normal() {
        let fixture = fixture();
        let handles = load(&fixture.handles_dump);
        let token = load(&fixture.token_dump);
        let normal = load(&fixture.normal_dump);

        let plain = stream_types(&normal);
        assert!(
            !plain.contains(&12) && !plain.contains(&19),
            "the base flags must bring neither stream; the directory holds {plain:?}"
        );
        let plus = |stream: u32| {
            let mut types = plain.clone();
            types.push(stream);
            types.sort_unstable();
            types
        };
        let with_handles = stream_types(&handles);
        assert_eq!(
            with_handles,
            plus(12),
            "MiniDumpWithHandleData must bring HandleDataStream (12) and nothing else on top of the base dump's {plain:?}"
        );
        let with_token = stream_types(&token);
        assert_eq!(
            with_token,
            plus(19),
            "MiniDumpWithTokenInformation must bring TokenStream (19) and nothing else on top of the base dump's {plain:?}"
        );

        assert!(!handles.handles().is_empty());
        assert_eq!(handles.token(), None);
        assert!(token.token().is_some());
        assert_eq!(token.handles(), Vec::<HandleEntry>::new());
        assert_eq!(normal.handles(), Vec::<HandleEntry>::new());
        assert_eq!(normal.token(), None);
    }

    /// The three objects this test created are in the dump's handle table,
    /// each exactly once at its own handle value, with the type name, NT
    /// path and access mask the kernel reports for that handle. Rule-3
    /// probes: the two name RVAs swapped in `handles()` reads the type as the
    /// path and is red on the first entry.
    #[test]
    fn the_event_mutex_and_semaphore_this_test_created_are_in_the_dumps_handle_table_as_the_host_names_them()
     {
        let fixture = fixture();
        let entries = load(&fixture.handles_dump).handles();

        for (label, expected) in [
            ("event", &fixture.event),
            ("mutex", &fixture.mutex),
            ("semaphore", &fixture.semaphore),
        ] {
            let found: Vec<&HandleEntry> = entries
                .iter()
                .filter(|entry| entry.handle == expected.handle)
                .collect();
            assert_eq!(
                found.len(),
                1,
                "the {label} handle {:#x} must appear in the dump's handle table exactly once; the table has {} entries and these name it: {found:?}",
                expected.handle,
                entries.len()
            );
            let entry = found[0];
            assert_eq!(
                entry.type_name, expected.type_name,
                "{label} {:#x}: the dump's type name must be the one NtQueryObject reports",
                expected.handle
            );
            assert_eq!(
                entry.object_name, expected.object_name,
                "{label} {:#x}: the dump's object name must be the NT path NtQueryObject reports",
                expected.handle
            );
            assert_eq!(
                entry.granted_access, expected.granted_access,
                "{label} {:#x}: the dump's GrantedAccess must be the one NtQueryObject reports",
                expected.handle
            );
            assert_eq!(
                entry.attributes, 0,
                "{label} {:#x}: dbghelp writes Attributes as zero (measured); a non-zero word is worth knowing about",
                expected.handle
            );
        }
        // The names the kernel reports are the NT paths, and they end in the
        // Win32 names this test chose — which is what the object-table seed's
        // prefix rule is built on.
        assert!(
            fixture
                .event
                .object_name
                .ends_with(&format!("\\BaseNamedObjects\\{EVENT_NAME}")),
            "the host names the event {:?}",
            fixture.event.object_name
        );
        assert_eq!(fixture.event.type_name, "Event");
        assert_eq!(fixture.mutex.type_name, "Mutant");
        assert_eq!(fixture.semaphore.type_name, "Semaphore");

        // The measurement the seed relies on: an inheritable handle's
        // descriptor still says Attributes 0, so the word is not the handle's
        // flags and nothing seeds HANDLE_FLAG_INHERIT from it.
        let inheritable: Vec<&HandleEntry> = entries
            .iter()
            .filter(|entry| entry.handle == fixture.inheritable)
            .collect();
        assert_eq!(
            inheritable.len(),
            1,
            "the inheritable event is in the table"
        );
        assert_eq!(fixture.inheritable_flags, HANDLE_FLAG_INHERIT);
        assert_eq!(
            inheritable[0].attributes, 0,
            "dbghelp's Attributes word for a HANDLE_FLAG_INHERIT handle is zero on this host; if it is not, the seed can carry the flag and this assertion is what says so"
        );
        assert_eq!(inheritable[0].type_name, "Event");
        assert_eq!(
            inheritable[0].object_name, "",
            "an unnamed object has no NT path"
        );
    }

    /// The dump's token is this process's: the user SID and its attributes,
    /// every group in order with its attributes, and the header's `TokenId`
    /// is the process id. Rule-3 probe: a SID parser one sub-authority short
    /// renders the user as `S-1-5-21-…-<rid dropped>` and is red on the first
    /// assertion.
    #[test]
    fn the_dumps_token_is_the_one_the_host_reports_for_this_process() {
        let fixture = fixture();
        let token = load(&fixture.token_dump)
            .token()
            .expect("a dump written with MiniDumpWithTokenInformation carries a readable token");
        assert_eq!(
            token.user_sid, fixture.user_sid,
            "the dump's TokenUser SID must be the one ConvertSidToStringSidW renders for this process"
        );
        assert_eq!(token.user_attributes, fixture.user_attributes);
        assert_eq!(
            token.groups, fixture.groups,
            "the dump's TokenGroups must be this process's, in order, with their attributes"
        );
        assert!(
            token.groups.len() >= 2,
            "a process token carries at least Everyone and its logon session; {} groups compared",
            token.groups.len()
        );
        assert_eq!(
            token.token_id, fixture.process_id,
            "MINIDUMP_TOKEN_INFO_HEADER::TokenId is the process id on this host (measured); a different value is worth knowing about"
        );
        assert_ne!(
            token.token_handle, 0,
            "the writer records the handle it opened"
        );
    }

    /// An executor over the handle dump, with the environment installed,
    /// holds the dump's handles at the dump's values: the event, mutex and
    /// semaphore as live objects of their kinds under their Win32 names, a
    /// `File` out of the same table as a foreign object naming its type,
    /// and a value the table does not list as unknown.
    #[test]
    fn the_dumps_handles_seed_the_environments_object_table_at_the_values_the_process_held() {
        let fixture = fixture();
        let loader = load(&fixture.handles_dump);
        let entries = loader.handles();
        let mut executor = FunctionExecutor::new(&loader).expect("an engine over the dump");
        executor
            .install_windows_environment()
            .expect("the environment installs and seeds from the dump's handle table");
        let objects = &executor.windows_environment().unwrap().state().objects;

        assert_eq!(
            objects.status(fixture.event.handle),
            HandleStatus::Live(ObjectKind::Event),
            "the dump's event handle {:#x} must be live as an event after install",
            fixture.event.handle
        );
        assert_eq!(
            objects.name_of(fixture.event.handle),
            Some(EVENT_NAME),
            "the seeded name is the Win32 name, with the session-local prefix dropped"
        );
        assert_eq!(
            objects.status(fixture.mutex.handle),
            HandleStatus::Live(ObjectKind::Mutex)
        );
        assert_eq!(objects.name_of(fixture.mutex.handle), Some(MUTEX_NAME));
        assert_eq!(
            objects.status(fixture.semaphore.handle),
            HandleStatus::Live(ObjectKind::Semaphore)
        );
        assert_eq!(
            objects.name_of(fixture.semaphore.handle),
            Some(SEMAPHORE_NAME)
        );
        assert_eq!(
            objects.event_is_signalled(fixture.event.handle),
            Some(false),
            "a seeded event is unsignalled, by the documented choice"
        );

        let file = entries
            .iter()
            .find(|entry| entry.type_name == "File")
            .expect("every process holds a File handle (its standard handles, at least)");
        assert_eq!(
            objects.status(file.handle),
            HandleStatus::Live(ObjectKind::Foreign),
            "a File handle from the dump seeds as a foreign object"
        );
        assert_eq!(objects.foreign_type(file.handle), Some("File"));

        assert_eq!(
            objects.adopted_handles(),
            entries.len(),
            "every entry of the dump's table was bound"
        );
        let unlisted = (4..)
            .step_by(4)
            .find(|value| !entries.iter().any(|entry| entry.handle == *value));
        assert_eq!(
            objects.status(unlisted.unwrap()),
            HandleStatus::Unknown,
            "a value the dump does not list is still a handle from nowhere"
        );
    }

    /// A stream 12 or 19 that cannot be parsed loads, and reads as its
    /// absent value — the wave-3 ruling, pinned for these two streams the
    /// way `oracle::damaged` pins it for 24 and 14. The damage is the same:
    /// the stream's own count overwritten with an impossible value, found by
    /// walking the dump's directory.
    mod damaged {
        use super::{HandleEntry, MinidumpLoader, fixture, load};
        use std::path::{Path, PathBuf};

        struct Damaged {
            path: PathBuf,
        }

        impl Damaged {
            fn with_impossible_word(
                source: &Path,
                tag: &str,
                stream_type: u32,
                offset: usize,
            ) -> Self {
                let mut bytes = std::fs::read(source).unwrap();
                let stream_count = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
                let directory_rva = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
                let mut patched = false;
                for index in 0..stream_count {
                    let entry = directory_rva + index * 12;
                    let ty = u32::from_le_bytes(bytes[entry..entry + 4].try_into().unwrap());
                    if ty != stream_type {
                        continue;
                    }
                    let rva = u32::from_le_bytes(bytes[entry + 8..entry + 12].try_into().unwrap())
                        as usize;
                    bytes[rva + offset..rva + offset + 4]
                        .copy_from_slice(&0x00ff_ffffu32.to_le_bytes());
                    patched = true;
                    break;
                }
                assert!(
                    patched,
                    "the fixture dump carries stream type {stream_type}"
                );
                let path = source.parent().unwrap().join(format!("damaged-{tag}.dmp"));
                std::fs::write(&path, &bytes).unwrap();
                Damaged { path }
            }
        }

        impl Drop for Damaged {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.path);
            }
        }

        /// `HandleDataStream` (12): `MINIDUMP_HANDLE_DATA_STREAM` has
        /// `NumberOfDescriptors` at 8.
        #[test]
        fn a_handle_data_stream_that_cannot_be_parsed_loads_and_reads_as_no_handles() {
            let fixture = fixture();
            let damaged =
                Damaged::with_impossible_word(&fixture.handles_dump, "handle-data", 12, 8);
            let loader = match MinidumpLoader::load(&damaged.path) {
                Ok(loader) => loader,
                Err(error) => panic!(
                    "a dump whose handle-data stream cannot be parsed was refused, which makes an analyst's dump unusable over a handle record: {error:#}"
                ),
            };
            assert_eq!(loader.handles(), Vec::<HandleEntry>::new());
            assert!(
                !loader.thread_ids().is_empty(),
                "the thread list is untouched and must still be read"
            );
            assert!(
                !load(&fixture.handles_dump).handles().is_empty(),
                "and the undamaged dump still reads its table"
            );
        }

        /// `TokenStream` (19): `MINIDUMP_TOKEN_INFO_LIST` has
        /// `TokenListEntries` at 4 and `ElementHeaderSize` at 12; damaging
        /// either is a header the reader cannot follow.
        #[test]
        fn a_token_stream_that_cannot_be_parsed_loads_and_reads_as_no_token() {
            let fixture = fixture();
            for (tag, offset) in [("token-entries", 4), ("token-element-header", 12)] {
                let damaged = Damaged::with_impossible_word(&fixture.token_dump, tag, 19, offset);
                let loader = match MinidumpLoader::load(&damaged.path) {
                    Ok(loader) => loader,
                    Err(error) => panic!(
                        "a dump whose token stream cannot be parsed was refused, which makes an analyst's dump unusable over a token record: {error:#}"
                    ),
                };
                assert_eq!(loader.token(), None, "{tag}");
                assert!(!loader.thread_ids().is_empty());
            }
            assert!(load(&fixture.token_dump).token().is_some());
        }
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
const _: &[()] = &[handles_and_token::COMPILED];
