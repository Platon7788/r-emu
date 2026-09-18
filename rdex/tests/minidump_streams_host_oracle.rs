//! A differential oracle for six minidump streams `rdex` used to ignore —
//! `ThreadNamesStream` (24) and `UnloadedModuleListStream` (14) since
//! hardening wave 3, and `FunctionTableStream` (13), `ThreadInfoListStream`
//! (17), `SystemMemoryInfoStream` (21) and `ProcessVmCountersStream` (22)
//! since wave 4 task 7 — against the process that wrote them.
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
//!   writes a two-entry `RUNTIME_FUNCTION` array into it with a gap between
//!   the entries, and registers it with `RtlAddFunctionTable`. The host's own
//!   `RtlLookupFunctionEntry` is then asked about five addresses — inside
//!   each entry, in the gap, below and above the range — and its answers
//!   (the pointer, and what it wrote to `*ImageBase`) are the reference for
//!   two things: the loader's `dynamic_function_tables()` must list the
//!   table at that base with that array address and those entries, and the
//!   `RtlLookupFunctionEntry` **shim**, run out of the dump through its
//!   trampoline exactly as `unwind_host_oracle.rs` runs it, must answer each
//!   of the five with the host's pointer and the host's `*ImageBase`. The
//!   dump is of this process, so the pointers are comparable as numbers,
//!   not as offsets. The page is offered to the writer so the guest can read
//!   the entry at the returned address.
//! - **Thread info (17).** This thread's Win32 start address
//!   (`NtQueryInformationThread(ThreadQuerySetWin32StartAddress)`), its
//!   `GetThreadTimes` quartet read before and after the dump, and the
//!   process affinity mask. The dump's entry for this thread has that start
//!   address, that creation time exactly, a zero exit time, kernel and user
//!   times between the two host reads, that affinity, and the writer's
//!   `MINIDUMP_THREAD_INFO_WRITING_THREAD` flag, since this is the thread
//!   that called `MiniDumpWriteDump`.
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
        wide, write_dump,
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
    /// registered after the first, **overlaps** it — its range
    /// `0x1b0..0x230` lies inside the first's, its first entry sits in the
    /// first table's gap and its second entry overlaps the first table's
    /// second entry — so that what the host does with overlapping dynamic
    /// ranges (`RtlAddGrowableFunctionTable` takes its range explicitly; a
    /// sparse `RtlAddFunctionTable` array spans its gaps) is measured rather
    /// than inferred. Neither of the first table's entry ends (`0x180`,
    /// `0x280`) is inside the second table, so the end probes stay probes
    /// of the end.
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
            begin: 0x1b0,
            end: 0x1d0,
            unwind_info: UNWIND_INFO_OFFSET as u32,
        },
        win32::RuntimeFunction {
            begin: 0x210,
            end: 0x230,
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
        /// The thread that named itself and wrote the dump.
        thread_id: u32,
        /// What `GetThreadDescription` handed back after `SetThreadDescription`;
        /// `None` when the host has neither export.
        thread_description: Option<String>,
        /// The `HMODULE` `LoadLibraryW` returned, which is the image base.
        unloaded_base: u64,
        /// `SizeOfImage` out of the file's optional header, via `PeImage`.
        unloaded_size: u64,
        /// The page the dynamic function table was registered over, which is
        /// also its `BaseAddress`.
        table_page: u64,
        /// The host's `RtlLookupFunctionEntry` answers for the five probes,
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

            // --- the dynamic function table, registered and asked back ---
            let (table_page, host_lookups) = register_function_table();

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
            write_dump(
                &dump,
                MINIDUMP_NORMAL | MINIDUMP_WITH_UNLOADED_MODULES | MINIDUMP_WITH_THREAD_INFO,
                vec![(table_page, 0x1000)],
            );
            let after = host_reads();
            // And one with no flag at all, for the measurement of which flag
            // brings which stream.
            let normal_dump = directory.join("normal.dmp");
            write_dump(&normal_dump, MINIDUMP_NORMAL, Vec::new());
            // Both dumps hold the tables; nothing else in this binary should.
            delete_function_tables(table_page);

            Fixture {
                dump,
                normal_dump,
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

    /// A page of this process with two `RUNTIME_FUNCTION` tables in it,
    /// both registered with `RtlAddFunctionTable` over the page (the second
    /// overlapping the first — see [`TABLE_ENTRIES`]), and the host's own
    /// `RtlLookupFunctionEntry` answers about them. The page is never freed;
    /// the tables are deleted by [`delete_function_tables`] once the dumps
    /// are written, so nothing else in this binary sees them.
    fn register_function_table() -> (u64, Vec<HostLookup>) {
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
            for (offset, entries) in [
                (TABLE_OFFSET, &TABLE_ENTRIES[..]),
                (SECOND_TABLE_OFFSET, &SECOND_TABLE_ENTRIES[..]),
            ] {
                let table = (page + offset) as *mut win32::RuntimeFunction;
                for (index, entry) in entries.iter().enumerate() {
                    table.add(index).write(*entry);
                }
                let ok = win32::RtlAddFunctionTable(table, entries.len() as u32, page);
                assert_ne!(
                    ok,
                    0,
                    "RtlAddFunctionTable refused the table at {:#x}",
                    page + offset
                );
            }
            page
        };

        let probes: [(&'static str, u64); PROBES - 1] = [
            ("inside entry 0 of the first table", page + 0x104),
            ("last byte of entry 1 of the first table", page + 0x27f),
            (
                "first byte past entry 0 of the first table (its end)",
                page + 0x180,
            ),
            ("the first table's MaximumAddress itself", page + 0x280),
            (
                "in the first table's gap, inside the second table's entry 0",
                page + 0x1c0,
            ),
            (
                "inside entry 1 of the first table and entry 1 of the second",
                page + 0x220,
            ),
            (
                "in both tables' ranges, inside no entry of either",
                page + 0x1e0,
            ),
            ("below both ranges", page + 0x50),
            ("above both ranges", page + 0x300),
        ];
        let mut lookups: Vec<HostLookup> = probes
            .iter()
            .map(|&(what, control_pc)| host_lookup(what, control_pc))
            .collect();
        // The premise: the host's answers for the first table's two entry
        // probes are pointers into *that* array with *this* page as the
        // base. If they are not, the table was not registered the way the
        // test believes, and nothing below compares what it claims to.
        for (index, lookup) in lookups.iter().take(2).enumerate() {
            let expected = page + TABLE_OFFSET + index as u64 * 12;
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
        (page, lookups)
    }

    /// `RtlDeleteFunctionTable` for both tables, once the dumps hold them.
    fn delete_function_tables(page: u64) {
        for offset in [TABLE_OFFSET, SECOND_TABLE_OFFSET] {
            // SAFETY: the pointer is the one `RtlAddFunctionTable` was
            // handed and the table is still registered.
            let ok = unsafe {
                win32::RtlDeleteFunctionTable((page + offset) as *const win32::RuntimeFunction)
            };
            assert_ne!(
                ok,
                0,
                "RtlDeleteFunctionTable refused the table at {:#x}",
                page + offset
            );
        }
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
            memory_status,
            process_memory,
        }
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
                (0x1b0, 0x230),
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
    /// array for an address inside an entry (with `*ImageBase` written),
    /// `NULL` with the slot untouched for the gap, outside the ranges and
    /// for a stack address, and whatever the host measured for the two
    /// overlapping-table probes. The comparison is numeric, since the dump
    /// is of this process.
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
        assert_ne!(
            ours.dump_flags & THREAD_INFO_WRITING_THREAD,
            0,
            "this thread called MiniDumpWriteDump and its DumpFlags {:#x} lack MINIDUMP_THREAD_INFO_WRITING_THREAD",
            ours.dump_flags
        );
        let writers = infos
            .iter()
            .filter(|info| info.dump_flags & THREAD_INFO_WRITING_THREAD != 0)
            .count();
        assert_eq!(writers, 1, "exactly one thread wrote the dump");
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
