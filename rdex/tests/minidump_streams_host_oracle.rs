//! A differential oracle for two minidump streams `rdex` used to ignore —
//! `ThreadNamesStream` (24) and `UnloadedModuleListStream` (14) — against the
//! process that wrote them.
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

    use rdex::PeImage;
    use rdex::minidump_loader::MinidumpLoader;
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
    /// oracles declare theirs: the list is five functions. The two thread
    /// description exports are resolved at run time instead (see
    /// [`optional_export`]) because a pre-1607 host does not have them.
    #[allow(non_snake_case)]
    mod win32 {
        pub use crate::dump_fixture::win32::{GetProcAddress, LoadLibraryW};

        use super::Handle;
        use std::ffi::c_void;

        unsafe extern "system" {
            pub fn GetCurrentThread() -> Handle;
            pub fn GetCurrentThreadId() -> u32;
            pub fn GetModuleHandleW(name: *const u16) -> Handle;
            pub fn FreeLibrary(module: Handle) -> i32;
            pub fn LocalFree(memory: *mut c_void) -> *mut c_void;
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

    /// What this test did to the process before writing the dump, as the host
    /// reported it back.
    struct Fixture {
        dump: PathBuf,
        /// The thread that named itself and wrote the dump.
        thread_id: u32,
        /// What `GetThreadDescription` handed back after `SetThreadDescription`;
        /// `None` when the host has neither export.
        thread_description: Option<String>,
        /// The `HMODULE` `LoadLibraryW` returned, which is the image base.
        unloaded_base: u64,
        /// `SizeOfImage` out of the file's optional header, via `PeImage`.
        unloaded_size: u64,
    }

    impl Fixture {
        fn build() -> Fixture {
            // --- the thread name, set and read back through the host ---
            let thread_description = name_this_thread();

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
            let dump =
                dump_fixture::dump_directory("rdex-minidump-streams-oracle-").join("streams.dmp");
            write_dump(
                &dump,
                MINIDUMP_NORMAL | MINIDUMP_WITH_UNLOADED_MODULES | MINIDUMP_WITH_THREAD_INFO,
                Vec::new(),
            );

            Fixture {
                dump,
                thread_id,
                thread_description,
                unloaded_base,
                unloaded_size,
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

        /// A copy of the fixture dump with the leading `u32` at `offset`
        /// bytes into stream `stream_type` overwritten by an impossible
        /// count. Deleted on drop; the directory is this binary's own.
        struct Damaged {
            path: PathBuf,
        }

        impl Damaged {
            fn with_impossible_count(tag: &str, stream_type: u32, offset: usize) -> Self {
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
                    bytes[rva + offset..rva + offset + 4]
                        .copy_from_slice(&0x00ff_ffffu32.to_le_bytes());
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
    }
}

// The comparisons this file's gate claims are running must actually be
// compiled. The condition below is the gate's own, so the two cannot drift.
#[cfg(all(windows, target_arch = "x86_64"))]
const _: &[()] = &[oracle::COMPILED];
