//! Hidden modules out of a dump — wave 6 task 8, VectRE item 20 — against
//! the process that wrote the dump, in the three shapes that matter:
//!
//! 1. **Nothing hidden.** After `LoadLibraryW` + `FreeLibrary` of a DLL the
//!    process did not hold (the wave-3 unloaded-module trick), a full dump
//!    reports nothing hidden: an unloaded module is in the unloaded list and
//!    is not "hidden", and a clean process has no image outside its lists.
//! 2. **Manual map.** A DLL's mapped image copied into a `VirtualAlloc`ed
//!    `PAGE_EXECUTE_READWRITE` allocation — no `LoadLibrary` — is reported as
//!    `PeHeaderInRegionNotInList` at the allocation's base with the file's
//!    `NumberOfSections` and `SizeOfImage`; a second executable allocation
//!    holding a stray `MZ` whose `e_lfanew` names no `PE\0\0` is not
//!    reported; and nothing else is.
//! 3. **Unlink.** A loaded DLL's `LDR_DATA_TABLE_ENTRY` taken out of
//!    `InLoadOrderModuleList` (the list `EnumProcessModules` walks) under the
//!    loader lock while the dump is written, then put back, is reported as
//!    `UnlinkedFromLdrList { which: InLoadOrder }` — the anti-dump shape.
//!
//! 4. **Not initialised is not unlinked** (fix round 1, I2). A DLL loaded with
//!    `DONT_RESOLVE_DLL_REFERENCES` before the clean dump is in two of the
//!    three lists with `LDR_FLAG_PROCESS_ATTACH_CALLED` clear — the host fact is pinned
//!    on the dump's own lists — and the clean dump still reports nothing.
//! 5. **Own allocation only** (fix round 1, I3). A data-only header in an RW
//!    allocation whose `SizeOfImage` reaches into an RX neighbour is not made
//!    a manual map by that neighbour. Since MODSRC fix round M-FINAL (C1) it
//!    is reported as **undecided** (`PE0226`) rather than dropped: nothing
//!    executable names it, and its bytes do not show the file layout that
//!    alone would make it data; the strict door refuses on it.
//!
//! Plus the refusals: a `MiniDumpNormal` dump does not hold `PEB.Ldr`'s
//! entries, and a full dump written without `MiniDumpWithFullMemoryInfo`
//! has no memory-info list; `hidden_modules` refuses each by name while
//! `hidden_modules_with_diagnostics` goes on with a `PE0074` / `PE0075`. The
//! unlink runs under two guards whose `Drop`s relink the entry and release
//! the loader lock, so a failed dump inside fails the test rather than
//! hanging the binary (fix round 1, I7).
//!
//! Host-free cases pin the `Ldr` list walker's own refusals (a loop, a
//! `Blink` that disagrees, the ceiling).
//!
//! **Windows on x86-64**; `RDEX_REQUIRE_CALL_STACK_ORACLE=1` (the variable
//! `call_stack_host_oracle.rs` reads — one for the task's two files).

mod dump_fixture;
/// No heap block of this process begins a page, so no PE copy the fixture
/// holds — its own or one inside a `PeImage`, live or freed — is where the
/// header sweep of its own dump reads (task FLAKE-ROOT-2).
mod heap_off_page;
mod host_files;

/// The strict-mode variable, shared with `call_stack_host_oracle.rs`.
const REQUIRE_CALL_STACK_ORACLE: &str = "RDEX_REQUIRE_CALL_STACK_ORACLE";

#[cfg_attr(all(windows, target_arch = "x86_64"), allow(dead_code))]
fn host_can_run_the_oracle() -> bool {
    !dump_fixture::skip_unless_windows_x64(REQUIRE_CALL_STACK_ORACLE)
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
#[test]
fn the_hidden_modules_oracle_needs_a_windows_x86_64_host() {
    assert!(!host_can_run_the_oracle());
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod oracle {
    /// Ties this module's `#[cfg]` to the gate.
    pub(super) const COMPILED: () = ();

    use rdex::minidump_loader::MinidumpLoader;
    use rdex::{HiddenEvidence, HiddenModule, LdrList, PeImage};
    use std::ffi::c_void;
    use std::path::PathBuf;
    use std::sync::OnceLock;

    use super::dump_fixture::{
        self, Handle, MINIDUMP_NORMAL, MINIDUMP_WITH_FULL_MEMORY, MINIDUMP_WITH_FULL_MEMORY_INFO,
        MINIDUMP_WITH_UNLOADED_MODULES, system_export, wide, win32, write_dump,
    };

    #[allow(non_snake_case)]
    mod host {
        use std::ffi::c_void;
        unsafe extern "system" {
            pub fn VirtualAlloc(a: *mut c_void, s: usize, k: u32, p: u32) -> *mut c_void;
            pub fn FreeLibrary(module: super::Handle) -> i32;
            pub fn GetModuleHandleW(name: *const u16) -> super::Handle;
            pub fn LoadLibraryExW(
                name: *const u16,
                file: super::Handle,
                flags: u32,
            ) -> super::Handle;
        }
        pub const MEM_COMMIT_RESERVE: u32 = 0x3000;
        pub const PAGE_EXECUTE_READWRITE: u32 = 0x40;
        pub const PAGE_EXECUTE_READ: u32 = 0x20;
        pub const PAGE_READWRITE: u32 = 0x04;
        pub const DONT_RESOLVE_DLL_REFERENCES: u32 = 0x1;
    }

    /// Loaded with `DONT_RESOLVE_DLL_REFERENCES` before the clean dump: in
    /// `InLoadOrder` and `InMemoryOrder`, never initialised, so not in
    /// `InInitializationOrder` — and not hidden (review I2).
    const NOT_INITIALISED_DLL: &str = "msimg32.dll";

    /// Freed before the first dump: must be in no list but the unloaded one.
    const FREED_DLL: &str = "winhttp.dll";
    /// Copied into private memory for the manual map; never loaded.
    const MAPPED_DLL: &str = "C:\\Windows\\System32\\version.dll";
    /// Loaded and kept, then unlinked from `InLoadOrder` for one dump.
    const UNLINKED_DLL: &str = "wldp.dll";
    const DUMP_TYPE: u32 =
        MINIDUMP_WITH_FULL_MEMORY | MINIDUMP_WITH_FULL_MEMORY_INFO | MINIDUMP_WITH_UNLOADED_MODULES;

    struct Fixture {
        clean: PathBuf,
        manual: PathBuf,
        unlinked: PathBuf,
        normal: PathBuf,
        freed_base: u64,
        mapped_base: u64,
        mapped_sections: u16,
        mapped_size: u64,
        stray_base: u64,
        unlinked_base: u64,
        unlinked_size: u64,
        not_initialised_base: u64,
        no_memory_info: PathBuf,
        data_header_base: u64,
    }

    /// The PEB, from `NtQueryInformationProcess(ProcessBasicInformation)`.
    fn peb_base() -> u64 {
        #[repr(C)]
        #[derive(Default)]
        struct Basic {
            exit_status: u32,
            _pad: u32,
            peb: u64,
            affinity: u64,
            priority: u32,
            _pad2: u32,
            pid: u64,
            parent: u64,
        }
        type Query = extern "system" fn(Handle, u32, *mut u8, u32, *mut u32) -> u32;
        // SAFETY: the documented signature, a buffer of the class's size.
        unsafe {
            let query: Query = std::mem::transmute::<*const c_void, Query>(system_export(
                "ntdll.dll",
                c"NtQueryInformationProcess",
            ));
            let mut basic = Basic::default();
            let mut written = 0;
            let status = query(
                win32::GetCurrentProcess(),
                0,
                (&mut basic as *mut Basic).cast(),
                std::mem::size_of::<Basic>() as u32,
                &mut written,
            );
            assert_eq!(status, 0, "NtQueryInformationProcess");
            basic.peb
        }
    }

    type Unlock = extern "system" fn(u32, usize) -> i32;

    /// The loader lock, held; `Drop` releases it — on a panic too, so a
    /// failed dump inside cannot leave every later `LoadLibrary` of this
    /// binary waiting on a dead thread's lock (review I7).
    struct LoaderLock {
        unlock: Unlock,
        cookie: usize,
    }

    impl Drop for LoaderLock {
        fn drop(&mut self) {
            (self.unlock)(0, self.cookie);
        }
    }

    /// One `InLoadOrder` entry taken out of the list; `Drop` links it back
    /// between the neighbours it had — on a panic too. Declared after the
    /// [`LoaderLock`], so it drops first: the relink happens under the lock.
    struct Unlinked {
        link: u64,
        previous: u64,
        next: u64,
    }

    impl Drop for Unlinked {
        fn drop(&mut self) {
            // SAFETY: the three addresses are the live LIST_ENTRYs this guard
            // was built from, under the loader lock the enclosing
            // `LoaderLock` still holds; this restores the links it changed.
            unsafe {
                *(self.previous as *mut u64) = self.link;
                *((self.next + 8) as *mut u64) = self.link;
            }
        }
    }

    /// Unlink the `InLoadOrder` entry of the module at `base`, run `write`,
    /// link it back — all under the loader lock, so no other thread walks
    /// or edits the list meanwhile. The relink and the unlock are guards'
    /// `Drop`s, so a panic in `write` (a failed dump) unwinds through both.
    fn with_unlinked_from_load_order(base: u64, write: impl FnOnce()) {
        type Lock = extern "system" fn(u32, *mut u32, *mut usize) -> i32;
        // SAFETY: the documented ntdll exports; the list surgery below reads
        // and writes only LIST_ENTRY links of live loader entries, under the
        // loader lock, and the guards restore them before the lock goes.
        unsafe {
            let lock: Lock = std::mem::transmute::<*const c_void, Lock>(system_export(
                "ntdll.dll",
                c"LdrLockLoaderLock",
            ));
            let unlock: Unlock = std::mem::transmute::<*const c_void, Unlock>(system_export(
                "ntdll.dll",
                c"LdrUnlockLoaderLock",
            ));
            let mut cookie = 0usize;
            assert_eq!(lock(0, std::ptr::null_mut(), &mut cookie), 0);
            let _lock = LoaderLock { unlock, cookie };
            let ldr = *((peb_base() + 0x18) as *const u64);
            let head = ldr + 0x10;
            let mut link = *(head as *const u64);
            let mut found = None;
            while link != head {
                if *((link + 0x30) as *const u64) == base {
                    found = Some(link);
                    break;
                }
                link = *(link as *const u64);
            }
            let link = found.expect("the module is in InLoadOrder");
            let next = *(link as *const u64);
            let previous = *((link + 8) as *const u64);
            *(previous as *mut u64) = next;
            *((next + 8) as *mut u64) = previous;
            let _unlinked = Unlinked {
                link,
                previous,
                next,
            };
            write();
            // `_unlinked` drops here and relinks, then `_lock` unlocks.
        }
    }

    /// A data-only copy of `image`'s headers in a `PAGE_READWRITE`
    /// allocation, with a separate `PAGE_EXECUTE_READ` allocation right
    /// after it, and a `SizeOfImage` that reaches into that neighbour
    /// (review I3): the header's own allocation has no executable page, so
    /// it is not a mapped image whatever its declared size overlaps. The two
    /// adjacent reservations are retried at fresh addresses until the second
    /// lands where it must. Returns the header's base.
    fn data_header_beside_code(image: &PeImage) -> u64 {
        const SPAN: usize = 0x1_0000;
        for _ in 0..64 {
            // SAFETY: fresh allocations, written within the first, never
            // freed; a failed second reservation leaks one 64 KiB RW
            // allocation, which the next attempt replaces.
            unsafe {
                let header = host::VirtualAlloc(
                    std::ptr::null_mut(),
                    SPAN,
                    host::MEM_COMMIT_RESERVE,
                    host::PAGE_READWRITE,
                ) as *mut u8;
                assert!(!header.is_null());
                let neighbour = host::VirtualAlloc(
                    header.add(SPAN).cast(),
                    SPAN,
                    host::MEM_COMMIT_RESERVE,
                    host::PAGE_EXECUTE_READ,
                );
                if neighbour.is_null() {
                    continue;
                }
                let headers = image.size_of_headers() as usize;
                let mut flat = image.image().to_flat();
                std::ptr::copy_nonoverlapping(flat.as_ptr(), header, headers);
                flat.fill(0);
                std::hint::black_box(&flat);
                // SizeOfImage (optional header + 56) = two allocations' worth.
                let lfanew = *(header.add(0x3c) as *const u32) as usize;
                *(header.add(lfanew + 24 + 56) as *mut u32) = (2 * SPAN) as u32;
                return header as u64;
            }
        }
        panic!("no free pair of adjacent 64 KiB allocations in 64 attempts");
    }

    fn build() -> Fixture {
        let directory = dump_fixture::dump_directory("rdex-hidden-modules-");

        // --- 1. load and free, then the clean dump ---
        let freed = wide(FREED_DLL);
        // SAFETY: host calls with NUL-terminated names; handles checked.
        let freed_base = unsafe {
            assert!(host::GetModuleHandleW(freed.as_ptr()).is_null());
            let module = win32::LoadLibraryW(freed.as_ptr());
            assert!(!module.is_null());
            assert_ne!(host::FreeLibrary(module), 0);
            assert!(host::GetModuleHandleW(freed.as_ptr()).is_null());
            module as u64
        };
        let not_initialised = wide(NOT_INITIALISED_DLL);
        // SAFETY: host calls with a NUL-terminated name, checked; the module
        // is never freed, and nothing calls into it.
        let not_initialised_base = unsafe {
            assert!(
                host::GetModuleHandleW(not_initialised.as_ptr()).is_null(),
                "{NOT_INITIALISED_DLL} is already loaded, so a DONT_RESOLVE_DLL_REFERENCES load would return the initialised one"
            );
            let module = host::LoadLibraryExW(
                not_initialised.as_ptr(),
                std::ptr::null_mut(),
                host::DONT_RESOLVE_DLL_REFERENCES,
            );
            assert!(!module.is_null(), "LoadLibraryExW({NOT_INITIALISED_DLL})");
            module as u64
        };
        let clean = directory.join("clean.dmp");
        write_dump(&clean, DUMP_TYPE, Vec::new());
        let normal = directory.join("normal.dmp");
        write_dump(&normal, MINIDUMP_NORMAL, Vec::new());
        // The reviewer's probe (I3): a full dump of the same process without
        // the memory-info list.
        let no_memory_info = directory.join("no-memory-info.dmp");
        write_dump(
            &no_memory_info,
            MINIDUMP_WITH_FULL_MEMORY | MINIDUMP_WITH_UNLOADED_MODULES,
            Vec::new(),
        );

        // --- 2. the manual map and the stray MZ ---
        // No live copy of the DLL's header stays in this process's heap when
        // the dumps are written (task FLAKE-ROOT). The file's bytes, the
        // image built from them and its flat copy are heap buffers; one whose
        // data happened to start on a page boundary was a second PE header in
        // private memory no module covers — the sweep reported it, correctly
        // by its rule, beside the manual map (1 run in 150 of this binary:
        // two tests red, the extra 0xb000 bytes and 7 sections of
        // version.dll; a deliberately page-aligned copy reproduces it every
        // time). So the buffers this test owns are zeroed, and the image is
        // dropped, before the first dump that follows.
        let (mapped_size, mapped_sections, mapped_base, stray_base, data_header_base) = {
            let mut file = crate::host_files::read_or_panic(MAPPED_DLL);
            let image = PeImage::load(&file).expect("a PE this loader maps");
            let mapped_size = image.size_of_image();
            let mapped_sections = image.sections().len() as u16;
            // SAFETY: fresh RWX allocations, written within their size and
            // never freed (the dump is of a process that still has them).
            let (mapped_base, stray_base) = unsafe {
                let mapped = host::VirtualAlloc(
                    std::ptr::null_mut(),
                    mapped_size as usize,
                    host::MEM_COMMIT_RESERVE,
                    host::PAGE_EXECUTE_READWRITE,
                ) as *mut u8;
                assert!(!mapped.is_null());
                let mut flat = image.image().to_flat();
                std::ptr::copy_nonoverlapping(flat.as_ptr(), mapped, flat.len());
                flat.fill(0);
                std::hint::black_box(&flat);
                let stray = host::VirtualAlloc(
                    std::ptr::null_mut(),
                    0x1000,
                    host::MEM_COMMIT_RESERVE,
                    host::PAGE_EXECUTE_READWRITE,
                ) as *mut u8;
                assert!(!stray.is_null());
                // `MZ`, `e_lfanew` = 0x80, and at 0x80 anything but `PE\0\0`.
                *stray = b'M';
                *stray.add(1) = b'Z';
                *(stray.add(0x3c) as *mut u32) = 0x80;
                std::ptr::copy_nonoverlapping([b'P', b'X', 0, 0].as_ptr(), stray.add(0x80), 4);
                (mapped as u64, stray as u64)
            };
            let data_header_base = data_header_beside_code(&image);
            drop(image);
            file.fill(0);
            std::hint::black_box(&file);
            (
                mapped_size,
                mapped_sections,
                mapped_base,
                stray_base,
                data_header_base,
            )
        };
        let manual = directory.join("manual.dmp");
        write_dump(&manual, DUMP_TYPE, Vec::new());

        // --- 3. the unlink ---
        let unlinked_name = wide(UNLINKED_DLL);
        // SAFETY: a host call with a NUL-terminated name, checked.
        let unlinked_base = unsafe {
            let module = win32::LoadLibraryW(unlinked_name.as_ptr());
            assert!(!module.is_null(), "LoadLibraryW({UNLINKED_DLL})");
            module as u64
        };
        let unlinked_size = PeImage::load(&crate::host_files::read_or_panic(format!(
            r"C:\Windows\System32\{UNLINKED_DLL}"
        )))
        .expect("a PE")
        .size_of_image();
        let unlinked = directory.join("unlinked.dmp");
        with_unlinked_from_load_order(unlinked_base, || {
            write_dump(&unlinked, DUMP_TYPE, Vec::new());
        });

        Fixture {
            clean,
            manual,
            unlinked,
            normal,
            freed_base,
            mapped_base,
            mapped_sections,
            mapped_size,
            stray_base,
            unlinked_base,
            unlinked_size,
            not_initialised_base,
            no_memory_info,
            data_header_base,
        }
    }

    fn fixture() -> &'static Fixture {
        static FIXTURE: OnceLock<Fixture> = OnceLock::new();
        FIXTURE.get_or_init(build)
    }

    /// The lenient door's findings on a full dump, less the data-only header
    /// (`data_header_beside_code`). Every dump from part 2 on holds it, and
    /// since fix round M-FINAL (C1) it is **undecided** — its bytes do not show
    /// a file layout and nothing executable names it, and its `SizeOfImage`
    /// reaching an RX neighbour still decides nothing (review I3) — so the door
    /// reports it with a `PE0226`, which this asserts wherever it appears, and
    /// the strict door refuses those dumps.
    fn hidden(path: &PathBuf) -> Vec<HiddenModule> {
        let (found, diagnostics) = MinidumpLoader::load(path)
            .expect("the dump loads")
            .hidden_modules_with_diagnostics()
            .expect("a full dump holds PEB.Ldr");
        let data_header = fixture().data_header_base;
        if found.iter().any(|module| module.base == data_header) {
            assert!(
                diagnostics
                    .by_code("PE0226")
                    .iter()
                    .any(|entry| entry.subject == format!("{data_header:#x}")),
                "the data-only header is reported as undecided, never as decided: {diagnostics}"
            );
        }
        assert!(
            diagnostics.iter().all(|entry| entry.code != "PE0074"),
            "a full dump holds PEB.Ldr: {diagnostics}"
        );
        found
            .into_iter()
            .filter(|module| module.base != data_header)
            .collect()
    }

    #[test]
    fn after_a_load_and_a_free_nothing_is_hidden() {
        let fixture = fixture();
        let loader = MinidumpLoader::load(&fixture.clean).unwrap();
        assert!(
            loader
                .unloaded_modules()
                .iter()
                .any(|(name, base, _)| name.eq_ignore_ascii_case(FREED_DLL)
                    && *base == fixture.freed_base),
            "the freed DLL is in the unloaded list"
        );
        assert_eq!(hidden(&fixture.clean), Vec::new());
    }

    /// Review I2, the host fact under the exemption: the dump's own lists
    /// show the `DONT_RESOLVE_DLL_REFERENCES` load in `InLoadOrder` and
    /// `InMemoryOrder`, not in `InInitializationOrder`, with
    /// `LDR_FLAG_PROCESS_ATTACH_CALLED` clear — and every entry the loader
    /// left out of `InInitializationOrder` in this clean process has it
    /// clear too, which is the rule's host basis (review N5 moved the rule
    /// from `0x4` to this bit). The clean dump above reports nothing for it.
    #[test]
    fn a_module_loaded_without_initialisation_is_in_two_lists_and_not_hidden() {
        use rdex::{
            LDR_FLAG_PROCESS_ATTACH_CALLED, MinidumpMemory, ProcessArchitecture, ldr_pointer,
            walk_ldr_list,
        };
        let fixture = fixture();
        let loader = MinidumpLoader::load(&fixture.clean).unwrap();
        let memory = MinidumpMemory::new(loader.get_dump());
        let peb = loader.peb_address().unwrap();
        let ldr = ldr_pointer(&memory, peb, ProcessArchitecture::X64).unwrap();
        let lists: Vec<Vec<rdex::LdrEntry>> = LdrList::ALL
            .iter()
            .map(|&list| walk_ldr_list(&memory, ldr, ProcessArchitecture::X64, list).unwrap())
            .collect();
        let membership: Vec<bool> = lists
            .iter()
            .map(|entries| {
                entries
                    .iter()
                    .any(|e| e.base == fixture.not_initialised_base)
            })
            .collect();
        assert_eq!(membership, [true, true, false]);
        let entry = lists[0]
            .iter()
            .find(|e| e.base == fixture.not_initialised_base)
            .unwrap();
        assert_eq!(
            entry.flags & LDR_FLAG_PROCESS_ATTACH_CALLED,
            0,
            "flags {:#x}",
            entry.flags
        );
        let mut outside = 0;
        for listed in &lists[0] {
            if lists[2].iter().any(|e| e.base == listed.base) {
                continue;
            }
            outside += 1;
            assert_eq!(
                listed.flags & LDR_FLAG_PROCESS_ATTACH_CALLED,
                0,
                "{} is not in InInitializationOrder but has flags {:#x}",
                listed.name,
                listed.flags
            );
        }
        assert!(outside >= 2, "the process image and the DONT_RESOLVE load");
        let attached = lists[2]
            .iter()
            .filter(|e| e.flags & LDR_FLAG_PROCESS_ATTACH_CALLED != 0)
            .count();
        assert!(
            attached + 1 >= lists[2].len(),
            "every initialised module but ntdll has the bit: {attached} of {}",
            lists[2].len()
        );
    }

    /// Review I3's probe: a full dump of the same clean process without
    /// `MiniDumpWithFullMemoryInfo`. The old sweep took every page for
    /// executable and reported the process's MUI datafile mappings as ten
    /// manual maps; now neither memory-manager evidence runs, the
    /// diagnostic door says so (`PE0075`), and the strict door refuses.
    #[test]
    fn a_dump_without_the_memory_info_list_refuses_the_sweep_by_name() {
        let fixture = fixture();
        let loader = MinidumpLoader::load(&fixture.no_memory_info).unwrap();
        let (found, diagnostics) = loader.hidden_modules_with_diagnostics().unwrap();
        assert_eq!(found, Vec::new(), "{diagnostics}");
        assert_eq!(diagnostics.by_code("PE0075").len(), 1, "{diagnostics}");
        let error = loader.hidden_modules().unwrap_err().to_string();
        assert!(error.contains("no memory-info list"), "{error}");
    }

    #[test]
    fn a_manual_map_is_a_pe_header_in_a_region_no_module_covers_and_a_stray_mz_is_not() {
        let fixture = fixture();
        let found = hidden(&fixture.manual);
        assert_eq!(
            found,
            vec![HiddenModule {
                base: fixture.mapped_base,
                size: fixture.mapped_size,
                evidence: HiddenEvidence::PeHeaderInRegionNotInList {
                    section_count: fixture.mapped_sections,
                },
            }],
            "the stray MZ at {:#x} is not reported, and the data-only header at {:#x} only as undecided",
            fixture.stray_base,
            fixture.data_header_base
        );
        // The data-only header (whose SizeOfImage reaches into its RX
        // neighbour, review I3) is never decided a module by that neighbour: it
        // is undecided, and the strict door refuses by that.
        let (found, diagnostics) = MinidumpLoader::load(&fixture.manual)
            .expect("the dump loads")
            .hidden_modules_with_diagnostics()
            .expect("the lenient door answers");
        assert!(
            found
                .iter()
                .any(|module| module.base == fixture.data_header_base)
        );
        assert!(
            diagnostics
                .by_code("PE0226")
                .iter()
                .any(|entry| entry.subject == format!("{:#x}", fixture.data_header_base))
        );
        let refused = MinidumpLoader::load(&fixture.manual)
            .expect("the dump loads")
            .hidden_modules()
            .expect_err("the strict door refuses an undecided header");
        assert!(
            refused
                .to_string()
                .contains(&format!("{:#x}", fixture.data_header_base)),
            "{refused:#}"
        );
    }

    #[test]
    fn a_module_unlinked_from_in_load_order_is_named_with_the_list_it_left() {
        let fixture = fixture();
        let found = hidden(&fixture.unlinked);
        // Measured 2026-09-21: exactly one piece of evidence. The dump's
        // module list still names the module — `dbghelp` does not build it
        // from `InLoadOrder` — so there is no `InLdrNotInList` beside it, and
        // the entry is in the other two lists, so no `InListNotInLdr`.
        let unlinked: Vec<&HiddenModule> = found
            .iter()
            .filter(|module| module.base == fixture.unlinked_base)
            .collect();
        assert_eq!(
            unlinked,
            [&HiddenModule {
                base: fixture.unlinked_base,
                size: fixture.unlinked_size,
                evidence: HiddenEvidence::UnlinkedFromLdrList {
                    which: LdrList::InLoadOrder,
                    name: UNLINKED_DLL.to_string(),
                },
            }],
            "{found:#x?}"
        );
        let others: Vec<&HiddenModule> = found
            .iter()
            .filter(|module| {
                module.base != fixture.unlinked_base && module.base != fixture.mapped_base
            })
            .collect();
        assert!(others.is_empty(), "{others:#x?}");
        // And the process is whole again: the next dump has no unlink.
        let after = fixture.clean.with_file_name("relinked.dmp");
        write_dump(&after, DUMP_TYPE, Vec::new());
        assert!(
            hidden(&after)
                .iter()
                .all(|module| module.base != fixture.unlinked_base),
            "the entry was linked back"
        );
    }

    #[test]
    fn a_normal_dump_is_refused_for_want_of_the_loader_lists_and_the_diagnostic_door_goes_on() {
        let fixture = fixture();
        let loader = MinidumpLoader::load(&fixture.normal).unwrap();
        let error = loader.hidden_modules().unwrap_err().to_string();
        assert!(error.contains("loader's module lists"), "{error}");
        let (found, diagnostics) = loader.hidden_modules_with_diagnostics().unwrap();
        assert_eq!(diagnostics.by_code("PE0074").len(), 1, "{diagnostics}");
        assert_eq!(found, Vec::new());
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
const _: () = oracle::COMPILED;

mod host_free {
    use rdex::{LdrList, ProcessArchitecture, walk_ldr_list};
    use remu64::Permission;
    use remu64::memory::{MemoryTrait, OwnedMemory};

    const LDR: u64 = 0x1_0000;
    /// Where entry `i` lives.
    fn entry(index: u64) -> u64 {
        0x2_0000 + index * 0x100
    }

    /// A `PEB_LDR_DATA` whose `InLoadOrder` list links `count` entries in a
    /// ring through the head, each with a name.
    fn memory(count: u64) -> OwnedMemory {
        let mut memory = OwnedMemory::new();
        memory
            .map(LDR, 0x1000, Permission::READ | Permission::WRITE)
            .unwrap();
        memory
            .map(0x2_0000, 0x10_0000, Permission::READ | Permission::WRITE)
            .unwrap();
        let head = LDR + 0x10;
        let links: Vec<u64> = (0..count).map(entry).collect();
        let ring: Vec<u64> = std::iter::once(head).chain(links.iter().copied()).collect();
        for (index, &node) in ring.iter().enumerate() {
            let next = ring[(index + 1) % ring.len()];
            let previous = ring[(index + ring.len() - 1) % ring.len()];
            memory.write_u64(node, next).unwrap();
            memory.write_u64(node + 8, previous).unwrap();
        }
        for (index, &node) in links.iter().enumerate() {
            memory
                .write_u64(node + 0x30, 0x1000_0000 * (index as u64 + 1))
                .unwrap();
            memory.write_u32(node + 0x40, 0x1000).unwrap();
            memory.write_u32(node + 0x68, 0x0028_a2cc).unwrap();
            // FullDllName and BaseDllName: "a.dll", in a buffer at +0x80.
            let name: Vec<u8> = "a.dll".encode_utf16().flat_map(u16::to_le_bytes).collect();
            memory.write(node + 0x80, &name).unwrap();
            for string in [0x48u64, 0x58] {
                memory.write_u16(node + string, name.len() as u16).unwrap();
                memory.write_u64(node + string + 8, node + 0x80).unwrap();
            }
        }
        memory
    }

    #[test]
    fn a_well_formed_list_is_read_in_order() {
        let entries = walk_ldr_list(
            &memory(3),
            LDR,
            ProcessArchitecture::X64,
            LdrList::InLoadOrder,
        )
        .unwrap();
        let bases: Vec<u64> = entries.iter().map(|e| e.base).collect();
        assert_eq!(bases, [0x1000_0000, 0x2000_0000, 0x3000_0000]);
        assert!(
            entries
                .iter()
                .all(|e| e.name == "a.dll" && e.size == 0x1000)
        );
    }

    #[test]
    fn a_loop_that_skips_the_head_is_refused() {
        let mut memory = memory(3);
        // Entry 2 links to itself: the second visit is caught before its
        // Blink is read.
        memory.write_u64(entry(2), entry(2)).unwrap();
        let error = walk_ldr_list(&memory, LDR, ProcessArchitecture::X64, LdrList::InLoadOrder)
            .unwrap_err()
            .to_string();
        assert!(error.contains("loops"), "{error}");
    }

    #[test]
    fn a_blink_that_disagrees_is_refused() {
        let mut memory = memory(3);
        memory.write_u64(entry(1) + 8, entry(2)).unwrap();
        let error = walk_ldr_list(&memory, LDR, ProcessArchitecture::X64, LdrList::InLoadOrder)
            .unwrap_err()
            .to_string();
        assert!(error.contains("inconsistent"), "{error}");
    }

    #[test]
    fn more_entries_than_the_ceiling_are_refused() {
        let count = rdex::limits::MAX_LDR_ENTRIES as u64 + 1;
        let mut memory = OwnedMemory::new();
        memory
            .map(LDR, 0x1000, Permission::READ | Permission::WRITE)
            .unwrap();
        let span = (count * 0x100).next_multiple_of(0x1000);
        memory
            .map(
                0x2_0000,
                span as usize,
                Permission::READ | Permission::WRITE,
            )
            .unwrap();
        let head = LDR + 0x10;
        let ring: Vec<u64> = std::iter::once(head).chain((0..count).map(entry)).collect();
        for (index, &node) in ring.iter().enumerate() {
            memory
                .write_u64(node, ring[(index + 1) % ring.len()])
                .unwrap();
            memory
                .write_u64(node + 8, ring[(index + ring.len() - 1) % ring.len()])
                .unwrap();
        }
        let error = walk_ldr_list(&memory, LDR, ProcessArchitecture::X64, LdrList::InLoadOrder)
            .unwrap_err()
            .to_string();
        assert!(error.contains("MAX_LDR_ENTRIES"), "{error}");
    }
}
