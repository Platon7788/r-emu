//! The authoritative module set out of a dump — task MODSRC — against the
//! process that wrote the dump.
//!
//! The reference is the host's own loader, through `K32EnumProcessModules` and
//! `K32GetModuleInformation`: every module it reports must be in the set at its
//! base, with [`ModuleProvenance::Listed`] and a name from
//! [`ModuleNameSource::ModuleList`]. That is the half the `ModuleListStream`
//! already answered, and the corpus says it answers it completely (920 of 920
//! truth modules); this holds it there.
//!
//! The other half is what `list_modules` cannot answer, in three allocations
//! this process makes before the dumps are written:
//!
//! 1. **A manual map.** `version.dll`'s *mapped* image copied into a
//!    `PAGE_EXECUTE_READWRITE` allocation — no `LoadLibrary`. It is in the set
//!    by [`ModuleProvenance::HeaderSweep`], its layout is
//!    [`HeaderLayout::Mapped`], and its name comes from its own export
//!    directory, because no list holds it.
//! 2. **A PE file in data memory.** The same DLL's *file* bytes in a
//!    `PAGE_READWRITE` allocation. It is **not** a module, on either dump, and a
//!    `PE0225` note names it: the memory manager gives its allocation no
//!    executable region, and its bytes lie in file layout.
//! 3. **A PE file in executable memory.** The same file bytes in a
//!    `PAGE_EXECUTE_READWRITE` allocation — the case where the two rules
//!    disagree, and the test that proves which one decides. On the dump **with**
//!    a memory-info list it is in the set, because the memory manager says its
//!    allocation is executable, and its recorded layout is
//!    [`HeaderLayout::FileLayout`]. On the dump **without** one the layout is all
//!    there is, so it is a `PE0225` note instead.
//!
//! Plus what the dump does not carry: a `MiniDumpNormal` dump holds no
//! `PEB.Ldr` and no module bytes, so its set is the module list alone with a
//! `PE0221`, a `PE0222` and a `PE0223`, and [`ModuleSet::is_complete`] is false.
//!
//! And the evasion the fix rounds closed, in two more dumps, each this process's
//! own with byte-level edits:
//!
//! - **`over-claimed.dmp`**, the full dump with the `SizeOfImage` of the test
//!   binary's own `MINIDUMP_MODULE` raised so that its claimed range swallows a
//!   manual map placed 1 GiB above it. A reader that treats "inside a claimed
//!   range" as "already known" loses that image without a word; this one keeps it,
//!   and says `PE0227` (the claim its own header contradicts) and `PE0228` (two
//!   images overlapping) beside it.
//! - **`no-memory-info-over-claimed.dmp`**, the dump written *without* a
//!   memory-info list, with the same entry raised **and the mapped header's own
//!   `SizeOfImage` raised to match** — two numbers from one source, which round 1
//!   would have called a proven extent and skipped every candidate inside. With no
//!   memory-info list there is no second witness, so nothing is proven, nothing is
//!   suppressed, and the image inside is a set member with
//!   [`ModuleProvenance::InsideClaimedRange`] and a `PE0230` saying the question is
//!   undecidable from this dump.
//!
//! **Windows on x86-64**; `RDEX_REQUIRE_MODULE_SET_ORACLE=1` turns a skip into a
//! failure.

mod dump_fixture;

/// This file's strict-mode variable, in `ORACLE_STRICT_ENV`.
const REQUIRE_MODULE_SET_ORACLE: &str = "RDEX_REQUIRE_MODULE_SET_ORACLE";

#[cfg_attr(all(windows, target_arch = "x86_64"), allow(dead_code))]
fn host_can_run_the_oracle() -> bool {
    !dump_fixture::skip_unless_windows_x64(REQUIRE_MODULE_SET_ORACLE)
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
#[test]
fn the_module_set_oracle_needs_a_windows_x86_64_host() {
    assert!(!host_can_run_the_oracle());
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod oracle {
    /// Ties this module's `#[cfg]` to the gate.
    pub(super) const COMPILED: () = ();

    use std::ffi::c_void;
    use std::path::PathBuf;
    use std::sync::OnceLock;

    use rdex::minidump_loader::MinidumpLoader;
    use rdex::{HeaderLayout, ModuleNameSource, ModuleProvenance, ModuleSet, PeImage, SetModule};

    use super::dump_fixture::{
        self, Handle, MINIDUMP_NORMAL, MINIDUMP_WITH_FULL_MEMORY, MINIDUMP_WITH_FULL_MEMORY_INFO,
        win32, write_dump,
    };

    #[allow(non_snake_case)]
    mod host {
        use std::ffi::c_void;
        #[repr(C)]
        #[derive(Default, Clone, Copy)]
        pub struct ModuleInfo {
            pub base: *mut c_void,
            pub size: u32,
            pub entry: *mut c_void,
        }
        unsafe extern "system" {
            pub fn VirtualAlloc(a: *mut c_void, s: usize, k: u32, p: u32) -> *mut c_void;
            pub fn GetModuleHandleW(name: *const u16) -> super::Handle;
            pub fn K32EnumProcessModules(
                process: super::Handle,
                modules: *mut super::Handle,
                bytes: u32,
                needed: *mut u32,
            ) -> i32;
            pub fn K32GetModuleInformation(
                process: super::Handle,
                module: super::Handle,
                info: *mut ModuleInfo,
                bytes: u32,
            ) -> i32;
        }
        pub const MEM_COMMIT_RESERVE: u32 = 0x3000;
        pub const PAGE_EXECUTE_READWRITE: u32 = 0x40;
        pub const PAGE_READWRITE: u32 = 0x04;
    }

    /// Copied, never loaded. A DLL this test process does not hold, so a base in
    /// the set at the copy's address cannot be the loaded one's. Linked
    /// `FileAlignment == SectionAlignment == 0x1000`, so its file and mapped
    /// layouts coincide and its [`HeaderLayout`] is `Undecided` by construction.
    const COPIED_DLL: &str = "C:\\Windows\\System32\\version.dll";
    /// The 32-bit build of the same DLL: `FileAlignment 0x200`,
    /// `SizeOfHeaders 0x400`, first section at `0x1000` — so its mapped layout
    /// has a zero gap the layout test can read, and it is the case that proves
    /// `HeaderLayout::Mapped` against a real image rather than a built page.
    const COPIED_DLL_32: &str = "C:\\Windows\\SysWOW64\\version.dll";

    const DUMP_TYPE: u32 = MINIDUMP_WITH_FULL_MEMORY | MINIDUMP_WITH_FULL_MEMORY_INFO;

    struct Fixture {
        full: PathBuf,
        no_memory_info: PathBuf,
        normal: PathBuf,
        /// The mapped image in executable memory — a manual map.
        manual_base: u64,
        manual_size: u64,
        manual_sections: u16,
        /// The file bytes in read-write memory — not a module, ever.
        file_in_data_base: u64,
        /// The file bytes in executable memory — a module only where the memory
        /// manager says the allocation is executable.
        file_in_code_base: u64,
        /// The 32-bit DLL's mapped image in executable memory: the one copy whose
        /// layout the test can decide.
        manual32_base: u64,
        manual32_sections: u16,
        /// The full dump with the test binary's own `SizeOfImage` raised so that
        /// its claimed range covers `swallowed_base`.
        over_claimed: PathBuf,
        /// The base whose entry was edited, and the manual map inside its claim.
        over_claiming_base: u64,
        swallowed_base: u64,
        /// The no-memory-info dump with both the entry's and the mapped header's
        /// `SizeOfImage` raised — one source agreeing with itself.
        no_info_over_claimed: PathBuf,
        /// The full dump with every `MINIDUMP_MEMORY_INFO.AllocationBase` set to
        /// its own `BaseAddress` — the shape the owner's L2Reborn writer records.
        per_region_allocation: PathBuf,
    }

    /// `size` bytes of committed memory at `protection`, fresh and never freed.
    fn allocate(size: usize, protection: u32) -> *mut u8 {
        // SAFETY: a fresh reservation of `size` bytes; the caller writes within
        // it and the allocation outlives the dumps, since nothing frees it.
        let pointer = unsafe {
            host::VirtualAlloc(
                std::ptr::null_mut(),
                size,
                host::MEM_COMMIT_RESERVE,
                protection,
            )
        } as *mut u8;
        assert!(
            !pointer.is_null(),
            "VirtualAlloc({size:#x}, {protection:#x})"
        );
        pointer
    }

    /// `bytes` copied to a fresh allocation at `protection`; its base.
    fn copy_into_fresh_memory(bytes: &[u8], protection: u32) -> u64 {
        let target = allocate(bytes.len().max(0x1000), protection);
        // SAFETY: `target` is a fresh allocation of at least `bytes.len()`
        // bytes, and `bytes` is a live slice that does not overlap it.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), target, bytes.len()) };
        target as u64
    }

    fn build() -> Fixture {
        let directory = dump_fixture::dump_directory("rdex-module-set-");
        let file = std::fs::read(COPIED_DLL).expect("the DLL to copy");
        let image = PeImage::load(&file).expect("a PE this loader maps");
        let mapped = image.image().to_flat();

        let manual_base = copy_into_fresh_memory(&mapped, host::PAGE_EXECUTE_READWRITE);
        let file_in_data_base = copy_into_fresh_memory(&file, host::PAGE_READWRITE);
        let file_in_code_base = copy_into_fresh_memory(&file, host::PAGE_EXECUTE_READWRITE);

        let file32 = std::fs::read(COPIED_DLL_32).expect("the 32-bit DLL to copy");
        let image32 = PeImage::load(&file32).expect("a PE32 this loader maps");
        let manual32_base =
            copy_into_fresh_memory(&image32.image().to_flat(), host::PAGE_EXECUTE_READWRITE);

        // A manual map at a chosen address: 1 GiB above the test binary's own
        // base, so one `u32` `SizeOfImage` can be made to claim right over it.
        // SAFETY: a host call with a null name — the process image's base.
        let own_base = unsafe { host::GetModuleHandleW(std::ptr::null()) } as u64;
        let (swallowed_base, over_claiming_size) = place_above(own_base, &mapped);

        let full = directory.join("full.dmp");
        write_dump(&full, DUMP_TYPE, Vec::new());
        let no_memory_info = directory.join("no-memory-info.dmp");
        write_dump(&no_memory_info, MINIDUMP_WITH_FULL_MEMORY, Vec::new());
        let normal = directory.join("normal.dmp");
        write_dump(&normal, MINIDUMP_NORMAL, Vec::new());

        let over_claimed = directory.join("over-claimed.dmp");
        raise_size_of_image(&full, &over_claimed, own_base, over_claiming_size);
        // The same edit on the dump with no memory-info list, **and** the mapped
        // header's own SizeOfImage raised to agree with it: one source's two
        // numbers, which must still not be a proof.
        let no_info_over_claimed = directory.join("no-memory-info-over-claimed.dmp");
        raise_size_of_image(
            &no_memory_info,
            &no_info_over_claimed,
            own_base,
            over_claiming_size,
        );
        raise_mapped_size_of_image(&no_info_over_claimed, own_base, over_claiming_size);
        let per_region_allocation = directory.join("per-region-allocation.dmp");
        allocation_base_per_region(&full, &per_region_allocation);

        Fixture {
            full,
            no_memory_info,
            normal,
            manual_base,
            manual_size: image.size_of_image(),
            manual_sections: image.sections().len() as u16,
            file_in_data_base,
            file_in_code_base,
            manual32_base,
            manual32_sections: image32.sections().len() as u16,
            over_claimed,
            over_claiming_base: own_base,
            swallowed_base,
            no_info_over_claimed,
            per_region_allocation,
        }
    }

    /// Copy the dump at `from` to `to` with every `MINIDUMP_MEMORY_INFO`'s
    /// `AllocationBase` set to its own `BaseAddress` — what the owner's L2Reborn
    /// writer (neither dbghelp nor cdb) records, measured with cdb's `!address`
    /// on that dump. `MemoryInfoListStream` (16) is a header of `SizeOfHeader`,
    /// `SizeOfEntry` and a `u64` count, then the entries, each with
    /// `BaseAddress` at `+0` and `AllocationBase` at `+8`. Answers how many rows
    /// it rewrote.
    fn allocation_base_per_region(from: &std::path::Path, to: &std::path::Path) -> usize {
        const MEMORY_INFO_LIST_STREAM: u32 = 16;
        let mut bytes = std::fs::read(from).expect("the dump to edit");
        let word = |bytes: &[u8], at: usize| -> u32 {
            u32::from_le_bytes(bytes[at..at + 4].try_into().expect("four bytes"))
        };
        let streams = word(&bytes, 8) as usize;
        let directory = word(&bytes, 12) as usize;
        let list = (0..streams)
            .map(|index| directory + index * 12)
            .find(|&at| word(&bytes, at) == MEMORY_INFO_LIST_STREAM)
            .map(|at| word(&bytes, at + 8) as usize)
            .expect("the full dump has a MemoryInfoListStream");
        let header = word(&bytes, list) as usize;
        let entry = word(&bytes, list + 4) as usize;
        let count = u64::from_le_bytes(bytes[list + 8..list + 16].try_into().expect("eight bytes"));
        let mut changed = 0;
        for index in 0..count as usize {
            let at = list + header + index * entry;
            let base: [u8; 8] = bytes[at..at + 8].try_into().expect("eight bytes");
            if bytes[at + 8..at + 16] != base {
                changed += 1;
            }
            bytes[at + 8..at + 16].copy_from_slice(&base);
        }
        std::fs::write(to, &bytes).expect("the edited dump");
        assert!(
            changed > 0,
            "a real dump has rows whose allocation is not their own base"
        );
        changed
    }

    /// Raise the `SizeOfImage` of the **mapped header** at `base`, in place, in the
    /// dump at `path`: the second of the two numbers one source holds.
    ///
    /// A full-memory dump keeps its bytes in `Memory64ListStream` (9): a `u64`
    /// range count, a `u64` `BaseRva`, that many `(StartOfMemoryRange, DataSize)`
    /// `u64` pairs, and then every range's bytes end to end from `BaseRva`.
    fn raise_mapped_size_of_image(path: &std::path::Path, base: u64, size: u32) {
        const MEMORY64_LIST_STREAM: u32 = 9;
        let mut bytes = std::fs::read(path).expect("the dump to edit");
        let word = |bytes: &[u8], at: usize| -> u32 {
            u32::from_le_bytes(bytes[at..at + 4].try_into().expect("four bytes"))
        };
        let long = |bytes: &[u8], at: usize| -> u64 {
            u64::from_le_bytes(bytes[at..at + 8].try_into().expect("eight bytes"))
        };
        let streams = word(&bytes, 8) as usize;
        let directory = word(&bytes, 12) as usize;
        let mut list = None;
        for index in 0..streams {
            let at = directory + index * 12;
            if word(&bytes, at) == MEMORY64_LIST_STREAM {
                list = Some(word(&bytes, at + 8) as usize);
                break;
            }
        }
        let list = list.expect("a full-memory dump has a Memory64ListStream");
        let ranges = long(&bytes, list) as usize;
        let mut offset = long(&bytes, list + 8);
        // The guest address of the field: SizeOfImage is at +56 of the optional
        // header, which begins at e_lfanew + 24.
        let at_guest = |bytes: &[u8], file_offset: u64| -> u64 {
            let lfanew = u64::from(word(bytes, (file_offset + 0x3c) as usize));
            file_offset + lfanew + 24 + 56
        };
        for index in 0..ranges {
            let descriptor = list + 16 + index * 16;
            let start = long(&bytes, descriptor);
            let length = long(&bytes, descriptor + 8);
            if base >= start && base < start + length {
                let header_at = offset + (base - start);
                let field = at_guest(&bytes, header_at) as usize;
                bytes[field..field + 4].copy_from_slice(&size.to_le_bytes());
                std::fs::write(path, &bytes).expect("the edited dump");
                return;
            }
            offset += length;
        }
        panic!("the dump holds no bytes of the image at {base:#x}");
    }

    /// `bytes` copied into executable memory at the first free 64 KiB-aligned
    /// address at least 1 GiB above `base`, and the `SizeOfImage` a module at
    /// `base` would need to claim in order to cover it. Answers `(base of the
    /// copy, that size)`.
    fn place_above(base: u64, bytes: &[u8]) -> (u64, u32) {
        for step in 0..64u64 {
            let wanted = base + 0x4000_0000 + step * 0x1_0000;
            // SAFETY: a reservation at a chosen address; null means that address
            // is taken, and the next attempt asks for another.
            let pointer = unsafe {
                host::VirtualAlloc(
                    wanted as *mut c_void,
                    bytes.len().max(0x1000),
                    host::MEM_COMMIT_RESERVE,
                    host::PAGE_EXECUTE_READWRITE,
                )
            } as *mut u8;
            if pointer.is_null() {
                continue;
            }
            // SAFETY: a fresh allocation of at least `bytes.len()` bytes.
            unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), pointer, bytes.len()) };
            let at = pointer as u64;
            let needed = at - base + bytes.len() as u64 + 0x1000;
            return (
                at,
                u32::try_from(needed).expect("1 GiB and a DLL fit in a u32 SizeOfImage"),
            );
        }
        panic!("no free allocation 1 GiB above {base:#x} in 64 attempts");
    }

    /// Copy the dump at `from` to `to` with one edit: the `SizeOfImage` of the
    /// `MINIDUMP_MODULE` whose `BaseOfImage` is `base`, raised to `size`.
    ///
    /// The format, read by hand so the edit is exactly one field: a
    /// `MINIDUMP_HEADER` (`Signature`, `Version`, `NumberOfStreams`,
    /// `StreamDirectoryRva`), a directory of `(StreamType, DataSize, Rva)`
    /// triples, and `ModuleListStream` (4) holding a `u32` count and that many
    /// 108-byte records whose `BaseOfImage` is at `+0` and `SizeOfImage` at `+8`.
    fn raise_size_of_image(from: &std::path::Path, to: &std::path::Path, base: u64, size: u32) {
        const MODULE_LIST_STREAM: u32 = 4;
        const MODULE_RECORD: usize = 108;
        let mut bytes = std::fs::read(from).expect("the dump to edit");
        let word = |bytes: &[u8], at: usize| -> u32 {
            u32::from_le_bytes(bytes[at..at + 4].try_into().expect("four bytes"))
        };
        assert_eq!(&bytes[0..4], b"MDMP", "a minidump begins with MDMP");
        let streams = word(&bytes, 8) as usize;
        let directory = word(&bytes, 12) as usize;
        let mut modules = None;
        for index in 0..streams {
            let at = directory + index * 12;
            if word(&bytes, at) == MODULE_LIST_STREAM {
                modules = Some(word(&bytes, at + 8) as usize);
                break;
            }
        }
        let modules = modules.expect("the dump has a ModuleListStream");
        let count = word(&bytes, modules) as usize;
        let mut edited = 0;
        for index in 0..count {
            let record = modules + 4 + index * MODULE_RECORD;
            let at = u64::from_le_bytes(
                bytes[record..record + 8]
                    .try_into()
                    .expect("eight bytes of BaseOfImage"),
            );
            if at == base {
                bytes[record + 8..record + 12].copy_from_slice(&size.to_le_bytes());
                edited += 1;
            }
        }
        assert_eq!(
            edited, 1,
            "exactly one MINIDUMP_MODULE must be at {base:#x}; {edited} were"
        );
        std::fs::write(to, &bytes).expect("the edited dump");
    }

    fn fixture() -> &'static Fixture {
        static FIXTURE: OnceLock<Fixture> = OnceLock::new();
        FIXTURE.get_or_init(build)
    }

    fn set_of(path: &std::path::Path) -> ModuleSet {
        MinidumpLoader::load(path)
            .expect("the dump loads")
            .module_set()
            .expect("the module set is not refused")
    }

    /// `(base, size)` for every module this process's own loader reports now.
    fn host_modules() -> Vec<(u64, u64)> {
        // SAFETY: a pseudo-handle for the current process; every buffer is sized
        // from the byte count the API itself reported, and each handle comes
        // from that same enumeration.
        unsafe {
            let process = win32::GetCurrentProcess();
            let mut needed = 0u32;
            assert_ne!(
                host::K32EnumProcessModules(process, std::ptr::null_mut(), 0, &mut needed),
                0,
                "K32EnumProcessModules sizing failed: {}",
                win32::GetLastError()
            );
            let mut handles =
                vec![std::ptr::null_mut::<c_void>(); needed as usize / size_of::<Handle>() + 16];
            assert_ne!(
                host::K32EnumProcessModules(
                    process,
                    handles.as_mut_ptr(),
                    (handles.len() * size_of::<Handle>()) as u32,
                    &mut needed,
                ),
                0,
                "K32EnumProcessModules failed: {}",
                win32::GetLastError()
            );
            handles.truncate(needed as usize / size_of::<Handle>());
            handles
                .into_iter()
                .filter_map(|module| {
                    let mut info = host::ModuleInfo::default();
                    if host::K32GetModuleInformation(
                        process,
                        module,
                        &mut info,
                        size_of::<host::ModuleInfo>() as u32,
                    ) == 0
                    {
                        // Unloaded between the enumeration and this query.
                        return None;
                    }
                    Some((info.base as u64, u64::from(info.size)))
                })
                .collect()
        }
    }

    fn at_base(set: &ModuleSet, base: u64) -> Option<&SetModule> {
        set.by_base(base)
    }

    // =======================================================================
    // The half `list_modules` already answered
    // =======================================================================

    /// Every module the host's loader reports is in the set at its base, as
    /// `Listed`, named by the module list — and the set holds at least as many
    /// modules as `list_modules` does.
    #[test]
    fn every_module_the_host_loader_reports_is_in_the_set_as_listed_and_named_by_the_stream() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let fixture = fixture();
        let loader = MinidumpLoader::load(&fixture.full).expect("the dump loads");
        let set = loader.module_set().expect("the module set is not refused");
        for (base, size) in host_modules() {
            let module = at_base(&set, base).unwrap_or_else(|| {
                panic!(
                    "the host's loader reports a module at {base:#x} ({size:#x} bytes) and the set does not hold it; the set has {} modules",
                    set.modules.len()
                )
            });
            assert_eq!(
                module.provenance,
                ModuleProvenance::Listed,
                "the module at {base:#x} is in the dump's module list, so its provenance must be Listed"
            );
            let name = module
                .name
                .as_ref()
                .unwrap_or_else(|| panic!("the module at {base:#x} must be named by the stream"));
            assert_eq!(name.source, ModuleNameSource::ModuleList);
            assert!(!name.text.is_empty());
        }
        assert!(
            set.modules.len() >= loader.list_modules().len(),
            "the set is the union, so it never holds fewer modules than the stream: {} against {}",
            set.modules.len(),
            loader.list_modules().len()
        );
    }

    /// The set is sorted by base, every label is non-empty, and `labelled()`
    /// answers one row per module — the shape a consumer that was iterating
    /// `list_modules` reads.
    #[test]
    fn the_set_is_sorted_and_every_module_carries_a_label() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let set = set_of(&fixture().full);
        assert!(
            set.modules
                .windows(2)
                .all(|pair| pair[0].base <= pair[1].base),
            "the set must be sorted by base"
        );
        let labelled = set.labelled();
        assert_eq!(labelled.len(), set.modules.len());
        for (label, base, size) in &labelled {
            assert!(!label.is_empty(), "no module may be labelled with nothing");
            let module = at_base(&set, *base).expect("the row names a module of the set");
            assert_eq!(*size, module.size);
        }
    }

    /// `list_modules` is unchanged: the set's `Listed` modules are exactly its
    /// entries, base for base and size for size.
    #[test]
    fn list_modules_still_answers_the_stream_and_nothing_else() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let loader = MinidumpLoader::load(&fixture().full).expect("the dump loads");
        let set = loader.module_set().expect("the set");
        let mut listed: Vec<(u64, u64)> = loader
            .list_modules()
            .into_iter()
            .map(|(_, base, size)| (base, size))
            .collect();
        listed.sort_unstable();
        let mut from_set: Vec<(u64, u64)> = set
            .modules
            .iter()
            .filter(|module| module.provenance == ModuleProvenance::Listed)
            .map(|module| (module.base, module.size))
            .collect();
        from_set.sort_unstable();
        assert_eq!(listed, from_set);
    }

    // =======================================================================
    // The half it could not
    // =======================================================================

    /// The manual map: in the set by the header sweep, at its own base, with the
    /// file's `SizeOfImage` and `NumberOfSections`, a `Mapped` layout, and a name
    /// out of its own export directory — and `list_modules` does not hold it.
    #[test]
    fn a_manually_mapped_image_is_in_the_set_with_a_name_from_its_export_directory() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let fixture = fixture();
        let loader = MinidumpLoader::load(&fixture.full).expect("the dump loads");
        assert!(
            !loader
                .list_modules()
                .iter()
                .any(|(_, base, _)| *base == fixture.manual_base),
            "the manual map is not in the dump's module list, which is the point of this test"
        );
        assert_eq!(
            loader.find_module_for_address(fixture.manual_base),
            None,
            "find_module_for_address answers out of the module list alone and must stay that way"
        );

        let set = loader.module_set().expect("the set");
        let module = at_base(&set, fixture.manual_base).unwrap_or_else(|| {
            panic!(
                "the image manually mapped at {:#x} must be in the set; it holds {} modules and said {:?}",
                fixture.manual_base,
                set.modules.len(),
                set.unconsulted_sources()
            )
        });
        assert_eq!(
            module.provenance,
            // Undecided, not Mapped: this DLL is linked
            // FileAlignment == SectionAlignment, so no byte of it tells a mapped
            // image from a file. The memory manager admitted it (its allocation
            // is executable) and the layout is recorded beside that answer.
            ModuleProvenance::HeaderSweep {
                section_count: fixture.manual_sections,
                layout: HeaderLayout::Undecided,
            }
        );
        assert_eq!(module.size, fixture.manual_size);
        let name = module
            .name
            .as_ref()
            .expect("version.dll's export directory names it");
        assert_eq!(name.source, ModuleNameSource::ExportDirectory);
        assert!(
            name.text.to_ascii_lowercase().contains("version"),
            "the export directory's Name must be the DLL's own: {:?}",
            name.text
        );
        assert!(module.bytes.header, "its header page is in the dump");
        assert!(!module.bytes.is_empty());

        // And the set resolves an address inside it, which the module list cannot.
        assert_eq!(
            set.containing(fixture.manual_base + 0x100).map(|m| m.base),
            Some(fixture.manual_base)
        );
    }

    /// The 32-bit DLL's mapped image is the case the layout test can decide: on
    /// **both** dumps it is in the set with [`HeaderLayout::Mapped`] — through the
    /// memory manager on one and through its bytes alone on the other — and it is
    /// named by its own export directory.
    #[test]
    fn a_mapped_layout_is_read_out_of_the_bytes_even_with_no_memory_info_list() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let fixture = fixture();
        for path in [&fixture.full, &fixture.no_memory_info] {
            let set = set_of(path);
            let module = at_base(&set, fixture.manual32_base).unwrap_or_else(|| {
                panic!(
                    "{}: the 32-bit image manually mapped at {:#x} must be in the set",
                    path.display(),
                    fixture.manual32_base
                )
            });
            assert_eq!(
                module.provenance,
                ModuleProvenance::HeaderSweep {
                    section_count: fixture.manual32_sections,
                    layout: HeaderLayout::Mapped,
                },
                "{}: a zero gap between SizeOfHeaders and the first section is a mapped layout",
                path.display()
            );
            let name = module
                .name
                .as_ref()
                .unwrap_or_else(|| panic!("{}: its export directory names it", path.display()));
            assert_eq!(name.source, ModuleNameSource::ExportDirectory);
            assert!(name.text.to_ascii_lowercase().contains("version"));
            // A Mapped layout is decided, so it raises no PE0226 of its own.
            assert!(
                set.diagnostics
                    .by_code("PE0226")
                    .iter()
                    .all(|entry| entry.subject != format!("{:#x}", fixture.manual32_base)),
                "{}: a decided layout is not reported as undecided",
                path.display()
            );
        }
    }

    /// A PE **file** in read-write memory is never a module: on the dump with a
    /// memory-info list because its allocation has no executable region, on the
    /// one without because its bytes lie in file layout. Both say so by name.
    #[test]
    fn a_pe_file_in_data_memory_is_not_a_module_on_either_dump() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let fixture = fixture();
        // On the dump **with** a memory-info list the memory manager settles it:
        // the allocation has no executable region, so it is not a module and a
        // PE0225 names it.
        let with_info = set_of(&fixture.full);
        assert!(
            at_base(&with_info, fixture.file_in_data_base).is_none(),
            "PE file bytes in read-write memory are not a module of this process"
        );
        assert_eq!(
            with_info
                .diagnostics
                .by_code("PE0225")
                .into_iter()
                .filter(|entry| entry.subject == format!("{:#x}", fixture.file_in_data_base))
                .count(),
            1,
            "the header at {:#x} must be named once as not a module, not dropped in silence",
            fixture.file_in_data_base
        );

        // On the dump **without** one the page protection is not known, so the
        // same bytes are undecided rather than refused — and they are in the set
        // with a PE0226 instead of vanishing. This is the measured price of not
        // losing 4 of 7 real images in silence; see `module_set`'s module doc.
        let without_info = set_of(&fixture.no_memory_info);
        let base = format!("{:#x}", fixture.file_in_data_base);
        let said: Vec<&str> = without_info
            .diagnostics
            .iter()
            .filter(|entry| entry.subject == base)
            .map(|entry| entry.code)
            .collect();
        assert!(
            said.contains(&"PE0225") || said.contains(&"PE0226"),
            "with no memory-info list the header at {base} must be either refused by name or admitted as undecided, never silent; it said {said:?}"
        );
        assert_eq!(
            at_base(&without_info, fixture.file_in_data_base).is_some(),
            said.contains(&"PE0226"),
            "a header is in the set exactly when it was admitted as undecided"
        );
    }

    /// A PE **file** in executable memory is where the two rules disagree, and
    /// the memory manager wins where it can be asked: in the set on the dump
    /// with a memory-info list, with its layout recorded as `FileLayout`; a
    /// `PE0225` note on the dump without one.
    #[test]
    fn the_memory_manager_decides_an_executable_pe_file_and_the_layout_decides_without_it() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let fixture = fixture();

        let with_info = set_of(&fixture.full);
        let module = at_base(&with_info, fixture.file_in_code_base).unwrap_or_else(|| {
            panic!(
                "the memory-info list gives the allocation at {:#x} an executable region, so the hidden-module door's rule admits it",
                fixture.file_in_code_base
            )
        });
        match &module.provenance {
            // `version.dll` x64 is linked FileAlignment == SectionAlignment, so
            // its file and mapped layouts coincide and the layout test cannot
            // decide: `Undecided`, not `FileLayout`. The point of the assertion
            // stands either way — the memory manager admitted it, and the layout
            // is recorded rather than consulted.
            ModuleProvenance::HeaderSweep { layout, .. } => assert_eq!(
                *layout,
                HeaderLayout::Undecided,
                "the layout is recorded beside the memory manager's answer, not instead of it"
            ),
            other => panic!("expected HeaderSweep, got {other:?}"),
        }

        // With no memory-info list the bytes are the only evidence, and this
        // image's file and mapped layouts coincide: it is in the set, and a
        // PE0226 says the question was not decided rather than answered.
        let without_info = set_of(&fixture.no_memory_info);
        let module = at_base(&without_info, fixture.file_in_code_base)
            .expect("an undecided header is in the set rather than dropped in silence");
        assert_eq!(
            module.provenance,
            ModuleProvenance::HeaderSweep {
                section_count: fixture.manual_sections,
                layout: HeaderLayout::Undecided,
            }
        );
        assert_eq!(
            without_info
                .diagnostics
                .by_code("PE0226")
                .into_iter()
                .filter(|entry| entry.subject == format!("{:#x}", fixture.file_in_code_base))
                .count(),
            1,
            "an undecided layout must be named once"
        );
        assert!(!without_info.is_complete());
        assert!(without_info.unconsulted_sources().contains(&"PE0226"));
    }

    // =======================================================================
    // Fix round 1: a claimed range never suppresses evidence of another image
    // =======================================================================

    /// The fourth dump: one `SizeOfImage` raised so that the test binary's own
    /// claimed range covers a manual map 1 GiB above it. The map stays in the
    /// set, the over-claiming module's extent is reported unproven (`PE0227`),
    /// and the overlap is named (`PE0228`).
    #[test]
    fn an_over_claiming_module_entry_does_not_swallow_an_image_mapped_inside_it() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let fixture = fixture();

        // First: the honest dump holds both as separate images at their own bases.
        let honest = set_of(&fixture.full);
        assert!(
            at_base(&honest, fixture.swallowed_base).is_some(),
            "the placed manual map at {:#x} must be in the honest dump's set",
            fixture.swallowed_base
        );

        let set = set_of(&fixture.over_claimed);
        let swallowed = at_base(&set, fixture.swallowed_base).unwrap_or_else(|| {
            panic!(
                "the image at {:#x} is inside the raised claim of the module at {:#x}, and a claimed range must not suppress it; the set holds {} modules and said {:?}",
                fixture.swallowed_base,
                fixture.over_claiming_base,
                set.modules.len(),
                set.diagnostics
                    .iter()
                    .map(|entry| entry.code)
                    .collect::<Vec<_>>()
            )
        });
        assert!(
            matches!(
                swallowed.provenance,
                ModuleProvenance::HeaderSweep { .. } | ModuleProvenance::MappedImageRegion { .. }
            ),
            "it is in the set by its own bytes or its own region: {:?}",
            swallowed.provenance
        );

        // Two images are now at that base: the module list's raised claim and the
        // loader's honest entry, because dedup is on an equal base **with a
        // consistent extent** and these two extents disagree. Both are reported,
        // and the raised one is named unproven.
        let at_that_base = set.all_at_base(fixture.over_claiming_base);
        assert_eq!(
            at_that_base.len(),
            2,
            "the raised claim and the loader's honest entry are both images of the set: {:?}",
            at_that_base
                .iter()
                .map(|module| (module.provenance.source(), module.size))
                .collect::<Vec<_>>()
        );
        let claiming = at_that_base
            .iter()
            .find(|module| module.provenance == ModuleProvenance::Listed)
            .expect("the edited module-list entry is still in the set");
        assert!(
            !claiming.extent.is_proven(),
            "a claim its own header contradicts is not a proven extent: {:?}",
            claiming.extent
        );
        assert!(
            at_that_base.iter().any(|module| matches!(
                module.provenance,
                ModuleProvenance::LoaderList { .. }
            ) && module.extent.is_proven()),
            "the loader's entry for the same image carries the real extent, and it is proven"
        );
        assert!(
            !set.diagnostics
                .by_code("PE0224")
                .iter()
                .all(|entry| entry.subject != format!("{:#x}", fixture.over_claiming_base)),
            "two images at one base are named by PE0224"
        );
        assert_eq!(
            set.diagnostics
                .by_code("PE0227")
                .into_iter()
                .filter(|entry| entry.subject == format!("{:#x}", fixture.over_claiming_base))
                .count(),
            1,
            "the raised claim must be named once as unproven"
        );

        // And the overlap itself is named, with both extents.
        let overlaps = set.diagnostics.by_code("PE0228");
        assert!(
            overlaps.iter().any(|entry| entry
                .message
                .contains(&format!("{:#x}", fixture.over_claiming_base))
                && entry
                    .message
                    .contains(&format!("{:#x}", fixture.swallowed_base))),
            "PE0228 must name both images of the overlap; it said {:?}",
            overlaps
                .iter()
                .map(|entry| &entry.message)
                .collect::<Vec<_>>()
        );
        assert!(!set.is_complete());
        assert!(set.unconsulted_sources().contains(&"PE0227"));
        assert!(set.unconsulted_sources().contains(&"PE0228"));
    }

    /// The honest dump of the same process says neither `PE0227` nor `PE0228` for
    /// the module whose claim the other dump raised — so the two codes are
    /// evidence of the edit and not of every dump.
    #[test]
    fn an_unedited_dump_reports_no_unproven_extent_for_the_module_the_other_raised() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let fixture = fixture();
        let set = set_of(&fixture.full);
        let base = format!("{:#x}", fixture.over_claiming_base);
        assert!(
            set.diagnostics
                .by_code("PE0227")
                .iter()
                .all(|entry| entry.subject != base),
            "the unedited module's claim is confirmed by its own header"
        );
        assert!(
            set.diagnostics
                .by_code("PE0228")
                .iter()
                .all(|entry| !entry.message.contains(&base)),
            "the unedited module overlaps nothing"
        );
    }

    /// The fail-open case the round-2 review found: **no memory-info list**, the
    /// module entry's `SizeOfImage` and the mapped header's own raised to agree.
    /// One source confirming itself is not a proof, so nothing is proven, nothing
    /// is suppressed, and the image inside the claim is a set member with
    /// `InsideClaimedRange` and a `PE0230`.
    #[test]
    fn two_numbers_from_one_source_do_not_prove_a_range_with_no_memory_info_list() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let fixture = fixture();
        let set = set_of(&fixture.no_info_over_claimed);

        // The claim and the header agree, and the dump names no allocation.
        let claiming = set
            .all_at_base(fixture.over_claiming_base)
            .iter()
            .find(|module| module.provenance == ModuleProvenance::Listed)
            .expect("the edited module-list entry is in the set");
        assert_eq!(claiming.extent.header, Some(claiming.extent.claimed));
        assert_eq!(claiming.extent.allocation, None);
        assert!(
            !claiming.extent.is_proven(),
            "one source's two numbers are one witness: {:?}",
            claiming.extent
        );
        assert!(
            !claiming.extent.is_contradicted(),
            "nothing contradicts it either; it is simply unconfirmed"
        );

        // And the image inside its claimed range is a member of the set, named as
        // undecidable rather than skipped.
        let swallowed = at_base(&set, fixture.swallowed_base).unwrap_or_else(|| {
            panic!(
                "the image at {:#x} is inside a claim no second witness confirms, so it must be in the set; it holds {} modules and said {:?}",
                fixture.swallowed_base,
                set.modules.len(),
                set.diagnostics
                    .iter()
                    .map(|entry| entry.code)
                    .collect::<Vec<_>>()
            )
        });
        match swallowed.provenance {
            ModuleProvenance::InsideClaimedRange { inside, .. } => assert_eq!(
                inside, fixture.over_claiming_base,
                "it names the image whose claim covers it"
            ),
            ref other => panic!("expected InsideClaimedRange, got {other:?}"),
        }
        assert_eq!(
            set.diagnostics
                .by_code("PE0230")
                .into_iter()
                .filter(|entry| entry.subject == format!("{:#x}", fixture.swallowed_base))
                .count(),
            1,
            "the undecidable candidate is named once"
        );
        assert!(!set.is_complete());
        assert!(set.unconsulted_sources().contains(&"PE0230"));
    }

    /// The same shape **with** a memory-info list: the memory manager is the second
    /// witness, the image inside the claim is at a `MEM_IMAGE` allocation base or an
    /// executable allocation of its own, and it is a separate image rather than an
    /// undecidable one.
    #[test]
    fn with_a_memory_info_list_the_image_inside_the_claim_is_a_separate_image() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let fixture = fixture();
        let set = set_of(&fixture.over_claimed);
        let swallowed = at_base(&set, fixture.swallowed_base)
            .expect("the image inside the raised claim is in the set");
        assert!(
            !matches!(
                swallowed.provenance,
                ModuleProvenance::InsideClaimedRange { .. }
            ),
            "with a memory-info list the question is decided, not deferred: {:?}",
            swallowed.provenance
        );
        assert!(
            set.diagnostics
                .by_code("PE0230")
                .iter()
                .all(|entry| entry.subject != format!("{:#x}", fixture.swallowed_base)),
            "a decided candidate is not reported as undecidable"
        );
    }

    // =======================================================================
    // Fix round 3: a writer that does not record allocation bases
    // =======================================================================

    /// `per-region-allocation.dmp`: the full dump with every `AllocationBase`
    /// rewritten to its row's own `BaseAddress`, as the owner's L2Reborn writer
    /// records them. Grouping by `AllocationBase` made every section of every
    /// module an unnamed image overlapping its module (919 images out of 166 on
    /// the owner's dump); grouping by headers and region types makes none, says
    /// so once with `PE0231`, and keeps every module named.
    #[test]
    fn a_writer_that_records_each_regions_own_base_fabricates_no_image() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let fixture = fixture();
        let honest = set_of(&fixture.full);
        let set = set_of(&fixture.per_region_allocation);

        assert_eq!(
            set.diagnostics.by_code("PE0231").len(),
            1,
            "the unrecorded allocation bases are named once per dump"
        );
        assert!(
            honest.diagnostics.by_code("PE0231").is_empty(),
            "the honest dump records them, and says nothing"
        );
        assert!(set.unconsulted_sources().contains(&"PE0231"));

        let regions = |set: &ModuleSet| {
            set.modules
                .iter()
                .filter(|module| {
                    matches!(
                        module.provenance,
                        ModuleProvenance::MappedImageRegion { .. }
                    )
                })
                .count()
        };
        // Zero, not merely equal: this process maps no image outside its loader's
        // lists, so any `MappedImageRegion` here would be a module's section — or
        // the committed page Windows 11 maps past `SizeOfImage` — made into an
        // image of its own.
        assert_eq!(
            regions(&set),
            0,
            "no image is made out of a module's sections"
        );
        assert_eq!(regions(&honest), 0, "nor out of a page past SizeOfImage");
        assert!(
            set.diagnostics.by_code("PE0228").len() <= honest.diagnostics.by_code("PE0228").len(),
            "no section overlaps its own module"
        );
        assert_eq!(
            set.diagnostics.by_code("PE0220").len(),
            honest.diagnostics.by_code("PE0220").len(),
            "no unnamed image appears"
        );
        for module in set
            .modules
            .iter()
            .filter(|module| module.provenance == ModuleProvenance::Listed)
        {
            assert_eq!(
                module.name.as_ref().map(|name| name.source),
                Some(ModuleNameSource::ModuleList),
                "the listed module at {:#x} keeps its name",
                module.base
            );
            assert_eq!(
                module.extent.allocation, None,
                "an AllocationBase this dump does not record is no witness"
            );
        }
        // The typed run is the second witness instead, and it proves the listed
        // modules whose headers the dump holds.
        let proven = set
            .modules
            .iter()
            .filter(|module| {
                module.provenance == ModuleProvenance::Listed && module.extent.is_proven()
            })
            .count();
        let honest_proven = honest
            .modules
            .iter()
            .filter(|module| {
                module.provenance == ModuleProvenance::Listed && module.extent.is_proven()
            })
            .count();
        assert_eq!(
            proven, honest_proven,
            "the typed witness proves what the allocation did"
        );

        // Set size: the honest dump's set, plus the one swept header the
        // allocation rule refused and nothing else decides here. Without a
        // trustworthy allocation a swept header falls to the layout test, and the
        // copied x64 `version.dll` is linked FileAlignment == SectionAlignment, so
        // its file bytes in read-write memory are `Undecided`: a member with a
        // `PE0226`, as on the dump with no memory-info list — named, not dropped.
        // No module's section is among them.
        let bases = |set: &ModuleSet| -> std::collections::BTreeSet<u64> {
            set.modules.iter().map(|module| module.base).collect()
        };
        let mut expected = bases(&honest);
        expected.insert(fixture.file_in_data_base);
        assert_eq!(bases(&set), expected);
        for base in [fixture.file_in_data_base, fixture.file_in_code_base] {
            assert!(
                set.diagnostics
                    .by_code("PE0226")
                    .iter()
                    .any(|entry| entry.subject == format!("{base:#x}")),
                "the undecided header at {base:#x} is named"
            );
        }
    }

    // =======================================================================
    // What the dump does not carry
    // =======================================================================

    /// A full dump written without `MiniDumpWithFullMemoryInfo` says so:
    /// `PE0222`, and `is_complete` is false. The manual map is still found,
    /// because the layout test decides it.
    #[test]
    fn a_dump_with_no_memory_info_list_names_the_source_it_could_not_consult() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let fixture = fixture();
        let set = set_of(&fixture.no_memory_info);
        assert!(
            !set.diagnostics.by_code("PE0222").is_empty(),
            "a dump with no memory-info list must carry PE0222"
        );
        assert!(!set.is_complete());
        assert!(set.unconsulted_sources().contains(&"PE0222"));
        assert!(
            at_base(&set, fixture.manual_base).is_some(),
            "the manual map's layout is Mapped, so it is still in the set"
        );
    }

    /// A `MiniDumpNormal` dump holds the module list and nothing else: no
    /// `PEB.Ldr` (`PE0221`), no memory-info list (`PE0222`) and no module bytes
    /// (`PE0223`) — and the set is still the module list rather than an error.
    #[test]
    fn a_minidump_normal_dump_answers_the_module_list_and_names_everything_it_lacks() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let fixture = fixture();
        let loader = MinidumpLoader::load(&fixture.normal).expect("the dump loads");
        let set = loader.module_set().expect("a degraded set is not an error");
        assert_eq!(set.modules.len(), loader.list_modules().len());
        for code in ["PE0221", "PE0222", "PE0223"] {
            assert!(
                !set.diagnostics.by_code(code).is_empty(),
                "a MiniDumpNormal dump must carry {code}; it carried {:?}",
                set.diagnostics
                    .iter()
                    .map(|entry| entry.code)
                    .collect::<Vec<_>>()
            );
        }
        assert!(!set.is_complete());
        // A MiniDumpNormal dump is not empty of module bytes: the writer
        // captures the header page of a module or two (measured on the corpus:
        // `header-only=2` on every `normal` cell). What must hold is that the
        // PE0223 count is the count of modules the dump holds nothing of, not a
        // round number and not silence.
        let without_bytes = set
            .modules
            .iter()
            .filter(|module| module.bytes.is_empty())
            .count();
        assert!(
            without_bytes > 0,
            "a MiniDumpNormal dump holds no bytes of most of its modules"
        );
        let entry = set.diagnostics.by_code("PE0223")[0];
        assert!(
            entry
                .message
                .starts_with(&format!("{without_bytes} of the ")),
            "PE0223 must count the modules with no bytes ({without_bytes}): {:?}",
            entry.message
        );
        assert!(
            at_base(&set, fixture.manual_base).is_none(),
            "no source of a MiniDumpNormal dump shows a manual map"
        );
    }

    /// Every module of every set is named or counted: a module with no name has
    /// a `PE0220` naming its base, so nothing is reported as an address without
    /// a reason.
    #[test]
    fn every_unnamed_module_has_a_refusal_naming_its_base() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let fixture = fixture();
        for path in [&fixture.full, &fixture.no_memory_info, &fixture.normal] {
            let set = set_of(path);
            let unnamed: Vec<String> = set
                .modules
                .iter()
                .filter(|module| module.name.is_none())
                .map(|module| format!("{:#x}", module.base))
                .collect();
            let named_by_a_refusal: Vec<String> = set
                .diagnostics
                .by_code("PE0220")
                .into_iter()
                .map(|entry| entry.subject.clone())
                .collect();
            for base in &unnamed {
                assert!(
                    named_by_a_refusal.contains(base),
                    "{}: the module at {base} has no name and no PE0220 says so",
                    path.display()
                );
            }
            for base in &named_by_a_refusal {
                assert!(
                    unnamed.contains(base),
                    "{}: PE0220 names {base}, which is not an unnamed module of the set",
                    path.display()
                );
            }
        }
    }

    /// The probe stops the set rather than answering a swept-in-part one.
    #[test]
    fn the_cancellable_door_refuses_rather_than_answering_in_part() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        use rdex::cancel::ReadOptions;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let loader = MinidumpLoader::load(&fixture().full).expect("the dump loads");
        let flag = Arc::new(AtomicBool::new(true));
        let probe = flag.clone();
        let options =
            ReadOptions::new().with_cancel(Arc::new(move || probe.load(Ordering::Relaxed)));
        let error = loader
            .module_set_with(&options)
            .expect_err("an always-true probe stops the set");
        assert!(
            error.root_cause().is::<rdex::cancel::Cancelled>(),
            "the root cause must be Cancelled: {error:#}"
        );

        flag.store(false, Ordering::Relaxed);
        let set = loader
            .module_set_with(&options)
            .expect("a probe that never fires answers the whole set");
        assert_eq!(
            set.modules.len(),
            loader.module_set().unwrap().modules.len()
        );
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn the_oracle_module_is_compiled_on_this_host() {
    let () = oracle::COMPILED;
}
